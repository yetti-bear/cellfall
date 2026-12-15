use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use crate::crypto::{
    compute_destination_id, AnnouncePayload, CryptoError, IdentityKeypair,
    NeighborChallengePayload, NeighborResponsePayload, PhoneAttestationCert, TrustTier,
    DEFAULT_PUBLIC_POW_BITS, NEIGHBOR_CHALLENGE_POW_BITS,
};
use crate::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox, DEFAULT_TTL_SECONDS};
use crate::wire::{
    sos_timestamp_acceptable, DestinationId, FrameFlags, FrameType, Millis, QoSClass,
    SosDigestCache, TriageCheckIn, WireError, WireFrame, CALIBRATED_EPOCH_FLOOR_S,
    LORA_MAX_FRAME_LEN,
};
use crate::TransportClass;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InterfaceId(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub id: InterfaceId,
    pub transport: TransportClass,
}

#[derive(Debug, Clone)]
pub struct RouteEntry {
    pub destination: DestinationId,
    pub next_hop: DestinationId,
    pub next_hop_hint: u32,
    pub interface_id: InterfaceId,
    pub hops: u8,
    pub last_snr_db: i8,
    pub cost: u32,
    pub last_seen_s: u64,
    pub last_announce_seq: u32,
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub capabilities: u8,
    pub trust_tier: TrustTier,
    pub neighbor_verified: bool,
    pub ack_credits: u16,
    pub verified_tuple_digest: [u8; 16],
    pub alias: String,
}

/// Action emitted by `MeshRouter` for the platform driver (MCU radio loop, gateway, or simulator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouterAction {
    /// Transmit `frame` out `interface_id` after `delay_ms` contention/backoff delay.
    Transmit {
        interface_id: InterfaceId,
        delay_ms: u32,
        frame: WireFrame,
    },
    /// Frame reached this local node's destination (or broadcast SOS/Bulletin).
    DeliverLocal {
        from: DestinationId,
        qos: QoSClass,
        frame_type: FrameType,
        flags: FrameFlags,
        payload: Vec<u8>,
    },
    /// Frame dropped due to policy, duplicate suppression, missing PoW, or airtime QoS cap.
    Dropped {
        packet_id: u32,
        reason: DropReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Duplicate,
    HopLimitExhausted,
    InvalidAnnounceSignature,
    MissingOrInvalidPow,
    PayloadExceedsLinkTier,
    AirtimeCongestion,
    NoRouteStoredInDtn,
    NotDesignatedNextHop,
    UnauthenticatedControlFrame,
}

#[derive(Debug, Clone)]
struct PendingFallback {
    interface_id: InterfaceId,
    created_s: u64,
    due_ms: u64,
    expected_primary_prev_hint: u32,
    expected_overheard_hop: u8,
    backup_hops_to_dst: u8,
    deferred_once: bool,
    frame: WireFrame,
}

#[derive(Debug, Clone)]
struct TentativeNeighbor {
    nonce: [u8; 16],
    challenge_packet_id: u32,
    issued_s: u64,
    /// Local timestamp (ms): initially challenge issuance time, then overwritten with actual radio
    /// `TX_DONE` timestamp by `MeshRouter::notify_tx_done` (`C-1`).
    issued_ms: u64,
    /// Maximum accepted `now_ms - issued_ms` (`C-1`). Before `notify_tx_done`, equals
    /// `scheduled_challenge_delay_ms + ToA(challenge) + post_tx_grace_ms`; at radio `TX_DONE`, tightened
    /// strictly to `post_tx_grace_ms = ToA(response) + turnaround + margin` (`<= 373 ms` on SF9/500kHz,
    /// strictly `< 2 * ToA(response) = 550 ms`, excluding store-and-forward relays).
    max_rtt_ms: u64,
    post_tx_grace_ms: u64,
    tx_done_stamped: bool,
    rx_iface: InterfaceId,
    rx_transport: TransportClass,
    rx_snr_db: i8,
    cost: u32,
    ann: AnnouncePayload,
    pending_rebroadcast: Option<WireFrame>,
}

const MAX_NEIGHBORS: usize = 128;
const MAX_TENTATIVE_NEIGHBORS: usize = 64;
/// Bound on `local_identity_relay_seq`, the per-source newest `announce_seq` already handed to tethered
/// `LocalPersonal` clients (`E2`).
const MAX_LOCAL_IDENTITY_RELAY_ENTRIES: usize = 256;
/// Global responder budget: at most this many signed `NeighborResponse`s per rolling window (`N-5`).
const NEIGHBOR_RESPONSE_GLOBAL_CAP: usize = 12;
/// Rolling window of the global responder budget (`N-5`).
const NEIGHBOR_RESPONSE_WINDOW_MS: u64 = 60_000;
/// Per-challenger response cooldown (`C-1`).
const NEIGHBOR_CHALLENGE_COOLDOWN_S: u64 = 4;
/// `±` wall-clock freshness on challenge / response timestamps when the local clock is calibrated (`C-1`).
const NEIGHBOR_FRESHNESS_S: u64 = 120;
/// Responder TX turnaround delay on `SubGhzNarrow` (`18 ms`, matching `handle_neighbor_challenge`, `C-1`).
pub const NEIGHBOR_RESPONDER_TURNAROUND_SUBGHZ_MS: u64 = 18;
/// Post-TX-done clock/SPI processing margin on `SubGhzNarrow` (`80 ms <= 100 ms`, `C-1`).
pub const NEIGHBOR_RTT_MARGIN_SUBGHZ_MS: u64 = 80;
/// Post-TX-done round-trip grace on fast local links (`BLE` / `Wi-Fi` / `HaLow`, `<= 120 ms`, `C-1`).
pub const NEIGHBOR_RTT_GRACE_FAST_MS: u64 = 120;
const BLOOM_GEN_ROTATE_S: u64 = 12 * 3600; // Two 12h generations = 24h zero-heap dedup coverage
const BLOOM_ALARM_THRESHOLD_PCT: u8 = 50;

/// Transport-agnostic directed mesh routing engine (`Wire v2`) with dual `prev_hop_hint`/`next_hop_hint`
/// oracle-free reverse-path learning, SEAD per-hop hash-chain `hop_count` verification + 1-hop signed
/// challenge/response neighbor authentication (`C-1`), strict implicit-ARQ deferral (`C-2`), isolated
/// life-safety priority dedup (`C-3`), signed `DeliveryAck` custody release, and bounded DTN custody.
pub struct MeshRouter {
    identity: IdentityKeypair,
    pub capabilities: u8,
    pub alias: String,
    pub pow_difficulty_bits: u8,
    pub route_expiry_s: u64,
    max_routes: usize,
    interfaces: BTreeMap<InterfaceId, InterfaceConfig>,
    routes: BTreeMap<DestinationId, RouteEntry>,
    /// Bounded 1-hop RF neighbor table (`<= 64` entries) mapping `32-bit hop_hint -> full 16-byte DestinationId`,
    /// populated ONLY after a signed 1-hop `NeighborChallenge`/`NeighborResponse` round-trip (`C-1`).
    neighbors: BTreeMap<u32, DestinationId>,
    /// Verified 1-hop neighbors (`DestinationId -> verified_at_s`, `C-1`).
    verified_neighbors: BTreeMap<DestinationId, u64>,
    /// Unpromoted tentative 1-hop `Announce` claims awaiting signed `NeighborResponse` (`<= 64` entries, `MAX_TENTATIVE_NEIGHBORS`, `C-1`).
    tentative_neighbors: BTreeMap<DestinationId, TentativeNeighbor>,
    /// Per-challenger `NeighborResponse` cooldown (`<= 32` entries) preventing challenge amplification (`C-1`).
    challenge_reply_cooldown: BTreeMap<DestinationId, u64>,
    /// Rolling log (ms) of signed `NeighborResponse`s; bounded to `NEIGHBOR_RESPONSE_GLOBAL_CAP` (`N-5`).
    neighbor_response_log_ms: VecDeque<u64>,
    /// Newest `announce_seq` (and when) handed to tethered `LocalPersonal` clients per announcing identity
    /// (`<= MAX_LOCAL_IDENTITY_RELAY_ENTRIES`, `E2`), so each verified identity reaches them once per sequence.
    local_identity_relay_seq: BTreeMap<DestinationId, (u32, u64)>,
    /// Reserved priority exact dedup ring for `P0Sos`, `P1Verified`, `DeliveryAck`, `Bulletin`, and
    /// `CustodySync` (`C-3`, `P2-32`, `N-12`).
    seen_priority_packets: VecDeque<((DestinationId, u32), u64, u8)>,
    /// Reserved 24-hour local-delivery dedup ring for `P0Sos` / `P1Verified` so `P2/P3` Bloom saturation never drops life-safety messages (`C-3`).
    delivered_priority_24h: VecDeque<((DestinationId, u32), u64)>,
    /// Content-hash 24 h replay cache for signed `SosBroadcast` / `Bulletin` payloads, sized
    /// `(max_routes * 2).clamp(256, 2048)` (`M-04`).
    seen_sos_digests: SosDigestCache,
    /// Dedicated `DeliveryAckReceipt` dedup & receipt-suppression ring (`(orig_source, orig_dest, acked_packet_id)` -> `(content_hash16, ts, relayed_ack)`, `<= 128` entries, `L-04`, `P2-17`).
    seen_delivery_acks: VecDeque<((DestinationId, DestinationId, u32), [u8; 16], u64, bool)>,
    /// General exact dedup ring for `P2Public`, `P3Bulk`, and `Announce` (`CustodySync` moved to the
    /// priority ring by `N-12`).
    seen_packets: VecDeque<((DestinationId, u32), u64, u8)>,
    seen_capacity: usize,
    /// Zero-heap 24-hour two-generation 2048-bit (`512 B`) Bloom filter scoped strictly to `P2Public`/`P3Bulk` (`C-3`).
    delivered_bloom: [[u64; 32]; 2],
    active_bloom_gen: usize,
    bloom_last_rotate_s: u64,
    bloom_alarmed_in_gen: bool,
    bloom_saturation_alarms: u32,
    /// Bounded `REQ_ACK` corridor-tracking ring (`<= 128` entries) authorizing up to 2 matching PoW-free `DeliveryAck` relays (`P2-15`, `P2-17`).
    forwarded_req_acks: VecDeque<(DestinationId, DestinationId, u32, u64, u8)>,
    /// Per-requester `CustodySync` monotonic timestamp + 1/min rate-limit cache (`<= 64` entries, `P2-16`).
    custody_sync_peers: BTreeMap<DestinationId, (u32, u64)>,
    /// Per-minute new-identity route insertion rate limiter protecting constrained MCUs under PoW-mined Sybil bursts (`P2-03`).
    new_route_window_min: u64,
    new_routes_in_window: u16,
    last_gc_s: u64,
    pending_fallbacks: BTreeMap<(DestinationId, u32), PendingFallback>,
    congestion_defer_queue: VecDeque<(InterfaceId, WireFrame)>,
    pending_local_identity_echoes: VecDeque<(u64, InterfaceId, WireFrame)>,
    pub airtime: AirtimeController,
    pub dtn: DtnMailbox,
    pub qspi_spill_queue: VecDeque<WireFrame>,
    nonce_counter: u32,
    announce_seq: u32,
}

impl MeshRouter {
    pub fn new(
        identity: IdentityKeypair,
        alias: &str,
        capabilities: u8,
        dtn_bytes: usize,
        max_routes: usize,
    ) -> Self {
        let seed_hash = blake3::hash(identity.master_seed());
        let sb = seed_hash.as_bytes();
        let initial_nonce = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]) | 1;
        let capped_routes = max_routes.max(32);
        let seen_capacity = capped_routes.clamp(64, 256);

        Self {
            identity,
            capabilities,
            alias: crate::wire::sanitize_mesh_text(alias, AnnouncePayload::MAX_ALIAS_BYTES),
            pow_difficulty_bits: DEFAULT_PUBLIC_POW_BITS,
            route_expiry_s: 21_600,
            max_routes: capped_routes,
            interfaces: BTreeMap::new(),
            routes: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            verified_neighbors: BTreeMap::new(),
            tentative_neighbors: BTreeMap::new(),
            challenge_reply_cooldown: BTreeMap::new(),
            neighbor_response_log_ms: VecDeque::with_capacity(NEIGHBOR_RESPONSE_GLOBAL_CAP),
            local_identity_relay_seq: BTreeMap::new(),
            seen_priority_packets: VecDeque::with_capacity(seen_capacity),
            delivered_priority_24h: VecDeque::with_capacity(seen_capacity),
            seen_sos_digests: SosDigestCache::new((capped_routes * 2).clamp(256, 2048)),
            seen_delivery_acks: VecDeque::with_capacity(64),
            seen_packets: VecDeque::with_capacity(seen_capacity),
            seen_capacity,
            delivered_bloom: [[0u64; 32]; 2],
            active_bloom_gen: 0,
            bloom_last_rotate_s: 0,
            bloom_alarmed_in_gen: false,
            bloom_saturation_alarms: 0,
            forwarded_req_acks: VecDeque::with_capacity(128),
            custody_sync_peers: BTreeMap::new(),
            new_route_window_min: u64::MAX,
            new_routes_in_window: 0,
            last_gc_s: 0,
            pending_fallbacks: BTreeMap::new(),
            congestion_defer_queue: VecDeque::with_capacity(16),
            pending_local_identity_echoes: VecDeque::new(),
            airtime: AirtimeController::new(LoRaModulation::DTS_SF9_500K),
            dtn: DtnMailbox::new(dtn_bytes, 24),
            qspi_spill_queue: VecDeque::with_capacity(8),
            nonce_counter: initial_nonce,
            announce_seq: 0,
        }
    }

    pub fn has_pending_timers(&self) -> bool {
        !self.pending_fallbacks.is_empty()
            || !self.congestion_defer_queue.is_empty()
            || !self.pending_local_identity_echoes.is_empty()
    }

    pub fn pending_fallback_count(&self) -> usize {
        self.pending_fallbacks.len()
    }

    /// Modulation-derived post-TX-done response window on `SubGhzNarrow`:
    /// `ceil(ToA(212 B NeighborResponse)) + 18 ms responder turnaround + 80 ms margin` (`C-1`).
    /// On `DTS_SF9_500K`, `275 + 18 + 80 = 373 ms < 2 * 275 ms = 550 ms`, excluding store-and-forward relays.
    pub fn subghz_response_rtt_grace_ms(&self) -> u64 {
        let resp_wire_len = crate::wire::HEADER_LEN + NeighborResponsePayload::LEN;
        let resp_toa_ms =
            (self.airtime.modulation.time_on_air_us(resp_wire_len) + 999) / 1_000;
        resp_toa_ms + NEIGHBOR_RESPONDER_TURNAROUND_SUBGHZ_MS + NEIGHBOR_RTT_MARGIN_SUBGHZ_MS
    }

    /// Called by the radio driver (`SX1262` `IRQ_TX_DONE` / simulator `FinalizeLoRaAir`) when an outbound
    /// frame completes physical transmission (`C-1`). For an outstanding `NeighborChallenge`, stamps
    /// `issued_ms = tx_done.0` and tightens `max_rtt_ms` strictly to `post_tx_grace_ms`.
    pub fn notify_tx_done(&mut self, frame: &WireFrame, tx_done: Millis) {
        if frame.header.frame_type != FrameType::NeighborChallenge
            || frame.header.source != self.local_id()
        {
            return;
        }
        if let Some(tent) = self.tentative_neighbors.get_mut(&frame.header.destination) {
            if tent.challenge_packet_id == frame.header.packet_id {
                tent.issued_ms = tx_done.0;
                tent.max_rtt_ms = tent.post_tx_grace_ms;
                tent.tx_done_stamped = true;
            }
        }
    }

    pub const fn local_id(&self) -> DestinationId {
        self.identity.destination_id()
    }

    pub const fn identity(&self) -> &IdentityKeypair {
        &self.identity
    }

    /// Advances `announce_seq` and re-salts `nonce_counter` from a persisted boot counter or wall-clock epoch
    /// so post-reboot announces and `packet_id`s never collide with pre-reboot history (`P2-02`).
    pub fn set_announce_seq_floor(&mut self, floor: u32) {
        if floor > self.announce_seq {
            self.announce_seq = floor;
        }
        self.nonce_counter = self
            .nonce_counter
            .wrapping_add(floor.wrapping_mul(0x9E37_79B9) | 1);
    }

    pub const fn announce_seq(&self) -> u32 {
        self.announce_seq
    }

    pub fn add_interface(&mut self, id: InterfaceId, transport: TransportClass) {
        self.interfaces.insert(id, InterfaceConfig { id, transport });
    }

    pub fn routes(&self) -> &BTreeMap<DestinationId, RouteEntry> {
        &self.routes
    }

    pub fn lookup_route(&self, dest: &DestinationId, now_s: u64) -> Option<&RouteEntry> {
        self.routes
            .get(dest)
            .filter(|r| now_s.saturating_sub(r.last_seen_s) <= self.route_expiry_s)
    }

    fn has_live_route(&self, dest: &DestinationId, now_s: u64) -> bool {
        self.lookup_route(dest, now_s).is_some()
    }

    /// Selects the highest-quality verified 1-hop `SubGhzNarrow` backbone repeater (`!CAP_CAPTIVE_PORTAL`
    /// preferred, falling back to any verified 1-hop `CAP_REPEATER`) as a default uplink when a tethered
    /// `LocalPersonal` client sends to a destination whose relayed `Announce` fell below the indoor portal's
    /// `+1 dB` route-admission floor (`E1` + `E2`).
    fn best_verified_subghz_uplink(&self, now_s: u64) -> Option<RouteEntry> {
        let pick = |allow_portal: bool| -> Option<RouteEntry> {
            self.routes
                .values()
                .filter(|r| {
                    now_s.saturating_sub(r.last_seen_s) <= self.route_expiry_s
                        && r.hops == 1
                        && r.neighbor_verified
                        && (r.capabilities & AnnouncePayload::CAP_REPEATER) != 0
                        && (allow_portal
                            || (r.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) == 0)
                        && self
                            .interfaces
                            .get(&r.interface_id)
                            .map_or(false, |ic| ic.transport == TransportClass::SubGhzNarrow)
                })
                .min_by_key(|r| (r.cost, -i16::from(r.last_snr_db)))
                .cloned()
        };
        let mut uplink = pick(false).or_else(|| pick(true))?;
        uplink.hops = 4;
        Some(uplink)
    }

    /// Minimum `rx_snr_db` for admitting a `SubGhzNarrow` `Announce` (`E1`/`G7`).
    pub const fn announce_min_snr_db(
        is_indoor_portal: bool,
        hop_count: u8,
        live_route_exists: bool,
    ) -> i8 {
        if is_indoor_portal {
            1
        } else if hop_count == 0 {
            -5
        } else if live_route_exists {
            -3
        } else {
            -4
        }
    }

    pub fn is_verified_1hop_neighbor(&self, peer: &DestinationId, now_s: u64) -> bool {
        self.verified_neighbors
            .get(peer)
            .map_or(false, |&ts| now_s.saturating_sub(ts) <= self.route_expiry_s)
    }

    pub fn tentative_neighbor_count(&self) -> usize {
        self.tentative_neighbors.len()
    }

    pub fn bloom_fill_ratio_pct(&self) -> u8 {
        let bits: u32 = self.delivered_bloom[self.active_bloom_gen]
            .iter()
            .map(|w| w.count_ones())
            .sum();
        ((bits * 100) / 2048).min(100) as u8
    }

    pub const fn bloom_saturation_alarms(&self) -> u32 {
        self.bloom_saturation_alarms
    }

    pub fn is_bloom_saturated(&self) -> bool {
        self.bloom_fill_ratio_pct() >= BLOOM_ALARM_THRESHOLD_PCT
    }

    pub fn is_verified_source(&self, source: &DestinationId, now_s: u64) -> bool {
        self.lookup_route(source, now_s)
            .map(|r| {
                matches!(
                    r.trust_tier,
                    TrustTier::VerifiedDirect | TrustTier::VerifiedAttested
                )
            })
            .unwrap_or(false)
    }

    /// Promotes an announced peer to `TrustTier::VerifiedDirect` ONLY when the caller proves exact knowledge
    /// of the contact's out-of-band QR / NFC public keys (`ed25519_pub` and `x25519_pub`, `EV-11`).
    pub fn verify_direct_contact_keys(
        &mut self,
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
    ) -> bool {
        let dest = compute_destination_id(ed25519_pub, x25519_pub);
        if let Some(r) = self.routes.get_mut(&dest) {
            if &r.ed25519_pub == ed25519_pub && &r.x25519_pub == x25519_pub {
                r.trust_tier = TrustTier::VerifiedDirect;
                return true;
            }
        }
        false
    }

    /// Promotes an announced peer to `TrustTier::VerifiedAttested` after cryptographically verifying
    /// a signed `PhoneAttestationCert` against a pinned trust root (`EV-11`).
    pub fn verify_contact_certificate(
        &mut self,
        cert: &PhoneAttestationCert,
        pinned_root_ed25519: &[u8; 32],
        expected_phone: Option<&str>,
        current_day: u16,
    ) -> Result<DestinationId, CryptoError> {
        let dest = cert.verify_offline(pinned_root_ed25519, expected_phone, current_day)?;
        if let Some(r) = self.routes.get_mut(&dest) {
            if r.ed25519_pub == cert.ed25519_pub && r.x25519_pub == cert.x25519_pub {
                if r.trust_tier == TrustTier::UnverifiedEmergency {
                    r.trust_tier = TrustTier::VerifiedAttested;
                }
            }
        }
        Ok(dest)
    }

    fn store_dtn_with_spill(&mut self, frame: WireFrame, now_s: u64) {
        let (_, evicted) = self.dtn.store_with_evicted(frame, now_s, DEFAULT_TTL_SECONDS);
        for ev in evicted {
            if self.qspi_spill_queue.len() >= 8 {
                self.qspi_spill_queue.pop_front();
            }
            self.qspi_spill_queue.push_back(ev);
        }
    }

    /// Build and admit a signed, PoW-bearing local `ANNOUNCE` frame across all attached interfaces (`P2-01`).
    pub fn originate_announce(&mut self, now_s: u64) -> Vec<RouterAction> {
        self.announce_seq = self.announce_seq.wrapping_add(1);
        let ann = AnnouncePayload::sign_new(
            &self.identity,
            self.capabilities,
            self.announce_seq,
            now_s as u32,
            &self.alias,
        );
        let payload = ann.encode();
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let Ok(mut frame) = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::Announce,
            12,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            self.local_id(),
            self.nonce_counter,
            payload,
        ) else {
            return Vec::new();
        };
        frame.header.prev_hop_hint = self.local_id().next_hop_hint();
        if self.pow_difficulty_bits > 0 {
            if frame.attach_micro_pow(self.pow_difficulty_bits).is_err() {
                return Vec::new();
            }
        }

        self.mark_seen(
            self.local_id(),
            frame.header.packet_id,
            QoSClass::P1Verified,
            FrameType::Announce,
            now_s,
        );
        let mut actions = Vec::new();
        let ifaces: Vec<InterfaceConfig> = self.interfaces.values().copied().collect();
        for iface in ifaces {
            if iface.transport == TransportClass::SubGhzNarrow {
                if !matches!(
                    self.airtime.try_admit_announce(frame.wire_len(), now_s),
                    AirtimeDecision::Admitted { .. }
                ) {
                    continue;
                }
            }
            actions.push(RouterAction::Transmit {
                interface_id: iface.id,
                delay_ms: 0,
                frame: frame.clone(),
            });
        }
        actions
    }

    /// Originate a unicast or broadcast data/SOS frame from this node.
    pub fn originate_frame(
        &mut self,
        qos: QoSClass,
        frame_type: FrameType,
        flags: FrameFlags,
        destination: DestinationId,
        payload: Vec<u8>,
        now_s: u64,
    ) -> Result<Vec<RouterAction>, WireError> {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let attach_pow = self.pow_difficulty_bits > 0
            && !matches!(
                frame_type,
                FrameType::DeliveryAck
                    | FrameType::CustodySync
                    | FrameType::NeighborChallenge
                    | FrameType::NeighborResponse
            );
        let pow_overhead = if attach_pow { 4 } else { 0 };

        if destination.is_broadcast() {
            // N-15: an originated SOS uses the one SOS hop limit shared with the FFI, WASM and firmware
            // builders; other broadcasts keep the 5-hop origin scope.
            let hop_limit = if frame_type == FrameType::SosBroadcast {
                crate::wire::DEFAULT_SOS_HOP_LIMIT
            } else {
                5
            };
            let mut frame = WireFrame::new(
                qos,
                frame_type,
                hop_limit,
                flags,
                0,
                destination,
                self.local_id(),
                self.nonce_counter,
                payload,
            )?;
            frame.header.prev_hop_hint = self.local_id().next_hop_hint();
            if attach_pow {
                frame.attach_micro_pow(self.pow_difficulty_bits)?;
            }
            self.mark_seen(self.local_id(), frame.header.packet_id, qos, frame_type, now_s);
            if matches!(frame_type, FrameType::SosBroadcast | FrameType::Bulletin) {
                self.record_sos_digest(
                    self.local_id(),
                    frame_type,
                    frame.payload_without_pow(),
                    now_s,
                );
            } else if !Self::is_priority_dedup(qos, frame_type) {
                self.record_bloom_24h(self.local_id(), frame.header.packet_id, now_s);
            }
            return Ok(self.transmit_on_all_admitted(&frame, 0, None, now_s));
        }

        if let Some(route) = self.lookup_route(&destination, now_s).cloned() {
            let iface = self.interfaces.get(&route.interface_id).copied();
            if let Some(icfg) = iface {
                let total_wire = HEADER_LEN_CHECK(payload.len() + pow_overhead);
                if total_wire > icfg.transport.mtu()
                    || (qos == QoSClass::P3Bulk
                        && !icfg.transport.allows_unrestricted_bulk()
                        && total_wire > LORA_MAX_FRAME_LEN)
                {
                    return Err(WireError::PayloadTooLarge(payload.len()));
                }
                let next_hint = route.next_hop_hint;
                let mut frame = WireFrame::new(
                    qos,
                    frame_type,
                    (route.hops.saturating_add(3)).min(15),
                    flags,
                    next_hint,
                    destination,
                    self.local_id(),
                    self.nonce_counter,
                    payload,
                )?;
                frame.header.prev_hop_hint = self.local_id().next_hop_hint();
                if attach_pow {
                    frame.attach_micro_pow(self.pow_difficulty_bits)?;
                }
                self.mark_seen(self.local_id(), frame.header.packet_id, qos, frame_type, now_s);
                if flags.contains(FrameFlags::REQ_ACK) {
                    self.store_dtn_with_spill(frame.clone(), now_s);
                    self.record_forwarded_req_ack(
                        self.local_id(),
                        destination,
                        frame.header.packet_id,
                        now_s,
                    );
                }
                if matches!(
                    self.airtime.try_admit_tx(
                        icfg.transport,
                        qos,
                        self.local_id(),
                        frame.wire_len(),
                        now_s
                    ),
                    AirtimeDecision::Admitted { .. }
                ) {
                    return Ok(alloc::vec![RouterAction::Transmit {
                        interface_id: icfg.id,
                        delay_ms: 0,
                        frame,
                    }]);
                } else {
                    return Ok(alloc::vec![RouterAction::Dropped {
                        packet_id: frame.header.packet_id,
                        reason: DropReason::AirtimeCongestion,
                    }]);
                }
            }
        }

        // Destination currently unknown/offline -> Store in DTN custody mailbox for later delivery!
        let mut frame = WireFrame::new(
            qos,
            frame_type,
            11,
            flags,
            0,
            destination,
            self.local_id(),
            self.nonce_counter,
            payload,
        )?;
        frame.header.prev_hop_hint = self.local_id().next_hop_hint();
        if attach_pow {
            frame.attach_micro_pow(self.pow_difficulty_bits)?;
        }
        self.mark_seen(self.local_id(), frame.header.packet_id, qos, frame_type, now_s);
        if flags.contains(FrameFlags::REQ_ACK) {
            self.record_forwarded_req_ack(
                self.local_id(),
                destination,
                frame.header.packet_id,
                now_s,
            );
        }
        self.store_dtn_with_spill(frame.clone(), now_s);
        Ok(alloc::vec![RouterAction::Dropped {
            packet_id: frame.header.packet_id,
            reason: DropReason::NoRouteStoredInDtn,
        }])
    }

    /// Process an incoming wire frame received on `rx_iface`.
    /// Requires explicit `Millis` so seconds-vs-ms unit confusion cannot compile (`D-02`, `P2-L5`).
    pub fn handle_incoming(
        &mut self,
        rx_iface: InterfaceId,
        prev_hop_override: Option<DestinationId>,
        rx_snr_db: i8,
        mut frame: WireFrame,
        now: Millis,
    ) -> Vec<RouterAction> {
        let now_ms = now.0;
        let now_s = now_ms / 1000;
        let rx_transport = self
            .interfaces
            .get(&rx_iface)
            .map(|i| i.transport)
            .unwrap_or(TransportClass::SubGhzNarrow);

        if rx_transport == TransportClass::SubGhzNarrow {
            self.airtime.record_rx_bytes(frame.wire_len(), now_s);
        }

        if frame.header.source == self.local_id() {
            return Vec::new();
        }

        let pkt_id = frame.header.packet_id;
        let seen_key = (frame.header.source, pkt_id);

        // 1. Strict Implicit-ACK Overhearing & Single-Deferral Guard (`C-2`, `P-04`, `P2-08`):
        // - Requires non-zero `expected_primary_prev_hint` (no zero wildcard, no `FALLBACK_ROUTE` flag bypass).
        // - `hop_count` and `prev_hop_hint` are mutable transit fields outside the AEAD AAD, PoW and PacketId, so
        //   an overheard copy is never proof of onward delivery. Any matching non-designated overhear
        //   (`hop_count >= expected_overheard_hop + 1`, or `hop_count == expected_overheard_hop` with the exact
        //   `prev_hop_hint`) may DEFER the backup at most once (`!deferred_once`) and never cancels it.
        // - Invariant: a `PendingFallback` is removed permanently ONLY by (a) a verified `152 B`
        //   `DeliveryAckReceipt` for that exact stored frame (DeliveryAck branch below), (b) final local delivery
        //   at `destination == self.local_id()` of a fallback whose stored frame is addressed to this node
        //   (`handle_unicast`), or (c) this node's own designated forward of the same envelope superseding its
        //   bystander backup (`handle_unicast`, designated path).
        let local_hint = self.local_id().next_hop_hint();
        let is_direct_or_designated = frame.header.destination == self.local_id()
            || (frame.header.next_hop_hint != 0 && frame.header.next_hop_hint == local_hint);
        if !is_direct_or_designated {
            if let Some(fb) = self.pending_fallbacks.get_mut(&seen_key) {
                let same_envelope = fb.expected_primary_prev_hint != 0
                    && fb.frame.header.source == frame.header.source
                    && fb.frame.header.destination == frame.header.destination
                    && fb.frame.header.frame_type == frame.header.frame_type
                    && fb.frame.payload_without_pow() == frame.payload_without_pow();
                let matching_overhear = same_envelope
                    && (frame.header.hop_count >= fb.expected_overheard_hop.saturating_add(1)
                        || (frame.header.hop_count == fb.expected_overheard_hop
                            && frame.header.prev_hop_hint == fb.expected_primary_prev_hint));
                if matching_overhear {
                    if !fb.deferred_once {
                        fb.deferred_once = true;
                        let stagger_ms = (((pkt_id ^ local_hint) % 4) as u64) * 380;
                        fb.due_ms = fb
                            .due_ms
                            .max(now_ms.saturating_add(8_200).saturating_add(stagger_ms));
                    }
                    return Vec::new();
                }
            }
        }

        // 1b. Strictly 1-hop Neighbor Proximity Handshake (`C-1`, `§ 112(a) #3`) — never multi-hop forwarded!
        if frame.header.frame_type == FrameType::NeighborChallenge {
            return self.handle_neighbor_challenge(rx_iface, rx_transport, &frame, now_s, now_ms);
        }
        if frame.header.frame_type == FrameType::NeighborResponse {
            return self.handle_neighbor_response(rx_iface, &frame, now_s, now_ms);
        }

        // 2. Read-only dedup check BEFORE PoW/signature work (`B-05`, `C-3`).
        let is_for_us_unicast = frame.header.frame_type == FrameType::UnicastData
            && frame.header.destination == self.local_id();
        let already_seen = self.should_drop_duplicate(
            frame.header.source,
            pkt_id,
            frame.header.qos,
            frame.header.frame_type,
            is_for_us_unicast,
            now_s,
        );
        if already_seen && frame.header.frame_type != FrameType::Announce {
            return alloc::vec![RouterAction::Dropped {
                packet_id: pkt_id,
                reason: DropReason::Duplicate,
            }];
        }

        // 3. Cryptographic Control-Plane Verification & Header-Bound Micro-PoW (`A-05`, `P2-01`, `P2-15`..`P2-18`, `P2-34`)
        match frame.header.frame_type {
            FrameType::DeliveryAck => {
                let Ok(receipt) = DeliveryAckReceipt::decode(frame.payload_without_pow()) else {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                };
                if !receipt.is_timestamp_sane(now_s)
                    || receipt
                        .verify_ack_frame(frame.header.source, frame.header.destination)
                        .is_err()
                {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                }

                // Deduplicate replayed `152 B` `DeliveryAckReceipt` payloads even when wrapped in a new outer `packet_id` (`L-04`, `P2-17`).
                if self.has_seen_delivery_ack(
                    frame.header.destination,
                    frame.header.source,
                    receipt.acked_packet_id,
                    now_s,
                ) {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::Duplicate,
                    }];
                }

                // Release custody ONLY if `acknowledge_verified` validates the receipt against our stored frame!
                let released_here = self.dtn.acknowledge_verified(&receipt);

                // Cancel a pending fallback ONLY if the receipt verifies against that exact stored fallback frame (`P2-15`)!
                let fb_key = (frame.header.destination, receipt.acked_packet_id);
                let cancelled_fb = if self
                    .pending_fallbacks
                    .get(&fb_key)
                    .map_or(false, |fb| receipt.verify_against_stored(&fb.frame).is_ok())
                {
                    self.pending_fallbacks.remove(&fb_key);
                    true
                } else {
                    false
                };

                let is_ack_for_us_or_designated = frame.header.destination == self.local_id()
                    || frame.header.next_hop_hint == 0
                    || frame.header.next_hop_hint == local_hint;
                if !is_ack_for_us_or_designated {
                    if released_here || cancelled_fb {
                        if let Some(r) = self.routes.get_mut(&frame.header.source) {
                            r.ack_credits = r.ack_credits.saturating_add(1);
                        }
                        self.record_seen_delivery_ack(
                            frame.header.destination,
                            frame.header.source,
                            receipt.acked_packet_id,
                            receipt.content_hash16,
                            now_s,
                            false,
                        );
                    }
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::NotDesignatedNextHop,
                    }];
                }

                let matched_forwarded = self.consume_forwarded_req_ack(
                    frame.header.destination,
                    frame.header.source,
                    receipt.acked_packet_id,
                    now_s,
                );

                // If addressed to us locally, the receipt MUST match an outbound REQ_ACK packet we actually sent!
                if frame.header.destination == self.local_id()
                    && !released_here
                    && !cancelled_fb
                    && !matched_forwarded
                {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                }

                // Close PoW-free relay amplification (`P2-15`): transit nodes relay a DeliveryAck without PoW
                // ONLY if it matched local custody, fallback state, or a recently forwarded REQ_ACK flow.
                if frame.header.destination != self.local_id()
                    && !released_here
                    && !cancelled_fb
                    && !matched_forwarded
                    && self.pow_difficulty_bits > 0
                    && frame.verify_pow(self.pow_difficulty_bits).is_none()
                {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::MissingOrInvalidPow,
                    }];
                }

                // Credit verified working route (`C-1`: tentative routes can never displace an ACK-credited route!).
                if released_here || cancelled_fb || matched_forwarded {
                    if let Some(r) = self.routes.get_mut(&frame.header.source) {
                        r.ack_credits = r.ack_credits.saturating_add(1);
                    }
                }

                self.record_seen_delivery_ack(
                    frame.header.destination,
                    frame.header.source,
                    receipt.acked_packet_id,
                    receipt.content_hash16,
                    now_s,
                    true,
                );
                self.mark_seen(
                    frame.header.source,
                    pkt_id,
                    frame.header.qos,
                    FrameType::DeliveryAck,
                    now_s,
                );
                return self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms);
            }

            FrameType::CustodySync => {
                let Ok(sync_req) = CustodySyncRequest::decode(frame.payload_without_pow()) else {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                };
                let Ok(requester_id) = sync_req.verify_frame(&frame) else {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                };
                // Enforce +/- 300s clock freshness when local node has a valid wall clock (`P2-16`).
                if now_s >= 1_700_000_000 {
                    if sync_req.timestamp_s < 1_700_000_000
                        || now_s.abs_diff(sync_req.timestamp_s as u64) > 300
                    {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    }
                }
                // Enforce per-requester monotonic `timestamp_s` and 1 pull / 60s rate limit (`P2-16`).
                if let Some(&(last_ts, last_served_s)) = self.custody_sync_peers.get(&requester_id)
                {
                    if sync_req.timestamp_s <= last_ts
                        || (last_served_s > 0 && now_s.saturating_sub(last_served_s) < 60)
                    {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::Duplicate,
                        }];
                    }
                }
                if !self.custody_sync_peers.contains_key(&requester_id)
                    && self.custody_sync_peers.len() >= 64
                {
                    if let Some(oldest_peer) = self
                        .custody_sync_peers
                        .iter()
                        .min_by_key(|(_, &(_, served))| served)
                        .map(|(&k, _)| k)
                    {
                        self.custody_sync_peers.remove(&oldest_peer);
                    }
                }
                self.custody_sync_peers
                    .insert(requester_id, (sync_req.timestamp_s, now_s.max(1)));

                self.mark_seen(
                    frame.header.source,
                    pkt_id,
                    frame.header.qos,
                    FrameType::CustodySync,
                    now_s,
                );
                // `N-12`: CustodySync dedup lives only in the reserved priority ring; it never writes to
                // (or reads from) the shared `P2/P3` Bloom filter, so Bloom saturation cannot mask custody
                // recovery and custody requests cannot pollute the Bloom.
                let max_responses = if rx_transport == TransportClass::SubGhzNarrow
                    && !self.is_verified_source(&requester_id, now_s)
                {
                    2
                } else {
                    4
                };
                let queued = self.dtn.query_sync(&sync_req, now_s, max_responses);
                let mut out = Vec::new();
                for (i, mut qf) in queued.into_iter().enumerate() {
                    qf.header.prev_hop_hint = self.local_id().next_hop_hint();
                    // Admit CustodySync responses strictly under P2Public airtime limits (`P2-16`).
                    if matches!(
                        self.airtime.try_admit_tx(
                            rx_transport,
                            QoSClass::P2Public,
                            requester_id,
                            qf.wire_len(),
                            now_s,
                        ),
                        AirtimeDecision::Admitted { .. }
                    ) {
                        out.push(RouterAction::Transmit {
                            interface_id: rx_iface,
                            delay_ms: (i as u32) * 45,
                            frame: qf,
                        });
                    }
                }
                return out;
            }

            FrameType::Announce => {
                return self.handle_announce(
                    rx_iface,
                    rx_transport,
                    prev_hop_override,
                    rx_snr_db,
                    frame,
                    already_seen,
                    now_s,
                    now_ms,
                );
            }

            _ => {
                // Enforce Micro-PoW on ALL QoS classes (`P0..P3`) unless `source` is locally verified (`A-05`)!
                let verified_src = self.is_verified_source(&frame.header.source, now_s);
                if !verified_src && self.pow_difficulty_bits > 0 {
                    if frame.verify_pow(self.pow_difficulty_bits).is_none() {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::MissingOrInvalidPow,
                        }];
                    }
                }

                // Require self-authenticating `Ed25519` sender signature and +/- 3600s freshness on `SosBroadcast` (`P2-18`, `P2-34`).
                if frame.header.frame_type == FrameType::SosBroadcast {
                    let Ok(triage) = TriageCheckIn::decode(frame.payload_without_pow()) else {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    };
                    if !triage.verify_signature(frame.header.source) {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    }
                    // `M-04` freshness (shared `wire::sos_timestamp_acceptable`): a calibrated relay rejects
                    // pre-floor or > 3,600 s skewed stamps. `timestamp_s == 0` stays relayable here
                    // (`require_timestamp_when_calibrated = false`) so uncalibrated originators keep
                    // life-safety reachability; such frames are bounded by the 24 h digest cache below
                    // (`(max_routes * 2).clamp(256, 2048)`). Gateway wormhole ingress applies the strict
                    // `true` variant.
                    if !sos_timestamp_acceptable(triage.timestamp_s, now_s, false) {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    }
                }

                // Reject replayed `SosBroadcast` / `Bulletin` payloads even if wrapped in a new outer `packet_id` + fresh PoW (`M-04`).
                if matches!(
                    frame.header.frame_type,
                    FrameType::SosBroadcast | FrameType::Bulletin
                ) {
                    if self.has_seen_sos_digest(
                        frame.header.source,
                        frame.header.frame_type,
                        frame.payload_without_pow(),
                        now_s,
                    ) {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::Duplicate,
                        }];
                    }
                    self.record_sos_digest(
                        frame.header.source,
                        frame.header.frame_type,
                        frame.payload_without_pow(),
                        now_s,
                    );
                }

                if matches!(
                    frame.header.frame_type,
                    FrameType::SosBroadcast | FrameType::Bulletin
                ) {
                    self.mark_seen(
                        frame.header.source,
                        pkt_id,
                        frame.header.qos,
                        frame.header.frame_type,
                        now_s,
                    );
                    return self.handle_controlled_broadcast(rx_iface, rx_snr_db, frame, now_s);
                }
                if frame.header.destination == self.local_id()
                    || frame.header.next_hop_hint == 0
                    || frame.header.next_hop_hint == local_hint
                {
                    self.mark_seen(
                        frame.header.source,
                        pkt_id,
                        frame.header.qos,
                        frame.header.frame_type,
                        now_s,
                    );
                }
                return self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms);
            }
        }
    }

    /// Drive opportunistic backup-hop fallback timers, expired-route GC, congestion deferrals, and local ARQ retries.
    pub fn poll_timers(&mut self, now: Millis) -> Vec<RouterAction> {
        let now_ms = now.0;
        let now_s = now_ms / 1000;

        // Garbage-collect stale routes/neighbors every 5s instead of on every packet reception (`P2-02`).
        if self.last_gc_s == 0 || now_s.saturating_sub(self.last_gc_s) >= 5 {
            self.last_gc_s = now_s.max(1);
            let gc_horizon_s = self.route_expiry_s.saturating_mul(2);
            self.routes
                .retain(|_, r| now_s.saturating_sub(r.last_seen_s) <= gc_horizon_s);
            self.verified_neighbors
                .retain(|_, &mut ts| now_s.saturating_sub(ts) <= gc_horizon_s);
            self.neighbors
                .retain(|_, id| self.verified_neighbors.contains_key(id));
            self.tentative_neighbors
                .retain(|_, t| now_s.saturating_sub(t.issued_s) <= 30);
            self.challenge_reply_cooldown
                .retain(|_, &mut ts| now_s.saturating_sub(ts) <= 60);
            self.pending_fallbacks
                .retain(|_, fb| now_s.saturating_sub(fb.created_s) <= gc_horizon_s);
            self.rotate_bloom_if_due(now_s);
        }

        let mut due_keys: Vec<(DestinationId, u32)> = self
            .pending_fallbacks
            .iter()
            .filter(|(_, fb)| now_ms >= fb.due_ms)
            .map(|(&k, _)| k)
            .collect();
        // Drain undeferred primary fallbacks and higher-priority QoS (`P0Sos` first) before already-deferred
        // backups so secondary insurance copies never Delay or starve primary life-safety recovery.
        due_keys.sort_by_key(|k| {
            let fb = &self.pending_fallbacks[k];
            (fb.deferred_once, fb.frame.header.qos as u8, fb.due_ms)
        });

        let local_hint = self.local_id().next_hop_hint();
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        let mut out = Vec::new();
        let mut secondary_deferred_drained = 0usize;
        for key in due_keys {
            if let Some(mut fb) = self.pending_fallbacks.remove(&key) {
                if self.has_acknowledged_unicast(
                    fb.frame.header.source,
                    fb.frame.header.destination,
                    fb.frame.header.packet_id,
                    &fb.frame.content_hash16(),
                    now_s,
                ) {
                    continue;
                }
                let transport = self
                    .interfaces
                    .get(&fb.interface_id)
                    .map(|i| i.transport)
                    .unwrap_or(TransportClass::SubGhzNarrow);
                let rearm_stagger_ms =
                    (((fb.frame.header.packet_id ^ local_hint) % 4) as u64) * 380;
                if fb.deferred_once && transport == TransportClass::SubGhzNarrow {
                    let util_now = self.airtime.channel_utilization_pct(now_s);
                    let is_same_primary_hop = fb.expected_primary_prev_hint != 0
                        && fb.frame.header.next_hop_hint == fb.expected_primary_prev_hint;
                    let is_secondary_insurance =
                        is_same_primary_hop || is_indoor_portal || fb.backup_hops_to_dst > 2;
                    let max_deferred_util = if is_secondary_insurance {
                        match fb.frame.header.qos {
                            QoSClass::P0Sos => 6,
                            QoSClass::P1Verified => 4,
                            _ => 3,
                        }
                    } else {
                        match fb.frame.header.qos {
                            QoSClass::P0Sos => 21,
                            QoSClass::P1Verified => 16,
                            _ => 10,
                        }
                    };
                    let pace_defer =
                        is_secondary_insurance && secondary_deferred_drained >= 1;
                    if util_now >= max_deferred_util || pace_defer {
                        // C-2: Re-arm under active channel utilization or secondary pacing instead of silently discarding!
                        let base_rearm_ms = if is_secondary_insurance { 6_400 } else { 4_200 };
                        fb.due_ms = now_ms
                            .saturating_add(base_rearm_ms)
                            .saturating_add(rearm_stagger_ms);
                        self.pending_fallbacks.insert(key, fb);
                        continue;
                    }
                    if is_secondary_insurance {
                        secondary_deferred_drained += 1;
                    }
                }
                let mut tx_frame = fb.frame.clone();
                tx_frame.header.flags = tx_frame.header.flags.with(FrameFlags::FALLBACK_ROUTE);
                tx_frame.header.prev_hop_hint = local_hint;
                if matches!(
                    self.airtime.try_admit_tx(
                        transport,
                        tx_frame.header.qos,
                        tx_frame.header.source,
                        tx_frame.wire_len(),
                        now_s
                    ),
                    AirtimeDecision::Admitted { .. }
                ) {
                    self.mark_seen(
                        tx_frame.header.source,
                        tx_frame.header.packet_id,
                        tx_frame.header.qos,
                        tx_frame.header.frame_type,
                        now_s,
                    );
                    if tx_frame.header.flags.contains(FrameFlags::REQ_ACK) {
                        self.record_forwarded_req_ack(
                            tx_frame.header.source,
                            tx_frame.header.destination,
                            tx_frame.header.packet_id,
                            now_s,
                        );
                        if (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0
                            && fb.backup_hops_to_dst <= 1
                        {
                            self.store_dtn_with_spill(tx_frame.clone(), now_s);
                        }
                    }
                    let dither_ms =
                        12 + ((tx_frame.header.packet_id ^ local_hint) % 31) * 41;
                    out.push(RouterAction::Transmit {
                        interface_id: fb.interface_id,
                        delay_ms: dither_ms,
                        frame: tx_frame,
                    });
                } else {
                    // C-2: Re-queue on airtime refusal so temporary token exhaustion never drops a backup!
                    fb.due_ms = now_ms
                        .saturating_add(3_600)
                        .saturating_add(rearm_stagger_ms);
                    self.pending_fallbacks.insert(key, fb);
                }
            }
        }

        let mut drained = 0usize;
        let q_len = self.congestion_defer_queue.len();
        for _ in 0..q_len {
            if drained >= 2 {
                break;
            }
            if let Some((out_id, mut qf)) = self.congestion_defer_queue.pop_front() {
                let transport = self
                    .interfaces
                    .get(&out_id)
                    .map(|i| i.transport)
                    .unwrap_or(TransportClass::SubGhzNarrow);
                qf.header.prev_hop_hint = self.local_id().next_hop_hint();
                if matches!(
                    self.airtime.try_admit_tx(
                        transport,
                        qf.header.qos,
                        qf.header.source,
                        qf.wire_len(),
                        now_s
                    ),
                    AirtimeDecision::Admitted { .. }
                ) {
                    drained += 1;
                    out.push(RouterAction::Transmit {
                        interface_id: out_id,
                        delay_ms: (drained as u32) * 35,
                        frame: qf,
                    });
                } else {
                    self.congestion_defer_queue.push_back((out_id, qf));
                }
            }
        }

        let echo_len = self.pending_local_identity_echoes.len();
        for _ in 0..echo_len {
            if let Some((due_s, iface_id, echo_frame)) =
                self.pending_local_identity_echoes.pop_front()
            {
                if now_s >= due_s {
                    out.push(RouterAction::Transmit {
                        interface_id: iface_id,
                        delay_ms: 15,
                        frame: echo_frame,
                    });
                } else {
                    self.pending_local_identity_echoes
                        .push_back((due_s, iface_id, echo_frame));
                }
            }
        }

        // Up to 2 bounded end-to-end ARQ retries for locally-originated `REQ_ACK` packets (`P2-L2`: mark retried ONLY if routed & admitted!).
        let local_retries = self.dtn.peek_due_local_retries(self.local_id(), now_s, 23, 2);
        for (custody_key, mut rf) in local_retries {
            if let Some(route) = self.lookup_route(&rf.header.destination, now_s).cloned() {
                if let Some(icfg) = self.interfaces.get(&route.interface_id).copied() {
                    rf.header.next_hop_hint = route.next_hop_hint;
                    rf.header.prev_hop_hint = self.local_id().next_hop_hint();
                    if matches!(
                        self.airtime.try_admit_tx(
                            icfg.transport,
                            rf.header.qos,
                            self.local_id(),
                            rf.wire_len(),
                            now_s
                        ),
                        AirtimeDecision::Admitted { .. }
                    ) {
                        self.dtn.mark_local_retried(&custody_key, now_s);
                        out.push(RouterAction::Transmit {
                            interface_id: icfg.id,
                            delay_ms: 25,
                            frame: rf,
                        });
                    }
                }
            }
        }
        out
    }

    fn record_verified_neighbor(&mut self, peer: DestinationId, now_s: u64) {
        if !self.verified_neighbors.contains_key(&peer)
            && self.verified_neighbors.len() >= MAX_NEIGHBORS * 2
        {
            if let Some(oldest) = self
                .verified_neighbors
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(&k, _)| k)
            {
                self.verified_neighbors.remove(&oldest);
            }
        }
        self.verified_neighbors.insert(peer, now_s);

        let hint = peer.next_hop_hint();
        if !self.neighbors.contains_key(&hint) && self.neighbors.len() >= MAX_NEIGHBORS {
            if let Some(evict_hint) = self.neighbors.keys().next().copied() {
                self.neighbors.remove(&evict_hint);
            }
        }
        self.neighbors.insert(hint, peer);
    }

    /// Answers a strictly 1-hop `NeighborChallenge` (`C-1`, `N-5`). Check order (cheapest first, no Ed25519
    /// work before the global budget check):
    /// 1. header: `hop_count == 0`, `hop_limit == 1`, `destination == self`;
    /// 2. Micro-PoW `>= NEIGHBOR_CHALLENGE_POW_BITS` whenever this router enforces PoW;
    /// 3. global budget: `<= NEIGHBOR_RESPONSE_GLOBAL_CAP` signed responses per rolling 60 s;
    /// 4. decode the `148 B` payload;
    /// 5. self-authentication: derived id `== header.source`, signature over
    ///    `(nonce, header.source, header.destination == self, timestamp_s)`;
    /// 6. `±120 s` freshness when the local clock is calibrated;
    /// 7. `4 s` per-challenger cooldown;
    /// 8. sign the `164 B` response binding `(nonce, challenger_id, responder_id = self, rx_timestamp_s)`.
    fn handle_neighbor_challenge(
        &mut self,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        frame: &WireFrame,
        now_s: u64,
        now_ms: u64,
    ) -> Vec<RouterAction> {
        // 1. Header checks.
        if frame.header.hop_count != 0
            || frame.header.hop_limit != 1
            || frame.header.destination != self.local_id()
        {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        // 2. Micro-PoW (`N-5`).
        let body: &[u8] = if self.pow_difficulty_bits > 0 {
            match frame.verify_pow(NEIGHBOR_CHALLENGE_POW_BITS) {
                Some(b) => b,
                None => {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: frame.header.packet_id,
                        reason: DropReason::MissingOrInvalidPow,
                    }];
                }
            }
        } else {
            frame.payload_without_pow()
        };
        // 3. Global responder budget, checked before any signature verification (`N-5`).
        self.prune_neighbor_response_log(now_ms);
        if self.neighbor_response_log_ms.len() >= NEIGHBOR_RESPONSE_GLOBAL_CAP {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::AirtimeCongestion,
            }];
        }
        // 4. Decode.
        let Ok(chal) = NeighborChallengePayload::decode(body) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        };
        // 5. Self-authentication bound to (challenger_id = header.source, target_id = header.destination).
        if chal
            .verify(frame.header.source, frame.header.destination)
            .is_err()
        {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        // 6. Freshness when calibrated (`timestamp_s == 0` marks an uncalibrated challenger).
        if now_s >= CALIBRATED_EPOCH_FLOOR_S && chal.timestamp_s > 0 {
            let ts = chal.timestamp_s as u64;
            if ts < CALIBRATED_EPOCH_FLOOR_S || now_s.abs_diff(ts) > NEIGHBOR_FRESHNESS_S {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: frame.header.packet_id,
                    reason: DropReason::UnauthenticatedControlFrame,
                }];
            }
        }
        // 7. Per-challenger cooldown (only authenticated challengers can occupy a cooldown slot).
        let challenger = frame.header.source;
        if let Some(&last_reply_s) = self.challenge_reply_cooldown.get(&challenger) {
            if last_reply_s > 0
                && now_s.saturating_sub(last_reply_s) < NEIGHBOR_CHALLENGE_COOLDOWN_S
            {
                return Vec::new();
            }
        }
        if !self.challenge_reply_cooldown.contains_key(&challenger)
            && self.challenge_reply_cooldown.len() >= MAX_TENTATIVE_NEIGHBORS
        {
            if let Some(oldest) = self
                .challenge_reply_cooldown
                .iter()
                .min_by_key(|(_, &ts)| ts)
                .map(|(&k, _)| k)
            {
                self.challenge_reply_cooldown.remove(&oldest);
            }
        }
        self.challenge_reply_cooldown
            .insert(challenger, now_s.max(1));

        // 8. Signed response; consumes one slot of the global budget.
        self.neighbor_response_log_ms.push_back(now_ms);
        let rx_ts = Self::calibrated_timestamp_s(now_s);
        let resp =
            NeighborResponsePayload::sign_new(&self.identity, &chal.nonce, challenger, rx_ts);
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let Ok(mut resp_frame) = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::NeighborResponse,
            1,
            FrameFlags::NONE,
            challenger.next_hop_hint(),
            challenger,
            self.local_id(),
            self.nonce_counter,
            resp.encode(),
        ) else {
            return Vec::new();
        };
        resp_frame.header.prev_hop_hint = self.local_id().next_hop_hint();

        if matches!(
            self.airtime.try_admit_tx(
                rx_transport,
                QoSClass::P1Verified,
                self.local_id(),
                resp_frame.wire_len(),
                now_s
            ),
            AirtimeDecision::Admitted { .. }
        ) {
            let delay_ms = if rx_transport == TransportClass::SubGhzNarrow {
                18
            } else {
                1
            };
            return alloc::vec![RouterAction::Transmit {
                interface_id: rx_iface,
                delay_ms,
                frame: resp_frame,
            }];
        }
        Vec::new()
    }

    /// Drops responder-budget entries older than `NEIGHBOR_RESPONSE_WINDOW_MS` (`N-5`).
    fn prune_neighbor_response_log(&mut self, now_ms: u64) {
        while let Some(&t) = self.neighbor_response_log_ms.front() {
            if now_ms.saturating_sub(t) >= NEIGHBOR_RESPONSE_WINDOW_MS {
                self.neighbor_response_log_ms.pop_front();
            } else {
                break;
            }
        }
    }

    /// Wall-clock stamp for signed control payloads: `now_s` once calibrated, else `0` so calibrated peers
    /// treat the stamp as "uncalibrated originator" instead of rejecting it as pre-floor (`N-9`, `C-1`).
    const fn calibrated_timestamp_s(now_s: u64) -> u32 {
        if now_s >= CALIBRATED_EPOCH_FLOOR_S {
            now_s as u32
        } else {
            0
        }
    }

    fn handle_neighbor_response(
        &mut self,
        rx_iface: InterfaceId,
        frame: &WireFrame,
        now_s: u64,
        now_ms: u64,
    ) -> Vec<RouterAction> {
        if frame.header.hop_count != 0
            || frame.header.hop_limit != 1
            || frame.header.destination != self.local_id()
        {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        let Some(tent) = self.tentative_neighbors.get(&frame.header.source).cloned() else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        };
        // Round-trip bound (`C-1`, `N-5`): when `notify_tx_done` was called at radio `TX_DONE`, `issued_ms`
        // is the exact `TX_DONE` timestamp and `max_rtt_ms == post_tx_grace_ms` (`ToA(response) + turnaround + 80 ms`,
        // `373 ms < 2 * 275 ms` on `DTS_SF9_500K`), excluding store-and-forward relays.
        if now_ms < tent.issued_ms || now_ms.saturating_sub(tent.issued_ms) > tent.max_rtt_ms {
            self.tentative_neighbors.remove(&frame.header.source);
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        let Ok(resp) = NeighborResponsePayload::decode(frame.payload_without_pow()) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        };
        if resp
            .verify(frame.header.source, &tent.nonce, self.local_id())
            .is_err()
            || resp.ed25519_pub != tent.ann.ed25519_pub
            || resp.x25519_pub != tent.ann.x25519_pub
        {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        if now_s >= CALIBRATED_EPOCH_FLOOR_S && resp.rx_timestamp_s > 0 {
            let ts = resp.rx_timestamp_s as u64;
            if ts < CALIBRATED_EPOCH_FLOOR_S || now_s.abs_diff(ts) > NEIGHBOR_FRESHNESS_S {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: frame.header.packet_id,
                    reason: DropReason::UnauthenticatedControlFrame,
                }];
            }
        }

        let peer = frame.header.source;
        let peer_hint = peer.next_hop_hint();
        self.tentative_neighbors.remove(&peer);
        self.record_verified_neighbor(peer, now_s);

        let effective_iface = rx_iface;
        let effective_transport = self
            .interfaces
            .get(&effective_iface)
            .map(|i| i.transport)
            .unwrap_or(tent.rx_transport);

        let route_installed = self.try_install_route(
            peer,
            peer,
            peer_hint,
            effective_iface,
            1,
            tent.rx_snr_db,
            tent.cost,
            true,
            tent.ann,
            now_s,
        );

        let mut actions = self.flush_opportunistic_dtn_for_peer(
            peer,
            peer_hint,
            effective_iface,
            effective_transport,
            now_s,
        );
        if route_installed {
            if let Some(reb_frame) = tent.pending_rebroadcast {
                actions.extend(self.emit_announce_rebroadcast(
                    reb_frame,
                    effective_iface,
                    effective_transport,
                    tent.rx_snr_db,
                    now_s,
                ));
            }
        }
        actions
    }

    #[allow(clippy::too_many_arguments)]
    fn try_install_route(
        &mut self,
        source: DestinationId,
        next_hop: DestinationId,
        next_hop_hint: u32,
        rx_iface: InterfaceId,
        hops: u8,
        rx_snr_db: i8,
        new_cost: u32,
        neighbor_verified: bool,
        ann: AnnouncePayload,
        now_s: u64,
    ) -> bool {
        // C-1 invariant: never install a 1-hop route without 1-hop challenge-response verification!
        if hops == 1 && !neighbor_verified {
            return false;
        }

        let is_novel_or_better = match self.routes.get(&source) {
            None => true,
            Some(existing) => {
                let age_s = now_s.saturating_sub(existing.last_seen_s);
                let stale = age_s > self.route_expiry_s;
                // C-1 invariant: an unverified-next-hop route must NEVER displace a live ACK-credited route
                // (or a fresh <= 900s verified-neighbor route)!
                if !stale
                    && !neighbor_verified
                    && (existing.ack_credits > 0 || (existing.neighbor_verified && age_s <= 900))
                {
                    false
                } else if !stale
                    && existing.ack_credits > 0
                    && existing.next_hop_hint != next_hop_hint
                    && new_cost + 12 >= existing.cost
                {
                    false
                } else {
                    stale
                        || (ann.announce_seq > existing.last_announce_seq
                            && existing.next_hop_hint == next_hop_hint)
                        || new_cost + 4 < existing.cost
                        || (ann.announce_seq > existing.last_announce_seq && age_s > 300)
                }
            }
        };

        if !is_novel_or_better {
            return false;
        }

        let (prior_trust, preserved_ack_credits) = self
            .routes
            .get(&source)
            .map(|r| {
                let live = now_s.saturating_sub(r.last_seen_s) <= self.route_expiry_s;
                let credits = if live && r.next_hop_hint == next_hop_hint {
                    r.ack_credits
                } else {
                    0
                };
                (r.trust_tier, credits)
            })
            .unwrap_or((TrustTier::UnverifiedEmergency, 0));

        let mut can_insert = true;
        let is_new_identity = !self.routes.contains_key(&source);

        // Rate-limit brand-new unverified identities once half of `max_routes` is populated (`P2-03`).
        if is_new_identity && self.routes.len() >= self.max_routes / 2 {
            let cur_min = now_s / 60;
            if cur_min != self.new_route_window_min {
                self.new_route_window_min = cur_min;
                self.new_routes_in_window = 0;
            }
            let per_min_cap = (self.max_routes as u16 / 2).max(16);
            if self.new_routes_in_window >= per_min_cap {
                can_insert = false;
            } else {
                self.new_routes_in_window += 1;
            }
        }

        if can_insert && is_new_identity && self.routes.len() >= self.max_routes {
            // Never evict a VerifiedDirect, VerifiedAttested, or ACK-credited contact for an unverified Sybil (`B-08`, `C-1`).
            if let Some(stale_key) = self
                .routes
                .iter()
                .filter(|(_, r)| r.trust_tier == TrustTier::UnverifiedEmergency && r.ack_credits == 0)
                .min_by_key(|(_, r)| r.last_seen_s)
                .map(|(k, _)| *k)
            {
                self.routes.remove(&stale_key);
            } else {
                can_insert = false;
            }
        }

        if !can_insert {
            return false;
        }

        let verified_tuple_digest = ann.verified_tuple_digest();
        self.routes.insert(
            source,
            RouteEntry {
                destination: source,
                next_hop,
                next_hop_hint,
                interface_id: rx_iface,
                hops,
                last_snr_db: rx_snr_db,
                cost: new_cost,
                last_seen_s: now_s,
                last_announce_seq: ann.announce_seq,
                ed25519_pub: ann.ed25519_pub,
                x25519_pub: ann.x25519_pub,
                capabilities: ann.capabilities,
                trust_tier: prior_trust,
                neighbor_verified,
                ack_credits: preserved_ack_credits,
                verified_tuple_digest,
                alias: ann.alias,
            },
        );
        true
    }

    fn flush_opportunistic_dtn_for_peer(
        &mut self,
        peer: DestinationId,
        next_hop_hint: u32,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        let sync_req = CustodySyncRequest::local_for_destination(peer);
        let queued = self.dtn.query_sync(&sync_req, now_s, 4);
        for (idx, mut qf) in queued.into_iter().enumerate() {
            qf.header.next_hop_hint = next_hop_hint;
            qf.header.prev_hop_hint = self.local_id().next_hop_hint();
            if matches!(
                self.airtime.try_admit_tx(
                    rx_transport,
                    qf.header.qos,
                    qf.header.source,
                    qf.wire_len(),
                    now_s,
                ),
                AirtimeDecision::Admitted { .. }
            ) {
                if qf.header.flags.contains(FrameFlags::REQ_ACK) {
                    self.record_forwarded_req_ack(
                        qf.header.source,
                        qf.header.destination,
                        qf.header.packet_id,
                        now_s,
                    );
                }
                actions.push(RouterAction::Transmit {
                    interface_id: rx_iface,
                    delay_ms: 25 + (idx as u32) * 40,
                    frame: qf,
                });
            }
        }
        actions
    }

    fn prepare_announce_rebroadcast(
        &self,
        mut frame: WireFrame,
        announce_seq: u32,
        scoped_local_keepalive: bool,
        crossed_wormhole: bool,
    ) -> Option<WireFrame> {
        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        let next_hop_count = frame.header.hop_count.saturating_add(1);
        if !is_repeater
            || frame.header.hop_limit <= 1
            || next_hop_count > AnnouncePayload::MAX_HOP_CHAIN_DEPTH
        {
            return None;
        }
        let ann_source = frame.header.source;
        if !AnnouncePayload::advance_wire_hop_token(&mut frame, ann_source, announce_seq) {
            return None;
        }
        frame.header.hop_limit = if scoped_local_keepalive {
            1
        } else {
            frame.header.hop_limit - 1
        };
        frame.header.hop_count = next_hop_count;
        frame.header.prev_hop_hint = self.local_id().next_hop_hint();
        if crossed_wormhole {
            frame.header.flags = frame.header.flags.with(FrameFlags::WORMHOLE_TRANSIT);
        }
        Some(frame)
    }

    fn emit_announce_rebroadcast(
        &mut self,
        reb_frame: WireFrame,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        rx_snr_db: i8,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        let delay_ms = if rx_transport != TransportClass::SubGhzNarrow {
            20 + ((reb_frame.header.packet_id ^ self.local_id().next_hop_hint()) % 115)
        } else {
            announce_tier_delay_ms(
                is_indoor_portal,
                rx_snr_db,
                reb_frame.header.packet_id,
                self.local_id().next_hop_hint(),
            )
        };

        let mut actions = Vec::new();
        let ifaces: Vec<InterfaceConfig> = self.interfaces.values().copied().collect();
        for iface in ifaces {
            if iface.id == rx_iface && iface.transport == TransportClass::BackhaulWormhole {
                continue;
            }
            if iface.transport == TransportClass::SubGhzNarrow {
                // Two-tier hierarchy: indoor street-level captive portals (`CAP_CAPTIVE_PORTAL`) uplink
                // locally tethered `LocalPersonal` (BLE/Wi-Fi) client announces onto LoRa, while leaving
                // city-wide LoRa-to-LoRa transit announce flooding to overhead rooftop `SolarRepeater`s.
                if is_indoor_portal && rx_transport == TransportClass::SubGhzNarrow {
                    continue;
                }
                if !matches!(
                    self.airtime.try_admit_announce(reb_frame.wire_len(), now_s),
                    AirtimeDecision::Admitted { .. }
                ) {
                    continue;
                }
            }
            actions.push(RouterAction::Transmit {
                interface_id: iface.id,
                delay_ms,
                frame: reb_frame.clone(),
            });
            if is_indoor_portal && iface.transport == TransportClass::LocalPersonal {
                let mut echo_copy = reb_frame.clone();
                echo_copy.header.hop_limit = 1;
                if self.pending_local_identity_echoes.len() >= 16 {
                    self.pending_local_identity_echoes.pop_front();
                }
                self.pending_local_identity_echoes.push_back((
                    now_s.saturating_add(2),
                    iface.id,
                    echo_copy,
                ));
            }
        }
        actions
    }

    fn local_identity_relay_is_newer(&self, source: &DestinationId, announce_seq: u32) -> bool {
        self.local_identity_relay_seq
            .get(source)
            .map_or(true, |&(seq, _)| announce_seq > seq)
    }

    fn record_local_identity_relay(&mut self, source: DestinationId, announce_seq: u32, now_s: u64) {
        if !self.local_identity_relay_seq.contains_key(&source)
            && self.local_identity_relay_seq.len() >= MAX_LOCAL_IDENTITY_RELAY_ENTRIES
        {
            let oldest = self
                .local_identity_relay_seq
                .iter()
                .min_by_key(|(_, &(_, seen_s))| seen_s)
                .map(|(id, _)| *id);
            if let Some(id) = oldest {
                self.local_identity_relay_seq.remove(&id);
            }
        }
        self.local_identity_relay_seq
            .insert(source, (announce_seq, now_s));
    }

    /// Hands a verified `Announce` (`announce_seq` newer than any copy already handed over) to every tethered
    /// `LocalPersonal` (BLE / Wi-Fi) interface other than `rx_iface` as a `hop_limit = 1` copy with the SEAD
    /// hop token advanced (`E2`). Only `CAP_REPEATER` routers relay; no LoRa airtime is used.
    fn emit_local_identity_relay(
        &mut self,
        frame: WireFrame,
        announce_seq: u32,
        rx_iface: InterfaceId,
        crossed_wormhole: bool,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let mut actions = Vec::new();
        if (self.capabilities & AnnouncePayload::CAP_REPEATER) == 0
            || !self.local_identity_relay_is_newer(&frame.header.source, announce_seq)
        {
            return actions;
        }
        let next_hop_count = frame.header.hop_count.saturating_add(1);
        if next_hop_count > AnnouncePayload::MAX_HOP_CHAIN_DEPTH {
            return actions;
        }
        let orig_hop_count = frame.header.hop_count;
        let mut local_ann = frame;
        let ann_source = local_ann.header.source;
        if !AnnouncePayload::advance_wire_hop_token(&mut local_ann, ann_source, announce_seq) {
            return actions;
        }
        local_ann.header.hop_limit = 1;
        local_ann.header.hop_count = next_hop_count;
        local_ann.header.prev_hop_hint = self.local_id().next_hop_hint();
        if crossed_wormhole {
            local_ann.header.flags = local_ann.header.flags.with(FrameFlags::WORMHOLE_TRANSIT);
        }
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        let delay_ms = 12 + ((local_ann.header.packet_id ^ self.local_id().next_hop_hint()) % 45);
        let iface_list: Vec<InterfaceConfig> = self.interfaces.values().copied().collect();
        for iface in iface_list {
            if iface.transport == TransportClass::LocalPersonal
                && (iface.id != rx_iface || orig_hop_count >= 1)
            {
                actions.push(RouterAction::Transmit {
                    interface_id: iface.id,
                    delay_ms,
                    frame: local_ann.clone(),
                });
                if is_indoor_portal {
                    if self.pending_local_identity_echoes.len() >= 16 {
                        self.pending_local_identity_echoes.pop_front();
                    }
                    self.pending_local_identity_echoes.push_back((
                        now_s.saturating_add(2),
                        iface.id,
                        local_ann.clone(),
                    ));
                }
            }
        }
        if !actions.is_empty() {
            self.record_local_identity_relay(ann_source, announce_seq, now_s);
        }
        actions
    }

    /// `E2` identity relay for a `SubGhzNarrow` `Announce` refused by the `E1` SNR admission floor. The copy
    /// installs or refreshes no route, creates no neighbor entry, is not counted toward Trickle suppression
    /// and is never rebroadcast on LoRa. When its Micro-PoW, Ed25519 signature, SEAD hop chain and
    /// `DestinationId` binding verify and its `announce_seq` is newer than both the installed route and any
    /// copy already handed over, tethered `LocalPersonal` clients still receive the self-certifying identity,
    /// so they can open sealed messages from a sender whose announces reach this router only at weak SNR.
    fn relay_snr_gated_announce_to_local_clients(
        &mut self,
        frame: &WireFrame,
        rx_iface: InterfaceId,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let source = frame.header.source;
        if source == self.local_id()
            || (self.capabilities & AnnouncePayload::CAP_REPEATER) == 0
            || !self.interfaces.values().any(|iface| {
                iface.transport == TransportClass::LocalPersonal && iface.id != rx_iface
            })
        {
            return Vec::new();
        }
        let verified_src = self.is_verified_source(&source, now_s);
        let body: &[u8] = if frame.header.flags.contains(FrameFlags::HAS_POW) {
            match frame.verify_pow(self.pow_difficulty_bits) {
                Some(b) => b,
                None => return Vec::new(),
            }
        } else if !verified_src && self.pow_difficulty_bits > 0 {
            return Vec::new();
        } else {
            &frame.payload
        };
        let Ok(ann) = AnnouncePayload::decode(body) else {
            return Vec::new();
        };
        let announce_seq = ann.announce_seq;
        let newer_than_route = self
            .routes
            .get(&source)
            .map_or(true, |r| announce_seq >= r.last_announce_seq);
        if !newer_than_route || !self.local_identity_relay_is_newer(&source, announce_seq) {
            return Vec::new();
        }
        if ann.verify_at_hop(source, frame.header.hop_count).is_err() {
            return Vec::new();
        }
        let crossed_wormhole = frame.header.flags.contains(FrameFlags::WORMHOLE_TRANSIT);
        self.emit_local_identity_relay(frame.clone(), announce_seq, rx_iface, crossed_wormhole, now_s)
    }

    fn handle_announce(
        &mut self,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        prev_hop_override: Option<DestinationId>,
        rx_snr_db: i8,
        frame: WireFrame,
        already_seen: bool,
        now_s: u64,
        now_ms: u64,
    ) -> Vec<RouterAction> {
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        // SubGhzNarrow Announce SNR admission (`E1`/`G7`), applied BEFORE touching `seen_packets`:
        // - indoor `CAP_CAPTIVE_PORTAL` street portals: `>= 1 dB` on every hop count;
        // - outdoor, `hop_count == 0` (originator 1 hop away; still gated by the signed challenge): `>= -5 dB`;
        // - outdoor, `hop_count >= 1` and no live route to the source: `>= -4 dB`;
        // - outdoor, `hop_count >= 1` and a live route already exists: `>= -3 dB` (marginal relayed copies
        //   cannot displace or refresh an existing path).
        if rx_transport == TransportClass::SubGhzNarrow {
            let min_snr = Self::announce_min_snr_db(
                is_indoor_portal,
                frame.header.hop_count,
                self.has_live_route(&frame.header.source, now_s),
            );
            if rx_snr_db < min_snr {
                return self.relay_snr_gated_announce_to_local_clients(&frame, rx_iface, now_s);
            }
        }

        let hops = frame.header.hop_count.saturating_add(1).min(15);
        let base_transit_cost = TransportClass::SubGhzNarrow.base_hop_cost();
        let crossed_wormhole = rx_transport == TransportClass::BackhaulWormhole
            || frame.header.flags.contains(FrameFlags::WORMHOLE_TRANSIT);
        // Apply `LocalPersonal` (`cost = 10`) discount STRICTLY to direct 1-hop tethered endpoints (`hops == 1`)!
        // Applying `10` on `hops >= 2` made `10 + 100*k + 3 = 100*k + 13 < 100*k + 88`, breaking the
        // `100*(k+1) > 100*k + 88` loop-freedom invariant and creating 2-node `Rooftop <-> IndoorPortal` loops!
        let effective_first_hop =
            if hops == 1 && rx_transport != TransportClass::BackhaulWormhole {
                rx_transport.base_hop_cost()
            } else {
                base_transit_cost
            };
        let wormhole_penalty = if crossed_wormhole {
            TransportClass::BackhaulWormhole.base_hop_cost()
        } else {
            0
        };
        let min_possible_cost = wormhole_penalty
            + effective_first_hop
            + ((hops.saturating_sub(1)) as u32) * base_transit_cost;
        // `N-4`: for an already-seen `Announce` the copy is counted toward RFC 6206 Trickle suppression
        // (`mark_seen`) only AFTER its Micro-PoW and Ed25519 / SEAD checks below pass, so forged copies
        // reusing `(source, packet_id)` cannot suppress a legitimate scheduled rebroadcast.
        let mut already_seen_no_further_work = false;
        if already_seen {
            if hops == 1 && !self.is_verified_1hop_neighbor(&frame.header.source, now_s) {
                if self
                    .tentative_neighbors
                    .get(&frame.header.source)
                    .map_or(false, |t| t.issued_s > 0 && now_s.saturating_sub(t.issued_s) < 6)
                {
                    already_seen_no_further_work = true;
                }
            } else if let Some(existing) = self.routes.get(&frame.header.source) {
                let live = now_s.saturating_sub(existing.last_seen_s) <= self.route_expiry_s;
                if live && min_possible_cost + 4 >= existing.cost {
                    already_seen_no_further_work = true;
                }
            }
        }

        // 1. Strip & verify trailing Micro-PoW on `Announce` frames (`P2-01` & `P2-03`):
        // Required whenever `HAS_POW` is present OR the announcing identity is not already verified!
        let verified_src = self.is_verified_source(&frame.header.source, now_s);
        let body: &[u8] = if frame.header.flags.contains(FrameFlags::HAS_POW) {
            match frame.verify_pow(self.pow_difficulty_bits) {
                Some(b) => b,
                None => {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: frame.header.packet_id,
                        reason: DropReason::MissingOrInvalidPow,
                    }];
                }
            }
        } else if !verified_src && self.pow_difficulty_bits > 0 {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::MissingOrInvalidPow,
            }];
        } else {
            &frame.payload
        };

        // 2. Decode & verify both Ed25519 signature AND SEAD per-hop hash-chain `hop_count` (`P2-14`)!
        // When this router already `Ed25519`-verified the exact signed tuple (`verified_tuple_digest` match in `self.routes`),
        // only the mutable SEAD `hop_token -> hop_anchor` hash chain needs verification on alternate-path arrivals.
        let Ok(ann) = AnnouncePayload::decode(body) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::InvalidAnnounceSignature,
            }];
        };
        // A tuple Ed25519-verified on first reception (installed route, or held tentative neighbor) needs only
        // the SEAD chain on later copies; this bounds the `N-4` per-copy cost to hashing.
        let ann_digest = ann.verified_tuple_digest();
        let tuple_already_verified = self
            .routes
            .get(&frame.header.source)
            .map_or(false, |r| r.verified_tuple_digest == ann_digest)
            || self
                .tentative_neighbors
                .get(&frame.header.source)
                .map_or(false, |t| t.ann.verified_tuple_digest() == ann_digest);
        let sig_res = if tuple_already_verified {
            ann.verify_sead_chain_only(frame.header.source, frame.header.hop_count)
        } else {
            ann.verify_at_hop(frame.header.source, frame.header.hop_count)
        };
        if sig_res.is_err() {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::InvalidAnnounceSignature,
            }];
        }

        if already_seen {
            // `N-4`: verified duplicate copy; now it may count toward Trickle suppression.
            self.mark_seen(
                frame.header.source,
                frame.header.packet_id,
                frame.header.qos,
                FrameType::Announce,
                now_s,
            );
            if already_seen_no_further_work {
                if (rx_transport != TransportClass::LocalPersonal || frame.header.hop_count >= 1)
                    && self
                        .routes
                        .get(&frame.header.source)
                        .map_or(true, |r| ann.announce_seq >= r.last_announce_seq)
                    && self.local_identity_relay_is_newer(&frame.header.source, ann.announce_seq)
                {
                    return self.emit_local_identity_relay(
                        frame,
                        ann.announce_seq,
                        rx_iface,
                        crossed_wormhole,
                        now_s,
                    );
                }
                return Vec::new();
            }
        }

        // 3. Reboot-safe `announce_seq` freshness & same-seq replay protection (`P2-02`, `P2-14`).
        if let Some(existing) = self.routes.get(&frame.header.source) {
            let live = now_s.saturating_sub(existing.last_seen_s) <= self.route_expiry_s;
            if live {
                if ann.announce_seq < existing.last_announce_seq {
                    return Vec::new();
                }
                if ann.announce_seq == existing.last_announce_seq {
                    let same_wave = now_s.saturating_sub(existing.last_seen_s) <= 5;
                    if !same_wave || min_possible_cost + 4 >= existing.cost {
                        if (rx_transport != TransportClass::LocalPersonal
                            || frame.header.hop_count >= 1)
                            && self.local_identity_relay_is_newer(
                                &frame.header.source,
                                ann.announce_seq,
                            )
                        {
                            return self.emit_local_identity_relay(
                                frame,
                                ann.announce_seq,
                                rx_iface,
                                crossed_wormhole,
                                now_s,
                            );
                        }
                        return Vec::new();
                    }
                }
            }
        }

        if !already_seen {
            self.mark_seen(
                frame.header.source,
                frame.header.packet_id,
                frame.header.qos,
                FrameType::Announce,
                now_s,
            );
        }

        // Bound `snr_penalty <= 88` (`< base_transit_cost - 8 = 92`) so `100*(k+1) + 0 + 8 < 100*k + 88` is
        // impossible — strictly preventing same-level peers from forming 2-node routing loops!
        let snr_penalty = if rx_transport == TransportClass::SubGhzNarrow && rx_snr_db <= -4 {
            88
        } else if rx_transport == TransportClass::SubGhzNarrow && rx_snr_db <= -2 {
            60
        } else {
            (15i32 - (rx_snr_db as i32)).clamp(0, 32) as u32
        };
        let new_cost = min_possible_cost + snr_penalty;

        let util_now = self.airtime.channel_utilization_pct(now_s);
        let (should_rebroadcast, scoped_local_keepalive) =
            if already_seen && self.routes.contains_key(&frame.header.source) {
                (false, false)
            } else {
                match self.routes.get(&frame.header.source) {
                    None => (true, false),
                    Some(existing) => {
                        let age_s = now_s.saturating_sub(existing.last_seen_s);
                        let stale = age_s > self.route_expiry_s;
                        let is_client_endpoint =
                            (ann.capabilities & AnnouncePayload::CAP_REPEATER) == 0;
                        let initial_discovery = if is_client_endpoint {
                            ann.announce_seq <= 4
                        } else {
                            ann.announce_seq <= 3
                        };
                        let cost_improved = new_cost + 8 < existing.cost
                            && (initial_discovery || util_now < 14);
                        let periodic_refresh = age_s >= 3_600 && util_now < 12;
                        if stale
                            || cost_improved
                            || (ann.announce_seq > existing.last_announce_seq
                                && (initial_discovery || periodic_refresh))
                        {
                            (true, false)
                        } else {
                            (false, false)
                        }
                    }
                }
            };

        // 4. C-1 Same-Distance Replay Defense (`P2-07`, `§ 112(a) #3`):
        // Never create a 1-hop route or neighbor entry from an `Announce` alone! Hold unverified 1-hop
        // claims in `tentative_neighbors` and issue a 1-hop `NeighborChallenge` binding a fresh 128-bit nonce
        // and `self.local_id()`, promoting ONLY after a valid signed `NeighborResponse`.
        if hops == 1 && !self.is_verified_1hop_neighbor(&frame.header.source, now_s) {
            if rx_transport == TransportClass::SubGhzNarrow {
                if rx_snr_db < -5 {
                    return Vec::new();
                }
                if rx_snr_db < 0
                    && self
                        .lookup_route(&frame.header.source, now_s)
                        .map_or(false, |r| r.hops <= 2)
                {
                    return Vec::new();
                }
            }
            let pending_rebroadcast = if should_rebroadcast {
                self.prepare_announce_rebroadcast(
                    frame.clone(),
                    ann.announce_seq,
                    scoped_local_keepalive,
                    crossed_wormhole,
                )
            } else {
                None
            };

            if let Some(prev) = self.tentative_neighbors.get_mut(&frame.header.source) {
                if prev.issued_s > 0 && now_s.saturating_sub(prev.issued_s) < 6 {
                    if new_cost < prev.cost {
                        prev.cost = new_cost;
                        prev.rx_snr_db = rx_snr_db;
                        prev.rx_iface = rx_iface;
                        prev.rx_transport = rx_transport;
                        prev.ann = ann;
                        if pending_rebroadcast.is_some() {
                            prev.pending_rebroadcast = pending_rebroadcast;
                        }
                    }
                    return Vec::new();
                }
            }

            self.nonce_counter = self.nonce_counter.wrapping_add(1);
            // Nonce PRF domain is distinct from the Ed25519 challenge signing domain (`N-5`).
            let mut h = blake3::Hasher::new();
            h.update(b"cellfall.nbr.nonce.v2");
            h.update(self.identity.master_seed());
            h.update(&self.local_id().0);
            h.update(&frame.header.source.0);
            h.update(&now_s.to_be_bytes());
            h.update(&self.nonce_counter.to_be_bytes());
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&h.finalize().as_bytes()[0..16]);

            let my_hint = self.local_id().next_hop_hint();
            let src_hint = frame.header.source.next_hop_hint();
            let scheduled_challenge_delay_ms: u32 = if rx_transport == TransportClass::SubGhzNarrow {
                let base_slot = if rx_snr_db >= 0 {
                    (src_hint.wrapping_mul(31) ^ my_hint) % 16
                } else {
                    16 + ((src_hint.wrapping_mul(31) ^ my_hint) % 16)
                };
                60 + base_slot * 540
            } else {
                2 + (my_hint % 15)
            };
            let post_tx_grace_ms = if rx_transport == TransportClass::SubGhzNarrow {
                self.subghz_response_rtt_grace_ms()
            } else {
                NEIGHBOR_RTT_GRACE_FAST_MS
            };

            // Self-authenticating `148 B` challenge (`C-1`, `N-5`) + 8-bit Micro-PoW when PoW is enforced
            // (`48 + 148 + 4 = 200 B <= 220 B`).
            let chal = NeighborChallengePayload::sign_new(
                &self.identity,
                nonce,
                frame.header.source,
                Self::calibrated_timestamp_s(now_s),
            );
            let Ok(mut chal_frame) = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::NeighborChallenge,
                1,
                FrameFlags::NONE,
                src_hint,
                frame.header.source,
                self.local_id(),
                self.nonce_counter,
                chal.encode(),
            ) else {
                return Vec::new();
            };
            chal_frame.header.prev_hop_hint = my_hint;
            if self.pow_difficulty_bits > 0
                && chal_frame
                    .attach_micro_pow(NEIGHBOR_CHALLENGE_POW_BITS)
                    .is_err()
            {
                return Vec::new();
            }

            if !matches!(
                self.airtime.try_admit_tx(
                    rx_transport,
                    QoSClass::P1Verified,
                    self.local_id(),
                    chal_frame.wire_len(),
                    now_s
                ),
                AirtimeDecision::Admitted { .. }
            ) {
                return Vec::new();
            }

            let chal_toa_ms = if rx_transport == TransportClass::SubGhzNarrow {
                (self
                    .airtime
                    .modulation
                    .time_on_air_us(chal_frame.wire_len())
                    + 999)
                    / 1_000
            } else {
                2
            };

            if !self.tentative_neighbors.contains_key(&frame.header.source)
                && self.tentative_neighbors.len() >= MAX_TENTATIVE_NEIGHBORS
            {
                if let Some(oldest) = self
                    .tentative_neighbors
                    .iter()
                    .min_by_key(|(_, t)| t.issued_s)
                    .map(|(&k, _)| k)
                {
                    self.tentative_neighbors.remove(&oldest);
                }
            }
            self.tentative_neighbors.insert(
                frame.header.source,
                TentativeNeighbor {
                    nonce,
                    challenge_packet_id: chal_frame.header.packet_id,
                    issued_s: now_s,
                    issued_ms: now_ms,
                    max_rtt_ms: scheduled_challenge_delay_ms as u64
                        + chal_toa_ms
                        + post_tx_grace_ms,
                    post_tx_grace_ms,
                    tx_done_stamped: false,
                    rx_iface,
                    rx_transport,
                    rx_snr_db,
                    cost: new_cost,
                    ann,
                    pending_rebroadcast,
                },
            );

            return alloc::vec![RouterAction::Transmit {
                interface_id: rx_iface,
                delay_ms: scheduled_challenge_delay_ms,
                frame: chal_frame,
            }];
        }

        // Oracle-free reverse-path resolution using `frame.header.prev_hop_hint` (`B-01`).
        let (next_hop, next_hop_hint, route_neighbor_verified) = if hops == 1 {
            self.record_verified_neighbor(frame.header.source, now_s);
            (
                frame.header.source,
                frame.header.source.next_hop_hint(),
                true,
            )
        } else if let Some(explicit_prev) = prev_hop_override {
            let ver = self.is_verified_1hop_neighbor(&explicit_prev, now_s);
            (explicit_prev, explicit_prev.next_hop_hint(), ver)
        } else if let Some(&known_neighbor) = self.neighbors.get(&frame.header.prev_hop_hint) {
            let ver = self.is_verified_1hop_neighbor(&known_neighbor, now_s);
            (known_neighbor, frame.header.prev_hop_hint, ver)
        } else if frame.header.prev_hop_hint != 0
            && frame.header.prev_hop_hint != frame.header.source.next_hop_hint()
        {
            (
                DestinationId::from_hint_prefix(frame.header.prev_hop_hint),
                frame.header.prev_hop_hint,
                false,
            )
        } else {
            (DestinationId::ZERO, 0, false)
        };

        let next_is_portal = if hops == 1 {
            (ann.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0
        } else {
            self.routes.get(&next_hop).map_or(false, |nh| {
                (nh.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0
            })
        };
        if rx_transport == TransportClass::SubGhzNarrow && next_is_portal && rx_snr_db < 1 {
            // Same link-quality gate as `E1`: no route, but the fully verified identity still reaches
            // this router's tethered clients (`E2`).
            let seq = ann.announce_seq;
            let newer_than_route = self
                .routes
                .get(&frame.header.source)
                .map_or(true, |r| seq >= r.last_announce_seq);
            if !newer_than_route {
                return Vec::new();
            }
            return self.emit_local_identity_relay(frame, seq, rx_iface, crossed_wormhole, now_s);
        }
        let indoor_transit_bias = if hops >= 3 && next_is_portal { 36 } else { 0 };
        let adjusted_cost = min_possible_cost + (snr_penalty + indoor_transit_bias).min(88);

        let announce_seq = ann.announce_seq;
        let is_newer_seq_for_ble = self
            .routes
            .get(&frame.header.source)
            .map_or(true, |r| announce_seq >= r.last_announce_seq)
            && self.local_identity_relay_is_newer(&frame.header.source, announce_seq);
        let route_installed = self.try_install_route(
            frame.header.source,
            next_hop,
            next_hop_hint,
            rx_iface,
            hops,
            rx_snr_db,
            adjusted_cost,
            route_neighbor_verified,
            ann,
            now_s,
        );

        let mut actions = self.flush_opportunistic_dtn_for_peer(
            frame.header.source,
            next_hop_hint,
            rx_iface,
            rx_transport,
            now_s,
        );

        let mut emitted_to_local_personal = false;
        // Loop-freedom invariant: NEVER rebroadcast an `Announce` (`prev_hop_hint = self`) unless `self`
        // actually installed that route (`route_installed == true`); advertising `prev_hop_hint = self`
        // while keeping an older reverse route pointing to a neighbor causes 2-node forwarding loops!
        if should_rebroadcast && route_installed {
            if let Some(reb_frame) = self.prepare_announce_rebroadcast(
                frame.clone(),
                announce_seq,
                scoped_local_keepalive,
                crossed_wormhole,
            ) {
                let reb_actions = self.emit_announce_rebroadcast(
                    reb_frame,
                    rx_iface,
                    rx_transport,
                    rx_snr_db,
                    now_s,
                );
                emitted_to_local_personal = reb_actions.iter().any(|a| match a {
                    RouterAction::Transmit { interface_id, .. } => self
                        .interfaces
                        .get(interface_id)
                        .map_or(false, |ic| ic.transport == TransportClass::LocalPersonal),
                    _ => false,
                });
                actions.extend(reb_actions);
            }
        }

        if emitted_to_local_personal {
            self.record_local_identity_relay(frame.header.source, announce_seq, now_s);
        }

        // Deliver newer-sequence remote announces over 1-hop `LocalPersonal` (BLE/Wi-Fi, 0 LoRa airtime!)
        // so locally tethered smartphones reliably learn verified peer keys over lossy 2.4 GHz BLE (`E2`).
        if is_newer_seq_for_ble
            && !emitted_to_local_personal
            && (rx_transport != TransportClass::LocalPersonal || frame.header.hop_count >= 1)
        {
            actions.extend(self.emit_local_identity_relay(
                frame,
                announce_seq,
                rx_iface,
                crossed_wormhole,
                now_s,
            ));
        }

        actions
    }

    fn handle_controlled_broadcast(
        &mut self,
        _rx_iface: InterfaceId,
        rx_snr_db: i8,
        mut frame: WireFrame,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let clean_payload = frame.payload_without_pow().to_vec();

        let mut actions = alloc::vec![RouterAction::DeliverLocal {
            from: frame.header.source,
            qos: frame.header.qos,
            frame_type: frame.header.frame_type,
            flags: frame.header.flags,
            payload: clean_payload,
        }];

        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        if is_repeater && frame.header.hop_limit > 1 && frame.header.hop_count < 15 {
            frame.header.hop_limit -= 1;
            frame.header.hop_count = frame.header.hop_count.saturating_add(1).min(15);
            frame.header.prev_hop_hint = self.local_id().next_hop_hint();
            let delay_ms = snr_contention_delay_ms(
                rx_snr_db,
                frame.header.packet_id,
                self.local_id().next_hop_hint(),
            );
            actions.extend(self.transmit_on_all_admitted(&frame, delay_ms, None, now_s));
        }
        actions
    }

    fn handle_unicast(
        &mut self,
        rx_iface: InterfaceId,
        rx_snr_db: i8,
        frame: &mut WireFrame,
        now_ms: u64,
    ) -> Vec<RouterAction> {
        let now_s = now_ms / 1000;
        let rx_transport = self
            .interfaces
            .get(&rx_iface)
            .map(|i| i.transport)
            .unwrap_or(TransportClass::SubGhzNarrow);

        // 1. Are we the final destination?
        if frame.header.destination == self.local_id() {
            // `C-2` permanent-cancel path (b): final local delivery. Only a fallback whose stored frame is itself
            // addressed to this node is released, so a forged `destination == self` copy reusing a relayed
            // `(source, packet_id)` cannot cancel a bystander backup held for another destination.
            let fb_key = (frame.header.source, frame.header.packet_id);
            if self
                .pending_fallbacks
                .get(&fb_key)
                .map_or(false, |fb| fb.frame.header.destination == self.local_id())
            {
                self.pending_fallbacks.remove(&fb_key);
            }
            let is_prio = Self::is_priority_dedup(frame.header.qos, frame.header.frame_type);
            let already_delivered_24h = frame.header.frame_type != FrameType::DeliveryAck
                && if is_prio {
                    self.has_delivered_priority_24h(
                        frame.header.source,
                        frame.header.packet_id,
                        now_s,
                    )
                } else {
                    self.check_bloom_24h(frame.header.source, frame.header.packet_id, now_s)
                };
            let mut actions = Vec::new();
            if !already_delivered_24h {
                if frame.header.frame_type != FrameType::DeliveryAck {
                    if is_prio {
                        self.record_delivered_priority_24h(
                            frame.header.source,
                            frame.header.packet_id,
                            now_s,
                        );
                    } else {
                        self.record_bloom_24h(frame.header.source, frame.header.packet_id, now_s);
                    }
                }
                let clean_payload = frame.payload_without_pow().to_vec();
                actions.push(RouterAction::DeliverLocal {
                    from: frame.header.source,
                    qos: frame.header.qos,
                    frame_type: frame.header.frame_type,
                    flags: frame.header.flags,
                    payload: clean_payload,
                });
            }

            // Emit destination-signed `DeliveryAckReceipt` (`152 B` with `timestamp_s`, `L-07`, `P2-18`)!
            if frame.header.flags.contains(FrameFlags::REQ_ACK)
                && frame.header.frame_type != FrameType::DeliveryAck
            {
                // N-9: stamp wall-clock seconds only when this node's clock is calibrated; uptime seconds
                // would fail `is_timestamp_sane` on calibrated receivers, so an uncalibrated node stamps 0.
                let receipt_ts = Self::calibrated_timestamp_s(now_s);
                let receipt =
                    DeliveryAckReceipt::sign_for_frame_at(&self.identity, frame, receipt_ts);
                let next_hint = self
                    .lookup_route(&frame.header.source, now_s)
                    .map(|r| r.next_hop_hint)
                    .unwrap_or(frame.header.prev_hop_hint);
                self.nonce_counter = self.nonce_counter.wrapping_add(1);
                if let Ok(mut ack_frame) = WireFrame::new(
                    QoSClass::P1Verified,
                    FrameType::DeliveryAck,
                    (frame.header.hop_count.saturating_add(3)).min(15),
                    FrameFlags::NONE,
                    next_hint,
                    frame.header.source,
                    self.local_id(),
                    self.nonce_counter,
                    receipt.encode(),
                ) {
                    ack_frame.header.prev_hop_hint = self.local_id().next_hop_hint();
                    self.record_seen_delivery_ack(
                        frame.header.source,
                        self.local_id(),
                        receipt.acked_packet_id,
                        receipt.content_hash16,
                        now_s,
                        true,
                    );
                    self.mark_seen(
                        self.local_id(),
                        ack_frame.header.packet_id,
                        QoSClass::P1Verified,
                        FrameType::DeliveryAck,
                        now_s,
                    );
                    let out_iface = self
                        .lookup_route(&frame.header.source, now_s)
                        .map(|r| r.interface_id)
                        .unwrap_or(rx_iface);
                    actions.push(RouterAction::Transmit {
                        interface_id: out_iface,
                        delay_ms: 15,
                        frame: ack_frame,
                    });
                }
            }
            return actions;
        }

        // 2. Transit repeater forwarding logic (Directed Next-Hop + Opportunistic Backup)
        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        if !is_repeater {
            return Vec::new();
        }
        if frame.header.frame_type != FrameType::DeliveryAck {
            let content_hash = frame.content_hash16();
            if self.has_acknowledged_unicast(
                frame.header.source,
                frame.header.destination,
                frame.header.packet_id,
                &content_hash,
                now_s,
            ) {
                let fb_key = (frame.header.source, frame.header.packet_id);
                if self.pending_fallbacks.get(&fb_key).map_or(false, |fb| {
                    fb.frame.header.destination == frame.header.destination
                        && fb.frame.content_hash16() == content_hash
                }) {
                    self.pending_fallbacks.remove(&fb_key);
                }
                return alloc::vec![RouterAction::Dropped {
                    packet_id: frame.header.packet_id,
                    reason: DropReason::Duplicate,
                }];
            }
        }
        if frame.header.hop_limit <= 1 || frame.header.hop_count >= 15 {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::HopLimitExhausted,
            }];
        }

        let incoming_designated_hint = frame.header.next_hop_hint;
        let designated_for_us = incoming_designated_hint == 0
            || incoming_designated_hint == self.local_id().next_hop_hint();

        let route_opt = self
            .lookup_route(&frame.header.destination, now_s)
            .cloned()
            .or_else(|| {
                if designated_for_us
                    && rx_transport == TransportClass::LocalPersonal
                    && (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0
                {
                    self.best_verified_subghz_uplink(now_s)
                } else {
                    None
                }
            });

        if let Some(route) = route_opt {
            let Some(out_cfg) = self.interfaces.get(&route.interface_id).copied() else {
                return Vec::new();
            };

            if frame.wire_len() > out_cfg.transport.mtu()
                || (frame.header.qos == QoSClass::P3Bulk
                    && !out_cfg.transport.allows_unrestricted_bulk()
                    && frame.wire_len() > LORA_MAX_FRAME_LEN)
            {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: frame.header.packet_id,
                    reason: DropReason::PayloadExceedsLinkTier,
                }];
            }

            let mut fwd = frame.clone();
            fwd.header.hop_limit -= 1;
            fwd.header.hop_count = fwd.header.hop_count.saturating_add(1).min(15);
            fwd.header.next_hop_hint = route.next_hop_hint;
            fwd.header.prev_hop_hint = self.local_id().next_hop_hint();

            // Retain DTN custody on last-mile repeater (`route.hops <= 1`) and designated 1-hop upstream parent (`designated_for_us && route.hops == 2`)
            // so sleeping phones receive messages upon wake-up without overheard bystanders storing duplicate copies!
            if (route.hops <= 1 || (designated_for_us && route.hops == 2))
                && (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0
                && fwd.header.frame_type != FrameType::DeliveryAck
            {
                self.store_dtn_with_spill(fwd.clone(), now_s);
            }

            if fwd.header.frame_type != FrameType::DeliveryAck
                && fwd.header.flags.contains(FrameFlags::REQ_ACK)
            {
                self.record_forwarded_req_ack(
                    fwd.header.source,
                    fwd.header.destination,
                    fwd.header.packet_id,
                    now_s,
                );
            }

            if designated_for_us {
                // `C-2` path (c): designated-forwarder supersession. This node now forwards the identical
                // envelope itself (transmit, congestion-defer queue, or DTN custody below), so its own bystander
                // backup for the same `(source, packet_id)` is redundant and is replaced; a self-ARQ fallback may be
                // re-armed for the new transmission. Overheard (non-designated) copies never reach this path.
                if self
                    .pending_fallbacks
                    .get(&(frame.header.source, frame.header.packet_id))
                    .map_or(false, |fb| {
                        fb.frame.header.destination == frame.header.destination
                            && fb.frame.payload_without_pow() == frame.payload_without_pow()
                    })
                {
                    self.pending_fallbacks
                        .remove(&(frame.header.source, frame.header.packet_id));
                }
                if matches!(
                    self.airtime.try_admit_tx(
                        out_cfg.transport,
                        fwd.header.qos,
                        fwd.header.source,
                        fwd.wire_len(),
                        now_s
                    ),
                    AirtimeDecision::Admitted { .. }
                ) {
                    let slot_dither_ms = if out_cfg.transport == TransportClass::SubGhzNarrow {
                        4 + ((fwd.header.packet_id ^ self.local_id().next_hop_hint()) % 13) * 7
                    } else {
                        1
                    };
                    let is_indoor_portal =
                        (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
                    let util_now = self.airtime.channel_utilization_pct(now_s);
                    // Cross-transport ingress (`BLE/Wi-Fi -> LoRa` or `Wormhole -> LoRa`) has zero overhearing LoRa
                    // bystanders for its upstream arrival, so arm link-layer implicit-ACK ARQ when channel headroom exists.
                    let arm_self_arq =
                        (rx_transport != TransportClass::SubGhzNarrow && util_now < 22)
                            || route.hops == 2
                            || (!is_indoor_portal && route.hops >= 3 && util_now < 22);
                    let fb_cap = if fwd.header.qos == QoSClass::P0Sos {
                        128
                    } else {
                        96
                    };
                    let is_last_mile_personal_arq =
                        out_cfg.transport == TransportClass::LocalPersonal
                            && route.hops == 1
                            && fwd.header.flags.contains(FrameFlags::REQ_ACK)
                            && matches!(fwd.header.qos, QoSClass::P0Sos | QoSClass::P1Verified);
                    if ((out_cfg.transport == TransportClass::SubGhzNarrow && arm_self_arq)
                        || is_last_mile_personal_arq)
                        && fwd.header.frame_type == FrameType::UnicastData
                        && route.next_hop_hint != 0
                        && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE)
                        && self.pending_fallbacks.len() < fb_cap
                    {
                        let my_hint = self.local_id().next_hop_hint();
                        let due_offset_ms = if is_last_mile_personal_arq {
                            1_200 + (((fwd.header.packet_id ^ my_hint) % 5) as u64) * 90
                        } else {
                            let toa_ms =
                                (self.airtime.modulation.time_on_air_us(fwd.wire_len()) / 1000)
                                    .max(40);
                            let jitter = (((fwd.header.packet_id ^ my_hint) % 9) as u64) * 160;
                            (6 * toa_ms) + 950 + jitter
                        };
                        self.pending_fallbacks.insert(
                            (fwd.header.source, fwd.header.packet_id),
                            PendingFallback {
                                interface_id: out_cfg.id,
                                created_s: now_s,
                                due_ms: now_ms + due_offset_ms,
                                expected_primary_prev_hint: route.next_hop_hint,
                                expected_overheard_hop: fwd.header.hop_count.saturating_add(1),
                                backup_hops_to_dst: route.hops,
                                deferred_once: false,
                                frame: fwd.clone(),
                            },
                        );
                    }
                    return alloc::vec![RouterAction::Transmit {
                        interface_id: out_cfg.id,
                        delay_ms: slot_dither_ms,
                        frame: fwd,
                    }];
                } else if self.congestion_defer_queue.len() < 16 {
                    self.congestion_defer_queue.push_back((out_cfg.id, fwd));
                    return Vec::new();
                } else {
                    self.store_dtn_with_spill(fwd, now_s);
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: frame.header.packet_id,
                        reason: DropReason::AirtimeCongestion,
                    }];
                }
            } else {
                let is_indoor_portal =
                    (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
                if is_indoor_portal && route.hops > 1 {
                    return Vec::new();
                }
                let independent_alternate = route.next_hop_hint != incoming_designated_hint;
                let strong_midhop_bridge = !is_indoor_portal
                    && route.next_hop_hint == incoming_designated_hint
                    && route.next_hop_hint != frame.header.prev_hop_hint
                    && rx_snr_db >= 0
                    && route.last_snr_db >= 0;
                let util_now = self.airtime.channel_utilization_pct(now_s);
                let max_forward_hops = if frame.header.qos == QoSClass::P0Sos {
                    if util_now < 20 {
                        4
                    } else if util_now < 24 {
                        2
                    } else {
                        1
                    }
                } else if frame.header.qos == QoSClass::P1Verified {
                    if util_now < 19 {
                        4
                    } else if util_now < 24 {
                        2
                    } else {
                        0
                    }
                } else if util_now < 11 {
                    1
                } else {
                    0
                };
                let min_backup_snr = if !is_indoor_portal {
                    match route.hops {
                        0 | 1 => -5,
                        _ => -2,
                    }
                } else {
                    match route.hops {
                        0 | 1 => -5,
                        2 => 4,
                        _ => 6,
                    }
                };
                let fb_cap = if fwd.header.qos == QoSClass::P0Sos {
                    128
                } else {
                    96
                };
                let in_forward_cone = incoming_designated_hint != 0
                    && ((independent_alternate && rx_snr_db >= min_backup_snr)
                        || strong_midhop_bridge)
                    && fwd.header.frame_type == FrameType::UnicastData
                    && route.hops <= max_forward_hops
                    && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
                if in_forward_cone
                    && self.pending_fallbacks.len() < fb_cap
                    && !self
                        .pending_fallbacks
                        .contains_key(&(fwd.header.source, fwd.header.packet_id))
                {
                    let toa_ms =
                        (self.airtime.modulation.time_on_air_us(fwd.wire_len()) / 1000).max(40);
                    let my_hint = self.local_id().next_hop_hint();
                    let slot = (((fwd.header.packet_id ^ my_hint) % 5) as u64) * 380;
                    let jitter =
                        snr_contention_delay_ms(rx_snr_db, fwd.header.packet_id, my_hint) as u64;
                    self.pending_fallbacks.insert(
                        (fwd.header.source, fwd.header.packet_id),
                        PendingFallback {
                            interface_id: out_cfg.id,
                            created_s: now_s,
                            due_ms: now_ms + (4 * toa_ms) + 850 + slot + jitter,
                            expected_primary_prev_hint: incoming_designated_hint,
                            expected_overheard_hop: fwd.header.hop_count,
                            backup_hops_to_dst: route.hops,
                            deferred_once: false,
                            frame: fwd,
                        },
                    );
                }
                return Vec::new();
            }
        }

        // Route currently expired/unknown: if designated for us (and frame already passed PoW/verified check!), hold in bounded DTN!
        if designated_for_us
            && (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0
            && frame.header.frame_type != FrameType::DeliveryAck
        {
            self.store_dtn_with_spill(frame.clone(), now_s);
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::NoRouteStoredInDtn,
            }];
        }

        alloc::vec![RouterAction::Dropped {
            packet_id: frame.header.packet_id,
            reason: DropReason::NotDesignatedNextHop,
        }]
    }

    fn transmit_on_all_admitted(
        &mut self,
        frame: &WireFrame,
        delay_ms: u32,
        exclude: Option<InterfaceId>,
        now_s: u64,
    ) -> Vec<RouterAction> {
        let mut out = Vec::new();
        let ifaces: Vec<InterfaceConfig> = self.interfaces.values().copied().collect();
        for iface in ifaces {
            if Some(iface.id) == exclude || frame.wire_len() > iface.transport.mtu() {
                continue;
            }
            if matches!(
                self.airtime.try_admit_tx(
                    iface.transport,
                    frame.header.qos,
                    frame.header.source,
                    frame.wire_len(),
                    now_s
                ),
                AirtimeDecision::Admitted { .. }
            ) {
                out.push(RouterAction::Transmit {
                    interface_id: iface.id,
                    delay_ms,
                    frame: frame.clone(),
                });
            }
        }
        out
    }

    fn record_forwarded_req_ack(
        &mut self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) {
        self.forwarded_req_acks
            .retain(|&(_, _, _, ts, left)| left > 0 && now_s.saturating_sub(ts) <= 600);
        if let Some(entry) = self
            .forwarded_req_acks
            .iter_mut()
            .find(|(s, d, pid, _, _)| *s == orig_source && *d == orig_dest && *pid == packet_id)
        {
            entry.3 = now_s;
            entry.4 = entry.4.max(2);
            return;
        }
        if self.forwarded_req_acks.len() >= 128 {
            self.forwarded_req_acks.pop_front();
        }
        self.forwarded_req_acks
            .push_back((orig_source, orig_dest, packet_id, now_s, 2));
    }

    fn consume_forwarded_req_ack(
        &mut self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) -> bool {
        self.forwarded_req_acks
            .retain(|&(_, _, _, ts, left)| left > 0 && now_s.saturating_sub(ts) <= 600);
        if let Some(pos) = self
            .forwarded_req_acks
            .iter()
            .position(|&(s, d, pid, _, _)| s == orig_source && d == orig_dest && pid == packet_id)
        {
            self.forwarded_req_acks[pos].4 = self.forwarded_req_acks[pos].4.saturating_sub(1);
            if self.forwarded_req_acks[pos].4 == 0 {
                self.forwarded_req_acks.remove(pos);
            }
            true
        } else {
            false
        }
    }

    const fn is_priority_dedup(qos: QoSClass, frame_type: FrameType) -> bool {
        matches!(
            frame_type,
            FrameType::SosBroadcast
                | FrameType::Bulletin
                | FrameType::DeliveryAck
                | FrameType::CustodySync
        ) || (matches!(frame_type, FrameType::UnicastData | FrameType::Fragment)
            && matches!(qos, QoSClass::P0Sos | QoSClass::P1Verified))
    }

    fn priority_dedup_capacity(&self) -> usize {
        (self.max_routes * 4).clamp(256, 2048)
    }

    fn has_delivered_priority_24h(
        &self,
        source: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) -> bool {
        let key = (source, packet_id);
        self.delivered_priority_24h
            .iter()
            .any(|&(k, ts)| k == key && now_s.saturating_sub(ts) <= 86_400)
    }

    fn record_delivered_priority_24h(
        &mut self,
        source: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) {
        self.delivered_priority_24h
            .retain(|&(_, ts)| now_s.saturating_sub(ts) <= 86_400);
        let key = (source, packet_id);
        if let Some(entry) = self
            .delivered_priority_24h
            .iter_mut()
            .find(|(k, _)| *k == key)
        {
            entry.1 = now_s;
            return;
        }
        let cap = self.priority_dedup_capacity();
        if self.delivered_priority_24h.len() >= cap {
            self.delivered_priority_24h.pop_front();
        }
        self.delivered_priority_24h.push_back((key, now_s));
    }

    fn has_seen_sos_digest(
        &self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) -> bool {
        self.seen_sos_digests
            .contains(source, frame_type, payload, now_s)
    }

    fn record_sos_digest(
        &mut self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) {
        let _ = self
            .seen_sos_digests
            .insert(source, frame_type, payload, now_s);
    }

    /// Capacity of the `M-04` SOS / Bulletin digest cache (`(max_routes * 2).clamp(256, 2048)`).
    pub fn sos_digest_capacity(&self) -> usize {
        self.seen_sos_digests.capacity()
    }

    fn has_seen_delivery_ack(
        &self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        acked_packet_id: u32,
        now_s: u64,
    ) -> bool {
        let key = (orig_source, orig_dest, acked_packet_id);
        self.seen_delivery_acks
            .iter()
            .any(|&(k, _, ts, relayed)| k == key && relayed && now_s.saturating_sub(ts) <= 86_400)
    }

    fn has_acknowledged_unicast(
        &self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        packet_id: u32,
        content_hash16: &[u8; 16],
        now_s: u64,
    ) -> bool {
        let key = (orig_source, orig_dest, packet_id);
        self.seen_delivery_acks.iter().any(|&(k, ref h, ts, _)| {
            k == key && h == content_hash16 && now_s.saturating_sub(ts) <= 86_400
        })
    }

    fn record_seen_delivery_ack(
        &mut self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        acked_packet_id: u32,
        content_hash16: [u8; 16],
        now_s: u64,
        relayed_ack: bool,
    ) {
        self.seen_delivery_acks
            .retain(|&(_, _, ts, _)| now_s.saturating_sub(ts) <= 86_400);
        let key = (orig_source, orig_dest, acked_packet_id);
        if let Some(entry) = self
            .seen_delivery_acks
            .iter_mut()
            .find(|(k, _, _, _)| *k == key)
        {
            entry.1 = content_hash16;
            entry.2 = now_s;
            entry.3 |= relayed_ack;
            return;
        }
        if self.seen_delivery_acks.len() >= 128 {
            self.seen_delivery_acks.pop_front();
        }
        self.seen_delivery_acks
            .push_back((key, content_hash16, now_s, relayed_ack));
    }

    fn rotate_bloom_if_due(&mut self, now_s: u64) {
        if self.bloom_last_rotate_s == 0 {
            self.bloom_last_rotate_s = now_s.max(1);
            return;
        }
        if now_s.saturating_sub(self.bloom_last_rotate_s) >= BLOOM_GEN_ROTATE_S {
            self.active_bloom_gen = 1 - self.active_bloom_gen;
            self.delivered_bloom[self.active_bloom_gen] = [0u64; 32];
            self.bloom_alarmed_in_gen = false;
            self.bloom_last_rotate_s = now_s;
        }
    }

    fn bloom_bit_indices(source: DestinationId, packet_id: u32) -> [usize; 3] {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.bloom24h.v2");
        h.update(&source.0);
        h.update(&packet_id.to_be_bytes());
        let d = h.finalize();
        let b = d.as_bytes();
        let i0 = (u16::from_be_bytes([b[0], b[1]]) as usize) & 2047;
        let i1 = (u16::from_be_bytes([b[2], b[3]]) as usize) & 2047;
        let i2 = (u16::from_be_bytes([b[4], b[5]]) as usize) & 2047;
        [i0, i1, i2]
    }

    fn record_bloom_24h(&mut self, source: DestinationId, packet_id: u32, now_s: u64) {
        self.rotate_bloom_if_due(now_s);
        let idxs = Self::bloom_bit_indices(source, packet_id);
        let g = &mut self.delivered_bloom[self.active_bloom_gen];
        for idx in idxs {
            g[idx >> 6] |= 1u64 << (idx & 63);
        }
        if !self.bloom_alarmed_in_gen && self.bloom_fill_ratio_pct() >= BLOOM_ALARM_THRESHOLD_PCT {
            self.bloom_alarmed_in_gen = true;
            self.bloom_saturation_alarms = self.bloom_saturation_alarms.saturating_add(1);
        }
    }

    fn check_bloom_24h(&self, source: DestinationId, packet_id: u32, _now_s: u64) -> bool {
        let idxs = Self::bloom_bit_indices(source, packet_id);
        for g in &self.delivered_bloom {
            if idxs.iter().all(|&idx| (g[idx >> 6] & (1u64 << (idx & 63))) != 0) {
                return true;
            }
        }
        false
    }

    fn should_drop_duplicate(
        &self,
        source: DestinationId,
        packet_id: u32,
        qos: QoSClass,
        frame_type: FrameType,
        is_for_us_unicast: bool,
        now_s: u64,
    ) -> bool {
        let key = (source, packet_id);
        let is_prio = Self::is_priority_dedup(qos, frame_type);
        let ring = if is_prio {
            &self.seen_priority_packets
        } else {
            &self.seen_packets
        };
        if let Some(&(_, last_ts, count)) = ring.iter().find(|&&(k, _, _)| k == key) {
            let age_s = now_s.saturating_sub(last_ts);
            if frame_type == FrameType::UnicastData {
                let max_attempts = match qos {
                    QoSClass::P0Sos => 9,
                    QoSClass::P1Verified => 6,
                    _ => 3,
                };
                if age_s < 14 || count >= max_attempts {
                    return true;
                }
                return false;
            }
            if age_s <= 86_400 {
                return true;
            }
        }

        // C-3 / N-12 invariant: P0Sos, P1Verified, DeliveryAck, Bulletin, and CustodySync NEVER consult the
        // shared P2/P3 Bloom filter.
        if is_prio {
            if is_for_us_unicast && self.has_delivered_priority_24h(source, packet_id, now_s) {
                return true;
            }
            return false;
        }

        if is_for_us_unicast && self.check_bloom_24h(source, packet_id, now_s) {
            return true;
        }
        false
    }

    fn mark_seen(
        &mut self,
        source: DestinationId,
        packet_id: u32,
        qos: QoSClass,
        frame_type: FrameType,
        now_s: u64,
    ) {
        let key = (source, packet_id);
        if Self::is_priority_dedup(qos, frame_type) {
            let cap = self.priority_dedup_capacity();
            if let Some(entry) = self
                .seen_priority_packets
                .iter_mut()
                .find(|(k, _, _)| *k == key)
            {
                if now_s.saturating_sub(entry.1) >= 14 {
                    entry.1 = now_s;
                }
                entry.2 = entry.2.saturating_add(1);
                return;
            }
            if self.seen_priority_packets.len() >= cap {
                self.seen_priority_packets.pop_front();
            }
            self.seen_priority_packets.push_back((key, now_s, 1));
            return;
        }

        if let Some(entry) = self.seen_packets.iter_mut().find(|(k, _, _)| *k == key) {
            if now_s.saturating_sub(entry.1) >= 14 {
                entry.1 = now_s;
            }
            entry.2 = entry.2.saturating_add(1);
            return;
        }
        if self.seen_packets.len() >= self.seen_capacity {
            self.seen_packets.pop_front();
        }
        self.seen_packets.push_back((key, now_s, 1));
    }

    /// RFC 6206 Trickle-style redundant rebroadcast suppression with two-tier rooftop-vs-indoor thresholds:
    /// Indoor captive-portal street relays (`900..1,720 ms`) suppress at `seen_count >= 3` and refund
    /// their `2.0%` announce tokens, while rooftop backbone repeaters (`25..820 ms`) require `seen_count >= 5`.
    pub fn should_suppress_scheduled_rebroadcast(&mut self, frame: &WireFrame, now_s: u64) -> bool {
        if frame.header.hop_count == 0 {
            return false; // Never suppress locally originated broadcasts!
        }
        if !matches!(
            frame.header.frame_type,
            FrameType::Announce | FrameType::SosBroadcast | FrameType::Bulletin
        ) {
            return false;
        }
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        let min_seen_count = if frame.header.frame_type == FrameType::Announce {
            if is_indoor_portal {
                3
            } else {
                5
            }
        } else {
            3
        };
        let key = (frame.header.source, frame.header.packet_id);
        let ring = if Self::is_priority_dedup(frame.header.qos, frame.header.frame_type) {
            &self.seen_priority_packets
        } else {
            &self.seen_packets
        };
        let suppress = ring
            .iter()
            .find(|&&(k, _, _)| k == key)
            .map_or(false, |&(_, _, count)| count >= min_seen_count);
        if suppress && frame.header.frame_type == FrameType::Announce {
            self.airtime
                .refund_suppressed_announce(frame.wire_len(), now_s);
        }
        suppress
    }
}

#[allow(non_snake_case)]
const fn HEADER_LEN_CHECK(payload_len: usize) -> usize {
    crate::wire::HEADER_LEN + payload_len
}

/// Two-tier `Announce` contention scheduler (`ToA(206..220B @ SF9/500kHz) = 264.4..285.0 ms`):
/// - Dedicated rooftop backbone repeaters & Starlink gateways (`!is_indoor_portal`) contend first across
///   a `~2.9x ToA` window (`25..820 ms`) ordered by sweet-spot SNR (`-5..+4 dB` outer-ring advance first).
/// - Indoor street-level captive-portal relays (`is_indoor_portal`) wait (`900..1,720 ms`) so they overhear
///   their rooftop parent and Trickle-suppress redundant low-elevation street echoes instead of silencing the mast!
fn announce_tier_delay_ms(
    is_indoor_portal: bool,
    rx_snr_db: i8,
    packet_id: u32,
    node_hint: u32,
) -> u32 {
    let mixed = (packet_id ^ node_hint).wrapping_mul(0x9E37_79B9);
    if is_indoor_portal {
        let jitter = (mixed >> 16) % 580;
        let clamped = (rx_snr_db as i32).clamp(-6, 14);
        let normalized = (clamped + 6) as u32;
        return 900 + (normalized * 12) + jitter;
    }
    let jitter = (mixed >> 16) % 383;
    if rx_snr_db <= -6 {
        return 460 + (jitter % 360);
    }
    let clamped = (rx_snr_db as i32).clamp(-5, 16);
    let normalized = (clamped + 5) as u32; // 0 (-5 dB) ..= 21 (+16 dB)
    25 + (normalized * 19) + jitter
}

/// Sweet-spot outer-ring repeaters (`-5..+4 dB` SNR: solid fade margin + strong geographic advance)
/// transmit first (`25..460 ms`), close interior neighbors (`+5..+16 dB`) wait (`480..980 ms`), and
/// gray-zone edge links (`<= -6 dB`) wait (`820..1,150 ms`) so reliable paths install first without starving sparse bridges.
fn snr_contention_delay_ms(rx_snr_db: i8, packet_id: u32, node_hint: u32) -> u32 {
    let mixed = (packet_id ^ node_hint).wrapping_mul(0x9E37_79B9);
    let jitter = (mixed >> 16) % 283;
    if rx_snr_db <= -6 {
        return 820 + jitter;
    }
    let clamped = (rx_snr_db as i32).clamp(-5, 16);
    let normalized = (clamped + 5) as u32; // 0 (-5 dB) ..= 21 (+16 dB)
    25 + (normalized * 34) + jitter
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router(max_routes: usize) -> MeshRouter {
        MeshRouter::new(
            IdentityKeypair::from_seed([9; 32]),
            "t",
            0,
            4_096,
            max_routes,
        )
    }

    #[test]
    fn originated_sos_uses_shared_sos_hop_limit_and_other_broadcasts_keep_origin_scope() {
        let mut r = router(64);
        r.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);
        let hop_limit_of = |actions: &[RouterAction]| -> Vec<u8> {
            actions
                .iter()
                .filter_map(|a| match a {
                    RouterAction::Transmit { frame, .. } => Some(frame.header.hop_limit),
                    _ => None,
                })
                .collect()
        };
        let sos = r
            .originate_frame(
                QoSClass::P0Sos,
                FrameType::SosBroadcast,
                FrameFlags::NONE,
                DestinationId::BROADCAST,
                alloc::vec![1, 2, 3, 4],
                1_000,
            )
            .unwrap();
        assert_eq!(hop_limit_of(&sos), alloc::vec![crate::wire::DEFAULT_SOS_HOP_LIMIT]);
        let bulletin = r
            .originate_frame(
                QoSClass::P1Verified,
                FrameType::Bulletin,
                FrameFlags::NONE,
                DestinationId::BROADCAST,
                alloc::vec![5, 6, 7, 8],
                1_001,
            )
            .unwrap();
        assert_eq!(hop_limit_of(&bulletin), alloc::vec![5]);
    }

    #[test]
    fn announce_min_snr_floor_table() {
        // Outdoor SubGhzNarrow: 1-hop -5 dB; multi-hop -4 dB without a live route, -3 dB with one.
        assert_eq!(MeshRouter::announce_min_snr_db(false, 0, false), -5);
        assert_eq!(MeshRouter::announce_min_snr_db(false, 0, true), -5);
        assert_eq!(MeshRouter::announce_min_snr_db(false, 1, false), -4);
        assert_eq!(MeshRouter::announce_min_snr_db(false, 6, false), -4);
        assert_eq!(MeshRouter::announce_min_snr_db(false, 1, true), -3);
        assert_eq!(MeshRouter::announce_min_snr_db(false, 6, true), -3);
        // Indoor portal keeps the +1 dB floor regardless of hop count.
        assert_eq!(MeshRouter::announce_min_snr_db(true, 0, false), 1);
        assert_eq!(MeshRouter::announce_min_snr_db(true, 3, true), 1);
    }

    #[test]
    fn custody_sync_shares_priority_dedup_and_bulk_unicast_does_not() {
        assert!(MeshRouter::is_priority_dedup(
            QoSClass::P3Bulk,
            FrameType::CustodySync
        ));
        assert!(MeshRouter::is_priority_dedup(
            QoSClass::P2Public,
            FrameType::CustodySync
        ));
        assert!(MeshRouter::is_priority_dedup(
            QoSClass::P0Sos,
            FrameType::SosBroadcast
        ));
        assert!(MeshRouter::is_priority_dedup(
            QoSClass::P2Public,
            FrameType::DeliveryAck
        ));
        assert!(MeshRouter::is_priority_dedup(
            QoSClass::P1Verified,
            FrameType::UnicastData
        ));
        assert!(!MeshRouter::is_priority_dedup(
            QoSClass::P2Public,
            FrameType::UnicastData
        ));
        assert!(!MeshRouter::is_priority_dedup(
            QoSClass::P1Verified,
            FrameType::Announce
        ));
    }

    #[test]
    fn calibrated_timestamp_is_zero_until_wall_clock_is_calibrated() {
        assert_eq!(MeshRouter::calibrated_timestamp_s(0), 0);
        assert_eq!(
            MeshRouter::calibrated_timestamp_s(CALIBRATED_EPOCH_FLOOR_S - 1),
            0
        );
        assert_eq!(
            MeshRouter::calibrated_timestamp_s(CALIBRATED_EPOCH_FLOOR_S),
            1_700_000_000
        );
        assert_eq!(
            MeshRouter::calibrated_timestamp_s(1_765_000_000),
            1_765_000_000
        );
    }

    #[test]
    fn sos_digest_cache_scales_with_max_routes() {
        assert_eq!(router(16).sos_digest_capacity(), 256);
        assert_eq!(router(128).sos_digest_capacity(), 256);
        assert_eq!(router(600).sos_digest_capacity(), 1_200);
        assert_eq!(router(5_000).sos_digest_capacity(), 2_048);
    }

    #[test]
    fn neighbor_response_budget_window_is_60_s_and_capped_at_12() {
        assert_eq!(NEIGHBOR_RESPONSE_GLOBAL_CAP, 12);
        assert_eq!(NEIGHBOR_RESPONSE_WINDOW_MS, 60_000);
        assert_eq!(NEIGHBOR_RESPONDER_TURNAROUND_SUBGHZ_MS, 18);
        assert!(NEIGHBOR_RTT_MARGIN_SUBGHZ_MS <= 100);
        assert_eq!(NEIGHBOR_RTT_GRACE_FAST_MS, 120);
        let mut r = router(64);
        // 212 B NeighborResponse on DTS_SF9_500K takes 275 ms; grace (373 ms) < 2 * 275 ms = 550 ms.
        assert_eq!(r.subghz_response_rtt_grace_ms(), 373);
        assert!(r.subghz_response_rtt_grace_ms() < 2 * 275);
        for t in [1_000u64, 2_000, 61_000] {
            r.neighbor_response_log_ms.push_back(t);
        }
        r.prune_neighbor_response_log(60_999);
        assert_eq!(r.neighbor_response_log_ms.len(), 3);
        r.prune_neighbor_response_log(61_000);
        assert_eq!(r.neighbor_response_log_ms.len(), 2);
        r.prune_neighbor_response_log(200_000);
        assert!(r.neighbor_response_log_ms.is_empty());
    }
}
