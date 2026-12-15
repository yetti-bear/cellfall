use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use crate::crypto::{
    compute_destination_id, AnnouncePayload, CryptoError, IdentityKeypair,
    NeighborChallengePayload, NeighborResponsePayload, PhoneAttestationCert, TrustTier,
    DEFAULT_PUBLIC_POW_BITS,
};
use crate::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox, DEFAULT_TTL_SECONDS};
use crate::wire::{
    DestinationId, FrameFlags, FrameType, Millis, QoSClass, TriageCheckIn, WireError, WireFrame,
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
    issued_s: u64,
    rx_iface: InterfaceId,
    rx_transport: TransportClass,
    rx_snr_db: i8,
    cost: u32,
    ann: AnnouncePayload,
    pending_rebroadcast: Option<WireFrame>,
}

const MAX_NEIGHBORS: usize = 128;
const MAX_TENTATIVE_NEIGHBORS: usize = 64;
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
    /// Unpromoted tentative 1-hop `Announce` claims awaiting signed `NeighborResponse` (`<= 32` entries, `C-1`).
    tentative_neighbors: BTreeMap<DestinationId, TentativeNeighbor>,
    /// Per-challenger `NeighborResponse` cooldown (`<= 32` entries) preventing challenge amplification (`C-1`).
    challenge_reply_cooldown: BTreeMap<DestinationId, u64>,
    /// Reserved priority exact dedup ring for `P0Sos`, `P1Verified`, `DeliveryAck`, and `Bulletin` (`C-3`, `P2-32`).
    seen_priority_packets: VecDeque<((DestinationId, u32), u64, u8)>,
    /// Reserved 24-hour local-delivery dedup ring for `P0Sos` / `P1Verified` so `P2/P3` Bloom saturation never drops life-safety messages (`C-3`).
    delivered_priority_24h: VecDeque<((DestinationId, u32), u64)>,
    /// Content-hash replay cache for signed `SosBroadcast` / `Bulletin` payloads (`<= 128` entries, `M-04`).
    seen_sos_digests: VecDeque<([u8; 16], u64)>,
    /// Dedicated `DeliveryAckReceipt` dedup ring (`(orig_source, orig_dest, acked_packet_id)` -> `ts`, `<= 128` entries, `L-04`, `P2-17`).
    seen_delivery_acks: VecDeque<((DestinationId, DestinationId, u32), u64)>,
    /// General exact dedup ring for `P2Public`, `P3Bulk`, `Announce`, and `CustodySync`.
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
            seen_priority_packets: VecDeque::with_capacity(seen_capacity),
            delivered_priority_24h: VecDeque::with_capacity(seen_capacity),
            seen_sos_digests: VecDeque::with_capacity(64),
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
            airtime: AirtimeController::new(LoRaModulation::DTS_SF9_500K),
            dtn: DtnMailbox::new(dtn_bytes, 24),
            qspi_spill_queue: VecDeque::with_capacity(8),
            nonce_counter: initial_nonce,
            announce_seq: 0,
        }
    }

    pub fn has_pending_timers(&self) -> bool {
        !self.pending_fallbacks.is_empty() || !self.congestion_defer_queue.is_empty()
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
            let mut frame = WireFrame::new(
                qos,
                frame_type,
                5,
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

        // 1. Strict Implicit-ACK Overhearing & Single-Deferral Guard (`C-2`, `P2-08`):
        // - Requires non-zero `expected_primary_prev_hint` (no zero wildcard, no `FALLBACK_ROUTE` flag bypass!).
        // - Overhearing the next hop itself (`hop_count == expected_overheard_hop` and exact `prev_hop_hint`)
        //   only DEFERS the backup once (`+8,500 ms`), NEVER cancels it permanently—so a spoofed 32-bit hint
        //   cannot blackhole backup delivery!
        // - Permanent cancellation occurs ONLY on a cryptographically verified `DeliveryAckReceipt` (below)
        //   or after the next hop's own onward downstream forward (`hop_count >= expected_overheard_hop + 1`) is overheard.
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
                if same_envelope {
                    if frame.header.hop_count >= fb.expected_overheard_hop.saturating_add(1) {
                        self.pending_fallbacks.remove(&seen_key);
                        return Vec::new();
                    }
                    if frame.header.hop_count == fb.expected_overheard_hop
                        && frame.header.prev_hop_hint == fb.expected_primary_prev_hint
                    {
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
        }

        // 1b. Strictly 1-hop Neighbor Proximity Handshake (`C-1`, `§ 112(a) #3`) — never multi-hop forwarded!
        if frame.header.frame_type == FrameType::NeighborChallenge {
            return self.handle_neighbor_challenge(rx_iface, rx_transport, &frame, now_s);
        }
        if frame.header.frame_type == FrameType::NeighborResponse {
            return self.handle_neighbor_response(rx_iface, &frame, now_s);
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
                    now_s,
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
                self.record_bloom_24h(frame.header.source, pkt_id, now_s);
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
                    if now_s >= 1_700_000_000
                        && triage.timestamp_s > 0
                        && (triage.timestamp_s < 1_700_000_000
                            || now_s.abs_diff(triage.timestamp_s as u64) > 3600)
                    {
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
            self.rotate_bloom_if_due(now_s);
        }

        let due_keys: Vec<(DestinationId, u32)> = self
            .pending_fallbacks
            .iter()
            .filter(|(_, fb)| now_ms >= fb.due_ms)
            .map(|(&k, _)| k)
            .collect();

        let mut out = Vec::new();
        for key in due_keys {
            if let Some(mut fb) = self.pending_fallbacks.remove(&key) {
                let transport = self
                    .interfaces
                    .get(&fb.interface_id)
                    .map(|i| i.transport)
                    .unwrap_or(TransportClass::SubGhzNarrow);
                let util_now = self.airtime.channel_utilization_pct(now_s);
                let is_indoor_portal =
                    (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
                let is_same_primary_hop = fb.expected_primary_prev_hint != 0
                    && fb.frame.header.next_hop_hint == fb.expected_primary_prev_hint;
                if fb.deferred_once {
                    // Never clear `next_hop_hint` to `0` (which turns a unicast backup into a 15-neighbor broadcast storm!).
                    // Once the designated primary next hop was already heard transmitting (`deferred_once`), same-hop
                    // retries, indoor portal relays, and distant >= 3-hop upstream bystanders stay quiet; post-deferral
                    // blackhole bypass (`C-2`) is carried out by `<= 2`-hop outdoor alternate-path repeaters!
                    if is_same_primary_hop || is_indoor_portal || fb.backup_hops_to_dst > 2 {
                        continue;
                    }
                    let max_deferred_util = if fb.frame.header.qos == QoSClass::P0Sos {
                        21
                    } else {
                        16
                    };
                    if util_now >= max_deferred_util {
                        continue;
                    }
                }
                fb.frame.header.flags = fb.frame.header.flags.with(FrameFlags::FALLBACK_ROUTE);
                fb.frame.header.prev_hop_hint = self.local_id().next_hop_hint();
                if matches!(
                    self.airtime.try_admit_tx(
                        transport,
                        fb.frame.header.qos,
                        fb.frame.header.source,
                        fb.frame.wire_len(),
                        now_s
                    ),
                    AirtimeDecision::Admitted { .. }
                ) {
                    self.mark_seen(
                        fb.frame.header.source,
                        fb.frame.header.packet_id,
                        fb.frame.header.qos,
                        fb.frame.header.frame_type,
                        now_s,
                    );
                    if fb.frame.header.flags.contains(FrameFlags::REQ_ACK) {
                        self.record_forwarded_req_ack(
                            fb.frame.header.source,
                            fb.frame.header.destination,
                            fb.frame.header.packet_id,
                            now_s,
                        );
                    }
                    let dither_ms = 12
                        + ((fb.frame.header.packet_id ^ self.local_id().next_hop_hint()) % 31)
                            * 41;
                    out.push(RouterAction::Transmit {
                        interface_id: fb.interface_id,
                        delay_ms: dither_ms,
                        frame: fb.frame,
                    });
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

    fn handle_neighbor_challenge(
        &mut self,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        frame: &WireFrame,
        now_s: u64,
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
        let Ok(chal) = NeighborChallengePayload::decode(frame.payload_without_pow()) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        };
        if chal.challenger_id != frame.header.source {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::UnauthenticatedControlFrame,
            }];
        }
        if now_s >= 1_700_000_000 && chal.timestamp_s > 0 {
            if chal.timestamp_s < 1_700_000_000
                || now_s.abs_diff(chal.timestamp_s as u64) > 120
            {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: frame.header.packet_id,
                    reason: DropReason::UnauthenticatedControlFrame,
                }];
            }
        }

        if let Some(&last_reply_s) = self.challenge_reply_cooldown.get(&chal.challenger_id) {
            if last_reply_s > 0 && now_s.saturating_sub(last_reply_s) < 4 {
                return Vec::new();
            }
        }
        if !self
            .challenge_reply_cooldown
            .contains_key(&chal.challenger_id)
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
            .insert(chal.challenger_id, now_s.max(1));

        let resp = NeighborResponsePayload::sign_new(&self.identity, &chal, now_s as u32);
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let Ok(mut resp_frame) = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::NeighborResponse,
            1,
            FrameFlags::NONE,
            chal.challenger_id.next_hop_hint(),
            chal.challenger_id,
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

    fn handle_neighbor_response(
        &mut self,
        rx_iface: InterfaceId,
        frame: &WireFrame,
        now_s: u64,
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
        if now_s.saturating_sub(tent.issued_s) > 30 {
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
        if now_s >= 1_700_000_000 && resp.rx_timestamp_s > 0 {
            if resp.rx_timestamp_s < 1_700_000_000
                || now_s.abs_diff(resp.rx_timestamp_s as u64) > 120
            {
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
        }
        actions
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
    ) -> Vec<RouterAction> {
        let is_indoor_portal = (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
        // Reject transient constructive Rician multipath spikes (`+5.5 dB` max above `-10.5 dB` SF9 cliff -> `< -5 dB`
        // outdoor, `< 0 dB` for low-elevation indoor `CAP_CAPTIVE_PORTAL` street portals) BEFORE touching `seen_packets`!
        if rx_transport == TransportClass::SubGhzNarrow {
            let min_snr = if is_indoor_portal { 1 } else { -5 };
            if rx_snr_db < min_snr {
                return Vec::new();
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
        if already_seen {
            // Already cryptographically validated on 1st reception: increment `seen_count` so RFC 6206
            // Trickle rebroadcast suppression (`should_suppress_scheduled_rebroadcast`) hears neighbor copies!
            self.mark_seen(
                frame.header.source,
                frame.header.packet_id,
                frame.header.qos,
                FrameType::Announce,
                now_s,
            );
            if hops == 1 && !self.is_verified_1hop_neighbor(&frame.header.source, now_s) {
                if self
                    .tentative_neighbors
                    .get(&frame.header.source)
                    .map_or(false, |t| t.issued_s > 0 && now_s.saturating_sub(t.issued_s) < 6)
                {
                    return Vec::new();
                }
            } else if let Some(existing) = self.routes.get(&frame.header.source) {
                let live = now_s.saturating_sub(existing.last_seen_s) <= self.route_expiry_s;
                if live && min_possible_cost + 4 >= existing.cost {
                    return Vec::new();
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
        let tuple_already_verified = self
            .routes
            .get(&frame.header.source)
            .map_or(false, |r| r.verified_tuple_digest == ann.verified_tuple_digest());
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
            let mut h = blake3::Hasher::new();
            h.update(b"cellfall.nbr.chal.v2");
            h.update(self.identity.master_seed());
            h.update(&self.local_id().0);
            h.update(&frame.header.source.0);
            h.update(&now_s.to_be_bytes());
            h.update(&self.nonce_counter.to_be_bytes());
            let mut nonce = [0u8; 16];
            nonce.copy_from_slice(&h.finalize().as_bytes()[0..16]);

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
                    issued_s: now_s,
                    rx_iface,
                    rx_transport,
                    rx_snr_db,
                    cost: new_cost,
                    ann,
                    pending_rebroadcast,
                },
            );

            let chal = NeighborChallengePayload {
                nonce,
                challenger_id: self.local_id(),
                timestamp_s: now_s as u32,
            };
            let Ok(mut chal_frame) = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::NeighborChallenge,
                1,
                FrameFlags::NONE,
                frame.header.source.next_hop_hint(),
                frame.header.source,
                self.local_id(),
                self.nonce_counter,
                chal.encode(),
            ) else {
                return Vec::new();
            };
            chal_frame.header.prev_hop_hint = self.local_id().next_hop_hint();

            if matches!(
                self.airtime.try_admit_tx(
                    rx_transport,
                    QoSClass::P1Verified,
                    self.local_id(),
                    chal_frame.wire_len(),
                    now_s
                ),
                AirtimeDecision::Admitted { .. }
            ) {
                let my_hint = self.local_id().next_hop_hint();
                let src_hint = frame.header.source.next_hop_hint();
                let delay_ms = if rx_transport == TransportClass::SubGhzNarrow {
                    let base_slot = if rx_snr_db >= 0 {
                        (src_hint.wrapping_mul(31) ^ my_hint) % 16
                    } else {
                        16 + ((src_hint.wrapping_mul(31) ^ my_hint) % 16)
                    };
                    60 + base_slot * 540
                } else {
                    2 + (my_hint % 15)
                };
                return alloc::vec![RouterAction::Transmit {
                    interface_id: rx_iface,
                    delay_ms,
                    frame: chal_frame,
                }];
            }
            return Vec::new();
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
            return Vec::new();
        }
        let indoor_transit_bias = if hops >= 3 && next_is_portal { 36 } else { 0 };
        let adjusted_cost = min_possible_cost + (snr_penalty + indoor_transit_bias).min(88);

        let announce_seq = ann.announce_seq;
        let is_newer_seq_for_ble = self
            .routes
            .get(&frame.header.source)
            .map_or(true, |r| announce_seq > r.last_announce_seq);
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

        // Deliver newer-sequence remote announces over 1-hop `LocalPersonal` (BLE/Wi-Fi, 0 LoRa airtime!)
        // so locally tethered smartphones reliably learn verified peer keys over lossy 2.4 GHz BLE (`E2`).
        if is_newer_seq_for_ble
            && !emitted_to_local_personal
            && rx_transport != TransportClass::LocalPersonal
            && (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0
        {
            let next_hop_count = frame.header.hop_count.saturating_add(1);
            if next_hop_count <= AnnouncePayload::MAX_HOP_CHAIN_DEPTH {
                let mut local_ann = frame;
                let ann_source = local_ann.header.source;
                if AnnouncePayload::advance_wire_hop_token(&mut local_ann, ann_source, announce_seq)
                {
                    local_ann.header.hop_limit = 1;
                    local_ann.header.hop_count = next_hop_count;
                    local_ann.header.prev_hop_hint = self.local_id().next_hop_hint();
                    if crossed_wormhole {
                        local_ann.header.flags =
                            local_ann.header.flags.with(FrameFlags::WORMHOLE_TRANSIT);
                    }
                    let delay_ms =
                        12 + ((local_ann.header.packet_id ^ self.local_id().next_hop_hint()) % 45);
                    for iface in self.interfaces.values() {
                        if iface.transport == TransportClass::LocalPersonal && iface.id != rx_iface {
                            actions.push(RouterAction::Transmit {
                                interface_id: iface.id,
                                delay_ms,
                                frame: local_ann.clone(),
                            });
                        }
                    }
                }
            }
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
            self.pending_fallbacks
                .remove(&(frame.header.source, frame.header.packet_id));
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
                let receipt =
                    DeliveryAckReceipt::sign_for_frame_at(&self.identity, frame, now_s as u32);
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
                        now_s,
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
        if frame.header.hop_limit <= 1 || frame.header.hop_count >= 15 {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::HopLimitExhausted,
            }];
        }

        let incoming_designated_hint = frame.header.next_hop_hint;
        let designated_for_us = incoming_designated_hint == 0
            || incoming_designated_hint == self.local_id().next_hop_hint();

        if let Some(route) = self.lookup_route(&frame.header.destination, now_s).cloned() {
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
                    if out_cfg.transport == TransportClass::SubGhzNarrow
                        && fwd.header.frame_type == FrameType::UnicastData
                        && arm_self_arq
                        && route.next_hop_hint != 0
                        && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE)
                        && self.pending_fallbacks.len() < 32
                    {
                        let toa_ms = (self.airtime.modulation.time_on_air_us(fwd.wire_len()) / 1000)
                            .max(40);
                        let my_hint = self.local_id().next_hop_hint();
                        let jitter = (((fwd.header.packet_id ^ my_hint) % 9) as u64) * 160;
                        let base_wait_ms = (6 * toa_ms) + 950;
                        self.pending_fallbacks.insert(
                            (fwd.header.source, fwd.header.packet_id),
                            PendingFallback {
                                interface_id: out_cfg.id,
                                due_ms: now_ms + base_wait_ms + jitter,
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
                let in_forward_cone = incoming_designated_hint != 0
                    && ((independent_alternate && rx_snr_db >= min_backup_snr)
                        || strong_midhop_bridge)
                    && fwd.header.frame_type == FrameType::UnicastData
                    && route.hops <= max_forward_hops
                    && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
                if in_forward_cone
                    && self.pending_fallbacks.len() < 32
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
            FrameType::SosBroadcast | FrameType::Bulletin | FrameType::DeliveryAck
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

    fn sos_digest(source: DestinationId, frame_type: FrameType, payload: &[u8]) -> [u8; 16] {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.sos.dedup.v2");
        h.update(&source.0);
        h.update(&[frame_type as u8]);
        h.update(payload);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h.finalize().as_bytes()[0..16]);
        out
    }

    fn has_seen_sos_digest(
        &self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) -> bool {
        let digest = Self::sos_digest(source, frame_type, payload);
        self.seen_sos_digests
            .iter()
            .any(|&(d, ts)| d == digest && now_s.saturating_sub(ts) <= 86_400)
    }

    fn record_sos_digest(
        &mut self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) {
        self.seen_sos_digests
            .retain(|&(_, ts)| now_s.saturating_sub(ts) <= 86_400);
        let digest = Self::sos_digest(source, frame_type, payload);
        if self.seen_sos_digests.iter().any(|&(d, _)| d == digest) {
            return;
        }
        if self.seen_sos_digests.len() >= 128 {
            self.seen_sos_digests.pop_front();
        }
        self.seen_sos_digests.push_back((digest, now_s));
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
            .any(|&(k, ts)| k == key && now_s.saturating_sub(ts) <= 86_400)
    }

    fn record_seen_delivery_ack(
        &mut self,
        orig_source: DestinationId,
        orig_dest: DestinationId,
        acked_packet_id: u32,
        now_s: u64,
    ) {
        self.seen_delivery_acks
            .retain(|&(_, ts)| now_s.saturating_sub(ts) <= 86_400);
        let key = (orig_source, orig_dest, acked_packet_id);
        if let Some(entry) = self
            .seen_delivery_acks
            .iter_mut()
            .find(|(k, _)| *k == key)
        {
            entry.1 = now_s;
            return;
        }
        if self.seen_delivery_acks.len() >= 128 {
            self.seen_delivery_acks.pop_front();
        }
        self.seen_delivery_acks.push_back((key, now_s));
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
                    QoSClass::P0Sos | QoSClass::P1Verified => 5,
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

        // C-3 invariant: P0Sos, P1Verified, DeliveryAck, and Bulletin NEVER consult the shared P2/P3 Bloom filter!
        if is_prio {
            if is_for_us_unicast && self.has_delivered_priority_24h(source, packet_id, now_s) {
                return true;
            }
            return false;
        }

        if (is_for_us_unicast || frame_type == FrameType::CustodySync)
            && self.check_bloom_24h(source, packet_id, now_s)
        {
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

/// Two-tier `Announce` contention scheduler (`ToA(198B @ SF9/500kHz) = 325 ms`):
/// - Dedicated rooftop backbone repeaters & Starlink gateways (`!is_indoor_portal`) contend first across
///   a `2.5x ToA` window (`25..820 ms`) ordered by sweet-spot SNR (`-5..+4 dB` outer-ring advance first).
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
