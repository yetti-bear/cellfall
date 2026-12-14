use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use crate::crypto::{
    compute_destination_id, AnnouncePayload, CryptoError, IdentityKeypair, PhoneAttestationCert,
    TrustTier, DEFAULT_PUBLIC_POW_BITS,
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
    frame: WireFrame,
}

const MAX_NEIGHBORS: usize = 64;
const BLOOM_GEN_ROTATE_S: u64 = 12 * 3600; // Two 12h generations = 24h zero-heap dedup coverage

/// Transport-agnostic directed mesh routing engine (`Wire v2`) with dual `prev_hop_hint`/`next_hop_hint`
/// oracle-free reverse-path learning, SEAD per-hop hash-chain `hop_count` verification, signed `DeliveryAck`
/// custody release, header-bound Micro-PoW across all unverified frames (including `Announce`), and bounded DTN custody.
pub struct MeshRouter {
    identity: IdentityKeypair,
    pub capabilities: u8,
    pub alias: String,
    pub pow_difficulty_bits: u8,
    pub route_expiry_s: u64,
    max_routes: usize,
    interfaces: BTreeMap<InterfaceId, InterfaceConfig>,
    routes: BTreeMap<DestinationId, RouteEntry>,
    /// Bounded 1-hop RF neighbor table (`<= 32` entries) mapping `32-bit hop_hint -> full 16-byte DestinationId` (`B-01`, `P2-03`).
    neighbors: BTreeMap<u32, DestinationId>,
    /// Pre-allocated exact dedup ring storing `((source, packet_id), first_seen_s, seen_count)`.
    seen_packets: VecDeque<((DestinationId, u32), u64, u8)>,
    seen_capacity: usize,
    /// Zero-heap 24-hour two-generation 2048-bit (`512 B`) Bloom filter suppressing replayed `DeliverLocal` & broadcasts (`P2-18`).
    delivered_bloom: [[u64; 32]; 2],
    active_bloom_gen: usize,
    bloom_last_rotate_s: u64,
    /// Bounded `REQ_ACK` corridor-tracking ring (`<= 128` entries) authorizing up to 2 matching PoW-free `DeliveryAck` relays (`P2-15`, `P2-17`).
    forwarded_req_acks: VecDeque<(DestinationId, DestinationId, u32, u64, u8)>,
    /// Per-requester `CustodySync` monotonic timestamp + 1/min rate-limit cache (`<= 64` entries, `P2-16`).
    custody_sync_peers: BTreeMap<DestinationId, (u32, u64)>,
    /// Per-minute new-identity route insertion rate limiter protecting constrained MCUs under PoW-mined Sybil bursts (`P2-03`).
    new_route_window_min: u64,
    new_routes_in_window: u16,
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
            alias: String::from(alias),
            pow_difficulty_bits: DEFAULT_PUBLIC_POW_BITS,
            route_expiry_s: 21_600,
            max_routes: capped_routes,
            interfaces: BTreeMap::new(),
            routes: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            seen_packets: VecDeque::with_capacity(seen_capacity),
            seen_capacity,
            delivered_bloom: [[0u64; 32]; 2],
            active_bloom_gen: 0,
            bloom_last_rotate_s: 0,
            forwarded_req_acks: VecDeque::with_capacity(128),
            custody_sync_peers: BTreeMap::new(),
            new_route_window_min: u64::MAX,
            new_routes_in_window: 0,
            pending_fallbacks: BTreeMap::new(),
            congestion_defer_queue: VecDeque::with_capacity(16),
            airtime: AirtimeController::new(LoRaModulation::DTS_SF9_500K),
            dtn: DtnMailbox::new(dtn_bytes, 24),
            qspi_spill_queue: VecDeque::with_capacity(8),
            nonce_counter: initial_nonce,
            announce_seq: 0,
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

        self.mark_seen(self.local_id(), frame.header.packet_id, now_s);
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
            && !matches!(frame_type, FrameType::DeliveryAck | FrameType::CustodySync);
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
            self.mark_seen(self.local_id(), frame.header.packet_id, now_s);
            self.record_bloom_24h(self.local_id(), frame.header.packet_id, now_s);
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
                self.mark_seen(self.local_id(), frame.header.packet_id, now_s);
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
        self.mark_seen(self.local_id(), frame.header.packet_id, now_s);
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

        // 1. Implicit-ACK Overhearing (`B-04`, `P2-15`):
        // Cancel a pending backup fallback ONLY if `prev_hop_hint` matches the designated primary repeater
        // (`expected_primary_prev_hint`) OR a sibling backup repeater already transmitted `FALLBACK_ROUTE`,
        // with matching end-to-end payload and `hop_count >= fb.frame.header.hop_count` (never hop_count=0 origin replay!).
        if let Some(fb) = self.pending_fallbacks.get(&seen_key) {
            let hint_ok = fb.expected_primary_prev_hint == 0
                || frame.header.prev_hop_hint == fb.expected_primary_prev_hint
                || frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
            let matches_pending = hint_ok
                && fb.frame.header.source == frame.header.source
                && fb.frame.header.destination == frame.header.destination
                && fb.frame.header.frame_type == frame.header.frame_type
                && fb.frame.payload_without_pow() == frame.payload_without_pow()
                && frame.header.hop_count >= fb.frame.header.hop_count;
            if matches_pending {
                self.pending_fallbacks.remove(&seen_key);
                return Vec::new();
            }
        }

        // 2. Read-only dedup check BEFORE PoW/signature work (`B-05`, `P2-18`).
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
                if receipt
                    .verify_ack_frame(frame.header.source, frame.header.destination)
                    .is_err()
                {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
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

                self.mark_seen(frame.header.source, pkt_id, now_s);
                self.record_bloom_24h(frame.header.source, pkt_id, now_s);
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

                self.mark_seen(frame.header.source, pkt_id, now_s);
                self.record_bloom_24h(frame.header.source, pkt_id, now_s);
                let queued = self.dtn.query_sync(&sync_req, now_s, 4);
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
                        && (triage.timestamp_s < 1_700_000_000
                            || now_s.abs_diff(triage.timestamp_s as u64) > 3600)
                    {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    }
                }

                self.mark_seen(frame.header.source, pkt_id, now_s);
                if matches!(
                    frame.header.frame_type,
                    FrameType::SosBroadcast | FrameType::Bulletin
                ) {
                    self.record_bloom_24h(frame.header.source, pkt_id, now_s);
                    return self.handle_controlled_broadcast(rx_iface, rx_snr_db, frame, now_s);
                }
                return self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms);
            }
        }
    }

    /// Drive opportunistic backup-hop fallback timers, expired-route GC, congestion deferrals, and local ARQ retries.
    pub fn poll_timers(&mut self, now: Millis) -> Vec<RouterAction> {
        let now_ms = now.0;
        let now_s = now_ms / 1000;

        // Garbage-collect stale routes older than `2 * route_expiry_s` so rebooted identities are never permanently locked out (`P2-02`).
        let gc_horizon_s = self.route_expiry_s.saturating_mul(2);
        self.routes
            .retain(|_, r| now_s.saturating_sub(r.last_seen_s) <= gc_horizon_s);
        self.rotate_bloom_if_due(now_s);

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
                    if fb.frame.header.flags.contains(FrameFlags::REQ_ACK) {
                        self.record_forwarded_req_ack(
                            fb.frame.header.source,
                            fb.frame.header.destination,
                            fb.frame.header.packet_id,
                            now_s,
                        );
                    }
                    out.push(RouterAction::Transmit {
                        interface_id: fb.interface_id,
                        delay_ms: 0,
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

    fn handle_announce(
        &mut self,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        prev_hop_override: Option<DestinationId>,
        rx_snr_db: i8,
        mut frame: WireFrame,
        already_seen: bool,
        now_s: u64,
    ) -> Vec<RouterAction> {
        // Reject transient multipath spikes within < 2.5 dB of the SF9 -10.5 dB demodulation cliff (`rx_snr_db < -8`)
        // BEFORE touching `seen_packets` so a discarded gray-zone copy never poisons a subsequent strong rebroadcast!
        if rx_transport == TransportClass::SubGhzNarrow && rx_snr_db < -8 {
            return Vec::new();
        }

        let hops = frame.header.hop_count.saturating_add(1).min(15);
        let base_transit_cost = TransportClass::SubGhzNarrow.base_hop_cost();
        let crossed_wormhole = rx_transport == TransportClass::BackhaulWormhole
            || frame.header.flags.contains(FrameFlags::WORMHOLE_TRANSIT);
        let effective_first_hop = if rx_transport == TransportClass::BackhaulWormhole {
            base_transit_cost
        } else {
            rx_transport.base_hop_cost()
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
            self.mark_seen(frame.header.source, frame.header.packet_id, now_s);
            if let Some(existing) = self.routes.get(&frame.header.source) {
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
        let Ok(ann) = AnnouncePayload::decode(body) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::InvalidAnnounceSignature,
            }];
        };
        if ann
            .verify_at_hop(frame.header.source, frame.header.hop_count)
            .is_err()
        {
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
                    // Only allow multi-path cost refinement within 5s of first hearing this sequence wave.
                    let same_wave = now_s.saturating_sub(existing.last_seen_s) <= 5;
                    if !same_wave || min_possible_cost + 4 >= existing.cost {
                        return Vec::new();
                    }
                }
            }
        }

        if !already_seen {
            self.mark_seen(frame.header.source, frame.header.packet_id, now_s);
        }

        // Oracle-free reverse-path resolution using `frame.header.prev_hop_hint` (`B-01`).
        let (next_hop, next_hop_hint) = if hops == 1 {
            (frame.header.source, frame.header.source.next_hop_hint())
        } else if let Some(explicit_prev) = prev_hop_override {
            (explicit_prev, explicit_prev.next_hop_hint())
        } else if let Some(&known_neighbor) = self.neighbors.get(&frame.header.prev_hop_hint) {
            (known_neighbor, frame.header.prev_hop_hint)
        } else if frame.header.prev_hop_hint != 0
            && frame.header.prev_hop_hint != frame.header.source.next_hop_hint()
        {
            (
                DestinationId::from_hint_prefix(frame.header.prev_hop_hint),
                frame.header.prev_hop_hint,
            )
        } else {
            (DestinationId::ZERO, 0)
        };

        // Bound `snr_penalty <= 88` (`< base_transit_cost - 8 = 92`) so `100*(k+1) + 0 + 8 < 100*k + 88` is
        // impossible — strictly preventing same-level peers from forming 2-node routing loops!
        let snr_penalty = if rx_transport == TransportClass::SubGhzNarrow && rx_snr_db <= -6 {
            88
        } else if rx_transport == TransportClass::SubGhzNarrow && rx_snr_db <= -4 {
            52
        } else {
            (15i32 - (rx_snr_db as i32)).clamp(0, 32) as u32
        };
        let new_cost = min_possible_cost + snr_penalty;

        let is_novel_or_better = match self.routes.get(&frame.header.source) {
            None => true,
            Some(existing) => {
                let stale = now_s.saturating_sub(existing.last_seen_s) > self.route_expiry_s;
                stale
                    || (ann.announce_seq > existing.last_announce_seq
                        && existing.next_hop_hint == next_hop_hint)
                    || new_cost + 4 < existing.cost
                    || (ann.announce_seq > existing.last_announce_seq
                        && now_s.saturating_sub(existing.last_seen_s) > 300)
            }
        };

        let prior_trust = self
            .routes
            .get(&frame.header.source)
            .map(|r| r.trust_tier)
            .unwrap_or(TrustTier::UnverifiedEmergency);

        let util_now = self.airtime.channel_utilization_pct(now_s);
        let (should_rebroadcast, scoped_local_keepalive) = if already_seen && self.routes.contains_key(&frame.header.source) {
            (false, false)
        } else {
            match self.routes.get(&frame.header.source) {
                None => (true, false),
                Some(existing) => {
                    let age_s = now_s.saturating_sub(existing.last_seen_s);
                    let stale = age_s > self.route_expiry_s;
                    let initial_discovery = ann.announce_seq <= 3;
                    let cost_improved = new_cost + 8 < existing.cost
                        && (initial_discovery || util_now < 14);
                    let periodic_refresh =
                        ((ann.announce_seq % 4) == 0 || age_s >= 2_400) && util_now < 12;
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

        if is_novel_or_better {
            let mut can_insert = true;
            let is_new_identity = !self.routes.contains_key(&frame.header.source);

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
                // Never evict a VerifiedDirect or VerifiedAttested contact to make room for an unverified Sybil (`B-08`).
                if let Some(stale_key) = self
                    .routes
                    .iter()
                    .filter(|(_, r)| r.trust_tier == TrustTier::UnverifiedEmergency)
                    .min_by_key(|(_, r)| r.last_seen_s)
                    .map(|(k, _)| *k)
                {
                    self.routes.remove(&stale_key);
                } else {
                    can_insert = false;
                }
            }
            if can_insert {
                // Insert into bounded 1-hop `neighbors` ONLY AFTER PoW + sig + hop-chain + seq + route acceptance (`P2-03`)!
                if hops == 1 {
                    let hint = frame.header.source.next_hop_hint();
                    if !self.neighbors.contains_key(&hint) && self.neighbors.len() >= MAX_NEIGHBORS
                    {
                        if let Some(evict_hint) = self.neighbors.keys().next().copied() {
                            self.neighbors.remove(&evict_hint);
                        }
                    }
                    self.neighbors.insert(hint, frame.header.source);
                }

                self.routes.insert(
                    frame.header.source,
                    RouteEntry {
                        destination: frame.header.source,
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
                        alias: ann.alias,
                    },
                );
            }
        }

        let mut actions = Vec::new();

        // Opportunistically flush up to 4 DTN custody frames held for this newly-announced peer.
        let sync_req = CustodySyncRequest::local_for_destination(frame.header.source);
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

        // Only designated repeaters re-announce, strictly gated by hop_limit, SEAD chain depth, and the 2% airtime cap!
        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        let next_hop_count = frame.header.hop_count.saturating_add(1);
        if is_repeater
            && should_rebroadcast
            && frame.header.hop_limit > 1
            && next_hop_count <= AnnouncePayload::MAX_HOP_CHAIN_DEPTH
        {
            let ann_source = frame.header.source;
            if AnnouncePayload::advance_wire_hop_token(
                &mut frame,
                ann_source,
                ann.announce_seq,
            ) {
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
                let is_indoor_portal =
                    (self.capabilities & AnnouncePayload::CAP_CAPTIVE_PORTAL) != 0;
                let delay_ms = if rx_transport != TransportClass::SubGhzNarrow {
                    20 + ((frame.header.packet_id ^ self.local_id().next_hop_hint()) % 115)
                } else {
                    announce_tier_delay_ms(
                        is_indoor_portal,
                        rx_snr_db,
                        frame.header.packet_id,
                        self.local_id().next_hop_hint(),
                    )
                };

                let ifaces: Vec<InterfaceConfig> = self.interfaces.values().copied().collect();
                for iface in ifaces {
                    if iface.id == rx_iface && iface.transport == TransportClass::BackhaulWormhole {
                        continue;
                    }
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
                        delay_ms,
                        frame: frame.clone(),
                    });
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

        // 1. Are we the final destination?
        if frame.header.destination == self.local_id() {
            let already_delivered_24h = frame.header.frame_type != FrameType::DeliveryAck
                && self.check_bloom_24h(frame.header.source, frame.header.packet_id, now_s);
            let mut actions = Vec::new();
            if !already_delivered_24h {
                self.record_bloom_24h(frame.header.source, frame.header.packet_id, now_s);
                let clean_payload = frame.payload_without_pow().to_vec();
                actions.push(RouterAction::DeliverLocal {
                    from: frame.header.source,
                    qos: frame.header.qos,
                    frame_type: frame.header.frame_type,
                    flags: frame.header.flags,
                    payload: clean_payload,
                });
            }

            // Emit destination-signed `DeliveryAckReceipt` (at most once on initial delivery + 1 ARQ heal retry, `P2-18`)!
            if frame.header.flags.contains(FrameFlags::REQ_ACK)
                && frame.header.frame_type != FrameType::DeliveryAck
            {
                let receipt = DeliveryAckReceipt::sign_for_frame(&self.identity, frame);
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
                    self.mark_seen(self.local_id(), ack_frame.header.packet_id, now_s);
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
                    // Hop-by-hop implicit-ACK link ARQ (`B-04`): on multi-hop `SubGhzNarrow` relays (`route.hops >= 2`),
                    // arm a single local link retransmission cancelled automatically as soon as `route.next_hop_hint`
                    // is overheard forwarding downstream (or a signed `DeliveryAckReceipt` returns), healing single-hop
                    // Rician fades/collisions locally in ~1.5s without 5-hop end-to-end re-flooding.
                    if out_cfg.transport == TransportClass::SubGhzNarrow
                        && fwd.header.frame_type == FrameType::UnicastData
                        && route.hops >= 2
                        && route.next_hop_hint != 0
                        && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE)
                        && self.pending_fallbacks.len() < 32
                    {
                        let toa_ms = (self.airtime.modulation.time_on_air_us(fwd.wire_len()) / 1000)
                            .max(40);
                        let my_hint = self.local_id().next_hop_hint();
                        let jitter = (((fwd.header.packet_id ^ my_hint) % 9) as u64) * 125;
                        let base_wait_ms = if route.hops == 2 {
                            // Last-mile repeater forwards over BLE, so wait for end-to-end DeliveryAck return before retrying.
                            (6 * toa_ms) + 750
                        } else {
                            (4 * toa_ms) + 280
                        };
                        self.pending_fallbacks.insert(
                            (fwd.header.source, fwd.header.packet_id),
                            PendingFallback {
                                interface_id: out_cfg.id,
                                due_ms: now_ms + base_wait_ms + jitter,
                                expected_primary_prev_hint: route.next_hop_hint,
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
                let independent_alternate = route.next_hop_hint != incoming_designated_hint;
                let strong_midhop_bridge = !is_indoor_portal
                    && route.next_hop_hint == incoming_designated_hint
                    && route.next_hop_hint != frame.header.prev_hop_hint
                    && rx_snr_db >= -1
                    && route.last_snr_db >= -1;
                let util_now = self.airtime.channel_utilization_pct(now_s);
                let max_forward_hops = if frame.header.qos == QoSClass::P0Sos {
                    if util_now < 23 {
                        6
                    } else if util_now < 27 {
                        3
                    } else if util_now < 31 {
                        2
                    } else {
                        1
                    }
                } else if frame.header.qos == QoSClass::P1Verified {
                    if util_now < 22 {
                        6
                    } else if util_now < 25 {
                        3
                    } else {
                        0
                    }
                } else if util_now < 14 {
                    2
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
                let in_forward_cone = ((independent_alternate && rx_snr_db >= min_backup_snr)
                    || strong_midhop_bridge)
                    && fwd.header.frame_type == FrameType::UnicastData
                    && route.hops <= max_forward_hops
                    && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
                if in_forward_cone && self.pending_fallbacks.len() < 32 {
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

    fn rotate_bloom_if_due(&mut self, now_s: u64) {
        if self.bloom_last_rotate_s == 0 {
            self.bloom_last_rotate_s = now_s.max(1);
            return;
        }
        if now_s.saturating_sub(self.bloom_last_rotate_s) >= BLOOM_GEN_ROTATE_S {
            self.active_bloom_gen = 1 - self.active_bloom_gen;
            self.delivered_bloom[self.active_bloom_gen] = [0u64; 32];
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
        if let Some(&(_, last_ts, count)) = self.seen_packets.iter().find(|&&(k, _, _)| k == key) {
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
        // If aged out of the exact `seen_packets` ring, enforce the 24h Bloom filter for broadcasts & local destination delivery (`P2-18`).
        if (is_for_us_unicast
            || matches!(
                frame_type,
                FrameType::SosBroadcast
                    | FrameType::Bulletin
                    | FrameType::DeliveryAck
                    | FrameType::CustodySync
            ))
            && self.check_bloom_24h(source, packet_id, now_s)
        {
            return true;
        }
        false
    }

    fn mark_seen(&mut self, source: DestinationId, packet_id: u32, now_s: u64) {
        let key = (source, packet_id);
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
        let suppress = self
            .seen_packets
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
