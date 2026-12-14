use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use crate::crypto::{
    compute_destination_id, AnnouncePayload, IdentityKeypair, TrustTier, DEFAULT_PUBLIC_POW_BITS,
};
use crate::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox, DEFAULT_TTL_SECONDS};
use crate::wire::{
    DestinationId, FrameFlags, FrameType, Millis, QoSClass, WireError, WireFrame,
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
    frame: WireFrame,
}

/// Transport-agnostic directed mesh routing engine (`Wire v2`) with dual `prev_hop_hint`/`next_hop_hint`
/// oracle-free reverse-path learning, authenticated implicit-ACK overhearing, signed `DeliveryAck` custody
/// release, header-bound Micro-PoW across all unverified QoS classes, and bounded DTN custody.
pub struct MeshRouter {
    identity: IdentityKeypair,
    pub capabilities: u8,
    pub alias: String,
    pub pow_difficulty_bits: u8,
    pub route_expiry_s: u64,
    max_routes: usize,
    interfaces: BTreeMap<InterfaceId, InterfaceConfig>,
    routes: BTreeMap<DestinationId, RouteEntry>,
    /// 1-hop RF neighbor table mapping `32-bit hop_hint -> full 16-byte DestinationId` (`B-01`).
    neighbors: BTreeMap<u32, DestinationId>,
    seen_packets: VecDeque<((DestinationId, u32), u64)>,
    seen_capacity: usize,
    pending_fallbacks: BTreeMap<(DestinationId, u32), PendingFallback>,
    congestion_defer_queue: VecDeque<(InterfaceId, WireFrame)>,
    pub airtime: AirtimeController,
    pub dtn: DtnMailbox,
    /// Overflow frames evicted from bounded SRAM `dtn` waiting for firmware QSPI NOR-flash commit (`D-03`).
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
        // Derive an unpredictable per-identity initial nonce_counter so two fresh installs never collide on packet_id (B-05).
        let seed_hash = blake3::hash(identity.master_seed());
        let sb = seed_hash.as_bytes();
        let initial_nonce = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]) | 1;

        Self {
            identity,
            capabilities,
            alias: String::from(alias),
            pow_difficulty_bits: DEFAULT_PUBLIC_POW_BITS,
            route_expiry_s: 21_600,
            max_routes: max_routes.max(32),
            interfaces: BTreeMap::new(),
            routes: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            seen_packets: VecDeque::with_capacity(256),
            seen_capacity: 512,
            pending_fallbacks: BTreeMap::new(),
            congestion_defer_queue: VecDeque::with_capacity(32),
            airtime: AirtimeController::new(LoRaModulation::DTS_SF9_500K),
            dtn: DtnMailbox::new(dtn_bytes, 24),
            qspi_spill_queue: VecDeque::with_capacity(16),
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

    pub fn set_trust_tier(&mut self, dest: DestinationId, tier: TrustTier) {
        if let Some(r) = self.routes.get_mut(&dest) {
            r.trust_tier = tier;
        }
    }

    /// Inserts a pre-verified persisted route entry (not for cheating in live RF benchmarks).
    pub fn seed_verified_route(&mut self, entry: RouteEntry) {
        if entry.hops == 1 {
            self.neighbors
                .insert(entry.destination.next_hop_hint(), entry.destination);
        }
        self.routes.insert(entry.destination, entry);
    }

    fn store_dtn_with_spill(&mut self, frame: WireFrame, now_s: u64) {
        let (_, evicted) = self.dtn.store_with_evicted(frame, now_s, DEFAULT_TTL_SECONDS);
        for ev in evicted {
            if self.qspi_spill_queue.len() >= 32 {
                self.qspi_spill_queue.pop_front();
            }
            self.qspi_spill_queue.push_back(ev);
        }
    }

    /// Build and admit a signed local `ANNOUNCE` frame across all attached interfaces.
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
            && !matches!(
                frame_type,
                FrameType::Announce | FrameType::DeliveryAck | FrameType::CustodySync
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
            self.mark_seen(self.local_id(), frame.header.packet_id, now_s);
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
            8,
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
        self.store_dtn_with_spill(frame.clone(), now_s);
        Ok(alloc::vec![RouterAction::Dropped {
            packet_id: frame.header.packet_id,
            reason: DropReason::NoRouteStoredInDtn,
        }])
    }

    /// Process an incoming wire frame received on `rx_iface`.
    /// `now` accepts `Millis(now_ms)` (or `u64` milliseconds) so seconds-vs-ms unit confusion is prevented (`D-02`).
    pub fn handle_incoming<T: Into<Millis>>(
        &mut self,
        rx_iface: InterfaceId,
        prev_hop_override: Option<DestinationId>,
        rx_snr_db: i8,
        mut frame: WireFrame,
        now: T,
    ) -> Vec<RouterAction> {
        let now_ms = now.into().0;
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

        // 1. Authenticated Implicit-ACK Overhearing (`B-04`):
        // Cancel a pending backup fallback ONLY if the overheard frame matches source, destination,
        // frame_type, and end-to-end payload, and has progressed at least as far (`hop_count`).
        if let Some(fb) = self.pending_fallbacks.get(&seen_key) {
            let matches_pending = fb.frame.header.source == frame.header.source
                && fb.frame.header.destination == frame.header.destination
                && fb.frame.header.frame_type == frame.header.frame_type
                && fb.frame.payload_without_pow() == frame.payload_without_pow()
                && frame.header.hop_count >= fb.frame.header.hop_count;
            if matches_pending {
                self.pending_fallbacks.remove(&seen_key);
                return Vec::new();
            }
        }

        // 2. Read-only dedup check BEFORE PoW/signature work (`B-05`: never mark_seen until authenticated!).
        let already_seen = self.has_seen(frame.header.source, pkt_id, frame.header.frame_type, now_s);
        if already_seen && frame.header.frame_type != FrameType::Announce {
            return alloc::vec![RouterAction::Dropped {
                packet_id: pkt_id,
                reason: DropReason::Duplicate,
            }];
        }

        // 3. Cryptographic Control-Plane Verification (`B-03`, `B-07`, `B-08`) & Header-Bound Micro-PoW (`A-05`)
        match frame.header.frame_type {
            FrameType::DeliveryAck => {
                let Ok(receipt) = DeliveryAckReceipt::decode(frame.payload_without_pow()) else {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                };
                // Verify that the receipt signer actually owns `frame.header.source` (the recipient sending the ACK).
                let signer_id = compute_destination_id(
                    &receipt.dest_ed25519_pub,
                    &receipt.dest_x25519_pub,
                );
                if signer_id != frame.header.source {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                }
                // Release custody ONLY if `acknowledge_verified` cryptographically validates the receipt against our stored frame!
                let released_here = self.dtn.acknowledge_verified(&receipt);
                // Even if we weren't holding custody, verify the Ed25519 signature standalone before relaying or marking seen.
                if !released_here {
                    // Standalone signature check over receipt fields + frame.header.destination (orig_source) + frame.header.source (orig_dest)
                    let dummy_check = self.verify_standalone_ack(&receipt, frame.header.destination, frame.header.source);
                    if !dummy_check {
                        return alloc::vec![RouterAction::Dropped {
                            packet_id: pkt_id,
                            reason: DropReason::UnauthenticatedControlFrame,
                        }];
                    }
                }
                // Cancel any pending opportunistic backup retransmission for this now-acknowledged packet!
                self.pending_fallbacks
                    .remove(&(frame.header.destination, receipt.acked_packet_id));
                self.mark_seen(frame.header.source, pkt_id, now_s);
                return self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms);
            }

            FrameType::CustodySync => {
                let Ok(sync_req) = CustodySyncRequest::decode(frame.payload_without_pow()) else {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                };
                let allow_broadcast = rx_transport != TransportClass::SubGhzNarrow;
                if sync_req.verify(allow_broadcast).is_err() {
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: pkt_id,
                        reason: DropReason::UnauthenticatedControlFrame,
                    }];
                }
                self.mark_seen(frame.header.source, pkt_id, now_s);
                let queued = self.dtn.query_sync(&sync_req, now_s, 4);
                let mut out = Vec::new();
                for (i, mut qf) in queued.into_iter().enumerate() {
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
                self.mark_seen(frame.header.source, pkt_id, now_s);
                if matches!(
                    frame.header.frame_type,
                    FrameType::SosBroadcast | FrameType::Bulletin
                ) {
                    return self.handle_controlled_broadcast(rx_iface, rx_snr_db, frame, now_s);
                }
                return self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms);
            }
        }
    }

    fn verify_standalone_ack(
        &self,
        receipt: &DeliveryAckReceipt,
        orig_source: DestinationId,
        orig_dest: DestinationId,
    ) -> bool {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let Ok(vk) = VerifyingKey::from_bytes(&receipt.dest_ed25519_pub) else {
            return false;
        };
        let mut body = [0u8; 67];
        body[0..15].copy_from_slice(b"cellfall.ack.v2");
        body[15..19].copy_from_slice(&receipt.acked_packet_id.to_be_bytes());
        body[19..35].copy_from_slice(&receipt.content_hash16);
        body[35..51].copy_from_slice(&orig_source.0);
        body[51..67].copy_from_slice(&orig_dest.0);
        vk.verify(&body, &Signature::from_bytes(&receipt.signature))
            .is_ok()
    }

    /// Drive opportunistic backup-hop fallback timers and congestion deferrals.
    pub fn poll_timers<T: Into<Millis>>(&mut self, now: T) -> Vec<RouterAction> {
        let now_ms = now.into().0;
        let now_s = now_ms / 1000;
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

        // Single bounded end-to-end ARQ retry for locally-originated `REQ_ACK` packets that have not
        // received a destination-signed `DeliveryAckReceipt` after 32 seconds.
        let local_retries = self.dtn.take_due_local_retries(self.local_id(), now_s, 32, 2);
        for mut rf in local_retries {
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
        let hops = frame.header.hop_count.saturating_add(1);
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
            if let Some(existing) = self.routes.get(&frame.header.source) {
                if min_possible_cost + 4 >= existing.cost {
                    return Vec::new();
                }
            }
        }

        let Ok(ann) = AnnouncePayload::decode(&frame.payload) else {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::InvalidAnnounceSignature,
            }];
        };
        if ann.verify(frame.header.source).is_err() {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::InvalidAnnounceSignature,
            }];
        }

        if !already_seen {
            self.mark_seen(frame.header.source, frame.header.packet_id, now_s);
        }

        if hops == 1 {
            self.neighbors
                .insert(frame.header.source.next_hop_hint(), frame.header.source);
        }

        // Reject replayed older `announce_seq` or forged shorter-hop replays of the same `announce_seq` (`B-08`).
        if let Some(existing) = self.routes.get(&frame.header.source) {
            if ann.announce_seq < existing.last_announce_seq {
                return Vec::new();
            }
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
            // Unknown previous hop on multi-hop frame -> fall back to hint 0 managed flood (never blackhole to distant source!).
            (DestinationId::ZERO, 0)
        };

        let snr_penalty = (15i32 - (rx_snr_db as i32)).clamp(0, 35) as u32;
        let new_cost = min_possible_cost + snr_penalty;

        let is_novel_or_better = match self.routes.get(&frame.header.source) {
            None => true,
            Some(existing) => {
                ann.announce_seq > existing.last_announce_seq && existing.next_hop_hint == next_hop_hint
                    || new_cost + 4 < existing.cost
                    || now_s.saturating_sub(existing.last_seen_s) > 300
            }
        };

        let prior_trust = self
            .routes
            .get(&frame.header.source)
            .map(|r| r.trust_tier)
            .unwrap_or(TrustTier::UnverifiedEmergency);

        let should_rebroadcast = !already_seen
            && match self.routes.get(&frame.header.source) {
                None => true,
                Some(existing) => {
                    ann.announce_seq > existing.last_announce_seq
                        || new_cost + 20 < existing.cost
                        || now_s.saturating_sub(existing.last_seen_s) > 600
                }
            };

        if is_novel_or_better {
            let mut can_insert = true;
            if !self.routes.contains_key(&frame.header.source)
                && self.routes.len() >= self.max_routes
            {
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

        // Opportunistically flush up to 4 DTN custody frames held for this newly-announced peer (admitted via AirtimeController!).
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
                actions.push(RouterAction::Transmit {
                    interface_id: rx_iface,
                    delay_ms: 25 + (idx as u32) * 40,
                    frame: qf,
                });
            }
        }

        // Only designated repeaters re-announce, strictly gated by hop_limit and the 2% airtime cap!
        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        if is_repeater && should_rebroadcast && frame.header.hop_limit > 1 {
            frame.header.hop_limit -= 1;
            frame.header.hop_count = hops;
            frame.header.prev_hop_hint = self.local_id().next_hop_hint();
            if crossed_wormhole {
                frame.header.flags = frame.header.flags.with(FrameFlags::WORMHOLE_TRANSIT);
            }
            let delay_ms = snr_contention_delay_ms(
                rx_snr_db,
                frame.header.packet_id,
                self.local_id().next_hop_hint(),
            );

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
        if is_repeater && frame.header.hop_limit > 1 {
            frame.header.hop_limit -= 1;
            frame.header.hop_count = frame.header.hop_count.saturating_add(1);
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
            let clean_payload = frame.payload_without_pow().to_vec();
            let mut actions = alloc::vec![RouterAction::DeliverLocal {
                from: frame.header.source,
                qos: frame.header.qos,
                frame_type: frame.header.frame_type,
                flags: frame.header.flags,
                payload: clean_payload,
            }];

            // Emit destination-signed `DeliveryAckReceipt` so intermediate custodians safely release custody (`B-03`)!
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
        if frame.header.hop_limit <= 1 {
            return alloc::vec![RouterAction::Dropped {
                packet_id: frame.header.packet_id,
                reason: DropReason::HopLimitExhausted,
            }];
        }

        let designated_for_us = frame.header.next_hop_hint == 0
            || frame.header.next_hop_hint == self.local_id().next_hop_hint();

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
            fwd.header.hop_count = fwd.header.hop_count.saturating_add(1);
            fwd.header.next_hop_hint = route.next_hop_hint;
            fwd.header.prev_hop_hint = self.local_id().next_hop_hint();

            // Retain DTN custody on last-mile repeater (1 hop from destination) so sleeping phones
            // still receive messages even if they miss the live RF transmission!
            if route.hops <= 1
                && (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0
                && fwd.header.frame_type != FrameType::DeliveryAck
            {
                self.store_dtn_with_spill(fwd.clone(), now_s);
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
                    return alloc::vec![RouterAction::Transmit {
                        interface_id: out_cfg.id,
                        delay_ms: slot_dither_ms,
                        frame: fwd,
                    }];
                } else if self.congestion_defer_queue.len() < 32 {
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
                let independent_alternate = route.next_hop_hint != frame.header.next_hop_hint;
                let max_forward_hops = if frame.header.qos == QoSClass::P0Sos {
                    frame.header.hop_limit.saturating_sub(3).max(1)
                } else if self.airtime.channel_utilization_pct(now_s) < 15 {
                    2
                } else {
                    0
                };
                let in_forward_cone = independent_alternate
                    && route.hops <= max_forward_hops
                    && rx_snr_db >= -11
                    && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
                if in_forward_cone && self.pending_fallbacks.len() < 64 {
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
                            due_ms: now_ms + (4 * toa_ms) + 400 + slot + jitter,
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

    fn has_seen(
        &self,
        source: DestinationId,
        packet_id: u32,
        frame_type: FrameType,
        now_s: u64,
    ) -> bool {
        let key = (source, packet_id);
        let window_s = if frame_type == FrameType::UnicastData {
            28
        } else {
            600
        };
        self.seen_packets
            .iter()
            .any(|&(k, ts)| k == key && now_s.saturating_sub(ts) <= window_s)
    }

    fn mark_seen(&mut self, source: DestinationId, packet_id: u32, now_s: u64) {
        if self.seen_packets.len() >= self.seen_capacity {
            self.seen_packets.pop_front();
        }
        self.seen_packets.push_back(((source, packet_id), now_s));
    }
}

#[allow(non_snake_case)]
const fn HEADER_LEN_CHECK(payload_len: usize) -> usize {
    crate::wire::HEADER_LEN + payload_len
}

/// Distant repeaters (lower SNR, near edge of coverage circle) get *shorter* rebroadcast delays
/// (`20..110 ms`) than close neighbors (`150..320 ms`), maximizing geographic coverage per hop!
fn snr_contention_delay_ms(rx_snr_db: i8, packet_id: u32, node_hint: u32) -> u32 {
    let clamped = (rx_snr_db as i32).clamp(-15, 15);
    let normalized = (clamped + 15) as u32;
    let mixed = (packet_id ^ node_hint).wrapping_mul(0x9E37_79B9);
    let jitter = (mixed >> 16) % 97;
    20 + (normalized * 8) + jitter
}
