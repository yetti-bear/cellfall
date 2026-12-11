use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use crate::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use crate::crypto::{
    verify_micro_pow, AnnouncePayload, IdentityKeypair, TrustTier, DEFAULT_PUBLIC_POW_BITS,
};
use crate::dtn::{CustodySyncRequest, DtnMailbox, DEFAULT_TTL_SECONDS};
use crate::wire::{
    DestinationId, FrameFlags, FrameType, QoSClass, WireError, WireFrame, LORA_MAX_FRAME_LEN,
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
    pub interface_id: InterfaceId,
    pub hops: u8,
    pub last_snr_db: i8,
    pub cost: u32,
    pub last_seen_s: u64,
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
}

#[derive(Debug, Clone)]
struct PendingFallback {
    interface_id: InterfaceId,
    due_ms: u64,
    frame: WireFrame,
}

/// Transport-agnostic directed mesh routing engine with passive implicit-ACK overhearing,
/// opportunistic backup-hop promotion, 2% discovery airtime cap, and on-node DTN custody.
pub struct MeshRouter {
    identity: IdentityKeypair,
    pub capabilities: u8,
    pub alias: String,
    pub pow_difficulty_bits: u8,
    pub route_expiry_s: u64,
    max_routes: usize,
    interfaces: BTreeMap<InterfaceId, InterfaceConfig>,
    routes: BTreeMap<DestinationId, RouteEntry>,
    seen_packets: VecDeque<(u32, u64)>,
    seen_capacity: usize,
    pending_fallbacks: BTreeMap<u32, PendingFallback>,
    congestion_defer_queue: VecDeque<(InterfaceId, WireFrame)>,
    pub airtime: AirtimeController,
    pub dtn: DtnMailbox,
    nonce_counter: u32,
}

impl MeshRouter {
    pub fn new(
        identity: IdentityKeypair,
        alias: &str,
        capabilities: u8,
        dtn_bytes: usize,
        max_routes: usize,
    ) -> Self {
        Self {
            identity,
            capabilities,
            alias: String::from(alias),
            pow_difficulty_bits: DEFAULT_PUBLIC_POW_BITS,
            route_expiry_s: 1800, // 30-minute route freshness window
            max_routes: max_routes.max(32),
            interfaces: BTreeMap::new(),
            routes: BTreeMap::new(),
            seen_packets: VecDeque::with_capacity(256),
            seen_capacity: 512,
            pending_fallbacks: BTreeMap::new(),
            congestion_defer_queue: VecDeque::with_capacity(32),
            airtime: AirtimeController::new(LoRaModulation::DTS_SF9_500K),
            dtn: DtnMailbox::new(dtn_bytes, 24),
            nonce_counter: 1,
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

    pub fn set_trust_tier(&mut self, dest: DestinationId, tier: TrustTier) {
        if let Some(r) = self.routes.get_mut(&dest) {
            r.trust_tier = tier;
        }
    }

    /// Inserts a pre-verified route entry directly (used by gateways/simulators restoring persisted tables).
    pub fn seed_verified_route(&mut self, entry: RouteEntry) {
        self.routes.insert(entry.destination, entry);
    }

    /// Build and admit a signed local `ANNOUNCE` frame across all attached interfaces.
    pub fn originate_announce(&mut self, now_s: u64) -> Vec<RouterAction> {
        let ann = AnnouncePayload::sign_new(
            &self.identity,
            self.capabilities,
            now_s as u32,
            &self.alias,
        );
        let payload = ann.encode();
        self.nonce_counter = self.nonce_counter.wrapping_add(1);
        let Ok(frame) = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::Announce,
            7,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            self.local_id(),
            self.nonce_counter,
            payload,
        ) else {
            return Vec::new();
        };

        self.mark_seen(frame.header.packet_id, now_s);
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
        mut flags: FrameFlags,
        destination: DestinationId,
        mut payload: Vec<u8>,
        now_s: u64,
    ) -> Result<Vec<RouterAction>, WireError> {
        self.nonce_counter = self.nonce_counter.wrapping_add(1);

        // Attach 4-byte trailing micro-PoW nonce when originating unverified P2Public traffic.
        if qos == QoSClass::P2Public && self.pow_difficulty_bits > 0 {
            let mut ctx = Vec::with_capacity(32 + payload.len());
            ctx.extend_from_slice(&self.local_id().0);
            ctx.extend_from_slice(&destination.0);
            ctx.extend_from_slice(&payload);
            let pow_nonce = crate::crypto::solve_micro_pow(&ctx, self.pow_difficulty_bits);
            payload.extend_from_slice(&pow_nonce.to_be_bytes());
            flags = flags.with(FrameFlags::HAS_POW);
        }

        if destination.is_broadcast() {
            let frame = WireFrame::new(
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
            self.mark_seen(frame.header.packet_id, now_s);
            return Ok(self.transmit_on_all_admitted(&frame, 0, None, now_s));
        }

        if let Some(route) = self.lookup_route(&destination, now_s).cloned() {
            let iface = self.interfaces.get(&route.interface_id).copied();
            if let Some(icfg) = iface {
                // Enforce TransportClass MTU and P3Bulk link-tier constraint!
                if HEADER_LEN_CHECK(payload.len()) > icfg.transport.mtu()
                    || (qos == QoSClass::P3Bulk
                        && !icfg.transport.allows_unrestricted_bulk()
                        && HEADER_LEN_CHECK(payload.len()) > LORA_MAX_FRAME_LEN)
                {
                    return Err(WireError::PayloadTooLarge(payload.len()));
                }
                let next_hint = route.next_hop.next_hop_hint();
                let frame = WireFrame::new(
                    qos,
                    frame_type,
                    (route.hops.saturating_add(2)).min(12),
                    flags,
                    next_hint,
                    destination,
                    self.local_id(),
                    self.nonce_counter,
                    payload,
                )?;
                self.mark_seen(frame.header.packet_id, now_s);
                // Also keep custody in local DTN mailbox if REQ_ACK is set so sleeping peers remain covered.
                if flags.contains(FrameFlags::REQ_ACK) {
                    self.dtn.store(frame.clone(), now_s, DEFAULT_TTL_SECONDS);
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
        let frame = WireFrame::new(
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
        self.mark_seen(frame.header.packet_id, now_s);
        self.dtn.store(frame.clone(), now_s, DEFAULT_TTL_SECONDS);
        Ok(alloc::vec![RouterAction::Dropped {
            packet_id: frame.header.packet_id,
            reason: DropReason::NoRouteStoredInDtn,
        }])
    }

    /// Process an incoming wire frame received on `rx_iface` from immediate RF neighbor `prev_hop_sender`
    /// (if known, e.g. BLE peer or extracted from header for 1-hop) with measured `rx_snr_db`.
    pub fn handle_incoming(
        &mut self,
        rx_iface: InterfaceId,
        prev_hop_hint: Option<DestinationId>,
        rx_snr_db: i8,
        mut frame: WireFrame,
        now_ms: u64,
    ) -> Vec<RouterAction> {
        let now_s = now_ms / 1000;
        let rx_transport = self
            .interfaces
            .get(&rx_iface)
            .map(|i| i.transport)
            .unwrap_or(TransportClass::SubGhzNarrow);

        if rx_transport == TransportClass::SubGhzNarrow {
            self.airtime.record_rx_bytes(frame.wire_len(), now_s);
        }

        let pkt_id = frame.header.packet_id;

        // Passive Implicit-ACK Overhearing: if we overhear a downstream repeater forward a packet
        // sitting in our fallback queue, cancel our backup retransmission!
        if self.pending_fallbacks.remove(&pkt_id).is_some() {
            return Vec::new();
        }

        if frame.header.frame_type == FrameType::DeliveryAck && frame.payload.len() >= 4 {
            let acked_id = u32::from_be_bytes([
                frame.payload[0],
                frame.payload[1],
                frame.payload[2],
                frame.payload[3],
            ]);
            self.dtn.acknowledge(acked_id);
        }

        if frame.header.frame_type == FrameType::CustodySync {
            if let Ok(sync_req) = CustodySyncRequest::decode(&frame.payload) {
                let queued = self.dtn.query_sync(&sync_req, now_s, 8);
                return queued
                    .into_iter()
                    .enumerate()
                    .map(|(i, qf)| RouterAction::Transmit {
                        interface_id: rx_iface,
                        delay_ms: (i as u32) * 45,
                        frame: qf,
                    })
                    .collect();
            }
        }

        let already_seen = self.has_seen(pkt_id, now_s);
        if already_seen && frame.header.frame_type != FrameType::Announce {
            return alloc::vec![RouterAction::Dropped {
                packet_id: pkt_id,
                reason: DropReason::Duplicate,
            }];
        }
        if !already_seen {
            self.mark_seen(pkt_id, now_s);
        }

        // Enforce 16-bit micro-Proof-of-Work on unverified P2Public traffic before spending repeater airtime.
        if frame.header.qos == QoSClass::P2Public && self.pow_difficulty_bits > 0 {
            if !frame.header.flags.contains(FrameFlags::HAS_POW) || frame.payload.len() < 4 {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: pkt_id,
                    reason: DropReason::MissingOrInvalidPow,
                }];
            }
            let body_len = frame.payload.len() - 4;
            let nonce = u32::from_be_bytes([
                frame.payload[body_len],
                frame.payload[body_len + 1],
                frame.payload[body_len + 2],
                frame.payload[body_len + 3],
            ]);
            let mut ctx = Vec::with_capacity(32 + body_len);
            ctx.extend_from_slice(&frame.header.source.0);
            ctx.extend_from_slice(&frame.header.destination.0);
            ctx.extend_from_slice(&frame.payload[..body_len]);
            if !verify_micro_pow(&ctx, nonce, self.pow_difficulty_bits) {
                return alloc::vec![RouterAction::Dropped {
                    packet_id: pkt_id,
                    reason: DropReason::MissingOrInvalidPow,
                }];
            }
        }

        match frame.header.frame_type {
            FrameType::Announce => self.handle_announce(
                rx_iface,
                rx_transport,
                prev_hop_hint,
                rx_snr_db,
                frame,
                already_seen,
                now_s,
            ),
            FrameType::SosBroadcast | FrameType::Bulletin => {
                self.handle_controlled_broadcast(rx_iface, rx_snr_db, frame, now_s)
            }
            _ => self.handle_unicast(rx_iface, rx_snr_db, &mut frame, now_ms),
        }
    }

    /// Drive opportunistic backup-hop fallback timers when a designated primary repeater died/missed a frame.
    pub fn poll_timers(&mut self, now_ms: u64) -> Vec<RouterAction> {
        let now_s = now_ms / 1000;
        let due_ids: Vec<u32> = self
            .pending_fallbacks
            .iter()
            .filter(|(_, fb)| now_ms >= fb.due_ms)
            .map(|(&id, _)| id)
            .collect();

        let mut out = Vec::new();
        for id in due_ids {
            if let Some(mut fb) = self.pending_fallbacks.remove(&id) {
                let transport = self
                    .interfaces
                    .get(&fb.interface_id)
                    .map(|i| i.transport)
                    .unwrap_or(TransportClass::SubGhzNarrow);
                fb.frame.header.flags = fb.frame.header.flags.with(FrameFlags::FALLBACK_ROUTE);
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

        // Drain up to 2 transient congestion-deferred transit frames once channel utilization cools!
        let mut drained = 0usize;
        let q_len = self.congestion_defer_queue.len();
        for _ in 0..q_len {
            if drained >= 2 {
                break;
            }
            if let Some((out_id, qf)) = self.congestion_defer_queue.pop_front() {
                let transport = self
                    .interfaces
                    .get(&out_id)
                    .map(|i| i.transport)
                    .unwrap_or(TransportClass::SubGhzNarrow);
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
        out
    }

    fn handle_announce(
        &mut self,
        rx_iface: InterfaceId,
        rx_transport: TransportClass,
        prev_hop_hint: Option<DestinationId>,
        rx_snr_db: i8,
        mut frame: WireFrame,
        already_seen: bool,
        now_s: u64,
    ) -> Vec<RouterAction> {
        if frame.header.source == self.local_id() {
            return Vec::new();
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

        let hops = frame.header.hop_count.saturating_add(1);
        let next_hop = if hops == 1 {
            frame.header.source
        } else {
            prev_hop_hint.unwrap_or(frame.header.source)
        };
        let snr_penalty = (15i32 - (rx_snr_db as i32)).clamp(0, 35) as u32;
        let new_cost = (hops as u32) * rx_transport.base_hop_cost() + snr_penalty;

        let is_novel_or_better = match self.routes.get(&frame.header.source) {
            None => true,
            Some(existing) => {
                new_cost + 4 < existing.cost
                    || now_s.saturating_sub(existing.last_seen_s) > 300
                    || existing.next_hop == next_hop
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
                    new_cost + 20 < existing.cost
                        || now_s.saturating_sub(existing.last_seen_s) > 600
                }
            };

        if is_novel_or_better {
            if !self.routes.contains_key(&frame.header.source)
                && self.routes.len() >= self.max_routes
            {
                if let Some(stale_key) = self
                    .routes
                    .iter()
                    .min_by_key(|(_, r)| r.last_seen_s)
                    .map(|(k, _)| *k)
                {
                    self.routes.remove(&stale_key);
                }
            }
            self.routes.insert(
                frame.header.source,
                RouteEntry {
                    destination: frame.header.source,
                    next_hop,
                    interface_id: rx_iface,
                    hops,
                    last_snr_db: rx_snr_db,
                    cost: new_cost,
                    last_seen_s: now_s,
                    ed25519_pub: ann.ed25519_pub,
                    x25519_pub: ann.x25519_pub,
                    capabilities: ann.capabilities,
                    trust_tier: prior_trust,
                    alias: ann.alias,
                },
            );
        }

        let mut actions = Vec::new();

        // Opportunistically flush any DTN custody frames we were holding for this newly-announced peer!
        let sync_req = CustodySyncRequest {
            target_destination: frame.header.source,
            already_have: Default::default(),
        };
        let queued = self.dtn.query_sync(&sync_req, now_s, 4);
        for (idx, mut qf) in queued.into_iter().enumerate() {
            qf.header.next_hop_hint = next_hop.next_hop_hint();
            actions.push(RouterAction::Transmit {
                interface_id: rx_iface,
                delay_ms: 25 + (idx as u32) * 40,
                frame: qf,
            });
        }

        // Only designated repeaters re-announce, strictly gated by hop_limit and the 2% airtime cap!
        let is_repeater = (self.capabilities & AnnouncePayload::CAP_REPEATER) != 0;
        if is_repeater && should_rebroadcast && frame.header.hop_limit > 1 {
            frame.header.hop_limit -= 1;
            frame.header.hop_count = hops;
            let delay_ms = snr_contention_delay_ms(rx_snr_db, frame.header.packet_id);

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
        let mut clean_payload = frame.payload.clone();
        if frame.header.qos == QoSClass::P2Public
            && frame.header.flags.contains(FrameFlags::HAS_POW)
            && clean_payload.len() >= 4
        {
            clean_payload.truncate(clean_payload.len() - 4);
        }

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
            let delay_ms = snr_contention_delay_ms(rx_snr_db, frame.header.packet_id);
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
            let mut clean_payload = frame.payload.clone();
            if frame.header.qos == QoSClass::P2Public
                && frame.header.flags.contains(FrameFlags::HAS_POW)
                && clean_payload.len() >= 4
            {
                clean_payload.truncate(clean_payload.len() - 4);
            }
            let mut actions = alloc::vec![RouterAction::DeliverLocal {
                from: frame.header.source,
                qos: frame.header.qos,
                frame_type: frame.header.frame_type,
                flags: frame.header.flags,
                payload: clean_payload,
            }];

            if frame.header.flags.contains(FrameFlags::REQ_ACK)
                && frame.header.frame_type != FrameType::DeliveryAck
            {
                let ack_payload = frame.header.packet_id.to_be_bytes().to_vec();
                let next_hint = self
                    .lookup_route(&frame.header.source, now_s)
                    .map(|r| r.next_hop.next_hop_hint())
                    .unwrap_or(0);
                self.nonce_counter = self.nonce_counter.wrapping_add(1);
                if let Ok(ack_frame) = WireFrame::new(
                    QoSClass::P1Verified,
                    FrameType::DeliveryAck,
                    (frame.header.hop_count.saturating_add(2)).min(12),
                    FrameFlags::NONE,
                    next_hint,
                    frame.header.source,
                    self.local_id(),
                    self.nonce_counter,
                    ack_payload,
                ) {
                    self.mark_seen(ack_frame.header.packet_id, now_s);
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
            fwd.header.next_hop_hint = route.next_hop.next_hop_hint();

            // Retain DTN custody on last-mile repeater (1 hop from destination) so sleeping phones
            // still receive messages even if they miss the live RF transmission!
            if route.hops <= 1
                && (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0
                && fwd.header.frame_type != FrameType::DeliveryAck
            {
                self.dtn.store(fwd.clone(), now_s, DEFAULT_TTL_SECONDS);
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
                    self.dtn.store(fwd, now_s, DEFAULT_TTL_SECONDS);
                    return alloc::vec![RouterAction::Dropped {
                        packet_id: frame.header.packet_id,
                        reason: DropReason::AirtimeCongestion,
                    }];
                }
            } else {
                // We are NOT the designated primary next-hop, but we know a valid route!
                // Only arm opportunistic backup fallback if we offer an independent direct 1-hop
                // alternate path bypassing the designated primary next-hop.
                let independent_alternate =
                    route.next_hop.next_hop_hint() != frame.header.next_hop_hint;
                let in_forward_cone = independent_alternate
                    && route.hops == 1
                    && rx_snr_db >= -8
                    && !frame.header.flags.contains(FrameFlags::FALLBACK_ROUTE);
                if in_forward_cone && self.pending_fallbacks.len() < 64 {
                    let toa_ms =
                        (self.airtime.modulation.time_on_air_us(fwd.wire_len()) / 1000).max(40);
                    let jitter = snr_contention_delay_ms(rx_snr_db, fwd.header.packet_id) as u64;
                    self.pending_fallbacks.insert(
                        fwd.header.packet_id,
                        PendingFallback {
                            interface_id: out_cfg.id,
                            due_ms: now_ms + (4 * toa_ms) + 400 + jitter,
                            frame: fwd,
                        },
                    );
                }
                return Vec::new();
            }
        }

        // Route currently expired/unknown: if designated for us, hold safely in DTN mailbox!
        if designated_for_us && (self.capabilities & AnnouncePayload::CAP_DTN_MAILBOX) != 0 {
            self.dtn.store(frame.clone(), now_s, DEFAULT_TTL_SECONDS);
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

    fn has_seen(&self, packet_id: u32, now_s: u64) -> bool {
        self.seen_packets
            .iter()
            .any(|&(id, ts)| id == packet_id && now_s.saturating_sub(ts) <= 600)
    }

    fn mark_seen(&mut self, packet_id: u32, now_s: u64) {
        if self.seen_packets.len() >= self.seen_capacity {
            self.seen_packets.pop_front();
        }
        self.seen_packets.push_back((packet_id, now_s));
    }
}

#[allow(non_snake_case)]
const fn HEADER_LEN_CHECK(payload_len: usize) -> usize {
    crate::wire::HEADER_LEN + payload_len
}

/// Distant repeaters (lower SNR, near edge of coverage circle) get *shorter* rebroadcast delays
/// (`20..110 ms`) than close neighbors (`150..320 ms`), maximizing geographic coverage per hop!
fn snr_contention_delay_ms(rx_snr_db: i8, packet_id: u32) -> u32 {
    let clamped = (rx_snr_db as i32).clamp(-15, 15); // -15..+15 dB
    let normalized = (clamped + 15) as u32; // 0 (distant edge) .. 30 (right next to sender)
    let jitter = packet_id % 37;
    20 + (normalized * 8) + jitter
}
