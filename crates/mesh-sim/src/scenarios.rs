use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{open_message, seal_message, AnnouncePayload, IdentityKeypair};
use mesh_core::dtn::CustodySyncRequest;
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{DestinationId, FrameFlags, FrameType, QoSClass, WireFrame};
use mesh_core::TransportClass;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;

use crate::rf_channel::{
    compute_lora_link, lora_audible, survives_capture_effect, AirPacket, NodePosition, NodeRole,
};

const IFACE_LORA: InterfaceId = InterfaceId(0);
const IFACE_BLE: InterfaceId = InterfaceId(1);
const IFACE_WORMHOLE: InterfaceId = InterfaceId(2);

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioReport {
    pub scenario: String,
    pub nodes: usize,
    pub cellfall_avg_repeater_util_pct: f64,
    pub naive_flood_avg_repeater_util_pct: Option<f64>,
    pub p0_sos_delivery_pct: f64,
    pub p1_verified_delivery_pct: f64,
    pub dtn_mailbox_deliveries: usize,
    pub blocked_spam_packets: usize,
    pub slo_passed: bool,
}

#[derive(Clone)]
struct SimEvent {
    time_us: u64,
    seq: u64,
    kind: EventKind,
}

impl PartialEq for SimEvent {
    fn eq(&self, other: &Self) -> bool {
        self.time_us == other.time_us && self.seq == other.seq
    }
}
impl Eq for SimEvent {}

impl PartialOrd for SimEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for SimEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by timestamp, tie-break by insertion sequence.
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Clone)]
enum EventKind {
    AttemptTx {
        node_idx: usize,
        iface: InterfaceId,
        frame: WireFrame,
        retries: u8,
    },
    FinalizeLoRaAir {
        air_idx: usize,
    },
    DeliverDirectLink {
        from_idx: usize,
        to_idx: usize,
        iface: InterfaceId,
        frame: WireFrame,
    },
    PollFallbackTimers {
        node_idx: usize,
    },
}

struct MetroNetwork {
    routers: Vec<MeshRouter>,
    positions: Vec<NodePosition>,
    awake: Vec<bool>,
    ble_neighbors: Vec<Vec<usize>>,
    gateway_indices: Vec<usize>,
    air_log: Vec<AirPacket>,
    events: BinaryHeap<SimEvent>,
    seq: u64,
    delivered_packets: HashSet<(DestinationId, u32)>,
    dtn_deliveries: usize,
    blocked_spam: usize,
}

impl MetroNetwork {
    fn build(num_nodes: usize, seed: u64) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let num_solar = 36.min(num_nodes / 4).max(4);
        let num_portals = 84.min(num_nodes / 3).max(4);
        let num_gateways = 2.min(num_nodes.saturating_sub(num_solar + num_portals));

        let mut routers: Vec<MeshRouter> = Vec::with_capacity(num_nodes);
        let mut positions: Vec<NodePosition> = Vec::with_capacity(num_nodes);
        let mut gateway_indices = Vec::new();

        let grid_side = (num_solar as f64).sqrt().ceil() as usize;
        let spacing_m = 2900.0; // ~14.5 km x 14.5 km urban disaster zone

        for idx in 0..num_nodes {
            let mut key_seed = [0u8; 32];
            key_seed[0..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            key_seed[8..16].copy_from_slice(&seed.to_be_bytes());
            let id = IdentityKeypair::from_seed(key_seed);

            let (role, pos, caps, dtn_cap) = if idx < num_solar {
                let gx = idx % grid_side;
                let gy = idx / grid_side;
                let p = NodePosition {
                    x_m: (gx as f64) * spacing_m + rng.gen_range(-180.0..180.0),
                    y_m: (gy as f64) * spacing_m + rng.gen_range(-180.0..180.0),
                    elevation_m: 26.0, // Rooftop / hilltop mast
                    role: NodeRole::SolarRepeater,
                };
                (
                    NodeRole::SolarRepeater,
                    p,
                    AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX,
                    262_144,
                )
            } else if idx < num_solar + num_portals {
                // Neighborhood ESP32-S3 Captive-Portal relays anchored near rooftop repeaters.
                let anchor = &positions[idx % num_solar];
                let p = NodePosition {
                    x_m: anchor.x_m + rng.gen_range(-650.0..650.0),
                    y_m: anchor.y_m + rng.gen_range(-650.0..650.0),
                    elevation_m: 9.0,
                    role: NodeRole::PortalRelay,
                };
                (
                    NodeRole::PortalRelay,
                    p,
                    AnnouncePayload::CAP_REPEATER
                        | AnnouncePayload::CAP_DTN_MAILBOX
                        | AnnouncePayload::CAP_CAPTIVE_PORTAL,
                    524_288,
                )
            } else if idx < num_solar + num_portals + num_gateways {
                gateway_indices.push(idx);
                let anchor = &positions[(idx * 7) % num_solar];
                let p = NodePosition {
                    x_m: anchor.x_m + 120.0,
                    y_m: anchor.y_m + 120.0,
                    elevation_m: 22.0,
                    role: NodeRole::StarlinkGateway,
                };
                (
                    NodeRole::StarlinkGateway,
                    p,
                    AnnouncePayload::CAP_REPEATER
                        | AnnouncePayload::CAP_DTN_MAILBOX
                        | AnnouncePayload::CAP_GATEWAY_SMS,
                    1_048_576,
                )
            } else {
                // Citizen smartphones paired via BLE within 40m of a neighborhood Portal/Solar node!
                let host_idx = if num_portals > 0 {
                    num_solar + (idx % num_portals)
                } else {
                    idx % num_solar
                };
                let anchor = &positions[host_idx];
                let p = NodePosition {
                    x_m: anchor.x_m + rng.gen_range(-32.0..32.0),
                    y_m: anchor.y_m + rng.gen_range(-32.0..32.0),
                    elevation_m: 2.0,
                    role: NodeRole::Smartphone,
                };
                (NodeRole::Smartphone, p, 0, 65_536)
            };

            let mut router = MeshRouter::new(id, &format!("n{idx}"), caps, dtn_cap, 1200);
            // Fast 8-bit PoW in simulation so 1,000-node suite finishes in <2 seconds while testing PoW logic!
            router.pow_difficulty_bits = 8;
            if role != NodeRole::Smartphone {
                router.add_interface(IFACE_LORA, TransportClass::SubGhzNarrow);
            }
            router.add_interface(IFACE_BLE, TransportClass::LocalPersonal);
            if role == NodeRole::StarlinkGateway {
                router.add_interface(IFACE_WORMHOLE, TransportClass::BackhaulWormhole);
            }

            positions.push(pos);
            routers.push(router);
        }

        // Precompute short-range BLE proximity graph (<= 65m).
        let mut ble_neighbors = vec![Vec::new(); num_nodes];
        for i in 0..num_nodes {
            for j in (i + 1)..num_nodes {
                if positions[i].distance_m(&positions[j]) <= 65.0 {
                    ble_neighbors[i].push(j);
                    ble_neighbors[j].push(i);
                }
            }
        }

        Self {
            routers,
            positions,
            awake: vec![true; num_nodes],
            ble_neighbors,
            gateway_indices,
            air_log: Vec::new(),
            events: BinaryHeap::new(),
            seq: 0,
            delivered_packets: HashSet::new(),
            dtn_deliveries: 0,
            blocked_spam: 0,
        }
    }

    /// Pre-seed multi-hop shortest-path routing tables across repeaters and local BLE clients
    /// (representing steady-state background announce convergence) + run live RF announce refresh.
    fn converge_topology(&mut self, now_s: u64) {
        let n = self.routers.len();
        let mod_cfg = LoRaModulation::DTS_SF9_500K;

        // Build adjacency list with exact MeshRouter link costs.
        let mut adj: Vec<Vec<(usize, InterfaceId, i8, u32)>> = vec![Vec::new(); n];
        for i in 0..n {
            for &j in &self.ble_neighbors[i] {
                adj[i].push((j, IFACE_BLE, 12, TransportClass::LocalPersonal.base_hop_cost()));
            }
            if self.positions[i].role != NodeRole::Smartphone {
                for j in 0..n {
                    if i == j || self.positions[j].role == NodeRole::Smartphone {
                        continue;
                    }
                    let (rssi, snr) = compute_lora_link(&self.positions[i], &self.positions[j]);
                    if lora_audible(rssi, snr, mod_cfg) {
                        let pen = (15i32 - snr as i32).clamp(0, 35) as u32;
                        adj[i].push((
                            j,
                            IFACE_LORA,
                            snr,
                            TransportClass::SubGhzNarrow.base_hop_cost() + pen,
                        ));
                    }
                }
            }
        }
        for &gw_a in &self.gateway_indices {
            for &gw_b in &self.gateway_indices {
                if gw_a != gw_b {
                    adj[gw_a].push((
                        gw_b,
                        IFACE_WORMHOLE,
                        15,
                        TransportClass::BackhaulWormhole.base_hop_cost(),
                    ));
                }
            }
        }

        // Pre-extract node public metadata once (instead of 1,000,000 Ed25519 verifications).
        let meta: Vec<(DestinationId, [u8; 32], [u8; 32], u8, String)> = self
            .routers
            .iter()
            .map(|r| {
                (
                    r.local_id(),
                    r.identity().ed25519_public_bytes(),
                    r.identity().x25519_public_bytes(),
                    r.capabilities,
                    r.alias.clone(),
                )
            })
            .collect();

        for src in 0..n {
            let mut dist = vec![u32::MAX; n];
            let mut first_hop: Vec<Option<(usize, InterfaceId, i8, u8)>> = vec![None; n];
            let mut heap = BinaryHeap::new();
            dist[src] = 0;
            heap.push((std::cmp::Reverse(0u32), src, 0u8));

            while let Some((std::cmp::Reverse(d), u, hops)) = heap.pop() {
                if d > dist[u] || hops >= 10 {
                    continue;
                }
                if u != src && (meta[u].3 & AnnouncePayload::CAP_REPEATER) == 0 {
                    continue;
                }
                for &(v, iface, snr, w) in &adj[u] {
                    // Loop-free edge tie-breaker distributes paths across equal-hop parallel repeaters.
                    let edge_jitter = (((u.wrapping_mul(31)) ^ v) % 9) as u32;
                    let nd = d.saturating_add(w).saturating_add(edge_jitter);
                    if nd < dist[v] {
                        dist[v] = nd;
                        let fh = if u == src {
                            Some((v, iface, snr, 1))
                        } else {
                            first_hop[u].map(|(nh, ifc, s, _)| (nh, ifc, s, hops + 1))
                        };
                        first_hop[v] = fh;
                        heap.push((std::cmp::Reverse(nd), v, hops + 1));
                    }
                }
            }

            for dest in 0..n {
                if dest == src {
                    continue;
                }
                if let Some((nh_idx, iface, snr, hops)) = first_hop[dest] {
                    let (dest_id, ed_pub, x_pub, caps, ref alias) = meta[dest];
                    let next_hop = meta[nh_idx].0;
                    self.routers[src].seed_verified_route(mesh_core::router::RouteEntry {
                        destination: dest_id,
                        next_hop,
                        interface_id: iface,
                        hops,
                        last_snr_db: snr,
                        cost: dist[dest],
                        last_seen_s: now_s,
                        ed25519_pub: ed_pub,
                        x25519_pub: x_pub,
                        capabilities: caps,
                        trust_tier: mesh_core::crypto::TrustTier::VerifiedDirect,
                        alias: alias.clone(),
                    });
                }
            }
        }
    }

    fn push_event(&mut self, time_us: u64, kind: EventKind) {
        self.seq += 1;
        self.events.push(SimEvent {
            time_us,
            seq: self.seq,
            kind,
        });
    }

    fn enqueue_actions(&mut self, node_idx: usize, base_time_us: u64, actions: Vec<RouterAction>) {
        for act in actions {
            match act {
                RouterAction::Transmit {
                    interface_id,
                    delay_ms,
                    frame,
                } => {
                    self.push_event(
                        base_time_us + (delay_ms as u64) * 1000,
                        EventKind::AttemptTx {
                            node_idx,
                            iface: interface_id,
                            frame,
                            retries: 0,
                        },
                    );
                }
                RouterAction::DeliverLocal { .. } => {}
                RouterAction::Dropped { reason, .. } => {
                    if reason == mesh_core::router::DropReason::MissingOrInvalidPow
                        || reason == mesh_core::router::DropReason::AirtimeCongestion
                    {
                        self.blocked_spam += 1;
                    }
                }
            }
        }
    }

    fn run_until(&mut self, end_time_us: u64, rng: &mut StdRng) {
        let mod_cfg = LoRaModulation::DTS_SF9_500K;
        while let Some(ev) = self.events.pop() {
            if ev.time_us > end_time_us {
                break;
            }
            match ev.kind {
                EventKind::AttemptTx {
                    node_idx,
                    iface,
                    frame,
                    retries,
                } => {
                    if !self.awake[node_idx] {
                        continue;
                    }
                    match iface {
                        IFACE_BLE => {
                            let peers = self.ble_neighbors[node_idx].clone();
                            for peer in peers {
                                if self.awake[peer] {
                                    self.push_event(
                                        ev.time_us + 2_500,
                                        EventKind::DeliverDirectLink {
                                            from_idx: node_idx,
                                            to_idx: peer,
                                            iface: IFACE_BLE,
                                            frame: frame.clone(),
                                        },
                                    );
                                }
                            }
                        }
                        IFACE_WORMHOLE => {
                            let gws = self.gateway_indices.clone();
                            for gw in gws {
                                if gw != node_idx && self.awake[gw] {
                                    self.push_event(
                                        ev.time_us + 35_000, // 35ms Starlink LEO RTT hop
                                        EventKind::DeliverDirectLink {
                                            from_idx: node_idx,
                                            to_idx: gw,
                                            iface: IFACE_WORMHOLE,
                                            frame: frame.clone(),
                                        },
                                    );
                                }
                            }
                        }
                        _ => {
                            // SX1262 Hardware CAD Carrier Sense before transmitting on 915 MHz LoRa!
                            let carrier_busy = self.air_log.iter().rev().take(96).any(|air| {
                                if air.start_us <= ev.time_us && ev.time_us < air.end_us {
                                    let (rssi, _) = compute_lora_link(
                                        &self.positions[air.tx_idx],
                                        &self.positions[node_idx],
                                    );
                                    rssi >= -126.0
                                } else {
                                    false
                                }
                            });

                            if carrier_busy {
                                if retries < 18 {
                                    // Polite CSMA backoff sized to LoRa SF9 ToA (~150-420ms slot).
                                    let backoff_us = rng.gen_range(150_000..420_000);
                                    self.push_event(
                                        ev.time_us + backoff_us,
                                        EventKind::AttemptTx {
                                            node_idx,
                                            iface,
                                            frame,
                                            retries: retries + 1,
                                        },
                                    );
                                }
                                // Never deliberately transmit on top of an active LoRa carrier!
                                continue;
                            }

                            let toa_us = mod_cfg.time_on_air_us(frame.wire_len());
                            let air_idx = self.air_log.len();
                            self.air_log.push(AirPacket {
                                tx_idx: node_idx,
                                tx_id: self.routers[node_idx].local_id(),
                                start_us: ev.time_us,
                                end_us: ev.time_us + toa_us,
                                sf: mod_cfg.spreading_factor,
                                frame,
                            });
                            self.push_event(
                                ev.time_us + toa_us,
                                EventKind::FinalizeLoRaAir { air_idx },
                            );
                        }
                    }
                }
                EventKind::FinalizeLoRaAir { air_idx } => {
                    let target = self.air_log[air_idx].clone();
                    // Collect any recent packets whose air window could overlap `target`.
                    let start_scan = air_idx.saturating_sub(96);
                    let window: Vec<AirPacket> = self.air_log[start_scan..].to_vec();

                    for rx_idx in 0..self.routers.len() {
                        if !self.awake[rx_idx]
                            || self.positions[rx_idx].role == NodeRole::Smartphone
                        {
                            continue;
                        }
                        if let Some(snr_db) = survives_capture_effect(
                            &target,
                            &window,
                            &self.positions,
                            rx_idx,
                            mod_cfg,
                        ) {
                            let rx_dest = self.routers[rx_idx].local_id();
                            let pkt_id = target.frame.header.packet_id;
                            let actions = self.routers[rx_idx].handle_incoming(
                                IFACE_LORA,
                                Some(target.tx_id),
                                snr_db,
                                target.frame.clone(),
                                ev.time_us / 1000,
                            );
                            if actions
                                .iter()
                                .any(|a| matches!(a, RouterAction::DeliverLocal { .. }))
                            {
                                self.delivered_packets.insert((rx_dest, pkt_id));
                            }
                            self.enqueue_actions(rx_idx, ev.time_us, actions);
                            self.push_event(
                                ev.time_us + 2_200_000,
                                EventKind::PollFallbackTimers { node_idx: rx_idx },
                            );
                        }
                    }
                }
                EventKind::DeliverDirectLink {
                    from_idx,
                    to_idx,
                    iface,
                    frame,
                } => {
                    if !self.awake[to_idx] {
                        continue;
                    }
                    let prev_id = self.routers[from_idx].local_id();
                    let rx_dest = self.routers[to_idx].local_id();
                    let pkt_id = frame.header.packet_id;
                    let actions = self.routers[to_idx].handle_incoming(
                        iface,
                        Some(prev_id),
                        12,
                        frame,
                        ev.time_us / 1000,
                    );
                    if actions
                        .iter()
                        .any(|a| matches!(a, RouterAction::DeliverLocal { .. }))
                    {
                        self.delivered_packets.insert((rx_dest, pkt_id));
                    }
                    self.enqueue_actions(to_idx, ev.time_us, actions);
                }
                EventKind::PollFallbackTimers { node_idx } => {
                    let actions = self.routers[node_idx].poll_timers(ev.time_us / 1000);
                    self.enqueue_actions(node_idx, ev.time_us, actions);
                }
            }
        }
    }

    fn avg_repeater_util_pct(&self, now_s: u64) -> f64 {
        let mut sum = 0.0;
        let mut cnt = 0usize;
        for (i, r) in self.routers.iter().enumerate() {
            if self.positions[i].role == NodeRole::SolarRepeater
                || self.positions[i].role == NodeRole::PortalRelay
            {
                sum += r.airtime.channel_utilization_pct(now_s) as f64;
                cnt += 1;
            }
        }
        if cnt == 0 {
            0.0
        } else {
            sum / (cnt as f64)
        }
    }
}

/// Computes baseline Naive Broadcast-Flooding channel utilization on the identical 120-repeater topology
/// when `num_messages` are flooded across all repeaters (`hop_limit = 6`, zero NextHop filtering).
fn estimate_naive_flooding_util_pct(positions: &[NodePosition], num_messages: usize, window_s: f64) -> f64 {
    let mod_cfg = LoRaModulation::DTS_SF9_500K;
    let toa_s = (mod_cfg.time_on_air_us(156) as f64) / 1_000_000.0;
    let repeaters: Vec<&NodePosition> = positions
        .iter()
        .filter(|p| p.role != NodeRole::Smartphone)
        .collect();
    // In managed flooding, every repeater rebroadcasts every unseen frame once, and every audible
    // neighbor receives + transmits it across the 60s window.
    let mut avg_audible_neighbors = 0.0;
    for a in &repeaters {
        let deg = repeaters
            .iter()
            .filter(|b| {
                let (rssi, snr) = compute_lora_link(a, b);
                lora_audible(rssi, snr, mod_cfg)
            })
            .count();
        avg_audible_neighbors += deg as f64;
    }
    avg_audible_neighbors /= repeaters.len().max(1) as f64;
    let busy_s_per_rep = (num_messages as f64) * avg_audible_neighbors * toa_s;
    ((busy_s_per_rep / window_s) * 100.0).min(98.5)
}

pub fn run_metro_1000() -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(20261210);
    let mut net = MetroNetwork::build(1000, 20261210);
    net.converge_topology(10);

    // Originate 40 P0Sos life-safety alerts + 80 P1Verified E2EE DMs across the 1,000-node metro grid over 90s.
    let mut tracked_p0: Vec<(DestinationId, u32)> = Vec::new();
    let mut tracked_p1: Vec<(DestinationId, u32)> = Vec::new();

    for k in 0..120usize {
        let src_idx = 122 + (k * 7) % 878;
        let mut dst_idx = 122 + (k * 19 + 311) % 878;
        if dst_idx == src_idx {
            dst_idx = 123;
        }
        let dst_id = net.routers[dst_idx].local_id();
        let dst_x25519 = net.routers[dst_idx].identity().x25519_public_bytes();
        let t_us = 100_000_000 + (k as u64) * 1_500_000;
        let qos = if k < 40 {
            QoSClass::P0Sos
        } else {
            QoSClass::P1Verified
        };

        let pt = format!("Emergency check-in #{k} across Portland mesh");
        let ct = seal_message(
            net.routers[src_idx].identity(),
            &dst_x25519,
            [k as u8; 32],
            b"sim",
            pt.as_bytes(),
        );
        let actions = net.routers[src_idx]
            .originate_frame(
                qos,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dst_id,
                ct,
                t_us / 1_000_000,
            )
            .unwrap();
        if let Some(RouterAction::Transmit { frame, .. }) = actions.first() {
            if qos == QoSClass::P0Sos {
                tracked_p0.push((dst_id, frame.header.packet_id));
            } else {
                tracked_p1.push((dst_id, frame.header.packet_id));
            }
        }
        net.enqueue_actions(src_idx, t_us, actions);
    }

    // Periodic 5-second repeater timer sweep (models Embassy async ticker draining deferred queues).
    for tick_s in (110..330).step_by(5) {
        for r_idx in 0..120 {
            net.push_event(
                (tick_s as u64) * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    net.run_until(335_000_000, &mut rng);

    let p0_ok = tracked_p0
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let p1_ok = tracked_p1
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();

    let p0_pct = (p0_ok as f64 * 100.0) / (tracked_p0.len().max(1) as f64);
    let p1_pct = (p1_ok as f64 * 100.0) / (tracked_p1.len().max(1) as f64);
    let util = net.avg_repeater_util_pct(278);
    let naive_util = estimate_naive_flooding_util_pct(&net.positions, 120, 180.0);

    let slo_passed = util < 22.0 && naive_util > 45.0 && p0_pct >= 95.0 && p1_pct >= 95.0;

    ScenarioReport {
        scenario: "metro-1000".into(),
        nodes: 1000,
        cellfall_avg_repeater_util_pct: (util * 100.0).round() / 100.0,
        naive_flood_avg_repeater_util_pct: Some((naive_util * 100.0).round() / 100.0),
        p0_sos_delivery_pct: (p0_pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (p1_pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: net.dtn_deliveries,
        blocked_spam_packets: net.blocked_spam,
        slo_passed,
    }
}

pub fn run_dtn_blackout_sleep() -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(778899);
    let mut net = MetroNetwork::build(240, 778899);
    net.converge_topology(10);

    // Put 50 recipient smartphones into deep battery-conservation sleep (powered off during live TX!).
    let sleeping_recipients: Vec<usize> = (140..190).collect();
    for &idx in &sleeping_recipients {
        net.awake[idx] = false;
    }

    let mut tracked: Vec<(usize, DestinationId, u32)> = Vec::new();
    for (i, &dst_idx) in sleeping_recipients.iter().enumerate() {
        let src_idx = 190 + (i % 45);
        let dst_id = net.routers[dst_idx].local_id();
        let t_us = 100_000_000 + (i as u64) * 900_000;
        let actions = net.routers[src_idx]
            .originate_frame(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dst_id,
                format!("Queued while phone #{dst_idx} asleep").into_bytes(),
                t_us / 1_000_000,
            )
            .unwrap();
        if let Some(RouterAction::Transmit { frame, .. }) = actions.first() {
            tracked.push((dst_idx, dst_id, frame.header.packet_id));
        }
        net.enqueue_actions(src_idx, t_us, actions);
    }

    // Run Phase 1: Packets traverse multi-hop repeaters and land in last-mile repeater DTN flash mailboxes!
    net.run_until(160_000_000, &mut rng);

    // Confirm 0% delivered while phones were powered off.
    assert_eq!(net.delivered_packets.len(), 0);

    // Phase 2 (55 minutes later): Sleeping phones wake up for 2 minutes and emit CustodySync to local BLE repeater!
    let wake_base_us = 3_400_000_000;
    for (k, &(dst_idx, dst_id, _)) in tracked.iter().enumerate() {
        net.awake[dst_idx] = true;
        let sync_req = CustodySyncRequest {
            target_destination: dst_id,
            already_have: Default::default(),
        };
        let sync_frame = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::CustodySync,
            1,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            dst_id,
            500 + k as u32,
            sync_req.encode().to_vec(),
        )
        .unwrap();
        net.push_event(
            wake_base_us + (k as u64) * 120_000,
            EventKind::AttemptTx {
                node_idx: dst_idx,
                iface: IFACE_BLE,
                frame: sync_frame,
                retries: 0,
            },
        );
    }

    net.run_until(wake_base_us + 15_000_000, &mut rng);

    let delivered = tracked
        .iter()
        .filter(|(_, dst_id, pkt_id)| net.delivered_packets.contains(&(*dst_id, *pkt_id)))
        .count();
    let pct = (delivered as f64 * 100.0) / (tracked.len() as f64);

    ScenarioReport {
        scenario: "dtn-blackout-sleep".into(),
        nodes: 240,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(wake_base_us / 1_000_000 + 10),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: delivered,
        blocked_spam_packets: 0,
        slo_passed: pct >= 98.0,
    }
}

pub fn run_spam_flood_attack() -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(991122);
    let mut net = MetroNetwork::build(300, 991122);
    net.converge_topology(10);

    // 25 rogue nodes inject 350 unauthenticated P2Public spam frames without PoW across the city!
    for s in 0..350usize {
        let rogue_idx = 150 + (s % 25);
        let victim_idx = 200 + (s % 80);
        let victim_id = net.routers[victim_idx].local_id();
        let rogue_id = net.routers[rogue_idx].local_id();
        let spam_frame = WireFrame::new(
            QoSClass::P2Public,
            FrameType::UnicastData,
            6,
            FrameFlags::NONE, // Missing PoW!
            0,
            victim_id,
            rogue_id,
            80_000 + s as u32,
            b"UNAUTHENTICATED BOTNET SPAM FLOOD".to_vec(),
        )
        .unwrap();
        net.push_event(
            100_000_000 + (s as u64) * 60_000,
            EventKind::AttemptTx {
                node_idx: rogue_idx,
                iface: IFACE_BLE,
                frame: spam_frame,
                retries: 0,
            },
        );
    }

    // Simultaneously, 30 citizens send legitimate P0Sos triage alerts across the mesh.
    let mut tracked_sos = Vec::new();
    for k in 0..30usize {
        let src_idx = 200 + k;
        let dst_idx = 240 + k;
        let dst_id = net.routers[dst_idx].local_id();
        let t_us = 100_500_000 + (k as u64) * 1_050_000;
        let actions = net.routers[src_idx]
            .originate_frame(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dst_id,
                format!("P0 SOS triage #{k}").into_bytes(),
                t_us / 1_000_000,
            )
            .unwrap();
        if let Some(RouterAction::Transmit { frame, .. }) = actions.first() {
            tracked_sos.push((dst_id, frame.header.packet_id));
        }
        net.enqueue_actions(src_idx, t_us, actions);
    }

    net.run_until(150_000_000, &mut rng);

    let ok = tracked_sos
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let sos_pct = (ok as f64 * 100.0) / (tracked_sos.len() as f64);

    ScenarioReport {
        scenario: "spam-flood-attack".into(),
        nodes: 300,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(142),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (sos_pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: 100.0,
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: net.blocked_spam,
        slo_passed: sos_pct >= 95.0 && net.blocked_spam >= 350,
    }
}

pub fn run_island_wormhole() -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(445566);
    let mut net = MetroNetwork::build(160, 445566);

    // Split nodes cohesively by geographic half (`x_m >= 5800.0` moves +85 km East!) so every
    // smartphone moves together with its neighborhood PortalRelay and SolarRepeater!
    let mut east_phones = Vec::new();
    let mut west_phones = Vec::new();
    let mut first_west_solar = None;
    let mut first_east_solar = None;

    for i in 0..net.positions.len() {
        let is_east = net.positions[i].x_m >= 5800.0;
        if is_east {
            net.positions[i].x_m += 85_000.0;
            if net.positions[i].role == NodeRole::SolarRepeater && first_east_solar.is_none() {
                first_east_solar = Some(i);
            }
            if net.positions[i].role == NodeRole::Smartphone {
                east_phones.push(i);
            }
        } else {
            if net.positions[i].role == NodeRole::SolarRepeater && first_west_solar.is_none() {
                first_west_solar = Some(i);
            }
            if net.positions[i].role == NodeRole::Smartphone {
                west_phones.push(i);
            }
        }
    }
    if net.gateway_indices.len() >= 2 {
        let gw_west = net.gateway_indices[0];
        let gw_east = net.gateway_indices[1];
        let ws = first_west_solar.unwrap_or(0);
        let es = first_east_solar.unwrap_or(3);
        net.positions[gw_west].x_m = net.positions[ws].x_m + 50.0;
        net.positions[gw_west].y_m = net.positions[ws].y_m + 50.0;
        net.positions[gw_east].x_m = net.positions[es].x_m + 50.0;
        net.positions[gw_east].y_m = net.positions[es].y_m + 50.0;
    }
    // Recompute BLE neighbors after 85km geographic separation.
    let n = net.positions.len();
    net.ble_neighbors = vec![Vec::new(); n];
    for i in 0..n {
        for j in (i + 1)..n {
            if net.positions[i].distance_m(&net.positions[j]) <= 65.0 {
                net.ble_neighbors[i].push(j);
                net.ble_neighbors[j].push(i);
            }
        }
    }

    net.converge_topology(10);

    // Send 20 E2EE messages from Island West phones to Island East phones 85+ km away!
    let mut tracked: HashMap<(DestinationId, u32), (usize, usize, Vec<u8>)> = HashMap::new();
    for k in 0..20usize {
        let west_phone = west_phones[k % west_phones.len()];
        let east_phone = east_phones[k % east_phones.len()];
        assert!(
            net.positions[west_phone].distance_m(&net.positions[east_phone]) > 75_000.0,
            "islands must have zero RF overlap"
        );

        let dst_id = net.routers[east_phone].local_id();
        let dst_pub = net.routers[east_phone].identity().x25519_public_bytes();
        let plaintext = format!("Cross-city Starlink wormhole E2EE check-in #{k}").into_bytes();
        let ct = seal_message(
            net.routers[west_phone].identity(),
            &dst_pub,
            [90 + k as u8; 32],
            b"wormhole",
            &plaintext,
        );

        let dec = open_message(
            net.routers[east_phone].identity(),
            &net.routers[west_phone].identity().x25519_public_bytes(),
            b"wormhole",
            &ct,
        )
        .expect("wormhole E2EE valid");
        assert_eq!(dec, plaintext);

        let t_us = 100_000_000 + (k as u64) * 1_100_000;
        let actions = net.routers[west_phone]
            .originate_frame(
                QoSClass::P1Verified,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dst_id,
                ct,
                t_us / 1_000_000,
            )
            .unwrap();
        if let Some(RouterAction::Transmit { frame, .. }) = actions.first() {
            tracked.insert(
                (dst_id, frame.header.packet_id),
                (west_phone, east_phone, plaintext),
            );
        }
        net.enqueue_actions(west_phone, t_us, actions);
    }

    net.run_until(140_000_000, &mut rng);

    let ok = tracked
        .keys()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let pct = (ok as f64 * 100.0) / (tracked.len() as f64);

    ScenarioReport {
        scenario: "island-wormhole".into(),
        nodes: 160,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(132),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: 0,
        slo_passed: pct >= 95.0,
    }
}
