use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{open_message, seal_message, AnnouncePayload, IdentityKeypair};
use mesh_core::dtn::CustodySyncRequest;
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{DestinationId, FrameFlags, FrameType, Millis, QoSClass, WireFrame};
use mesh_core::TransportClass;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;

use crate::rf_channel::{
    compute_lora_link, lora_audible, receiver_noise_floor_dbm, survives_capture_effect, AirPacket,
    NodePosition, NodeRole,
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
        other
            .time_us
            .cmp(&self.time_us)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

#[derive(Clone)]
enum EventKind {
    OriginateAnnounce {
        node_idx: usize,
    },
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
        to_idx: usize,
        iface: InterfaceId,
        frame: WireFrame,
    },
    PollFallbackTimers {
        node_idx: usize,
    },
}

struct MetroNetwork {
    sim_seed: u64,
    routers: Vec<MeshRouter>,
    positions: Vec<NodePosition>,
    awake: Vec<bool>,
    ble_neighbors: Vec<Vec<usize>>,
    gateway_indices: Vec<usize>,
    air_log: Vec<AirPacket>,
    events: BinaryHeap<SimEvent>,
    seq: u64,
    delivered_packets: HashSet<(DestinationId, u32)>,
    delivered_payloads: HashMap<(DestinationId, u32), Vec<u8>>,
    delivered_sources: HashSet<DestinationId>,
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
                    elevation_m: 26.0,
                    role: NodeRole::SolarRepeater,
                };
                (
                    NodeRole::SolarRepeater,
                    p,
                    AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX,
                    65_536,
                )
            } else if idx < num_solar + num_portals {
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
                    98_304,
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
                    262_144,
                )
            } else {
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
                (NodeRole::Smartphone, p, 0, 32_768)
            };

            let mut router = MeshRouter::new(id, &format!("n{idx}"), caps, dtn_cap, 1400);
            // Enforce full production 16-bit header-bound Micro-PoW (`DEFAULT_PUBLIC_POW_BITS = 16`).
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
            sim_seed: seed,
            routers,
            positions,
            awake: vec![true; num_nodes],
            ble_neighbors,
            gateway_indices,
            air_log: Vec::new(),
            events: BinaryHeap::new(),
            seq: 0,
            delivered_packets: HashSet::new(),
            delivered_payloads: HashMap::new(),
            delivered_sources: HashSet::new(),
            dtn_deliveries: 0,
            blocked_spam: 0,
        }
    }

    /// Oracle-free organic RF topology convergence (`E-01`):
    /// ZERO `seed_verified_route` calls and ZERO out-of-band `prev_hop` hints!
    /// Every node boots with an empty routing table and emits live `originate_announce` frames
    /// staggered within the strict 2.0% LoRa announce airtime cap (~14.5s spacing).
    fn converge_live_announces(&mut self, rng: &mut StdRng) -> u64 {
        let mut cursor_us: u64 = 10_000_000;
        let spacing_us: u64 = 14_500_000;

        let infra_indices: Vec<usize> = (0..self.routers.len())
            .filter(|&i| self.positions[i].role != NodeRole::Smartphone)
            .collect();
        let phone_indices: Vec<usize> = (0..self.routers.len())
            .filter(|&i| self.positions[i].role == NodeRole::Smartphone)
            .collect();

        // Wave 1: Infrastructure repeaters & gateways announce 1-hop RF presence (populating `neighbors` hint maps).
        for &idx in &infra_indices {
            let jitter_us = rng.gen_range(0..750_000);
            self.push_event(
                cursor_us + jitter_us,
                EventKind::OriginateAnnounce { node_idx: idx },
            );
            cursor_us += spacing_us;
        }
        cursor_us += 25_000_000;

        // Wave 2: Infrastructure repeaters refresh `announce_seq = 2` so multi-hop reverse paths converge city-wide.
        for &idx in &infra_indices {
            let jitter_us = rng.gen_range(0..750_000);
            self.push_event(
                cursor_us + jitter_us,
                EventKind::OriginateAnnounce { node_idx: idx },
            );
            cursor_us += spacing_us;
        }
        cursor_us += 25_000_000;

        // Wave 3: Citizen smartphones announce over BLE -> neighborhood PortalRelay -> multi-hop LoRa.
        for &idx in &phone_indices {
            let jitter_us = rng.gen_range(0..750_000);
            self.push_event(
                cursor_us + jitter_us,
                EventKind::OriginateAnnounce { node_idx: idx },
            );
            cursor_us += spacing_us;
        }

        let settle_end_us = cursor_us + 90_000_000;
        self.run_until(settle_end_us, rng);
        self.air_log.clear();
        self.blocked_spam = 0;
        settle_end_us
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
                    if matches!(
                        reason,
                        DropReason::MissingOrInvalidPow
                            | DropReason::UnauthenticatedControlFrame
                            | DropReason::InvalidAnnounceSignature
                            | DropReason::AirtimeCongestion
                    ) {
                        self.blocked_spam += 1;
                    }
                }
            }
        }
    }

    fn run_until(&mut self, end_time_us: u64, rng: &mut StdRng) {
        let mod_cfg = LoRaModulation::DTS_SF9_500K;
        let cad_threshold_dbm = receiver_noise_floor_dbm(mod_cfg) - 12.5;

        while let Some(ev) = self.events.peek() {
            if ev.time_us > end_time_us {
                break;
            }
            let ev = self.events.pop().unwrap();
            match ev.kind {
                EventKind::OriginateAnnounce { node_idx } => {
                    if !self.awake[node_idx] {
                        continue;
                    }
                    let actions = self.routers[node_idx].originate_announce(ev.time_us / 1_000_000);
                    self.enqueue_actions(node_idx, ev.time_us, actions);
                }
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
                                        ev.time_us + 35_000,
                                        EventKind::DeliverDirectLink {
                                            to_idx: gw,
                                            iface: IFACE_WORMHOLE,
                                            frame: frame.clone(),
                                        },
                                    );
                                }
                            }
                        }
                        _ => {
                            let mut own_tx_end_us: Option<u64> = None;
                            let mut carrier_busy = false;
                            for air in self.air_log.iter().rev() {
                                if air.start_us + 600_000 < ev.time_us && air.end_us <= ev.time_us
                                {
                                    break;
                                }
                                if air.start_us <= ev.time_us && ev.time_us < air.end_us {
                                    if air.tx_idx == node_idx {
                                        own_tx_end_us = Some(air.end_us);
                                        break;
                                    }
                                    let (rssi, _) = compute_lora_link(
                                        self.sim_seed,
                                        air.tx_idx,
                                        &self.positions[air.tx_idx],
                                        node_idx,
                                        &self.positions[node_idx],
                                        mod_cfg,
                                    );
                                    if rssi >= cad_threshold_dbm {
                                        carrier_busy = true;
                                    }
                                }
                            }

                            if let Some(busy_until_us) = own_tx_end_us {
                                if retries < 24 {
                                    let dither_us = rng.gen_range(8_000..45_000);
                                    self.push_event(
                                        busy_until_us + dither_us,
                                        EventKind::AttemptTx {
                                            node_idx,
                                            iface,
                                            frame,
                                            retries: retries + 1,
                                        },
                                    );
                                }
                                continue;
                            }

                            if carrier_busy {
                                if retries < 20 {
                                    let backoff_us = rng.gen_range(160_000..440_000);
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
                                continue;
                            }

                            let toa_us = mod_cfg.time_on_air_us(frame.wire_len());
                            let air_idx = self.air_log.len();
                            self.air_log.push(AirPacket {
                                tx_idx: node_idx,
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
                    let receivers: Vec<(usize, i8)> = {
                        let mut overlapping_refs: Vec<&AirPacket> = Vec::new();
                        let mut back = air_idx;
                        while back > 0 {
                            back -= 1;
                            let other = &self.air_log[back];
                            if other.start_us + 600_000 < target.start_us
                                && other.end_us <= target.start_us
                            {
                                break;
                            }
                            if other.start_us < target.end_us && target.start_us < other.end_us {
                                overlapping_refs.push(other);
                            }
                        }
                        let mut fwd = air_idx + 1;
                        while fwd < self.air_log.len() {
                            let other = &self.air_log[fwd];
                            if other.start_us >= target.end_us {
                                break;
                            }
                            if target.start_us < other.end_us {
                                overlapping_refs.push(other);
                            }
                            fwd += 1;
                        }

                        let mut rx_list = Vec::new();
                        for rx_idx in 0..self.routers.len() {
                            if !self.awake[rx_idx]
                                || self.positions[rx_idx].role == NodeRole::Smartphone
                            {
                                continue;
                            }
                            if let Some(snr_db) = survives_capture_effect(
                                self.sim_seed,
                                &target,
                                &overlapping_refs,
                                &self.positions,
                                rx_idx,
                                mod_cfg,
                            ) {
                                rx_list.push((rx_idx, snr_db));
                            }
                        }
                        rx_list
                    };

                    for (rx_idx, snr_db) in receivers {
                        let rx_dest = self.routers[rx_idx].local_id();
                        let pkt_id = target.frame.header.packet_id;
                        // ORACLE-FREE (`E-01`): `prev_hop_override` is strictly `None`!
                        let actions = self.routers[rx_idx].handle_incoming(
                            IFACE_LORA,
                            None,
                            snr_db,
                            target.frame.clone(),
                            Millis(ev.time_us / 1000),
                        );
                        for a in &actions {
                            if let RouterAction::DeliverLocal { from, payload, .. } = a {
                                if target.frame.header.destination == rx_dest {
                                    self.delivered_packets.insert((rx_dest, pkt_id));
                                    self.delivered_payloads
                                        .insert((rx_dest, pkt_id), payload.clone());
                                }
                                self.delivered_sources.insert(*from);
                            }
                        }
                        self.enqueue_actions(rx_idx, ev.time_us, actions);
                        self.push_event(
                            ev.time_us + 2_200_000,
                            EventKind::PollFallbackTimers { node_idx: rx_idx },
                        );
                    }
                }
                EventKind::DeliverDirectLink {
                    to_idx,
                    iface,
                    frame,
                } => {
                    if !self.awake[to_idx] {
                        continue;
                    }
                    let rx_dest = self.routers[to_idx].local_id();
                    let pkt_id = frame.header.packet_id;
                    let target_dest = frame.header.destination;
                    // ORACLE-FREE (`E-01`): `prev_hop_override` is strictly `None` across all transports!
                    let actions = self.routers[to_idx].handle_incoming(
                        iface,
                        None,
                        12,
                        frame,
                        Millis(ev.time_us / 1000),
                    );
                    for a in &actions {
                        if let RouterAction::DeliverLocal { from, payload, .. } = a {
                            if target_dest == rx_dest {
                                self.delivered_packets.insert((rx_dest, pkt_id));
                                self.delivered_payloads
                                    .insert((rx_dest, pkt_id), payload.clone());
                            }
                            self.delivered_sources.insert(*from);
                        }
                    }
                    self.enqueue_actions(to_idx, ev.time_us, actions);
                }
                EventKind::PollFallbackTimers { node_idx } => {
                    let actions = self.routers[node_idx].poll_timers(Millis(ev.time_us / 1000));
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

/// Extract emitted `packet_id` from `originate_frame` regardless of whether it was `Transmit` or `Dropped` (`E-02`).
fn extract_originated_packet_id(actions: &[RouterAction]) -> Option<u32> {
    actions.first().and_then(|a| match a {
        RouterAction::Transmit { frame, .. } => Some(frame.header.packet_id),
        RouterAction::Dropped { packet_id, .. } => Some(*packet_id),
        RouterAction::DeliverLocal { .. } => None,
    })
}

/// Computes baseline Naive Broadcast-Flooding channel utilization on the identical repeater topology
/// under the exact same `500 kHz` noise floor and symmetric `sigma = 6 dB` log-normal shadowing (`E-04`).
fn estimate_naive_flooding_util_pct(
    sim_seed: u64,
    positions: &[NodePosition],
    num_messages: usize,
    window_s: f64,
) -> f64 {
    let mod_cfg = LoRaModulation::DTS_SF9_500K;
    let toa_s = (mod_cfg.time_on_air_us(160) as f64) / 1_000_000.0;
    let repeater_indices: Vec<usize> = (0..positions.len())
        .filter(|&i| positions[i].role != NodeRole::Smartphone)
        .collect();

    let mut avg_audible_neighbors = 0.0;
    for &i in &repeater_indices {
        let deg = repeater_indices
            .iter()
            .filter(|&&j| {
                if i == j {
                    return true;
                }
                let (rssi, snr) =
                    compute_lora_link(sim_seed, i, &positions[i], j, &positions[j], mod_cfg);
                lora_audible(rssi, snr, mod_cfg)
            })
            .count();
        avg_audible_neighbors += deg as f64;
    }
    avg_audible_neighbors /= repeater_indices.len().max(1) as f64;
    let busy_s_per_rep = (num_messages as f64) * avg_audible_neighbors * toa_s;
    ((busy_s_per_rep / window_s) * 100.0).min(98.5)
}

pub fn run_metro_1000() -> ScenarioReport {
    let seed = 20261210;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(1000, seed);
    let start_us = net.converge_live_announces(&mut rng);

    // Track EVERY attempted message in denominators (`E-02`).
    let mut attempted_p0 = 0usize;
    let mut attempted_p1 = 0usize;
    let mut tracked_p0: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();
    let mut tracked_p1: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();

    for k in 0..120usize {
        let src_idx = 122 + (k * 7) % 878;
        let mut dst_idx = 122 + (k * 19 + 311) % 878;
        if dst_idx == src_idx {
            dst_idx = 123;
        }
        let dst_id = net.routers[dst_idx].local_id();
        let dst_x25519 = net.routers[dst_idx].identity().x25519_public_bytes();
        let t_us = start_us + 10_000_000 + (k as u64) * 1_500_000;
        let qos = if k < 40 {
            attempted_p0 += 1;
            QoSClass::P0Sos
        } else {
            attempted_p1 += 1;
            QoSClass::P1Verified
        };

        let pt = format!("Emergency check-in #{k} across Portland mesh").into_bytes();
        let ct = seal_message(
            net.routers[src_idx].identity(),
            &dst_x25519,
            rng.gen(),
            b"sim",
            &pt,
        );
        if let Ok(actions) = net.routers[src_idx].originate_frame(
            qos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst_id,
            ct,
            t_us / 1_000_000,
        ) {
            if let Some(pkt_id) = extract_originated_packet_id(&actions) {
                if qos == QoSClass::P0Sos {
                    tracked_p0.push((src_idx, dst_idx, dst_id, pkt_id, pt));
                } else {
                    tracked_p1.push((src_idx, dst_idx, dst_id, pkt_id, pt));
                }
            }
            net.enqueue_actions(src_idx, t_us, actions);
            net.push_event(
                t_us + 35_000_000,
                EventKind::PollFallbackTimers { node_idx: src_idx },
            );
        }
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 305).step_by(3) {
        for r_idx in 0..122 {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    net.run_until(start_us + 320_000_000, &mut rng);

    let verify_e2ee = |entry: &(usize, usize, DestinationId, u32, Vec<u8>)| -> bool {
        let (src_idx, dst_idx, dst_id, pkt_id, ref expected_pt) = *entry;
        let Some(ct) = net.delivered_payloads.get(&(dst_id, pkt_id)) else {
            return false;
        };
        let src_pub = net.routers[src_idx].identity().x25519_public_bytes();
        open_message(net.routers[dst_idx].identity(), &src_pub, b"sim", ct)
            .map(|pt| &pt == expected_pt)
            .unwrap_or(false)
    };

    let p0_ok = tracked_p0.iter().filter(|e| verify_e2ee(e)).count();
    let p1_ok = tracked_p1.iter().filter(|e| verify_e2ee(e)).count();

    let p0_pct = (p0_ok as f64 * 100.0) / (attempted_p0.max(1) as f64);
    let p1_pct = (p1_ok as f64 * 100.0) / (attempted_p1.max(1) as f64);
    let util = net.avg_repeater_util_pct(base_s + 178);
    let naive_util = estimate_naive_flooding_util_pct(seed, &net.positions, 120, 180.0);

    let slo_passed = util < 28.0 && naive_util > 45.0 && p0_pct >= 95.0 && p1_pct >= 94.0;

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
    let seed = 778899;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(240, seed);
    let start_us = net.converge_live_announces(&mut rng);

    // Put 50 recipient smartphones into deep battery-conservation sleep (powered off during live TX!).
    let sleeping_recipients: Vec<usize> = (140..190).collect();
    for &idx in &sleeping_recipients {
        net.awake[idx] = false;
    }

    let mut attempted = 0usize;
    let mut tracked: Vec<(usize, DestinationId, u32)> = Vec::new();
    for (i, &dst_idx) in sleeping_recipients.iter().enumerate() {
        attempted += 1;
        let src_idx = 190 + (i % 45);
        let dst_id = net.routers[dst_idx].local_id();
        let t_us = start_us + 10_000_000 + (i as u64) * 1_250_000;
        if let Ok(actions) = net.routers[src_idx].originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst_id,
            format!("Queued while phone #{dst_idx} asleep").into_bytes(),
            t_us / 1_000_000,
        ) {
            if let Some(pkt_id) = extract_originated_packet_id(&actions) {
                tracked.push((dst_idx, dst_id, pkt_id));
            }
            net.enqueue_actions(src_idx, t_us, actions);
        }
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 115).step_by(5) {
        for r_idx in 0..240 {
            if net.awake[r_idx] {
                net.push_event(
                    tick_s * 1_000_000,
                    EventKind::PollFallbackTimers { node_idx: r_idx },
                );
            }
        }
    }

    // Phase 1: Packets traverse multi-hop repeaters (with 32s sender ARQ retry on RF collision) and land in last-mile repeater DTN custody!
    net.run_until(start_us + 130_000_000, &mut rng);

    // Confirm 0% delivered while phones were powered off.
    assert_eq!(net.delivered_packets.len(), 0);

    // Phase 2 (55 minutes later): Sleeping phones wake up and emit Ed25519-signed CustodySync (`B-07`)!
    let wake_base_us = start_us + 3_400_000_000;
    for (k, &(dst_idx, dst_id, _)) in tracked.iter().enumerate() {
        net.awake[dst_idx] = true;
        let sync_req = CustodySyncRequest::sign_pull(
            net.routers[dst_idx].identity(),
            (wake_base_us / 1_000_000) as u32,
            &[],
            16,
        );
        let mut sync_frame = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::CustodySync,
            2,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            dst_id,
            500 + k as u32,
            sync_req.encode(),
        )
        .unwrap();
        sync_frame.header.prev_hop_hint = dst_id.next_hop_hint();
        net.push_event(
            wake_base_us + (k as u64) * 250_000,
            EventKind::AttemptTx {
                node_idx: dst_idx,
                iface: IFACE_BLE,
                frame: sync_frame,
                retries: 0,
            },
        );
    }

    net.run_until(wake_base_us + 30_000_000, &mut rng);

    let delivered = tracked
        .iter()
        .filter(|(_, dst_id, pkt_id)| net.delivered_packets.contains(&(*dst_id, *pkt_id)))
        .count();
    net.dtn_deliveries = delivered;
    let pct = (delivered as f64 * 100.0) / (attempted.max(1) as f64);

    ScenarioReport {
        scenario: "dtn-blackout-sleep".into(),
        nodes: 240,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(wake_base_us / 1_000_000 + 12),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: delivered,
        blocked_spam_packets: 0,
        slo_passed: pct >= 94.0,
    }
}

pub fn run_spam_flood_attack() -> ScenarioReport {
    let seed = 991122;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(300, seed);
    let start_us = net.converge_live_announces(&mut rng);

    // Provision 6 dedicated adaptive attacker radios (street/balcony SDR + BLE nodes across the city,
    // separate from honest rooftop repeaters so we don't hijack honest repeaters' half-duplex transceivers).
    let rogue_radio_base = net.routers.len();
    for r in 0..6usize {
        let anchor = net.positions[40 + (r * 11) % 60];
        let pos = NodePosition {
            x_m: anchor.x_m + 18.0,
            y_m: anchor.y_m - 18.0,
            elevation_m: 4.0,
            role: NodeRole::PortalRelay,
        };
        let kp = IdentityKeypair::from_seed([0xD0 + r as u8; 32]);
        let mut rtr = MeshRouter::new(kp, &format!("rogue_sdr_{r}"), 0, 4096, 64);
        rtr.add_interface(IFACE_LORA, TransportClass::SubGhzNarrow);
        rtr.add_interface(IFACE_BLE, TransportClass::LocalPersonal);
        let new_idx = net.positions.len();
        net.positions.push(pos);
        net.routers.push(rtr);
        net.awake.push(true);
        let mut ble_peers = Vec::new();
        for j in 0..new_idx {
            if net.positions[new_idx].distance_m(&net.positions[j]) <= 65.0 {
                ble_peers.push(j);
                net.ble_neighbors[j].push(new_idx);
            }
        }
        net.ble_neighbors.push(ble_peers);
    }

    // Track rogue attacker identities (not part of the converged citizen mesh) to prove 0 rogue frames deliver!
    let mut rogue_sources: HashSet<DestinationId> = HashSet::new();

    // Adaptive Multi-Vector Attacker (`E-03`): 350 adversarial frames across LoRa & BLE!
    for s in 0..350usize {
        let mut rogue_seed = [0xEEu8; 32];
        rogue_seed[0..8].copy_from_slice(&(s as u64).to_be_bytes());
        let rogue_id_kp = IdentityKeypair::from_seed(rogue_seed);
        let rogue_id = rogue_id_kp.destination_id();
        rogue_sources.insert(rogue_id);

        let victim_idx = 200 + (s % 80);
        let victim_id = net.routers[victim_idx].local_id();

        // Inject ~1/4 directly over 915 MHz LoRa from dedicated rogue SDRs and ~3/4 over BLE into nearby relays!
        let rogue_hw_idx = rogue_radio_base + (s % 6);
        let (tx_node_idx, tx_iface) = if s % 4 == 0 {
            (rogue_hw_idx, IFACE_LORA)
        } else {
            (rogue_hw_idx, IFACE_BLE)
        };

        let attack_frame = if s < 150 {
            // Vector 1 (`A-05`): Spoofed P0Sos life-safety QoS WITHOUT Micro-PoW!
            let mut f = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                6,
                FrameFlags::NONE,
                0,
                victim_id,
                rogue_id,
                80_000 + s as u32,
                b"ADAPTIVE P0_SOS SPOOF WITHOUT POW".to_vec(),
            )
            .unwrap();
            f.header.prev_hop_hint = rogue_id.next_hop_hint();
            f
        } else if s < 250 {
            // Vector 2 (`A-05` header-rebinding): Mine valid 16-bit PoW on P3Bulk/dummy dest, then escalate header to P0Sos + victim_id!
            let mut f = WireFrame::new(
                QoSClass::P3Bulk,
                FrameType::UnicastData,
                6,
                FrameFlags::NONE,
                0,
                DestinationId([0x42; 16]),
                rogue_id,
                90_000 + s as u32,
                b"REBOUND POW HEADER ESCALATION".to_vec(),
            )
            .unwrap();
            f.attach_micro_pow(16).unwrap();
            f.header.qos = QoSClass::P0Sos;
            f.header.destination = victim_id;
            f.header.prev_hop_hint = rogue_id.next_hop_hint();
            f
        } else if s < 300 {
            // Vector 3A (`B-03`): Forged unauthenticated DeliveryAck trying to purge citizen DTN custody!
            let mut f = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::DeliveryAck,
                6,
                FrameFlags::NONE,
                0,
                victim_id,
                rogue_id,
                95_000 + s as u32,
                vec![0xAA; 148],
            )
            .unwrap();
            f.header.prev_hop_hint = rogue_id.next_hop_hint();
            f
        } else {
            // Vector 3B (`B-07`): Forged CustodySync signed by attacker trying to pull victim_id's DTN mailbox!
            let mut bogus = CustodySyncRequest::sign_pull(
                &rogue_id_kp,
                (start_us / 1_000_000) as u32,
                &[],
                5,
            );
            bogus.target_destination = victim_id; // Tamper target to victim!
            let mut f = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::CustodySync,
                2,
                FrameFlags::NONE,
                0,
                DestinationId::BROADCAST,
                rogue_id,
                98_000 + s as u32,
                bogus.encode(),
            )
            .unwrap();
            f.header.prev_hop_hint = rogue_id.next_hop_hint();
            f
        };

        net.push_event(
            start_us + 10_000_000 + (s as u64) * 145_000,
            EventKind::AttemptTx {
                node_idx: tx_node_idx,
                iface: tx_iface,
                frame: attack_frame,
                retries: 0,
            },
        );
    }

    // Simultaneously, 30 citizens send legitimate P0Sos triage alerts across the mesh (`E-02` full denominator).
    let mut attempted_sos = 0usize;
    let mut tracked_sos = Vec::new();
    for k in 0..30usize {
        attempted_sos += 1;
        let src_idx = 200 + k;
        let dst_idx = 240 + k;
        let dst_id = net.routers[dst_idx].local_id();
        let t_us = start_us + 10_800_000 + (k as u64) * 1_650_000;
        if let Ok(actions) = net.routers[src_idx].originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst_id,
            format!("P0 SOS triage #{k}").into_bytes(),
            t_us / 1_000_000,
        ) {
            if let Some(pkt_id) = extract_originated_packet_id(&actions) {
                tracked_sos.push((dst_id, pkt_id));
            }
            net.enqueue_actions(src_idx, t_us, actions);
            net.push_event(
                t_us + 35_000_000,
                EventKind::PollFallbackTimers { node_idx: src_idx },
            );
        }
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 85).step_by(5) {
        for r_idx in 0..140 {
            if net.positions[r_idx].role != NodeRole::Smartphone {
                net.push_event(
                    tick_s * 1_000_000,
                    EventKind::PollFallbackTimers { node_idx: r_idx },
                );
            }
        }
    }

    net.run_until(start_us + 100_000_000, &mut rng);

    let rogue_delivered = rogue_sources
        .iter()
        .filter(|id| net.delivered_sources.contains(id))
        .count();
    assert_eq!(
        rogue_delivered, 0,
        "Zero adaptive spoofed/forged frames may reach DeliverLocal!"
    );

    let ok = tracked_sos
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let sos_pct = (ok as f64 * 100.0) / (attempted_sos.max(1) as f64);

    ScenarioReport {
        scenario: "spam-flood-attack".into(),
        nodes: 300,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(base_s + 60),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (sos_pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (sos_pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: net.blocked_spam,
        slo_passed: rogue_delivered == 0 && sos_pct >= 90.0 && net.blocked_spam >= 350,
    }
}

pub fn run_island_wormhole() -> ScenarioReport {
    let seed = 445566;
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(160, seed);

    let mut east_phones = Vec::new();
    let mut west_phones = Vec::new();
    let mut first_west_solar = None;
    let mut first_east_solar = None;

    for i in 0..net.positions.len() {
        let is_east = net.positions[i].x_m >= 7250.0;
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

    let start_us = net.converge_live_announces(&mut rng);

    let mut attempted = 0usize;
    let mut tracked: HashMap<(DestinationId, u32), (usize, usize, Vec<u8>)> = HashMap::new();
    for k in 0..20usize {
        attempted += 1;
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
            rng.gen(),
            b"wormhole",
            &plaintext,
        );

        let t_us = start_us + 10_000_000 + (k as u64) * 1_250_000;
        if let Ok(actions) = net.routers[west_phone].originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst_id,
            ct,
            t_us / 1_000_000,
        ) {
            if let Some(pkt_id) = extract_originated_packet_id(&actions) {
                tracked.insert((dst_id, pkt_id), (west_phone, east_phone, plaintext));
            }
            net.enqueue_actions(west_phone, t_us, actions);
            net.push_event(
                t_us + 35_000_000,
                EventKind::PollFallbackTimers {
                    node_idx: west_phone,
                },
            );
        }
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 70).step_by(5) {
        for r_idx in 0..n {
            if net.positions[r_idx].role != NodeRole::Smartphone {
                net.push_event(
                    tick_s * 1_000_000,
                    EventKind::PollFallbackTimers { node_idx: r_idx },
                );
            }
        }
    }

    net.run_until(start_us + 85_000_000, &mut rng);

    let ok = tracked
        .iter()
        .filter(|(&(dst_id, pkt_id), &(west_idx, east_idx, ref expected_pt))| {
            let Some(ct) = net.delivered_payloads.get(&(dst_id, pkt_id)) else {
                return false;
            };
            let src_pub = net.routers[west_idx].identity().x25519_public_bytes();
            open_message(net.routers[east_idx].identity(), &src_pub, b"wormhole", ct)
                .map(|pt| &pt == expected_pt)
                .unwrap_or(false)
        })
        .count();
    let pct = (ok as f64 * 100.0) / (attempted.max(1) as f64);

    ScenarioReport {
        scenario: "island-wormhole".into(),
        nodes: 160,
        cellfall_avg_repeater_util_pct: net.avg_repeater_util_pct(base_s + 32),
        naive_flood_avg_repeater_util_pct: None,
        p0_sos_delivery_pct: (pct * 10.0).round() / 10.0,
        p1_verified_delivery_pct: (pct * 10.0).round() / 10.0,
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: 0,
        slo_passed: pct >= 90.0,
    }
}
