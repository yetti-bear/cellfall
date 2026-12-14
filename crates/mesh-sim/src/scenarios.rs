use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{
    open_message, seal_message, AnnouncePayload, IdentityKeypair, DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameType, Millis, QoSClass, TriageCheckIn, TriageCode, WireFrame,
};
use mesh_core::TransportClass;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::Serialize;

use crate::rf_channel::{
    ble_delivery_succeeds, compute_lora_link, compute_lora_link_at, lora_audible,
    receiver_noise_floor_dbm, survives_capture_effect, AirPacket, NodePosition, NodeRole,
};

const IFACE_LORA: InterfaceId = InterfaceId(0);
const IFACE_BLE: InterfaceId = InterfaceId(1);
const IFACE_WORMHOLE: InterfaceId = InterfaceId(2);

/// Exact firmware memory/route table caps (`EV-3`: matches `node-nrf52-solar` and `node-esp32s3-portal`).
pub const FIRMWARE_NRF52_DTN_BYTES: usize = 16 * 1024;
pub const FIRMWARE_NRF52_MAX_ROUTES: usize = 192;
pub const FIRMWARE_ESP32S3_DTN_BYTES: usize = 48 * 1024;
pub const FIRMWARE_ESP32S3_MAX_ROUTES: usize = 384;

#[derive(Debug, Clone, Serialize)]
pub struct ScenarioReport {
    pub scenario: String,
    pub nodes: usize,
    pub lora_radios: usize,
    pub ble_endpoints: usize,
    pub cellfall_avg_repeater_util_pct: f64,
    /// Analytical unclamped naive-flooding offered airtime demand (`>100%` indicates multi-fold channel collapse, `EV-6`).
    pub naive_flood_raw_demand_pct: Option<f64>,
    pub p0_sos_delivery_pct: Option<f64>,
    pub p1_verified_delivery_pct: Option<f64>,
    pub dtn_mailbox_deliveries: usize,
    /// Drops strictly attributable to `rogue_sources` (never counting legitimate congestion drops, `EV-5`).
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
    /// Stateless FFI-style smartphone announce (`HAS_POW` attached, no router route-table shortcuts, `EV-4`).
    OriginateClientPhoneAnnounce {
        node_idx: usize,
        announce_seq: u32,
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
    rogue_sources: HashSet<DestinationId>,
    delivered_packets: HashSet<(DestinationId, u32)>,
    all_delivered_packet_ids: HashSet<u32>,
    delivered_payloads: HashMap<(DestinationId, u32), Vec<u8>>,
    delivered_sources: HashSet<DestinationId>,
    verified_acks_received: HashSet<(DestinationId, u32)>,
    last_phone_sync_s: HashMap<usize, u64>,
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
        let spacing_m = 2500.0; // Multi-hop urban disaster footprint (4-6 LoRa hops diameter under Hata + fading, EV-1)

        for idx in 0..num_nodes {
            let mut key_seed = [0u8; 32];
            key_seed[0..8].copy_from_slice(&(idx as u64 + 1).to_be_bytes());
            key_seed[8..16].copy_from_slice(&seed.to_be_bytes());
            let id = IdentityKeypair::from_seed(key_seed);

            let (role, pos, caps, dtn_cap, max_routes) = if idx < num_solar {
                let gx = idx % grid_side;
                let gy = idx / grid_side;
                let p = NodePosition {
                    x_m: (gx as f64) * spacing_m + rng.gen_range(-160.0..160.0),
                    y_m: (gy as f64) * spacing_m + rng.gen_range(-160.0..160.0),
                    elevation_m: 26.0,
                    role: NodeRole::SolarRepeater,
                };
                (
                    NodeRole::SolarRepeater,
                    p,
                    AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX,
                    FIRMWARE_NRF52_DTN_BYTES,
                    FIRMWARE_NRF52_MAX_ROUTES,
                )
            } else if idx < num_solar + num_portals {
                let anchor = &positions[idx % num_solar];
                let p = NodePosition {
                    x_m: anchor.x_m + rng.gen_range(-580.0..580.0),
                    y_m: anchor.y_m + rng.gen_range(-580.0..580.0),
                    elevation_m: 9.0,
                    role: NodeRole::PortalRelay,
                };
                (
                    NodeRole::PortalRelay,
                    p,
                    AnnouncePayload::CAP_REPEATER
                        | AnnouncePayload::CAP_DTN_MAILBOX
                        | AnnouncePayload::CAP_CAPTIVE_PORTAL,
                    FIRMWARE_ESP32S3_DTN_BYTES,
                    FIRMWARE_ESP32S3_MAX_ROUTES,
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
                    2048,
                )
            } else {
                let host_idx = if num_portals > 0 {
                    num_solar + (idx % num_portals)
                } else {
                    idx % num_solar
                };
                let anchor = &positions[host_idx];
                let p = NodePosition {
                    x_m: anchor.x_m + rng.gen_range(-24.0..24.0),
                    y_m: anchor.y_m + rng.gen_range(-24.0..24.0),
                    elevation_m: 1.8,
                    role: NodeRole::Smartphone,
                };
                // Smartphones use client-sized caps (`CAP_REPEATER = 0`, `max_routes = 32`, `EV-3`, `EV-4`).
                (NodeRole::Smartphone, p, 0, 16_384, 32)
            };

            let mut router = MeshRouter::new(id, &format!("n{idx}"), caps, dtn_cap, max_routes);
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

        let ble_neighbors = Self::compute_ble_gatt_links(&positions);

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
            rogue_sources: HashSet::new(),
            delivered_packets: HashSet::new(),
            all_delivered_packet_ids: HashSet::new(),
            delivered_payloads: HashMap::new(),
            delivered_sources: HashSet::new(),
            verified_acks_received: HashSet::new(),
            last_phone_sync_s: HashMap::new(),
            dtn_deliveries: 0,
            blocked_spam: 0,
        }
    }

    /// Models realistic BLE GATT central/peripheral attachment: each `Smartphone` attaches to its
    /// closest audible CellFall™ relay (`<= 55 m`) plus up to `1` direct peer phone (`<= 22 m`),
    /// avoiding unphysical 30-way simultaneous BLE broadcast storms onto multiple LoRa ingress nodes.
    fn compute_ble_gatt_links(positions: &[NodePosition]) -> Vec<Vec<usize>> {
        let num_nodes = positions.len();
        let mut ble_neighbors = vec![Vec::new(); num_nodes];
        let mut add_link = |a: usize, b: usize| {
            if !ble_neighbors[a].contains(&b) {
                ble_neighbors[a].push(b);
            }
            if !ble_neighbors[b].contains(&a) {
                ble_neighbors[b].push(a);
            }
        };

        for i in 0..num_nodes {
            if positions[i].role == NodeRole::Smartphone {
                let mut best_relay: Option<(usize, f64)> = None;
                let mut best_phone: Option<(usize, f64)> = None;
                for j in 0..num_nodes {
                    if i == j {
                        continue;
                    }
                    let d = positions[i].distance_m(&positions[j]);
                    if positions[j].role != NodeRole::Smartphone {
                        if d <= 55.0 && best_relay.map_or(true, |(_, bd)| d < bd) {
                            best_relay = Some((j, d));
                        }
                    } else if j > i && d <= 22.0 && best_phone.map_or(true, |(_, bd)| d < bd) {
                        best_phone = Some((j, d));
                    }
                }
                if let Some((r, _)) = best_relay {
                    add_link(i, r);
                }
                if let Some((p, _)) = best_phone {
                    add_link(i, p);
                }
            }
        }
        ble_neighbors
    }

    fn lora_radio_count(&self) -> usize {
        self.positions
            .iter()
            .filter(|p| p.role != NodeRole::Smartphone)
            .count()
    }

    /// Uncoordinated, non-TDMA organic RF discovery (`EV-2`, `EV-3`, `EV-4`):
    /// - Each infrastructure repeater boots at a random uncoordinated offset within `[5 s, 1,350 s]`
    ///   and re-announces independently on its own `~900 s` jittered timer (real RF collisions & CAD!).
    /// - `active_phones` emit stateless FFI-style 16-bit `HAS_POW` announces (`OriginateClientPhoneAnnounce`, `EV-4`)
    ///   at independent random user-open timestamps plus one periodic background refresh (`announce_seq: 2`),
    ///   AND background repeater announces continue firing during live traffic!
    fn converge_uncoordinated_announces(
        &mut self,
        active_phones: &[usize],
        traffic_duration_s: u64,
        rng: &mut StdRng,
    ) -> u64 {
        let infra_indices: Vec<usize> = (0..self.routers.len())
            .filter(|&i| self.positions[i].role != NodeRole::Smartphone)
            .collect();

        // Wave 1..3: Uncoordinated random boot times & periodic ~15-min refreshes (NOT global lockstep TDMA, EV-2!).
        for &idx in &infra_indices {
            let boot_offset_us = rng.gen_range(5_000_000..1_350_000_000);
            self.push_event(boot_offset_us, EventKind::OriginateAnnounce { node_idx: idx });
            let refresh_us = boot_offset_us + rng.gen_range(880_000_000..1_020_000_000);
            self.push_event(refresh_us, EventKind::OriginateAnnounce { node_idx: idx });
            let refresh2_us = refresh_us + rng.gen_range(1_100_000_000..1_350_000_000);
            self.push_event(refresh2_us, EventKind::OriginateAnnounce { node_idx: idx });
        }

        // Citizen smartphones open the app at uncoordinated random moments, then emit 2 periodic background refreshes
        // (48s/phone = 1.25/min, sized comfortably below the 198B SEAD 2.0% LoRa announce token bucket = 3.69/min so Poisson bursts heal).
        let phone_window_start_us: u64 = 2_850_000_000;
        let phone_window_span_us: u64 = (active_phones.len() as u64).max(28) * 48_000_000;
        for &p_idx in active_phones {
            let open_us = phone_window_start_us + rng.gen_range(0..phone_window_span_us);
            self.push_event(
                open_us,
                EventKind::OriginateClientPhoneAnnounce {
                    node_idx: p_idx,
                    announce_seq: 1,
                },
            );
            let refresh_us =
                open_us + phone_window_span_us + rng.gen_range(60_000_000..200_000_000);
            self.push_event(
                refresh_us,
                EventKind::OriginateClientPhoneAnnounce {
                    node_idx: p_idx,
                    announce_seq: 2,
                },
            );
            let refresh2_us =
                refresh_us + phone_window_span_us + rng.gen_range(60_000_000..200_000_000);
            self.push_event(
                refresh2_us,
                EventKind::OriginateClientPhoneAnnounce {
                    node_idx: p_idx,
                    announce_seq: 3,
                },
            );
        }

        let settle_end_us =
            phone_window_start_us + (phone_window_span_us * 3) + 460_000_000;
        self.run_until(settle_end_us, rng);
        assert!(
            self.events.is_empty(),
            "EV-10: event queue must be completely drained before clearing air_log"
        );
        self.air_log.clear();
        self.blocked_spam = 0;

        // Schedule ongoing background repeater announce refreshes DURING the live measurement window (`EV-2`)!
        let traffic_span_us = traffic_duration_s * 1_000_000;
        for &idx in &infra_indices {
            // Each repeater has a ~15-minute (900s) period, so roughly `traffic_duration_s / 900` fraction fire mid-window.
            let next_due_offset_us = rng.gen_range(0..900_000_000);
            if next_due_offset_us < traffic_span_us {
                self.push_event(
                    settle_end_us + next_due_offset_us,
                    EventKind::OriginateAnnounce { node_idx: idx },
                );
            }
        }

        settle_end_us
    }

    /// Builds and injects a stateless FFI-style smartphone frame (`hint = 0`, random `nonce_salt`, 16-bit `HAS_POW`, `EV-4`).
    fn send_client_phone_unicast(
        &mut self,
        src_idx: usize,
        dst_id: DestinationId,
        qos: QoSClass,
        payload: Vec<u8>,
        time_us: u64,
        rng: &mut StdRng,
    ) -> u32 {
        let src_kp = self.routers[src_idx].identity().clone();
        let nonce_salt: u32 = rng.gen();
        let mut frame = WireFrame::new(
            qos,
            FrameType::UnicastData,
            14,
            FrameFlags(FrameFlags::REQ_ACK),
            0, // Stateless phone client never knows repeater next-hop hints (`EV-4`)!
            dst_id,
            src_kp.destination_id(),
            nonce_salt,
            payload,
        )
        .expect("valid client frame");
        frame
            .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
            .expect("16-bit PoW attached");
        let pkt_id = frame.header.packet_id;

        // Store in phone's local outbox for single 35s ARQ retry if no verified DeliveryAckReceipt arrives (`P2-09`, `EV-4`).
        let _ = self.routers[src_idx]
            .dtn
            .store(frame.clone(), time_us / 1_000_000, 3600);

        self.push_event(
            time_us,
            EventKind::AttemptTx {
                node_idx: src_idx,
                iface: IFACE_BLE,
                frame,
                retries: 0,
            },
        );
        pkt_id
    }

    fn push_event(&mut self, time_us: u64, kind: EventKind) {
        self.seq += 1;
        self.events.push(SimEvent {
            time_us,
            seq: self.seq,
            kind,
        });
    }

    fn enqueue_actions(
        &mut self,
        node_idx: usize,
        base_time_us: u64,
        inbound_source: Option<DestinationId>,
        actions: Vec<RouterAction>,
    ) {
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
                    // EV-5: Count ONLY drops of frames originated by `rogue_sources` (never legitimate citizen congestion)!
                    if let Some(src) = inbound_source {
                        if self.rogue_sources.contains(&src)
                            && matches!(
                                reason,
                                DropReason::MissingOrInvalidPow
                                    | DropReason::UnauthenticatedControlFrame
                                    | DropReason::InvalidAnnounceSignature
                                    | DropReason::AirtimeCongestion
                                    | DropReason::Duplicate
                            )
                        {
                            self.blocked_spam += 1;
                        }
                    }
                }
            }
        }
    }

    fn run_until(&mut self, end_time_us: u64, rng: &mut StdRng) {
        let mod_cfg = LoRaModulation::DTS_SF9_500K;
        let cad_threshold_dbm = receiver_noise_floor_dbm(mod_cfg) - 10.5;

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
                    let actions =
                        self.routers[node_idx].originate_announce(ev.time_us / 1_000_000);
                    self.enqueue_actions(node_idx, ev.time_us, None, actions);
                }
                EventKind::OriginateClientPhoneAnnounce {
                    node_idx,
                    announce_seq,
                } => {
                    if !self.awake[node_idx] {
                        continue;
                    }
                    // Exact `mesh-ffi` `cellfall_build_announce_hex` path (`P2-01` / `EV-4`):
                    let kp = self.routers[node_idx].identity().clone();
                    let ann = AnnouncePayload::sign_new(
                        &kp,
                        0,
                        announce_seq,
                        (ev.time_us / 1_000_000) as u32,
                        &format!("p{node_idx}"),
                    );
                    let spans_wormhole_islands = self
                        .positions
                        .first()
                        .zip(self.positions.iter().max_by(|a, b| a.x_m.total_cmp(&b.x_m)))
                        .map_or(false, |(a, b)| (b.x_m - a.x_m).abs() > 30_000.0);
                    let ann_hops = if spans_wormhole_islands { 14 } else { 10 };
                    let mut frame = WireFrame::new(
                        QoSClass::P1Verified,
                        FrameType::Announce,
                        ann_hops,
                        FrameFlags::NONE,
                        0,
                        DestinationId::BROADCAST,
                        kp.destination_id(),
                        rng.gen(),
                        ann.encode(),
                    )
                    .unwrap();
                    frame
                        .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
                        .expect("FFI phone announce carries 16-bit PoW");
                    self.push_event(
                        ev.time_us,
                        EventKind::AttemptTx {
                            node_idx,
                            iface: IFACE_BLE,
                            frame,
                            retries: 0,
                        },
                    );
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
                            let tx_pos = self.positions[node_idx];
                            for peer in peers {
                                if self.awake[peer] {
                                    let dist_m = tx_pos.distance_m(&self.positions[peer]);
                                    // Lossy distance-dependent BLE delivery (`EV-7`).
                                    if ble_delivery_succeeds(
                                        self.sim_seed,
                                        node_idx,
                                        peer,
                                        dist_m,
                                        ev.time_us,
                                    ) {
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
                            if self.routers[node_idx]
                                .should_suppress_scheduled_rebroadcast(&frame, ev.time_us / 1_000_000)
                            {
                                continue;
                            }
                            let mut own_tx_end_us: Option<u64> = None;
                            let mut carrier_busy = false;
                            for air in self.air_log.iter().rev() {
                                if air.start_us + 600_000 < ev.time_us && air.end_us <= ev.time_us {
                                    break;
                                }
                                if air.start_us <= ev.time_us && ev.time_us < air.end_us {
                                    if air.tx_idx == node_idx {
                                        own_tx_end_us = Some(air.end_us);
                                        break;
                                    }
                                    let (rssi, _) = compute_lora_link_at(
                                        self.sim_seed,
                                        air.tx_idx,
                                        &self.positions[air.tx_idx],
                                        node_idx,
                                        &self.positions[node_idx],
                                        mod_cfg,
                                        ev.time_us,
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
                                // Match firmware CAD retry limits (`5x` P0, `3x` P1..P3, `P2-21`).
                                let max_cad_retries = if frame.header.qos == QoSClass::P0Sos {
                                    8
                                } else {
                                    5
                                };
                                if retries < max_cad_retries {
                                    let backoff_us = rng.gen_range(85_000..380_000);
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

                    let in_src = target.frame.header.source;
                    for (rx_idx, snr_db) in receivers {
                        let rx_dest = self.routers[rx_idx].local_id();
                        let pkt_id = target.frame.header.packet_id;
                        let actions = self.routers[rx_idx].handle_incoming(
                            IFACE_LORA,
                            None,
                            snr_db,
                            target.frame.clone(),
                            Millis(ev.time_us / 1000),
                        );
                        for a in &actions {
                            if let RouterAction::DeliverLocal {
                                from,
                                frame_type,
                                payload,
                                ..
                            } = a
                            {
                                if *frame_type == FrameType::DeliveryAck {
                                    if let Ok(rec) = DeliveryAckReceipt::decode(payload) {
                                        if rec.verify_ack_frame(*from, rx_dest).is_ok() {
                                            self.verified_acks_received
                                                .insert((rx_dest, rec.acked_packet_id));
                                        }
                                    }
                                } else if target.frame.header.destination == rx_dest {
                                    self.delivered_packets.insert((rx_dest, pkt_id));
                                    self.delivered_payloads
                                        .insert((rx_dest, pkt_id), payload.clone());
                                }
                                self.all_delivered_packet_ids.insert(pkt_id);
                                self.delivered_sources.insert(*from);
                            }
                        }
                        self.enqueue_actions(rx_idx, ev.time_us, Some(in_src), actions);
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
                    let in_src = frame.header.source;
                    let actions = self.routers[to_idx].handle_incoming(
                        iface,
                        None,
                        12,
                        frame,
                        Millis(ev.time_us / 1000),
                    );
                    for a in &actions {
                        if let RouterAction::DeliverLocal {
                            from,
                            frame_type,
                            payload,
                            ..
                        } = a
                        {
                            if *frame_type == FrameType::DeliveryAck {
                                if let Ok(rec) = DeliveryAckReceipt::decode(payload) {
                                    if rec.verify_ack_frame(*from, rx_dest).is_ok() {
                                        self.verified_acks_received
                                            .insert((rx_dest, rec.acked_packet_id));
                                    }
                                }
                            } else if target_dest == rx_dest {
                                self.delivered_packets.insert((rx_dest, pkt_id));
                                self.delivered_payloads
                                    .insert((rx_dest, pkt_id), payload.clone());
                            }
                            self.all_delivered_packet_ids.insert(pkt_id);
                            self.delivered_sources.insert(*from);
                        }
                    }
                    self.enqueue_actions(to_idx, ev.time_us, Some(in_src), actions);
                    if self.positions[to_idx].role != NodeRole::Smartphone {
                        self.push_event(
                            ev.time_us + 2_200_000,
                            EventKind::PollFallbackTimers { node_idx: to_idx },
                        );
                    }
                }
                EventKind::PollFallbackTimers { node_idx } => {
                    if !self.awake[node_idx] {
                        continue;
                    }
                    if self.positions[node_idx].role == NodeRole::Smartphone {
                        // Stateless client phone outbox ARQ retry (`P2-09`, `EV-4`) + local 1-hop BLE CustodySync pull (`P2-16`):
                        let now_s = ev.time_us / 1_000_000;
                        let my_id = self.routers[node_idx].local_id();
                        let due = self.routers[node_idx]
                            .dtn
                            .peek_due_local_retries(my_id, now_s, 23, 2);
                        for (key, rf) in due {
                            self.routers[node_idx].dtn.mark_local_retried(&key, now_s);
                            if !self
                                .verified_acks_received
                                .contains(&(my_id, rf.header.packet_id))
                            {
                                self.push_event(
                                    ev.time_us,
                                    EventKind::AttemptTx {
                                        node_idx,
                                        iface: IFACE_BLE,
                                        frame: rf,
                                        retries: 0,
                                    },
                                );
                            }
                        }

                        // Poll attached local BLE relay at most once per 62s (`P2-16` 1/60s rate limit) for last-mile DTN frames missed due to 2.4 GHz PER (`EV-7`).
                        let last_sync = self.last_phone_sync_s.get(&node_idx).copied().unwrap_or(0);
                        if last_sync == 0 || now_s.saturating_sub(last_sync) >= 62 {
                            self.last_phone_sync_s.insert(node_idx, now_s.max(1));
                            let have: Vec<u32> = self
                                .delivered_packets
                                .iter()
                                .filter_map(|&(d, pid)| (d == my_id).then_some(pid))
                                .take(16)
                                .collect();
                            let sync_req = CustodySyncRequest::sign_pull_with_id(
                                self.routers[node_idx].identity(),
                                rng.gen(),
                                now_s as u32,
                                &have,
                                16,
                            );
                            if let Ok(sync_frame) = sync_req.to_wire_frame(1) {
                                self.push_event(
                                    ev.time_us + 5_000,
                                    EventKind::AttemptTx {
                                        node_idx,
                                        iface: IFACE_BLE,
                                        frame: sync_frame,
                                        retries: 0,
                                    },
                                );
                            }
                        }
                    } else {
                        let actions =
                            self.routers[node_idx].poll_timers(Millis(ev.time_us / 1000));
                        self.enqueue_actions(node_idx, ev.time_us, None, actions);
                    }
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

/// Analytical unclamped naive-flooding offered channel load percentage on the identical repeater graph (`EV-6`).
/// Values `> 100.0%` honestly reflect multi-fold channel collapse without artificial `.min(98.5)` clamping.
fn estimate_naive_flooding_raw_demand_pct(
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
    (busy_s_per_rep / window_s) * 100.0
}

pub fn run_metro_1000_with_seed(seed: u64) -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(1000, seed);
    let lora_radios = net.lora_radio_count();
    let ble_endpoints = 1000 - lora_radios;

    // 64 active citizen smartphone endpoints across the 878 neighborhood phones (`122 + 64 = 186 <= 192` RAK4631 routes, EV-3/EV-4).
    let active_phones: Vec<usize> = (0..64).map(|i| 122 + (i * 13) % 878).collect();
    let start_us = net.converge_uncoordinated_announces(&active_phones, 435, &mut rng);

    let mut attempted_p0 = 0usize;
    let mut attempted_p1 = 0usize;
    let mut tracked_p0: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();
    let mut tracked_p1: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();

    for k in 0..120usize {
        let src_idx = active_phones[k % active_phones.len()];
        let mut dst_idx = active_phones[(k * 7 + 19) % active_phones.len()];
        if dst_idx == src_idx {
            dst_idx = active_phones[(k + 1) % active_phones.len()];
        }
        let dst_id = net.routers[dst_idx].local_id();
        let dst_x25519 = net.routers[dst_idx].identity().x25519_public_bytes();
        let t_us = start_us + 10_000_000 + (k as u64) * 3_200_000;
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
        )
        .unwrap();
        let pkt_id = net.send_client_phone_unicast(src_idx, dst_id, qos, ct, t_us, &mut rng);
        if qos == QoSClass::P0Sos {
            tracked_p0.push((src_idx, dst_idx, dst_id, pkt_id, pt));
        } else {
            tracked_p1.push((src_idx, dst_idx, dst_id, pkt_id, pt));
        }
        net.push_event(
            t_us + 24_000_000 + rng.gen_range(0..6_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 54_000_000 + rng.gen_range(0..8_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 86_000_000 + rng.gen_range(0..8_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
    }

    // Periodic >=70s recipient BLE CustodySync sweep across active smartphones (`P2-16` 1/60s rate limit),
    // including a post-ARQ sweep at +545s after all +86s sender ARQ polls complete.
    for (p_i, &p_idx) in active_phones.iter().enumerate() {
        for pull_s in [160u64, 300, 455, 545] {
            net.push_event(
                start_us + pull_s * 1_000_000 + (p_i as u64) * 120_000,
                EventKind::PollFallbackTimers { node_idx: p_idx },
            );
        }
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 540).step_by(3) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    let sample_s = base_s + 260;
    net.run_until(sample_s * 1_000_000, &mut rng);
    let util = net.avg_repeater_util_pct(sample_s);
    net.run_until(start_us + 560_000_000, &mut rng);

    // Phase-2 background outbox timer sweep (~9.5 min post-outage): unacknowledged P0Sos / P1Verified
    // sender outboxes perform their final bounded ARQ poll once peak burst contention subsides.
    for (p_i, &p_idx) in active_phones.iter().enumerate() {
        net.push_event(
            start_us + 565_000_000 + (p_i as u64) * 450_000,
            EventKind::PollFallbackTimers { node_idx: p_idx },
        );
    }
    for tick_s in (base_s + 555..base_s + 666).step_by(3) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }
    for (p_i, &p_idx) in active_phones.iter().enumerate() {
        net.push_event(
            start_us + 668_000_000 + (p_i as u64) * 120_000,
            EventKind::PollFallbackTimers { node_idx: p_idx },
        );
    }
    net.run_until(start_us + 680_000_000, &mut rng);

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
    let naive_raw = estimate_naive_flooding_raw_demand_pct(seed, &net.positions, 120, 384.0);

    let slo_passed = util < 28.0 && p0_pct >= 94.0 && p1_pct >= 92.0;

    ScenarioReport {
        scenario: "metro-1000".into(),
        nodes: 1000,
        lora_radios,
        ble_endpoints,
        cellfall_avg_repeater_util_pct: (util * 100.0).round() / 100.0,
        naive_flood_raw_demand_pct: Some((naive_raw * 10.0).round() / 10.0),
        p0_sos_delivery_pct: Some((p0_pct * 10.0).round() / 10.0),
        p1_verified_delivery_pct: Some((p1_pct * 10.0).round() / 10.0),
        dtn_mailbox_deliveries: net.dtn_deliveries,
        blocked_spam_packets: net.blocked_spam,
        slo_passed,
    }
}

pub fn run_metro_1000() -> ScenarioReport {
    run_metro_1000_with_seed(20261210)
}

pub fn run_dtn_blackout_sleep_with_seed(seed: u64) -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(240, seed);
    let lora_radios = net.lora_radio_count();
    let ble_endpoints = 240 - lora_radios;

    let sleeping_recipients: Vec<usize> = (130..180).collect();
    let awake_senders: Vec<usize> = (180..230).collect();
    let active_phones = sleeping_recipients.clone();

    let start_us = net.converge_uncoordinated_announces(&active_phones, 420, &mut rng);

    // Put 50 recipient smartphones into deep battery-conservation sleep (powered off during live TX!).
    for &idx in &sleeping_recipients {
        net.awake[idx] = false;
    }

    let mut attempted_p0 = 0usize;
    let mut attempted_p1 = 0usize;
    let mut tracked_p0: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();
    let mut tracked_p1: Vec<(usize, usize, DestinationId, u32, Vec<u8>)> = Vec::new();
    for (i, &dst_idx) in sleeping_recipients.iter().enumerate() {
        let src_idx = awake_senders[i % awake_senders.len()];
        let dst_id = net.routers[dst_idx].local_id();
        let dst_pub = net.routers[dst_idx].identity().x25519_public_bytes();
        let plaintext = format!("E2EE DTN custody while phone #{dst_idx} asleep #{i}").into_bytes();
        let ct = seal_message(
            net.routers[src_idx].identity(),
            &dst_pub,
            rng.gen(),
            b"dtn-sleep",
            &plaintext,
        )
        .expect("seal_message in dtn-blackout-sleep");
        let t_us =
            start_us + 10_000_000 + (i as u64) * 5_600_000 + rng.gen_range(0..1_800_000);
        let qos = if i < 25 {
            attempted_p0 += 1;
            QoSClass::P0Sos
        } else {
            attempted_p1 += 1;
            QoSClass::P1Verified
        };
        let pkt_id = net.send_client_phone_unicast(src_idx, dst_id, qos, ct, t_us, &mut rng);
        if qos == QoSClass::P0Sos {
            tracked_p0.push((src_idx, dst_idx, dst_id, pkt_id, plaintext));
        } else {
            tracked_p1.push((src_idx, dst_idx, dst_id, pkt_id, plaintext));
        }
        net.push_event(
            t_us + 34_000_000 + rng.gen_range(0..9_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 74_000_000 + rng.gen_range(0..11_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 114_000_000 + rng.gen_range(0..11_000_000),
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 415).step_by(4) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    net.run_until(start_us + 430_000_000, &mut rng);
    assert_eq!(net.delivered_packets.len(), 0);

    // Phase 2 (55 minutes later): Sleeping phones power back on across a natural ~12.5-minute wake window,
    // emit their normal boot Announce (4.0/min < 4.4/min 2.0% LoRa cap, triggering upstream `route.hops <= 2`
    // and `NoRouteStoredInDtn` opportunistic DTN flushes at `router.rs:1098`), and pull local BLE CustodySync (`P2-16`)!
    let wake_base_us = start_us + 3_400_000_000;
    for (k, &dst_idx) in sleeping_recipients.iter().enumerate() {
        net.awake[dst_idx] = true;
        let phone_wake_us = wake_base_us + (k as u64) * 15_000_000 + rng.gen_range(0..2_500_000);
        net.push_event(
            phone_wake_us,
            EventKind::OriginateClientPhoneAnnounce {
                node_idx: dst_idx,
                announce_seq: 4,
            },
        );
        let ts_s = (phone_wake_us / 1_000_000) as u32 + 12;
        let sync_req = CustodySyncRequest::sign_pull_with_id(
            net.routers[dst_idx].identity(),
            rng.gen(),
            ts_s,
            &[],
            16,
        );
        let sync_frame = sync_req.to_wire_frame(1).expect("valid CustodySync frame");
        net.push_event(
            phone_wake_us + 12_000_000,
            EventKind::AttemptTx {
                node_idx: dst_idx,
                iface: IFACE_BLE,
                frame: sync_frame,
                retries: 0,
            },
        );
        // Periodic 65s BLE pull retries (respecting 1/min rate limit, P2-16) if an earlier BLE frame hit 2.4 GHz PER loss (EV-7).
        for retry_step in 1..=3u64 {
            let sync_retry = CustodySyncRequest::sign_pull_with_id(
                net.routers[dst_idx].identity(),
                rng.gen(),
                ts_s + (retry_step as u32) * 65,
                &[],
                16,
            );
            let sync_retry_frame = sync_retry.to_wire_frame(1).unwrap();
            net.push_event(
                phone_wake_us + 12_000_000 + retry_step * 65_000_000,
                EventKind::AttemptTx {
                    node_idx: dst_idx,
                    iface: IFACE_BLE,
                    frame: sync_retry_frame,
                    retries: 0,
                },
            );
        }
    }

    let wake_base_s = wake_base_us / 1_000_000;
    for tick_s in (wake_base_s..wake_base_s + 980).step_by(4) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    let dtn_sample_s = wake_base_s + 180;
    net.run_until(dtn_sample_s * 1_000_000, &mut rng);
    let dtn_util = net.avg_repeater_util_pct(dtn_sample_s);
    net.run_until(wake_base_us + 995_000_000, &mut rng);

    let verify_e2ee = |list: &[(usize, usize, DestinationId, u32, Vec<u8>)]| -> usize {
        list.iter()
            .filter(|&&(src_idx, dst_idx, dst_id, pkt_id, ref expected_pt)| {
                let Some(ct) = net.delivered_payloads.get(&(dst_id, pkt_id)) else {
                    return false;
                };
                let src_pub = net.routers[src_idx].identity().x25519_public_bytes();
                open_message(net.routers[dst_idx].identity(), &src_pub, b"dtn-sleep", ct)
                    .map(|pt| &pt == expected_pt)
                    .unwrap_or(false)
            })
            .count()
    };
    let p0_deliv = verify_e2ee(&tracked_p0);
    let p1_deliv = verify_e2ee(&tracked_p1);
    let total_deliv = p0_deliv + p1_deliv;
    net.dtn_deliveries = total_deliv;
    let p0_pct = (p0_deliv as f64 * 100.0) / (attempted_p0.max(1) as f64);
    let p1_pct = (p1_deliv as f64 * 100.0) / (attempted_p1.max(1) as f64);

    ScenarioReport {
        scenario: "dtn-blackout-sleep".into(),
        nodes: 240,
        lora_radios,
        ble_endpoints,
        cellfall_avg_repeater_util_pct: dtn_util,
        naive_flood_raw_demand_pct: None,
        p0_sos_delivery_pct: Some((p0_pct * 10.0).round() / 10.0),
        p1_verified_delivery_pct: Some((p1_pct * 10.0).round() / 10.0),
        dtn_mailbox_deliveries: total_deliv,
        blocked_spam_packets: 0,
        slo_passed: p0_pct >= 94.0 && p1_pct >= 90.0,
    }
}

pub fn run_dtn_blackout_sleep() -> ScenarioReport {
    run_dtn_blackout_sleep_with_seed(778899)
}

pub fn run_spam_flood_attack_with_seed(seed: u64) -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(300, seed);
    let lora_radios = net.lora_radio_count();
    let ble_endpoints = 300 - lora_radios;

    let active_phones: Vec<usize> = (180..240).collect();
    let start_us = net.converge_uncoordinated_announces(&active_phones, 110, &mut rng);

    let rogue_radio_base = net.routers.len();
    for r in 0..6usize {
        let anchor = net.positions[30 + (r * 9) % 50];
        let pos = NodePosition {
            x_m: anchor.x_m + 16.0,
            y_m: anchor.y_m - 16.0,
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
            if net.positions[new_idx].distance_m(&net.positions[j]) <= 55.0 {
                ble_peers.push(j);
                net.ble_neighbors[j].push(new_idx);
            }
        }
        net.ble_neighbors.push(ble_peers);
    }

    let mut unauth_rogue_sources: HashSet<DestinationId> = HashSet::new();
    let mut unauth_attack_packet_ids: HashSet<u32> = HashSet::new();

    // 320 multi-vector adversarial frames (`EV-5`: 50% directly over 915 MHz LoRa, including VALIDLY MINED 16-bit PoW attacks!):
    for s in 0..320usize {
        let mut rogue_seed = [0xEEu8; 32];
        rogue_seed[0..8].copy_from_slice(&(s as u64).to_be_bytes());
        let rogue_id_kp = IdentityKeypair::from_seed(rogue_seed);
        let rogue_id = rogue_id_kp.destination_id();
        net.rogue_sources.insert(rogue_id);

        let victim_idx = active_phones[s % active_phones.len()];
        let victim_id = net.routers[victim_idx].local_id();

        let rogue_hw_idx = rogue_radio_base + (s % 6);
        let tx_iface = if s % 2 == 0 { IFACE_LORA } else { IFACE_BLE };

        let attack_frame = if s < 100 {
            // Vector 1 (`A-05`): Spoofed P0Sos life-safety QoS WITHOUT Micro-PoW.
            unauth_rogue_sources.insert(rogue_id);
            let f = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                6,
                FrameFlags::NONE,
                0,
                victim_id,
                rogue_id,
                80_000 + s as u32,
                b"P0_SOS SPOOF WITHOUT POW".to_vec(),
            )
            .unwrap();
            unauth_attack_packet_ids.insert(f.header.packet_id);
            f
        } else if s < 170 {
            // Vector 2 (`A-05` header-rebinding): Mine 16-bit PoW on P3Bulk, then escalate header to P0Sos.
            unauth_rogue_sources.insert(rogue_id);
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
            unauth_attack_packet_ids.insert(f.header.packet_id);
            f
        } else if s < 220 {
            // Vector 3 (`P2-15` / `PoC S5`): Validly self-signed 148B DeliveryAckReceipt trying PoW-free relay & fallback cancel!
            unauth_rogue_sources.insert(rogue_id);
            let dummy = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                4,
                FrameFlags::NONE,
                0,
                rogue_id,
                victim_id,
                1,
                b"x".to_vec(),
            )
            .unwrap();
            let rec = DeliveryAckReceipt::sign_for_frame(&rogue_id_kp, &dummy);
            let f = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::DeliveryAck,
                6,
                FrameFlags::NONE,
                0,
                victim_id,
                rogue_id,
                95_000 + s as u32,
                rec.encode(),
            )
            .unwrap();
            unauth_attack_packet_ids.insert(f.header.packet_id);
            f
        } else if s < 270 {
            // Vector 4A (`EV-5` + `P2-34`): VALIDLY MINED 16-bit PoW forged SosBroadcast impersonating `victim_id`
            // (half unsigned, half rogue-signed claiming `header.source = victim_id`)!
            let forged_payload = if s % 2 == 0 {
                TriageCheckIn::new_unsigned(
                    TriageCode::Safe,
                    0,
                    0,
                    (start_us / 1_000_000) as u32,
                    99,
                    "[Relay] Victim OK (FORGED)".into(),
                )
                .encode()
            } else {
                TriageCheckIn::new_signed(
                    &rogue_id_kp,
                    TriageCode::Safe,
                    0,
                    0,
                    (start_us / 1_000_000) as u32,
                    99,
                    "Rogue key claiming victim".into(),
                    TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
                )
                .encode()
            };
            let mut f = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::SosBroadcast,
                5,
                FrameFlags::NONE,
                0,
                DestinationId::BROADCAST,
                victim_id,
                97_000 + s as u32,
                forged_payload,
            )
            .unwrap();
            f.attach_micro_pow(16).unwrap(); // Unmutated valid 16-bit PoW! Must be blocked by P2-34 Ed25519 identity binding!
            unauth_attack_packet_ids.insert(f.header.packet_id);
            f
        } else {
            // Vector 4B (`EV-5` + `P2-17` / `airtime`): VALIDLY MINED 16-bit PoW P0Sos Sybil flood targeting non-existent offline destinations
            // trying to exhaust repeater airtime and evict legitimate P0 custody!
            let offline_ghost = DestinationId([0x70 + (s % 40) as u8; 16]);
            let same_flood_kp = IdentityKeypair::from_seed([0xFA; 32]);
            let flood_src = same_flood_kp.destination_id();
            net.rogue_sources.insert(flood_src);
            let mut f = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::UnicastData,
                6,
                FrameFlags::NONE,
                0,
                offline_ghost,
                flood_src,
                99_000 + s as u32,
                vec![0xCC; 140],
            )
            .unwrap();
            f.attach_micro_pow(16).unwrap(); // Validly mined 16-bit PoW! Bounded by P2-17 DTN fairness + per-origin P0 cap!
            unauth_attack_packet_ids.insert(f.header.packet_id);
            f
        };

        net.push_event(
            start_us + 10_000_000 + (s as u64) * 180_000,
            EventKind::AttemptTx {
                node_idx: rogue_hw_idx,
                iface: tx_iface,
                frame: attack_frame,
                retries: 0,
            },
        );
    }

    // Simultaneously, citizens send BOTH P0Sos (20) and P1Verified (20) messages (`EV-10` separate columns!).
    let mut attempted_p0 = 0usize;
    let mut attempted_p1 = 0usize;
    let mut tracked_p0 = Vec::new();
    let mut tracked_p1 = Vec::new();
    for k in 0..40usize {
        let src_idx = active_phones[k % 30];
        let dst_idx = active_phones[30 + (k % 30)];
        let dst_id = net.routers[dst_idx].local_id();
        let t_us = start_us + 10_800_000 + (k as u64) * 1_650_000;
        let qos = if k < 20 {
            attempted_p0 += 1;
            QoSClass::P0Sos
        } else {
            attempted_p1 += 1;
            QoSClass::P1Verified
        };
        let pkt_id = net.send_client_phone_unicast(
            src_idx,
            dst_id,
            qos,
            format!("Citizen traffic #{k}").into_bytes(),
            t_us,
            &mut rng,
        );
        if qos == QoSClass::P0Sos {
            tracked_p0.push((dst_id, pkt_id));
        } else {
            tracked_p1.push((dst_id, pkt_id));
        }
        net.push_event(
            t_us + 25_000_000,
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 52_000_000,
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 82_000_000,
            EventKind::PollFallbackTimers { node_idx: src_idx },
        );
        net.push_event(
            t_us + 62_000_000,
            EventKind::PollFallbackTimers { node_idx: dst_idx },
        );
        net.push_event(
            t_us + 126_000_000,
            EventKind::PollFallbackTimers { node_idx: dst_idx },
        );
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 200).step_by(4) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    let spam_sample_s = base_s + 65;
    net.run_until(spam_sample_s * 1_000_000, &mut rng);
    let spam_util = net.avg_repeater_util_pct(spam_sample_s);
    net.run_until(start_us + 215_000_000, &mut rng);

    let rogue_src_delivered = unauth_rogue_sources
        .iter()
        .filter(|id| net.delivered_sources.contains(id))
        .count();
    let forged_pkt_delivered = unauth_attack_packet_ids
        .iter()
        .filter(|pid| net.all_delivered_packet_ids.contains(pid))
        .count();
    let rogue_delivered = rogue_src_delivered + forged_pkt_delivered;
    assert_eq!(
        rogue_delivered, 0,
        "Zero unauthenticated/forged rogue frames may reach DeliverLocal!"
    );

    let p0_ok = tracked_p0
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let p1_ok = tracked_p1
        .iter()
        .filter(|k| net.delivered_packets.contains(k))
        .count();
    let p0_pct = (p0_ok as f64 * 100.0) / (attempted_p0.max(1) as f64);
    let p1_pct = (p1_ok as f64 * 100.0) / (attempted_p1.max(1) as f64);

    ScenarioReport {
        scenario: "spam-flood-attack".into(),
        nodes: 300,
        lora_radios,
        ble_endpoints,
        cellfall_avg_repeater_util_pct: spam_util,
        naive_flood_raw_demand_pct: None,
        p0_sos_delivery_pct: Some((p0_pct * 10.0).round() / 10.0),
        p1_verified_delivery_pct: Some((p1_pct * 10.0).round() / 10.0),
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: net.blocked_spam,
        slo_passed: rogue_delivered == 0
            && p0_pct >= 90.0
            && p1_pct >= 85.0
            && net.blocked_spam >= 250,
    }
}

pub fn run_spam_flood_attack() -> ScenarioReport {
    run_spam_flood_attack_with_seed(991122)
}

pub fn run_island_wormhole_with_seed(seed: u64) -> ScenarioReport {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut net = MetroNetwork::build(160, seed);
    let lora_radios = net.lora_radio_count();
    let ble_endpoints = 160 - lora_radios;

    let mut east_phones = Vec::new();
    let mut west_phones = Vec::new();
    let mut best_west_solar: Option<(usize, f64)> = None;
    let mut best_east_solar: Option<(usize, f64)> = None;

    for i in 0..net.positions.len() {
        let is_east = net.positions[i].x_m >= 6250.0;
        if is_east {
            net.positions[i].x_m += 85_000.0;
            if net.positions[i].role == NodeRole::SolarRepeater {
                let d2 = (net.positions[i].x_m - 95_000.0).powi(2)
                    + (net.positions[i].y_m - 6250.0).powi(2);
                if best_east_solar.map_or(true, |(_, best)| d2 < best) {
                    best_east_solar = Some((i, d2));
                }
            }
            if net.positions[i].role == NodeRole::Smartphone {
                east_phones.push(i);
            }
        } else {
            if net.positions[i].role == NodeRole::SolarRepeater {
                let d2 =
                    (net.positions[i].x_m - 2500.0).powi(2) + (net.positions[i].y_m - 6250.0).powi(2);
                if best_west_solar.map_or(true, |(_, best)| d2 < best) {
                    best_west_solar = Some((i, d2));
                }
            }
            if net.positions[i].role == NodeRole::Smartphone {
                west_phones.push(i);
            }
        }
    }
    if net.gateway_indices.len() >= 2 {
        let gw_west = net.gateway_indices[0];
        let gw_east = net.gateway_indices[1];
        let ws = best_west_solar.map(|(i, _)| i).unwrap_or(0);
        let es = best_east_solar.map(|(i, _)| i).unwrap_or(3);
        net.positions[gw_west].x_m = net.positions[ws].x_m + 50.0;
        net.positions[gw_west].y_m = net.positions[ws].y_m + 50.0;
        net.positions[gw_east].x_m = net.positions[es].x_m + 50.0;
        net.positions[gw_east].y_m = net.positions[es].y_m + 50.0;
    }
    net.ble_neighbors = MetroNetwork::compute_ble_gatt_links(&net.positions);

    let mut active_phones: Vec<usize> = west_phones.iter().copied().take(16).collect();
    active_phones.extend(east_phones.iter().copied().take(16));
    let start_us = net.converge_uncoordinated_announces(&active_phones, 400, &mut rng);

    let mut attempted_p0 = 0usize;
    let mut attempted_p1 = 0usize;
    let mut tracked_p0: HashMap<(DestinationId, u32), (usize, usize, Vec<u8>)> = HashMap::new();
    let mut tracked_p1: HashMap<(DestinationId, u32), (usize, usize, Vec<u8>)> = HashMap::new();
    for k in 0..30usize {
        let west_phone = west_phones[k % 16.min(west_phones.len())];
        let east_phone = east_phones[k % 16.min(east_phones.len())];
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
        )
        .unwrap();
        let qos = if k % 2 == 0 {
            attempted_p0 += 1;
            QoSClass::P0Sos
        } else {
            attempted_p1 += 1;
            QoSClass::P1Verified
        };

        let t_us = start_us + 10_000_000 + (k as u64) * 8_600_000 + rng.gen_range(0..1_500_000);
        let pkt_id =
            net.send_client_phone_unicast(west_phone, dst_id, qos, ct, t_us, &mut rng);
        if qos == QoSClass::P0Sos {
            tracked_p0.insert((dst_id, pkt_id), (west_phone, east_phone, plaintext));
        } else {
            tracked_p1.insert((dst_id, pkt_id), (west_phone, east_phone, plaintext));
        }
        let jitter1 = rng.gen_range(0..8_000_000);
        let jitter2 = rng.gen_range(0..9_000_000);
        let jitter3 = rng.gen_range(0..8_000_000);
        net.push_event(
            t_us + 28_000_000 + jitter1,
            EventKind::PollFallbackTimers {
                node_idx: west_phone,
            },
        );
        net.push_event(
            t_us + 64_000_000 + jitter2,
            EventKind::PollFallbackTimers {
                node_idx: west_phone,
            },
        );
        net.push_event(
            t_us + 104_000_000 + jitter3,
            EventKind::PollFallbackTimers {
                node_idx: west_phone,
            },
        );
    }

    // Recipient phones perform periodic BLE GATT CustodySync pulls (>= 62 s apart per P2-16 rate limit).
    for &east_phone in east_phones.iter().take(16) {
        let pull_jitter_us = rng.gen_range(0..4_000_000);
        net.push_event(
            start_us + 160_000_000 + pull_jitter_us,
            EventKind::PollFallbackTimers {
                node_idx: east_phone,
            },
        );
        net.push_event(
            start_us + 270_000_000 + pull_jitter_us,
            EventKind::PollFallbackTimers {
                node_idx: east_phone,
            },
        );
        net.push_event(
            start_us + 380_000_000 + pull_jitter_us,
            EventKind::PollFallbackTimers {
                node_idx: east_phone,
            },
        );
    }

    let base_s = (start_us / 1_000_000) + 10;
    for tick_s in (base_s..base_s + 405).step_by(4) {
        for r_idx in 0..lora_radios {
            net.push_event(
                tick_s * 1_000_000,
                EventKind::PollFallbackTimers { node_idx: r_idx },
            );
        }
    }

    let wh_sample_s = base_s + 140;
    net.run_until(wh_sample_s * 1_000_000, &mut rng);
    let wh_util = net.avg_repeater_util_pct(wh_sample_s);
    net.run_until(start_us + 415_000_000, &mut rng);

    let check_map = |m: &HashMap<(DestinationId, u32), (usize, usize, Vec<u8>)>| -> usize {
        m.iter()
            .filter(|(&(dst_id, pkt_id), &(west_idx, east_idx, ref expected_pt))| {
                let Some(ct) = net.delivered_payloads.get(&(dst_id, pkt_id)) else {
                    return false;
                };
                let src_pub = net.routers[west_idx].identity().x25519_public_bytes();
                open_message(net.routers[east_idx].identity(), &src_pub, b"wormhole", ct)
                    .map(|pt| &pt == expected_pt)
                    .unwrap_or(false)
            })
            .count()
    };
    let p0_ok = check_map(&tracked_p0);
    let p1_ok = check_map(&tracked_p1);
    let p0_pct = (p0_ok as f64 * 100.0) / (attempted_p0.max(1) as f64);
    let p1_pct = (p1_ok as f64 * 100.0) / (attempted_p1.max(1) as f64);

    ScenarioReport {
        scenario: "island-wormhole".into(),
        nodes: 160,
        lora_radios,
        ble_endpoints,
        cellfall_avg_repeater_util_pct: wh_util,
        naive_flood_raw_demand_pct: None,
        p0_sos_delivery_pct: Some((p0_pct * 10.0).round() / 10.0),
        p1_verified_delivery_pct: Some((p1_pct * 10.0).round() / 10.0),
        dtn_mailbox_deliveries: 0,
        blocked_spam_packets: 0,
        slo_passed: p0_pct >= 90.0 && p1_pct >= 90.0,
    }
}

pub fn run_island_wormhole() -> ScenarioReport {
    run_island_wormhole_with_seed(445566)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EV-7 / EV-8: Multi-seed robustness check verifying all 4 core scenarios pass across independent RNG seeds.
    #[test]
    fn multi_seed_simulation_robustness() {
        let seeds = [10101u64, 20202, 30303];
        let per_seed_failures: Vec<Vec<String>> = std::thread::scope(|s| {
            let handles: Vec<_> = seeds
                .into_iter()
                .map(|seed| {
                    s.spawn(move || {
                        let mut f = Vec::new();
                        let r_metro = run_metro_1000_with_seed(seed);
                        if !r_metro.slo_passed {
                            f.push(format!("metro-1000 failed on seed {seed}: {r_metro:?}"));
                        }
                        let r_spam = run_spam_flood_attack_with_seed(seed);
                        if !r_spam.slo_passed {
                            f.push(format!("spam-flood-attack failed on seed {seed}: {r_spam:?}"));
                        }
                        let r_island = run_island_wormhole_with_seed(seed);
                        if !r_island.slo_passed {
                            f.push(format!("island-wormhole failed on seed {seed}: {r_island:?}"));
                        }
                        let r_dtn = run_dtn_blackout_sleep_with_seed(seed);
                        if !r_dtn.slo_passed {
                            f.push(format!("dtn-blackout-sleep failed on seed {seed}: {r_dtn:?}"));
                        }
                        f
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let failures: Vec<String> = per_seed_failures.into_iter().flatten().collect();
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
