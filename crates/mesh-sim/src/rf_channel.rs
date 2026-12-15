use mesh_core::airtime::LoRaModulation;
use mesh_core::wire::WireFrame;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeRole {
    SolarRepeater,
    PortalRelay,
    Smartphone,
    StarlinkGateway,
}

#[derive(Debug, Clone, Copy)]
pub struct NodePosition {
    pub x_m: f64,
    pub y_m: f64,
    pub elevation_m: f64,
    pub role: NodeRole,
}

impl NodePosition {
    pub fn distance_m(&self, other: &Self) -> f64 {
        let dx = self.x_m - other.x_m;
        let dy = self.y_m - other.y_m;
        let dz = self.elevation_m - other.elevation_m;
        (dx * dx + dy * dy + dz * dz).sqrt()
    }
}

/// Bandwidth-matched SX1262 receiver thermal noise floor (`-174 dBm/Hz + 10*log10(BW) + 5.5 dB NF`).
/// - `500 kHz` (`DTS_SF9_500K`): `-174 + 57.0 + 5.5 = -111.5 dBm` (`E-04`, `EV-7`).
pub fn receiver_noise_floor_dbm(modulation: LoRaModulation) -> f64 {
    let bw_hz = (modulation.bandwidth_hz.max(1)) as f64;
    -174.0 + 10.0 * bw_hz.log10() + 5.5
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Symmetric deterministic spatial log-normal shadowing `X_sigma ~ N(0, sigma^2)` (`sigma = 6.0 dB`)
/// keyed by `(sim_seed, min(a, b), max(a, b))` so static terrain reciprocity holds (`E-04`).
pub fn symmetric_shadowing_db(sim_seed: u64, idx_a: usize, idx_b: usize) -> f64 {
    if idx_a == idx_b {
        return 0.0;
    }
    let (lo, hi) = if idx_a < idx_b {
        (idx_a as u64, idx_b as u64)
    } else {
        (idx_b as u64, idx_a as u64)
    };
    let h1 = splitmix64(sim_seed ^ (lo.wrapping_mul(0x517C_C1B7_2722_0A95)) ^ hi);
    let h2 = splitmix64(h1 ^ 0xD6E8_FEB8_6659_FD93);

    let u1 = (((h1 >> 11) as f64) + 1.0) / ((1u64 << 53) as f64 + 1.0);
    let u2 = ((h2 >> 11) as f64) / ((1u64 << 53) as f64);
    let z0 = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    let sigma_db = 6.0;
    (z0 * sigma_db).clamp(-18.0, 18.0)
}

/// SX1262 PA ramp + PLL / RF switch RX<->TX turnaround guard (`1.5 ms`, `EV-5`).
pub const HALF_DUPLEX_TURNAROUND_US: u64 = 1_500;
/// Imperfect CAD preamble-lock latency (`1.5 ms`): two transmitters starting within `< 1.5 ms` cannot carrier-sense each other (`EV-5`).
pub const CAD_BLIND_WINDOW_US: u64 = 1_500;

/// Deterministic per-packet Rician complex-envelope multipath fading (`K = 4.5` linear, unit mean power, `E12` / `EV-4`)
/// keyed by `(sim_seed, tx_idx, rx_idx, packet_time_us)`:
/// `P = (sqrt(K/(K+1)) + sigma * N1)^2 + (sigma * N2)^2` with `sigma = sqrt(1 / (2*(K+1)))`, converted via `10 * log10(P)`.
pub fn per_packet_fading_db(sim_seed: u64, tx_idx: usize, rx_idx: usize, time_us: u64) -> f64 {
    if time_us == 0 || tx_idx == rx_idx {
        return 0.0;
    }
    let mix = sim_seed
        ^ ((tx_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ ((rx_idx as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9))
        ^ (time_us / 500);
    let h1 = splitmix64(mix);
    let h2 = splitmix64(h1 ^ 0x94D0_49BB_1331_11EB);
    let u1 = (((h1 >> 11) as f64) + 1.0) / ((1u64 << 53) as f64 + 1.0);
    let u2 = ((h2 >> 11) as f64) / ((1u64 << 53) as f64);
    let r = (-2.0 * u1.ln()).sqrt();
    let theta = 2.0 * std::f64::consts::PI * u2;
    let n1 = r * theta.cos();
    let n2 = r * theta.sin();

    let k_factor = 4.5_f64;
    let los_amp = (k_factor / (k_factor + 1.0)).sqrt();
    let scatter_sigma = (1.0 / (2.0 * (k_factor + 1.0))).sqrt();
    let i_comp = los_amp + scatter_sigma * n1;
    let q_comp = scatter_sigma * n2;
    let power_linear = (i_comp * i_comp + q_comp * q_comp).max(0.10);
    (10.0 * power_linear.log10()).clamp(-10.0, 5.5)
}

/// Distance-dependent 2.4 GHz BLE packet-delivery probability (`1.0` <= 15m, decaying to `0.78` at 55m, `0.0` > 55m, `EV-7`).
pub fn ble_delivery_succeeds(
    sim_seed: u64,
    tx_idx: usize,
    rx_idx: usize,
    dist_m: f64,
    time_us: u64,
) -> bool {
    if dist_m > 55.0 {
        return false;
    }
    if dist_m <= 15.0 {
        return true;
    }
    let loss_prob = ((dist_m - 15.0) / 40.0) * 0.22;
    let h = splitmix64(
        sim_seed
            ^ ((tx_idx as u64) << 32)
            ^ (rx_idx as u64)
            ^ time_us.wrapping_mul(0x517C_C1B7_2722_0A95),
    );
    let u = ((h >> 11) as f64) / ((1u64 << 53) as f64);
    u >= loss_prob
}

/// Computes 915 MHz received RSSI (dBm) and thermal-noise SNR (dB) between two nodes using
/// Okumura-Hata urban/suburban propagation (`EV-7` calibrated), symmetric `sigma = 6 dB` shadowing,
/// optional per-packet fast multipath fading (`time_us > 0`), and Semtech SX1262 `500 kHz` sensitivity (`-122.0 dBm`).
pub fn compute_lora_link_at(
    sim_seed: u64,
    tx_idx: usize,
    tx: &NodePosition,
    rx_idx: usize,
    rx: &NodePosition,
    modulation: LoRaModulation,
    time_us: u64,
) -> (f64, i8) {
    let dist_m = tx.distance_m(rx).max(10.0);
    let dist_km = dist_m / 1000.0;

    let tx_power_dbm = 22.0; // SX1262 max integrated PA (+22 dBm)
    let tx_ant_dbi = match tx.role {
        NodeRole::SolarRepeater | NodeRole::StarlinkGateway => 5.0,
        NodeRole::PortalRelay => 3.0,
        NodeRole::Smartphone => 1.5,
    };
    let rx_ant_dbi = match rx.role {
        NodeRole::SolarRepeater | NodeRole::StarlinkGateway => 5.0,
        NodeRole::PortalRelay => 3.0,
        NodeRole::Smartphone => 1.5,
    };

    let avg_elev = 0.5 * (tx.elevation_m + rx.elevation_m);
    let (pl_1km_db, exponent) = if avg_elev >= 18.0 {
        (123.5, 3.45)
    } else if avg_elev >= 10.0 {
        (127.5, 3.52)
    } else {
        (132.5, 3.68)
    };

    let shadow_db = symmetric_shadowing_db(sim_seed, tx_idx, rx_idx);
    let fast_fade_db = per_packet_fading_db(sim_seed, tx_idx, rx_idx, time_us);
    let path_loss_db = pl_1km_db + 10.0 * exponent * dist_km.log10() + shadow_db - fast_fade_db;
    let rssi_dbm = tx_power_dbm + tx_ant_dbi + rx_ant_dbi - path_loss_db;
    let noise_floor_dbm = receiver_noise_floor_dbm(modulation);
    let snr_db = (rssi_dbm - noise_floor_dbm).round().clamp(-30.0, 20.0) as i8;
    (rssi_dbm, snr_db)
}

pub fn compute_lora_link(
    sim_seed: u64,
    tx_idx: usize,
    tx: &NodePosition,
    rx_idx: usize,
    rx: &NodePosition,
    modulation: LoRaModulation,
) -> (f64, i8) {
    compute_lora_link_at(sim_seed, tx_idx, tx, rx_idx, rx, modulation, 0)
}

/// Semtech SX1262 datasheet Rev 2.1 Table 3-5 minimum demodulation SNR (`SF9 @ 500 kHz` sensitivity `-122.0 dBm`, `EV-7`).
pub fn min_demod_snr_db(modulation: LoRaModulation) -> f64 {
    match modulation.spreading_factor {
        7 => -6.5,
        8 => -8.5,
        9 => -10.5, // -111.5 dBm floor + (-10.5 dB) = -122.0 dBm datasheet sensitivity
        10 => -13.5,
        11 => -16.0,
        _ => -18.5,
    }
}

pub fn lora_audible(rssi_dbm: f64, snr_db: i8, modulation: LoRaModulation) -> bool {
    let min_snr = min_demod_snr_db(modulation);
    let min_rssi = receiver_noise_floor_dbm(modulation) + min_snr;
    rssi_dbm >= min_rssi && (snr_db as f64) >= min_snr.ceil()
}

/// Active on-air LoRa transmission used for CAD carrier-sense, half-duplex deafness, and summed-SINR checks.
#[derive(Debug, Clone)]
pub struct AirPacket {
    pub tx_idx: usize,
    pub start_us: u64,
    pub end_us: u64,
    pub frame: WireFrame,
}

#[inline]
fn dbm_to_mw(dbm: f64) -> f64 {
    10.0_f64.powf(dbm / 10.0)
}

#[inline]
fn mw_to_dbm(mw: f64) -> f64 {
    10.0 * mw.max(1e-20).log10()
}

/// Evaluates whether `target` is demodulated at receiver `rx_idx` under:
/// 1. Half-duplex SX1262 transceiver deafness (any overlapping local TX blinds RX),
/// 2. `-111.5 dBm` `500 kHz` noise floor + `-122.0 dBm` SF9 datasheet sensitivity + per-packet fading (`EV-7`), and
/// 3. Linearly summed co-channel SF9 interference power SINR + `>= 6.0 dB` co-SF capture threshold.
#[cfg(test)]
pub fn survives_capture_effect(
    sim_seed: u64,
    target: &AirPacket,
    overlapping: &[&AirPacket],
    positions: &[NodePosition],
    rx_idx: usize,
    modulation: LoRaModulation,
) -> Option<i8> {
    if target.tx_idx == rx_idx {
        return None;
    }
    let rx_pos = &positions[rx_idx];
    let (signal_rssi, thermal_snr) = compute_lora_link_at(
        sim_seed,
        target.tx_idx,
        &positions[target.tx_idx],
        rx_idx,
        rx_pos,
        modulation,
        target.start_us,
    );
    if !lora_audible(signal_rssi, thermal_snr, modulation) {
        return None;
    }

    let mut co_sf_mw = 0.0_f64;

    for &other in overlapping {
        if other.tx_idx == target.tx_idx && other.start_us == target.start_us {
            continue;
        }
        // Half-duplex + 1.5 ms PA/PLL/RF-switch turnaround (`EV-5`): RX is disconnected during TX and +/- 1.5 ms turnaround!
        if other.tx_idx == rx_idx {
            if other.start_us.saturating_sub(HALF_DUPLEX_TURNAROUND_US) < target.end_us
                && target.start_us < other.end_us.saturating_add(HALF_DUPLEX_TURNAROUND_US)
            {
                return None;
            }
            continue;
        }
        if other.start_us < target.end_us && target.start_us < other.end_us {
            let (int_rssi, _) = compute_lora_link_at(
                sim_seed,
                other.tx_idx,
                &positions[other.tx_idx],
                rx_idx,
                rx_pos,
                modulation,
                other.start_us,
            );
            co_sf_mw += dbm_to_mw(int_rssi);
        }
    }

    // Semtech SX1262 co-SF capture effect against summed linear co-SF interference power (>= 6.0 dB SIR).
    if co_sf_mw > 0.0 {
        let summed_co_sf_dbm = mw_to_dbm(co_sf_mw);
        if summed_co_sf_dbm > -132.0 && (signal_rssi - summed_co_sf_dbm) < 6.0 {
            return None;
        }
    }

    let noise_mw = dbm_to_mw(receiver_noise_floor_dbm(modulation));
    let total_noise_plus_int_dbm = mw_to_dbm(noise_mw + co_sf_mw);
    let sinr_f = signal_rssi - total_noise_plus_int_dbm;
    if sinr_f < min_demod_snr_db(modulation) {
        return None;
    }

    Some(sinr_f.round().clamp(-30.0, 20.0) as i8)
}

/// Fast-path equivalent of `survives_capture_effect` using precomputed static pair RSSI (`time_us == 0`)
/// plus live per-packet Rician complex-envelope multipath fading (`per_packet_fading_db`).
pub fn survives_capture_effect_cached(
    sim_seed: u64,
    target: &AirPacket,
    overlapping: &[&AirPacket],
    static_rssi_row: &[f64],
    rx_idx: usize,
    modulation: LoRaModulation,
) -> Option<i8> {
    if target.tx_idx == rx_idx {
        return None;
    }
    let noise_floor = receiver_noise_floor_dbm(modulation);
    let min_snr = min_demod_snr_db(modulation);
    let min_rssi = noise_floor + min_snr;

    let base_sig = static_rssi_row[target.tx_idx];
    // Since `per_packet_fading_db` <= +5.5 dB, prune pairs that can never cross `min_rssi`.
    if base_sig + 5.6 < min_rssi {
        return None;
    }
    let signal_rssi =
        base_sig + per_packet_fading_db(sim_seed, target.tx_idx, rx_idx, target.start_us);
    let thermal_snr = (signal_rssi - noise_floor).round().clamp(-30.0, 20.0) as i8;
    if !lora_audible(signal_rssi, thermal_snr, modulation) {
        return None;
    }

    let mut co_sf_mw = 0.0_f64;
    for &other in overlapping {
        if other.tx_idx == target.tx_idx && other.start_us == target.start_us {
            continue;
        }
        if other.tx_idx == rx_idx {
            if other.start_us.saturating_sub(HALF_DUPLEX_TURNAROUND_US) < target.end_us
                && target.start_us < other.end_us.saturating_add(HALF_DUPLEX_TURNAROUND_US)
            {
                return None;
            }
            continue;
        }
        if other.start_us < target.end_us && target.start_us < other.end_us {
            let base_int = static_rssi_row[other.tx_idx];
            if base_int + 5.6 > -142.0 {
                let int_rssi = base_int
                    + per_packet_fading_db(sim_seed, other.tx_idx, rx_idx, other.start_us);
                co_sf_mw += dbm_to_mw(int_rssi);
            }
        }
    }

    if co_sf_mw > 0.0 {
        let summed_co_sf_dbm = mw_to_dbm(co_sf_mw);
        if summed_co_sf_dbm > -132.0 && (signal_rssi - summed_co_sf_dbm) < 6.0 {
            return None;
        }
    }

    let noise_mw = dbm_to_mw(noise_floor);
    let total_noise_plus_int_dbm = mw_to_dbm(noise_mw + co_sf_mw);
    let sinr_f = signal_rssi - total_noise_plus_int_dbm;
    if sinr_f < min_snr {
        return None;
    }

    Some(sinr_f.round().clamp(-30.0, 20.0) as i8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::wire::{DestinationId, FrameFlags, FrameType, QoSClass};

    #[test]
    fn cached_capture_effect_matches_uncached_physics_identically() {
        let mod_cfg = LoRaModulation::DTS_SF9_500K;
        let positions = vec![
            NodePosition {
                x_m: 0.0,
                y_m: 0.0,
                elevation_m: 26.0,
                role: NodeRole::SolarRepeater,
            },
            NodePosition {
                x_m: 420.0,
                y_m: 180.0,
                elevation_m: 24.0,
                role: NodeRole::SolarRepeater,
            },
            NodePosition {
                x_m: 980.0,
                y_m: -310.0,
                elevation_m: 6.0,
                role: NodeRole::PortalRelay,
            },
            NodePosition {
                x_m: 1500.0,
                y_m: 600.0,
                elevation_m: 25.0,
                role: NodeRole::SolarRepeater,
            },
        ];
        let dummy = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            6,
            FrameFlags::NONE,
            0,
            DestinationId([1; 16]),
            DestinationId([2; 16]),
            7,
            vec![0xAA; 24],
        )
        .unwrap();

        let p0 = AirPacket {
            tx_idx: 0,
            start_us: 100_000,
            end_us: 180_000,
            frame: dummy.clone(),
        };
        let p1 = AirPacket {
            tx_idx: 2,
            start_us: 140_000,
            end_us: 210_000,
            frame: dummy,
        };
        let overlapping = vec![&p1];

        for seed in [10101u64, 40404, 80808] {
            for rx_idx in 0..positions.len() {
                let static_row: Vec<f64> = (0..positions.len())
                    .map(|tx_idx| {
                        compute_lora_link_at(
                            seed,
                            tx_idx,
                            &positions[tx_idx],
                            rx_idx,
                            &positions[rx_idx],
                            mod_cfg,
                            0,
                        )
                        .0
                    })
                    .collect();
                let uncached =
                    survives_capture_effect(seed, &p0, &overlapping, &positions, rx_idx, mod_cfg);
                let cached = survives_capture_effect_cached(
                    seed,
                    &p0,
                    &overlapping,
                    &static_row,
                    rx_idx,
                    mod_cfg,
                );
                assert_eq!(uncached, cached, "mismatch on seed={seed} rx={rx_idx}");
            }
        }
    }
}

