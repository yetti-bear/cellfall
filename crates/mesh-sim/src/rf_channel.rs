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
/// keyed by `(sim_seed, min(a, b), max(a, b))` so static terrain reciprocity holds (`E-04`, `E12`).
///
/// `E12` bound rationale (`±18.0 dB` = `±3σ`, covering `99.73%` of `N(0, 6²)`): truncates only the
/// `0.135%` extreme upper/lower static terrain tails so macro-shadowing never yields non-physical
/// free-space super-gain (`< -18 dB` static obstacle loss at `1 km`), while per-packet fast multipath
/// nulls remain completely unclamped in [`per_packet_fading_db`] (`Rician K = 4.5`).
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

/// Numeric sanity cap (dB) on `per_packet_fading_db` (`E12`). It is never binding: the Box-Muller
/// radius is bounded by `sqrt(-2 ln(1 / (2^53 + 1))) ~= 8.57`, so the largest reachable normalized
/// Rician power is `(sqrt(4.5/5.5) + 8.57 * sqrt(1/11))^2 ~= 12.2` (`~ +10.9 dB`). It only guards
/// downstream pruning against a non-finite value; it does not reshape the distribution.
pub const FADING_UPPER_SANITY_CAP_DB: f64 = 11.0;

/// Pruning margin (dB) for callers that skip a fading evaluation when even the largest possible
/// constructive fade cannot change the outcome. Must stay `> FADING_UPPER_SANITY_CAP_DB` so cached and
/// uncached physics remain identical.
pub const FADING_PRUNE_MARGIN_DB: f64 = FADING_UPPER_SANITY_CAP_DB + 0.1;

/// Deterministic per-packet Rician complex-envelope multipath fading (`K = 4.5` linear, unit mean power, `E12` / `EV-4`)
/// keyed by `(sim_seed, tx_idx, rx_idx, packet_time_us)`:
/// `P = (sqrt(K/(K+1)) + sigma * N1)^2 + (sigma * N2)^2` with `sigma = sqrt(1 / (2*(K+1)))`, converted via `10 * log10(P)`.
///
/// `E12` invariant: the lower tail is NOT clamped. Deep fades below `-10 dB` occur at the analytic
/// Rician rate (`P[P < 0.1] ~= 1.25 %` for `K = 4.5`). `f64::MIN_POSITIVE` only guards `log10(0)`
/// (an exact-zero envelope, probability ~0); it changes no finite sample.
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
    let power_linear = (i_comp * i_comp + q_comp * q_comp).max(f64::MIN_POSITIVE);
    (10.0 * power_linear.log10()).min(FADING_UPPER_SANITY_CAP_DB)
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
    // `E12` bound rationale (`-30..=+20 dB` `i8` register range): models the Semtech SX1262 `GetPacketStatus`
    // `SnrPkt` status byte passed to `MeshRouter::handle_incoming`. Demodulation survival always checks
    // unrounded `f64` `signal_rssi >= min_rssi` and `sinr_f >= min_snr` (`-10.5 dB` for `DTS_SF9_500K`,
    // `19.5 dB` above `-30 dB`) BEFORE quantizing `snr_db`, and router SNR gates (`-5..=+1 dB`) and contention
    // buckets (`<= +12 dB`) saturate well below `+20 dB`, so this `i8` clamp never admits an inaudible frame.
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
    // Since `per_packet_fading_db <= FADING_UPPER_SANITY_CAP_DB`, prune pairs that can never cross `min_rssi`.
    if base_sig + FADING_PRUNE_MARGIN_DB < min_rssi {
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
            if base_int + FADING_PRUNE_MARGIN_DB > -142.0 {
                let int_rssi =
                    base_int + per_packet_fading_db(sim_seed, other.tx_idx, rx_idx, other.start_us);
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

    /// `E12`: the unclamped `K = 4.5` Rician draw must reproduce the analytic deep-fade tail
    /// (`P[< -10 dB] = 1.253 %`, `P[< -15 dB] = 0.254 %`) and unit mean power, and must never exceed
    /// the numeric sanity cap. A `-10 dB` floor (pre-`E12`) would make both tail counts zero.
    #[test]
    fn unclamped_rician_fading_reproduces_deep_fade_tail() {
        let mut draws = 0usize;
        let mut below_10db = 0usize;
        let mut below_15db = 0usize;
        let mut mean_linear = 0.0_f64;
        let mut min_db = f64::INFINITY;
        let mut max_db = f64::NEG_INFINITY;
        for seed in [10101u64, 40404, 80808] {
            for tx in 0..8usize {
                for rx in 0..8usize {
                    if tx == rx {
                        continue;
                    }
                    for k in 1..=1500u64 {
                        let fade_db = per_packet_fading_db(seed, tx, rx, k * 1000 + 37);
                        assert!(fade_db.is_finite(), "non-finite fade at seed={seed}");
                        draws += 1;
                        if fade_db < -10.0 {
                            below_10db += 1;
                        }
                        if fade_db < -15.0 {
                            below_15db += 1;
                        }
                        mean_linear += 10.0_f64.powf(fade_db / 10.0);
                        min_db = min_db.min(fade_db);
                        max_db = max_db.max(fade_db);
                    }
                }
            }
        }
        assert_eq!(draws, 252_000);
        let frac_10 = below_10db as f64 / draws as f64;
        let frac_15 = below_15db as f64 / draws as f64;
        mean_linear /= draws as f64;
        assert!(
            (0.0100..=0.0155).contains(&frac_10),
            "P[fade < -10 dB] = {frac_10:.5} outside the K=4.5 Rician band (analytic 0.01253)"
        );
        assert!(
            (0.0015..=0.0040).contains(&frac_15),
            "P[fade < -15 dB] = {frac_15:.5} outside the K=4.5 Rician band (analytic 0.00254)"
        );
        assert!(
            min_db < -20.0,
            "lower tail still truncated: min = {min_db:.2} dB"
        );
        assert!(
            max_db <= FADING_UPPER_SANITY_CAP_DB,
            "max fade {max_db:.2} dB above cap"
        );
        assert!(
            (0.98..=1.02).contains(&mean_linear),
            "mean normalized power {mean_linear:.4} must stay ~1.0"
        );
        // Degenerate inputs stay exactly neutral.
        assert_eq!(per_packet_fading_db(10101, 3, 3, 1_000), 0.0);
        assert_eq!(per_packet_fading_db(10101, 1, 2, 0), 0.0);
    }

    /// `E12`: with the deep-fade tail unclamped and the prune margin raised to
    /// `FADING_PRUNE_MARGIN_DB`, the cached fast path must still match the uncached physics on
    /// sensitivity-edge links (static RSSI within a few dB of `-122 dBm`) across many packet times,
    /// and fading must actually flip the edge link between decoded and lost.
    #[test]
    fn cached_capture_effect_matches_uncached_on_sensitivity_edge_links() {
        let mod_cfg = LoRaModulation::DTS_SF9_500K;
        let mk = |x_m: f64, y_m: f64, elevation_m: f64, role: NodeRole| NodePosition {
            x_m,
            y_m,
            elevation_m,
            role,
        };
        let positions = vec![
            mk(0.0, 0.0, 26.0, NodeRole::SolarRepeater),
            mk(420.0, 180.0, 24.0, NodeRole::SolarRepeater),
            mk(980.0, -310.0, 6.0, NodeRole::PortalRelay),
            mk(1500.0, 600.0, 25.0, NodeRole::SolarRepeater),
            mk(5200.0, 900.0, 26.0, NodeRole::SolarRepeater),
            mk(7400.0, -1300.0, 9.0, NodeRole::PortalRelay),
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

        for seed in [10101u64, 40404, 80808] {
            let static_rows: Vec<Vec<f64>> = (0..positions.len())
                .map(|rx_idx| {
                    (0..positions.len())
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
                        .collect()
                })
                .collect();
            let mut edge_decoded = 0usize;
            let mut edge_lost = 0usize;
            for k in 0..600u64 {
                let start_us = 100_000 + k * 7_919;
                for target_tx in [0usize, 4] {
                    let target = AirPacket {
                        tx_idx: target_tx,
                        start_us,
                        end_us: start_us + 80_000,
                        frame: dummy.clone(),
                    };
                    let interferer = AirPacket {
                        tx_idx: 3,
                        start_us: start_us + 40_000,
                        end_us: start_us + 110_000,
                        frame: dummy.clone(),
                    };
                    for overlapping in [Vec::new(), vec![&interferer]] {
                        for (rx_idx, static_row) in static_rows.iter().enumerate() {
                            let uncached = survives_capture_effect(
                                seed,
                                &target,
                                &overlapping,
                                &positions,
                                rx_idx,
                                mod_cfg,
                            );
                            let cached = survives_capture_effect_cached(
                                seed,
                                &target,
                                &overlapping,
                                static_row,
                                rx_idx,
                                mod_cfg,
                            );
                            assert_eq!(
                                uncached, cached,
                                "mismatch seed={seed} tx={target_tx} rx={rx_idx} t={start_us}"
                            );
                            if target_tx == 4 && rx_idx == 5 && overlapping.is_empty() {
                                if cached.is_some() {
                                    edge_decoded += 1;
                                } else {
                                    edge_lost += 1;
                                }
                            }
                        }
                    }
                }
            }
            assert!(
                edge_decoded > 0 && edge_lost > 0,
                "edge link must be flipped by fading (seed={seed}, decoded={edge_decoded}, lost={edge_lost})"
            );
        }
    }
}
