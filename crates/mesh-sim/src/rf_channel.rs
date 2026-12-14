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

/// Bandwidth-matched SX1262 receiver thermal noise floor (`-174 dBm/Hz + 10*log10(BW) + 5 dB NF`).
/// - `500 kHz` (`DTS_SF9_500K`): `-174 + 57.0 + 5.0 = -112.0 dBm` (`E-04`).
/// - `250 kHz` (`URBAN_SF9_250K`): `-174 + 54.0 + 5.0 = -115.0 dBm`.
pub fn receiver_noise_floor_dbm(modulation: LoRaModulation) -> f64 {
    let bw_hz = (modulation.bandwidth_hz.max(1)) as f64;
    -174.0 + 10.0 * bw_hz.log10() + 5.0
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Symmetric deterministic spatial log-normal shadowing `X_sigma ~ N(0, sigma^2)` (`sigma = 6.0 dB`)
/// keyed by `(sim_seed, min(a, b), max(a, b))` so link reciprocity holds (`E-04`).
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

    // Map (h1, h2) into (0, 1] uniform floats for Box-Muller Gaussian sample.
    let u1 = (((h1 >> 11) as f64) + 1.0) / ((1u64 << 53) as f64 + 1.0);
    let u2 = ((h2 >> 11) as f64) / ((1u64 << 53) as f64);
    let z0 = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    let sigma_db = 6.0;
    // Clamp extreme >3.0 sigma numerical tails to physical urban diffraction limits (+/- 18 dB).
    (z0 * sigma_db).clamp(-18.0, 18.0)
}

/// Computes 915 MHz received RSSI (dBm) and thermal-noise SNR (dB) between two nodes using
/// Okumura-Hata / COST-231 urban propagation, symmetric `sigma = 6 dB` log-normal shadowing,
/// and the exact `500 kHz` (`-112.0 dBm`) receiver noise floor (`E-04`).
pub fn compute_lora_link(
    sim_seed: u64,
    tx_idx: usize,
    tx: &NodePosition,
    rx_idx: usize,
    rx: &NodePosition,
    modulation: LoRaModulation,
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
        (120.0, 3.35)
    } else if avg_elev >= 10.0 {
        (124.5, 3.45)
    } else {
        (129.5, 3.65)
    };

    let shadow_db = symmetric_shadowing_db(sim_seed, tx_idx, rx_idx);
    let path_loss_db = pl_1km_db + 10.0 * exponent * dist_km.log10() + shadow_db;
    let rssi_dbm = tx_power_dbm + tx_ant_dbi + rx_ant_dbi - path_loss_db;
    let noise_floor_dbm = receiver_noise_floor_dbm(modulation);
    let snr_db = (rssi_dbm - noise_floor_dbm).round().clamp(-30.0, 20.0) as i8;
    (rssi_dbm, snr_db)
}

pub fn min_demod_snr_db(modulation: LoRaModulation) -> f64 {
    match modulation.spreading_factor {
        7 => -7.5,
        8 => -10.0,
        9 => -12.5,
        10 => -15.0,
        11 => -17.5,
        _ => -20.0,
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
    pub sf: u8,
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
/// 1. Half-duplex SX1262 transceiver deafness (any overlapping local TX blinds RX, `E-04`),
/// 2. `-112 dBm` `500 kHz` thermal noise floor + `sigma = 6 dB` log-normal shadowing (`E-04`), and
/// 3. Linearly summed co-channel + cross-SF interference power SINR + `>= 6.0 dB` co-SF capture threshold (`E-04`).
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
    let (signal_rssi, thermal_snr) = compute_lora_link(
        sim_seed,
        target.tx_idx,
        &positions[target.tx_idx],
        rx_idx,
        rx_pos,
        modulation,
    );
    if !lora_audible(signal_rssi, thermal_snr, modulation) {
        return None;
    }

    let mut co_sf_mw = 0.0_f64;
    let mut cross_sf_mw = 0.0_f64;

    for &other in overlapping {
        if other.tx_idx == target.tx_idx && other.start_us == target.start_us {
            continue;
        }
        if other.start_us < target.end_us && target.start_us < other.end_us {
            // Half-duplex rule: if `rx_idx` transmitted AT ANY POINT overlapping `target`, RX was disconnected!
            if other.tx_idx == rx_idx {
                return None;
            }
            let (int_rssi, _) = compute_lora_link(
                sim_seed,
                other.tx_idx,
                &positions[other.tx_idx],
                rx_idx,
                rx_pos,
                modulation,
            );
            if other.sf == target.sf {
                co_sf_mw += dbm_to_mw(int_rssi);
            } else {
                // Quasi-orthogonal spreading factor rejection (~16 dB isolation).
                cross_sf_mw += dbm_to_mw(int_rssi - 16.0);
            }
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
    let total_noise_plus_int_dbm = mw_to_dbm(noise_mw + co_sf_mw + cross_sf_mw);
    let sinr_f = signal_rssi - total_noise_plus_int_dbm;
    if sinr_f < min_demod_snr_db(modulation) {
        return None;
    }

    Some(sinr_f.round().clamp(-30.0, 20.0) as i8)
}
