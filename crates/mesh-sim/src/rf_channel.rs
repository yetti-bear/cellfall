use mesh_core::airtime::LoRaModulation;
use mesh_core::wire::{DestinationId, WireFrame};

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

/// Computes 915 MHz received RSSI (dBm) and SNR (dB) between two nodes using log-distance
/// urban/suburban propagation with rooftop elevation advantage.
pub fn compute_lora_link(tx: &NodePosition, rx: &NodePosition) -> (f64, i8) {
    let dist_m = tx.distance_m(rx).max(10.0);
    let dist_km = dist_m / 1000.0;

    let tx_power_dbm = 22.0; // SX1262 max integrated PA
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

    // Okumura-Hata / COST-231 915 MHz urban propagation (~3.5-6.5 km SF9 urban hop range,
    // enabling multi-hop routing and spatial frequency reuse across a 15 km metro grid).
    let avg_elev = 0.5 * (tx.elevation_m + rx.elevation_m);
    let (pl_1km_db, exponent) = if avg_elev >= 18.0 {
        (120.0, 3.35)
    } else if avg_elev >= 10.0 {
        (124.5, 3.45)
    } else {
        (129.5, 3.65)
    };

    let path_loss_db = pl_1km_db + 10.0 * exponent * dist_km.log10();
    let rssi_dbm = tx_power_dbm + tx_ant_dbi + rx_ant_dbi - path_loss_db;
    // 250 kHz thermal noise (-174 + 54 = -120 dBm) + 5 dB SX1262 NF = -115 dBm noise floor.
    let noise_floor_dbm = -115.0;
    let snr_db = (rssi_dbm - noise_floor_dbm).round().clamp(-30.0, 20.0) as i8;
    (rssi_dbm, snr_db)
}

pub fn lora_audible(rssi_dbm: f64, snr_db: i8, modulation: LoRaModulation) -> bool {
    let min_snr = match modulation.spreading_factor {
        7 => -7,
        8 => -10,
        9 => -12,
        10 => -15,
        11 => -17,
        _ => -19,
    };
    rssi_dbm >= -131.0 && snr_db >= min_snr
}

/// Active on-air LoRa transmission used for CAD carrier-sense and hidden-terminal capture collision checks.
#[derive(Debug, Clone)]
pub struct AirPacket {
    pub tx_idx: usize,
    pub tx_id: DestinationId,
    pub start_us: u64,
    pub end_us: u64,
    pub sf: u8,
    pub frame: WireFrame,
}

/// Evaluates whether `target` survives co-channel interference at receiver `rx_pos` among all
/// overlapping transmissions on the same Spreading Factor (`>= 6.0 dB` LoRa capture effect threshold).
pub fn survives_capture_effect(
    target: &AirPacket,
    all_overlapping: &[AirPacket],
    positions: &[NodePosition],
    rx_idx: usize,
    modulation: LoRaModulation,
) -> Option<i8> {
    if target.tx_idx == rx_idx {
        return None;
    }
    let rx_pos = &positions[rx_idx];
    let (signal_rssi, signal_snr) = compute_lora_link(&positions[target.tx_idx], rx_pos);
    if !lora_audible(signal_rssi, signal_snr, modulation) {
        return None;
    }

    let mut max_interferer_rssi = -200.0_f64;
    for other in all_overlapping {
        if other.tx_idx == target.tx_idx && other.start_us == target.start_us {
            continue;
        }
        if other.sf != target.sf {
            continue; // Quasi-orthogonal SF separation
        }
        if other.start_us < target.end_us && target.start_us < other.end_us {
            let (int_rssi, _) = compute_lora_link(&positions[other.tx_idx], rx_pos);
            if int_rssi > max_interferer_rssi {
                max_interferer_rssi = int_rssi;
            }
        }
    }

    // Semtech SX1262 co-SF capture effect requires >= 6 dB SIR over strongest overlapping packet.
    if max_interferer_rssi > -135.0 && (signal_rssi - max_interferer_rssi) < 6.0 {
        None
    } else {
        Some(signal_snr)
    }
}
