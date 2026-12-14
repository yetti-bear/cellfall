use mesh_core::wire::{TriageCheckIn, TriageCode, WireFrame};

/// Meshtastic serial stream magic bytes (`0x94 0xC3` + 16-bit big-endian protobuf length).
pub const MESHTASTIC_STREAM_MAGIC: [u8; 2] = [0x94, 0xC3];
pub const CELLFALL_BRIDGE_TAG: &str = "[CF-SOS]";

/// Encodes a CellFall `P0Sos` triage frame into a Meshtastic serial stream frame (`0x94 0xC3`)
/// carrying a compact human-readable emergency alert so existing neighborhood Meshtastic radios
/// display CellFall life-safety pins without reflashing!
pub fn cellfall_sos_to_meshtastic_serial(frame: &WireFrame) -> Option<Vec<u8>> {
    let triage = TriageCheckIn::decode(frame.payload_without_pow()).ok()?;
    let label = match triage.code {
        TriageCode::Safe => "SAFE",
        TriageCode::NeedMedical => "MEDICAL",
        TriageCode::HazardBlocked => "HAZARD",
        TriageCode::ShelterOpen => "SHELTER",
    };
    let lat = ((triage.lat_e6 / 10_000) as f64) / 100.0;
    let lon = ((triage.lon_e6 / 10_000) as f64) / 100.0;
    let text = format!(
        "{CELLFALL_BRIDGE_TAG} {label} ({lat:.2},{lon:.2}): {}",
        triage.note
    );
    let body = text.into_bytes();
    let len = (body.len() as u16).to_be_bytes();

    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&MESHTASTIC_STREAM_MAGIC);
    out.extend_from_slice(&len);
    out.extend_from_slice(&body);
    Some(out)
}

/// Parses an incoming Meshtastic serial bridge text frame, dropping any packet that already carries
/// `CELLFALL_BRIDGE_TAG` to guarantee zero cross-network broadcast loops!
pub fn meshtastic_serial_to_text(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0..2] != MESHTASTIC_STREAM_MAGIC {
        return None;
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if buf.len() < 4 + len {
        return None;
    }
    let s = std::str::from_utf8(&buf[4..4 + len]).ok()?;
    if s.contains(CELLFALL_BRIDGE_TAG) {
        return None; // Loop prevention!
    }
    Some(s.to_string())
}
