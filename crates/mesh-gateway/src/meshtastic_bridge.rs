use mesh_core::wire::{TriageCheckIn, TriageCode, WireFrame, UNKNOWN_COORD_E6};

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
    // N-10: an SOS sent without a GPS fix carries `UNKNOWN_COORD_E6` (`i32::MIN`); show "no fix" rather than
    // turning the sentinel into a real-looking coordinate on Meshtastic screens.
    let position = if triage.lat_e6 == UNKNOWN_COORD_E6 || triage.lon_e6 == UNKNOWN_COORD_E6 {
        String::from("no fix")
    } else {
        let lat = ((triage.lat_e6 / 10_000) as f64) / 100.0;
        let lon = ((triage.lon_e6 / 10_000) as f64) / 100.0;
        format!("{lat:.2},{lon:.2}")
    };
    let text = format!(
        "{CELLFALL_BRIDGE_TAG} {label} ({position}): {}",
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

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::crypto::IdentityKeypair;
    use mesh_core::wire::{DestinationId, FrameFlags, FrameType, QoSClass};

    fn bridged_text(lat_e6: i32, lon_e6: i32) -> String {
        let id = IdentityKeypair::from_seed([0x42; 32]);
        let checkin = TriageCheckIn::new_signed(
            &id,
            TriageCode::NeedMedical,
            lat_e6,
            lon_e6,
            1_765_750_000,
            80,
            "help",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let frame = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            mesh_core::wire::DEFAULT_SOS_HOP_LIMIT,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            id.destination_id(),
            7,
            checkin.encode(),
        )
        .unwrap();
        let serial = cellfall_sos_to_meshtastic_serial(&frame).unwrap();
        String::from_utf8(serial[4..].to_vec()).unwrap()
    }

    #[test]
    fn n10_sos_without_gps_fix_bridges_as_no_fix_not_a_coordinate() {
        let text = bridged_text(UNKNOWN_COORD_E6, UNKNOWN_COORD_E6);
        assert_eq!(text, "[CF-SOS] MEDICAL (no fix): help");
        let one_axis = bridged_text(45_520_000, UNKNOWN_COORD_E6);
        assert!(one_axis.contains("(no fix)"), "{one_axis}");
    }

    #[test]
    fn sos_with_gps_fix_bridges_coarse_coordinates() {
        let text = bridged_text(45_520_000, -122_680_000);
        assert_eq!(text, "[CF-SOS] MEDICAL (45.52,-122.68): help");
    }
}
