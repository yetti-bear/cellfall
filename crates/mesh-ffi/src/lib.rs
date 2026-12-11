use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use mesh_core::crypto::{
    open_message, seal_message, IdentityKeypair, PhoneAttestationCert,
};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, PROTOCOL_VERSION,
};
use serde_json::json;

pub struct FfiNodeHandle {
    identity: IdentityKeypair,
    quick_phrase: String,
    pkt_counter: u32,
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut v = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        v.push((hi << 4) | lo);
    }
    Some(v)
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .unwrap_or_else(|_| CString::new("{}").unwrap())
        .into_raw()
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[no_mangle]
pub extern "C" fn cellfall_node_new_random() -> *mut FfiNodeHandle {
    let ent6: [u8; 6] = rand::random();
    let quick_phrase = IdentityKeypair::encode_quick_phrase(&ent6);
    let identity = IdentityKeypair::from_quick_phrase(&quick_phrase)
        .unwrap_or_else(|_| IdentityKeypair::from_seed(rand::random()));
    Box::into_raw(Box::new(FfiNodeHandle {
        identity,
        quick_phrase,
        pkt_counter: 1,
    }))
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_node_free(handle: *mut FfiNodeHandle) {
    if !handle.is_null() {
        let _ = Box::from_raw(handle);
    }
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_node_info_json(handle: *const FfiNodeHandle) -> *mut c_char {
    if handle.is_null() {
        return into_c_string(json!({"error": "null_handle"}).to_string());
    }
    let h = &*handle;
    into_c_string(
        json!({
            "brandName": mesh_core::BRAND_NAME,
            "brandUpper": mesh_core::BRAND_UPPER,
            "destinationId": h.identity.destination_id().to_hex(),
            "ed25519PubHex": to_hex(&h.identity.ed25519_public_bytes()),
            "x25519PubHex": to_hex(&h.identity.x25519_public_bytes()),
            "quickPhrase": h.quick_phrase,
        })
        .to_string(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_seal_dm_hex(
    handle: *mut FfiNodeHandle,
    recipient_dest_hex: *const c_char,
    recipient_x25519_hex: *const c_char,
    plaintext_utf8: *const c_char,
    qos_level: u8,
) -> *mut c_char {
    if handle.is_null()
        || recipient_dest_hex.is_null()
        || recipient_x25519_hex.is_null()
        || plaintext_utf8.is_null()
    {
        return into_c_string(String::new());
    }
    let h = &mut *handle;
    let dst_str = CStr::from_ptr(recipient_dest_hex).to_string_lossy();
    let rx_x_str = CStr::from_ptr(recipient_x25519_hex).to_string_lossy();
    let pt_str = CStr::from_ptr(plaintext_utf8).to_string_lossy();

    let Some(dst_id) = DestinationId::from_hex(&dst_str) else {
        return into_c_string(String::new());
    };
    let Some(rx_x_vec) = from_hex(&rx_x_str) else {
        return into_c_string(String::new());
    };
    if rx_x_vec.len() != 32 {
        return into_c_string(String::new());
    }
    let mut rx_x = [0u8; 32];
    rx_x.copy_from_slice(&rx_x_vec);

    h.pkt_counter = h.pkt_counter.wrapping_add(1);
    let qos = QoSClass::from_u8(qos_level).unwrap_or(QoSClass::P1Verified);
    let mut hdr = FrameHeader {
        version: PROTOCOL_VERSION,
        qos,
        frame_type: FrameType::UnicastData,
        hop_limit: 7,
        hop_count: 0,
        flags: FrameFlags(FrameFlags::REQ_ACK),
        payload_len: 0,
        packet_id: h.pkt_counter,
        next_hop_hint: 0,
        destination: dst_id,
        source: h.identity.destination_id(),
    };

    let ephem: [u8; 32] = rand::random();
    let ct = seal_message(&h.identity, &rx_x, ephem, &hdr.aead_aad(), pt_str.as_bytes());
    hdr.payload_len = ct.len() as u16;
    let frame = WireFrame {
        header: hdr,
        payload: ct,
    };
    match frame.encode() {
        Ok(raw) => into_c_string(to_hex(&raw)),
        Err(_) => into_c_string(String::new()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_open_dm_utf8(
    handle: *const FfiNodeHandle,
    sender_x25519_hex: *const c_char,
    wire_frame_hex: *const c_char,
) -> *mut c_char {
    if handle.is_null() || sender_x25519_hex.is_null() || wire_frame_hex.is_null() {
        return into_c_string(String::new());
    }
    let h = &*handle;
    let sx_str = CStr::from_ptr(sender_x25519_hex).to_string_lossy();
    let wf_str = CStr::from_ptr(wire_frame_hex).to_string_lossy();

    let Some(sx_vec) = from_hex(&sx_str) else {
        return into_c_string(String::new());
    };
    let Some(wf_vec) = from_hex(&wf_str) else {
        return into_c_string(String::new());
    };
    if sx_vec.len() != 32 {
        return into_c_string(String::new());
    }
    let mut sx = [0u8; 32];
    sx.copy_from_slice(&sx_vec);

    let Ok(frame) = WireFrame::decode(&wf_vec) else {
        return into_c_string(String::new());
    };
    match open_message(&h.identity, &sx, &frame.header.aead_aad(), &frame.payload) {
        Ok(pt) => into_c_string(String::from_utf8_lossy(&pt).into_owned()),
        Err(_) => into_c_string(String::new()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_build_sos_hex(
    handle: *mut FfiNodeHandle,
    triage_code: u8,
    lat_e6: i32,
    lon_e6: i32,
    battery_pct: u8,
    note_utf8: *const c_char,
) -> *mut c_char {
    if handle.is_null() || note_utf8.is_null() {
        return into_c_string(String::new());
    }
    let h = &mut *handle;
    let Some(code) = TriageCode::from_u8(triage_code) else {
        return into_c_string(String::new());
    };
    let note = CStr::from_ptr(note_utf8).to_string_lossy().into_owned();
    h.pkt_counter = h.pkt_counter.wrapping_add(1);
    let checkin = TriageCheckIn {
        code,
        lat_e6,
        lon_e6,
        timestamp_s: 1_796_972_000,
        battery_pct,
        note,
    };
    let Ok(frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        5,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        h.pkt_counter,
        checkin.encode(),
    ) else {
        return into_c_string(String::new());
    };
    let _ = PhoneAttestationCert::ENCODED_LEN;
    match frame.encode() {
        Ok(raw) => into_c_string(to_hex(&raw)),
        Err(_) => into_c_string(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_c_abi_roundtrip_between_two_mobile_identities() {
        unsafe {
            let alice = cellfall_node_new_random();
            let bob = cellfall_node_new_random();

            let alice_json_ptr = cellfall_node_info_json(alice);
            let bob_json_ptr = cellfall_node_info_json(bob);
            let alice_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(alice_json_ptr).to_string_lossy()).unwrap();
            let bob_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_json_ptr).to_string_lossy()).unwrap();

            let bob_dest = CString::new(bob_info["destinationId"].as_str().unwrap()).unwrap();
            let bob_x = CString::new(bob_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let alice_x = CString::new(alice_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let msg = CString::new("Flutter FFI E2EE test across BLE + 915 MHz LoRa").unwrap();

            let wire_ptr =
                cellfall_seal_dm_hex(alice, bob_dest.as_ptr(), bob_x.as_ptr(), msg.as_ptr(), 1);
            let pt_ptr = cellfall_open_dm_utf8(bob, alice_x.as_ptr(), wire_ptr);
            let opened = CStr::from_ptr(pt_ptr).to_string_lossy().into_owned();
            assert_eq!(opened, "Flutter FFI E2EE test across BLE + 915 MHz LoRa");

            cellfall_string_free(alice_json_ptr);
            cellfall_string_free(bob_json_ptr);
            cellfall_string_free(wire_ptr);
            cellfall_string_free(pt_ptr);
            cellfall_node_free(alice);
            cellfall_node_free(bob);
        }
    }
}
