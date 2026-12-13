use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

use mesh_core::crypto::{
    open_message, seal_message, solve_micro_pow, verify_micro_pow, AnnouncePayload,
    IdentityKeypair, PhoneAttestationCert, DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, PROTOCOL_VERSION,
};
use serde_json::json;

const DEDUP_RING_CAPACITY: usize = 256;

pub struct FfiNodeHandle {
    identity: IdentityKeypair,
    quick_phrase: String,
    pkt_counter: u32,
    seen_packets: VecDeque<(DestinationId, u32)>,
}

impl FfiNodeHandle {
    fn record_packet(&mut self, source: DestinationId, packet_id: u32) -> bool {
        if source == self.identity.destination_id() {
            return false;
        }
        let key = (source, packet_id);
        if self.seen_packets.contains(&key) {
            return false;
        }
        if self.seen_packets.len() >= DEDUP_RING_CAPACITY {
            self.seen_packets.pop_front();
        }
        self.seen_packets.push_back(key);
        true
    }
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

fn strip_and_verify_pow<'a>(header: &FrameHeader, payload: &'a [u8]) -> Option<&'a [u8]> {
    if header.flags.contains(FrameFlags::HAS_POW) {
        if payload.len() < 4 {
            return None;
        }
        let ct = &payload[..payload.len() - 4];
        let nonce_bytes = &payload[payload.len() - 4..];
        let nonce = u32::from_be_bytes([
            nonce_bytes[0],
            nonce_bytes[1],
            nonce_bytes[2],
            nonce_bytes[3],
        ]);
        let mut ctx = Vec::with_capacity(32 + ct.len());
        ctx.extend_from_slice(&header.source.0);
        ctx.extend_from_slice(&header.destination.0);
        ctx.extend_from_slice(ct);
        if !verify_micro_pow(&ctx, nonce, DEFAULT_PUBLIC_POW_BITS) {
            return None;
        }
        Some(ct)
    } else {
        Some(payload)
    }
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
        seen_packets: VecDeque::with_capacity(DEDUP_RING_CAPACITY),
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
            "bleServiceUuid": mesh_core::BLE_MESH_SERVICE_UUID,
            "bleWriteCharUuid": mesh_core::BLE_FRAME_WRITE_CHAR_UUID,
            "bleNotifyCharUuid": mesh_core::BLE_FRAME_NOTIFY_CHAR_UUID,
            "bleNodeInfoCharUuid": mesh_core::BLE_NODE_INFO_CHAR_UUID,
            "wifiP2pPort": mesh_core::WIFI_P2P_MESH_PORT,
            "relayCaptiveHost": mesh_core::RELAY_CAPTIVE_HOST,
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
    let mut flags = FrameFlags(FrameFlags::REQ_ACK);
    if qos == QoSClass::P2Public {
        flags = flags.with(FrameFlags::HAS_POW);
    }

    let mut hdr = FrameHeader {
        version: PROTOCOL_VERSION,
        qos,
        frame_type: FrameType::UnicastData,
        hop_limit: 7,
        hop_count: 0,
        flags,
        payload_len: 0,
        packet_id: h.pkt_counter,
        next_hop_hint: 0,
        destination: dst_id,
        source: h.identity.destination_id(),
    };

    let ephem: [u8; 32] = rand::random();
    let mut payload = seal_message(&h.identity, &rx_x, ephem, &hdr.aead_aad(), pt_str.as_bytes());
    if qos == QoSClass::P2Public {
        let mut ctx = Vec::with_capacity(32 + payload.len());
        ctx.extend_from_slice(&h.identity.destination_id().0);
        ctx.extend_from_slice(&dst_id.0);
        ctx.extend_from_slice(&payload);
        let nonce = solve_micro_pow(&ctx, DEFAULT_PUBLIC_POW_BITS);
        payload.extend_from_slice(&nonce.to_be_bytes());
    }

    hdr.payload_len = payload.len() as u16;
    let frame = WireFrame {
        header: hdr,
        payload,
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
    let Some(ct_slice) = strip_and_verify_pow(&frame.header, &frame.payload) else {
        return into_c_string(String::new());
    };
    match open_message(&h.identity, &sx, &frame.header.aead_aad(), ct_slice) {
        Ok(pt) => into_c_string(String::from_utf8_lossy(&pt).into_owned()),
        Err(_) => into_c_string(String::new()),
    }
}

#[no_mangle]
pub unsafe extern "C" fn cellfall_build_announce_hex(
    handle: *mut FfiNodeHandle,
    alias_utf8: *const c_char,
    capabilities: u8,
) -> *mut c_char {
    if handle.is_null() || alias_utf8.is_null() {
        return into_c_string(String::new());
    }
    let h = &mut *handle;
    let alias = CStr::from_ptr(alias_utf8).to_string_lossy();
    h.pkt_counter = h.pkt_counter.wrapping_add(1);
    let announce = AnnouncePayload::sign_new(&h.identity, capabilities, 1_796_972_000, &alias);
    let Ok(frame) = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::Announce,
        3,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        h.pkt_counter,
        announce.encode(),
    ) else {
        return into_c_string(String::new());
    };
    match frame.encode() {
        Ok(raw) => into_c_string(to_hex(&raw)),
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

/// Decodes, deduplicates, verifies, and (if addressed locally) decrypts an inbound `WireFrame`
/// received over BLE GATT, Wi-Fi Direct / UDP `19150`, or a `192.168.4.1` Captive-Portal Relay.
#[no_mangle]
pub unsafe extern "C" fn cellfall_inspect_frame_json(
    handle: *mut FfiNodeHandle,
    wire_frame_hex: *const c_char,
    known_sender_x25519_hex: *const c_char,
) -> *mut c_char {
    if handle.is_null() || wire_frame_hex.is_null() {
        return into_c_string(json!({"valid": false, "error": "null_arg"}).to_string());
    }
    let h = &mut *handle;
    let wf_str = CStr::from_ptr(wire_frame_hex).to_string_lossy();
    let Some(raw) = from_hex(&wf_str) else {
        return into_c_string(json!({"valid": false, "error": "bad_hex"}).to_string());
    };
    let Ok(frame) = WireFrame::decode(&raw) else {
        return into_c_string(json!({"valid": false, "error": "malformed_frame"}).to_string());
    };

    if frame.header.source == h.identity.destination_id() {
        return into_c_string(
            json!({
                "valid": true,
                "selfEcho": true,
                "duplicate": true,
            })
            .to_string(),
        );
    }

    let is_fresh = h.record_packet(frame.header.source, frame.header.packet_id);
    if !is_fresh {
        return into_c_string(
            json!({
                "valid": true,
                "selfEcho": false,
                "duplicate": true,
                "packetId": frame.header.packet_id,
                "sourceHex": frame.header.source.to_hex(),
            })
            .to_string(),
        );
    }

    let is_for_me = frame.header.destination == h.identity.destination_id();
    let is_broadcast = frame.header.destination.is_broadcast();

    let relay_wire_hex = if !is_for_me && frame.header.hop_limit > 1 {
        let mut fwd = frame.clone();
        fwd.header.hop_limit = fwd.header.hop_limit.saturating_sub(1);
        fwd.header.hop_count = fwd.header.hop_count.saturating_add(1);
        fwd.encode().ok().map(|b| to_hex(&b))
    } else {
        None
    };

    match frame.header.frame_type {
        FrameType::Announce => match AnnouncePayload::decode(&frame.payload) {
            Ok(ann) if ann.verify(frame.header.source).is_ok() => into_c_string(
                json!({
                    "valid": true,
                    "duplicate": false,
                    "frameType": "announce",
                    "qos": frame.header.qos as u8,
                    "hops": frame.header.hop_count + 1,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                    "ed25519PubHex": to_hex(&ann.ed25519_pub),
                    "x25519PubHex": to_hex(&ann.x25519_pub),
                    "alias": ann.alias,
                    "capabilities": ann.capabilities,
                    "relayWireHex": relay_wire_hex,
                })
                .to_string(),
            ),
            _ => into_c_string(
                json!({"valid": false, "error": "invalid_announce_signature"}).to_string(),
            ),
        },
        FrameType::SosBroadcast => match TriageCheckIn::decode(&frame.payload) {
            Ok(sos) => into_c_string(
                json!({
                    "valid": true,
                    "duplicate": false,
                    "frameType": "sos",
                    "qos": frame.header.qos as u8,
                    "hops": frame.header.hop_count + 1,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                    "triageCode": sos.code as u8,
                    "batteryPct": sos.battery_pct,
                    "latE6": sos.lat_e6,
                    "lonE6": sos.lon_e6,
                    "note": sos.note,
                    "relayWireHex": relay_wire_hex,
                })
                .to_string(),
            ),
            Err(_) => {
                into_c_string(json!({"valid": false, "error": "malformed_sos"}).to_string())
            }
        },
        FrameType::UnicastData => {
            let mut decrypted_utf8: Option<String> = None;
            if is_for_me && !known_sender_x25519_hex.is_null() {
                let sx_str = CStr::from_ptr(known_sender_x25519_hex).to_string_lossy();
                if let Some(sx_vec) = from_hex(&sx_str) {
                    if sx_vec.len() == 32 {
                        let mut sx = [0u8; 32];
                        sx.copy_from_slice(&sx_vec);
                        if let Some(ct_slice) =
                            strip_and_verify_pow(&frame.header, &frame.payload)
                        {
                            if let Ok(pt) =
                                open_message(&h.identity, &sx, &frame.header.aead_aad(), ct_slice)
                            {
                                decrypted_utf8 =
                                    Some(String::from_utf8_lossy(&pt).into_owned());
                            }
                        }
                    }
                }
            }
            into_c_string(
                json!({
                    "valid": true,
                    "duplicate": false,
                    "frameType": "unicast",
                    "qos": frame.header.qos as u8,
                    "hops": frame.header.hop_count + 1,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                    "destinationHex": frame.header.destination.to_hex(),
                    "isForMe": is_for_me,
                    "isBroadcast": is_broadcast,
                    "decryptedUtf8": decrypted_utf8,
                    "relayWireHex": relay_wire_hex,
                })
                .to_string(),
            )
        }
        other => into_c_string(
            json!({
                "valid": true,
                "duplicate": false,
                "frameType": format!("{other:?}"),
                "qos": frame.header.qos as u8,
                "hops": frame.header.hop_count + 1,
                "packetId": frame.header.packet_id,
                "sourceHex": frame.header.source.to_hex(),
                "destinationHex": frame.header.destination.to_hex(),
                "isForMe": is_for_me,
                "relayWireHex": relay_wire_hex,
            })
            .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_c_abi_roundtrip_announce_sos_pow_and_dedup() {
        unsafe {
            let alice = cellfall_node_new_random();
            let bob = cellfall_node_new_random();
            let carol = cellfall_node_new_random();

            let alice_json_ptr = cellfall_node_info_json(alice);
            let bob_json_ptr = cellfall_node_info_json(bob);
            let alice_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(alice_json_ptr).to_string_lossy()).unwrap();
            let bob_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_json_ptr).to_string_lossy()).unwrap();

            assert_eq!(
                alice_info["bleServiceUuid"].as_str().unwrap(),
                mesh_core::BLE_MESH_SERVICE_UUID
            );
            assert_eq!(
                alice_info["wifiP2pPort"].as_u64().unwrap(),
                mesh_core::WIFI_P2P_MESH_PORT as u64
            );

            // 1. Signed Announce verification + deduplication
            let alias = CString::new("Alice Pixel-9").unwrap();
            let ann_ptr = cellfall_build_announce_hex(alice, alias.as_ptr(), 0x12);
            let empty = CString::new("").unwrap();
            let insp_ann_ptr = cellfall_inspect_frame_json(bob, ann_ptr, empty.as_ptr());
            let insp_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(insp_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(insp_ann["valid"], true);
            assert_eq!(insp_ann["duplicate"], false);
            assert_eq!(insp_ann["frameType"], "announce");
            assert_eq!(insp_ann["alias"], "Alice Pixel-9");
            assert!(insp_ann["relayWireHex"].as_str().is_some());

            // Second arrival of identical packet ID is flagged as duplicate!
            let dup_ptr = cellfall_inspect_frame_json(bob, ann_ptr, empty.as_ptr());
            let dup_val: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(dup_ptr).to_string_lossy()).unwrap();
            assert_eq!(dup_val["duplicate"], true);

            // 2. Unverified P2Public DM attaches 16-bit Micro-PoW, transits Carol, and decrypts at Bob
            let bob_dest = CString::new(bob_info["destinationId"].as_str().unwrap()).unwrap();
            let bob_x = CString::new(bob_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let alice_x = CString::new(alice_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let msg = CString::new("Flutter FFI E2EE test across BLE + Wi-Fi Direct + LoRa").unwrap();

            let wire_ptr =
                cellfall_seal_dm_hex(alice, bob_dest.as_ptr(), bob_x.as_ptr(), msg.as_ptr(), 2);

            // Carol inspects transit frame -> cannot decrypt, produces hop-decremented relayWireHex
            let carol_insp_ptr = cellfall_inspect_frame_json(carol, wire_ptr, alice_x.as_ptr());
            let carol_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(carol_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(carol_insp["isForMe"], false);
            assert!(carol_insp["decryptedUtf8"].is_null());
            let relayed_hex =
                CString::new(carol_insp["relayWireHex"].as_str().unwrap()).unwrap();

            // Bob inspects hop-decremented frame -> verifies PoW + Dual-X25519 AEAD even after hop mutation!
            let bob_insp_ptr =
                cellfall_inspect_frame_json(bob, relayed_hex.as_ptr(), alice_x.as_ptr());
            let bob_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_insp["isForMe"], true);
            assert_eq!(bob_insp["hops"], 2);
            assert_eq!(
                bob_insp["decryptedUtf8"].as_str().unwrap(),
                "Flutter FFI E2EE test across BLE + Wi-Fi Direct + LoRa"
            );

            // 3. P0 SOS Broadcast inspection
            let note = CString::new("SAFE at Lincoln High gym").unwrap();
            let sos_ptr = cellfall_build_sos_hex(alice, 0, 45_523_064, -122_676_483, 88, note.as_ptr());
            let sos_insp_ptr = cellfall_inspect_frame_json(bob, sos_ptr, empty.as_ptr());
            let sos_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sos_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(sos_insp["frameType"], "sos");
            assert_eq!(sos_insp["triageCode"], 0);
            assert_eq!(sos_insp["note"], "SAFE at Lincoln High gym");

            cellfall_string_free(alice_json_ptr);
            cellfall_string_free(bob_json_ptr);
            cellfall_string_free(ann_ptr);
            cellfall_string_free(insp_ann_ptr);
            cellfall_string_free(dup_ptr);
            cellfall_string_free(wire_ptr);
            cellfall_string_free(carol_insp_ptr);
            cellfall_string_free(bob_insp_ptr);
            cellfall_string_free(sos_ptr);
            cellfall_string_free(sos_insp_ptr);
            cellfall_node_free(alice);
            cellfall_node_free(bob);
            cellfall_node_free(carol);
        }
    }
}
