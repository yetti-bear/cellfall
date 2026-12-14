use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use mesh_core::crypto::{
    open_message, seal_message, AnnouncePayload, IdentityKeypair, PhoneAttestationCert,
    DEFAULT_PUBLIC_POW_BITS, TRANSFER_PHRASE_WORDS,
};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, PROTOCOL_VERSION,
};
use serde_json::json;

/// Post-validation 24-hour time-windowed deduplication ring (`B-05`, `B-06`).
const DEDUP_RING_CAPACITY: usize = 2048;
const DEDUP_WINDOW_SECONDS: u64 = 24 * 3600;

pub struct FfiNodeHandle {
    identity: IdentityKeypair,
    transfer_phrase: String,
    pkt_counter: u32,
    announce_seq: u32,
    seen_packets: VecDeque<(DestinationId, u32, u64)>,
}

impl FfiNodeHandle {
    fn prune_expired(&mut self, now_s: u64) {
        while let Some(&(_, _, ts)) = self.seen_packets.front() {
            if now_s.saturating_sub(ts) > DEDUP_WINDOW_SECONDS {
                self.seen_packets.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_duplicate(&mut self, source: DestinationId, packet_id: u32, now_s: u64) -> bool {
        self.prune_expired(now_s);
        self.seen_packets
            .iter()
            .any(|&(s, pid, _)| s == source && pid == packet_id)
    }

    /// Records `(source, packet_id)` ONLY AFTER PoW / signature / AEAD authentication succeeds (`B-05`).
    fn record_validated_packet(&mut self, source: DestinationId, packet_id: u32, now_s: u64) {
        self.prune_expired(now_s);
        if self.is_duplicate(source, packet_id, now_s) {
            return;
        }
        if self.seen_packets.len() >= DEDUP_RING_CAPACITY {
            self.seen_packets.pop_front();
        }
        self.seen_packets.push_back((source, packet_id, now_s));
    }
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_797_200_000)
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
    let ent12: [u8; TRANSFER_PHRASE_WORDS] = rand::random();
    let transfer_phrase = IdentityKeypair::encode_transfer_phrase(&ent12);
    let identity = IdentityKeypair::from_transfer_phrase(&transfer_phrase)
        .unwrap_or_else(|_| IdentityKeypair::from_seed(rand::random()));
    Box::into_raw(Box::new(FfiNodeHandle {
        identity,
        transfer_phrase,
        pkt_counter: rand::random::<u16>() as u32 + 1,
        announce_seq: 1,
        seen_packets: VecDeque::with_capacity(64),
    }))
}

/// Restores a persistent `FfiNodeHandle` from a 64-character hex (`32-byte`) master seed (`F-08`).
/// Returns `NULL` on malformed hex so the caller fails closed rather than silently resetting keys.
#[no_mangle]
pub unsafe extern "C" fn cellfall_node_from_seed_hex(
    seed_hex_ptr: *const c_char,
) -> *mut FfiNodeHandle {
    if seed_hex_ptr.is_null() {
        return ptr::null_mut();
    }
    let seed_str = CStr::from_ptr(seed_hex_ptr).to_string_lossy();
    let Some(seed_vec) = from_hex(seed_str.trim()) else {
        return ptr::null_mut();
    };
    if seed_vec.len() != 32 {
        return ptr::null_mut();
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_vec);
    let identity = IdentityKeypair::from_seed(seed);
    let mut ent12 = [0u8; TRANSFER_PHRASE_WORDS];
    ent12.copy_from_slice(&seed[..TRANSFER_PHRASE_WORDS]);
    let transfer_phrase = IdentityKeypair::encode_transfer_phrase(&ent12);

    Box::into_raw(Box::new(FfiNodeHandle {
        identity,
        transfer_phrase,
        pkt_counter: rand::random::<u16>() as u32 + 1,
        announce_seq: 1,
        seen_packets: VecDeque::with_capacity(64),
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
            "protocolVersion": PROTOCOL_VERSION,
            "destinationId": h.identity.destination_id().to_hex(),
            "ed25519PubHex": to_hex(&h.identity.ed25519_public_bytes()),
            "x25519PubHex": to_hex(&h.identity.x25519_public_bytes()),
            "seedHex": to_hex(h.identity.master_seed()),
            "transferPhrase": h.transfer_phrase,
            "quickPhrase": h.transfer_phrase,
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
    let local_id = h.identity.destination_id();

    let hdr = FrameHeader {
        version: PROTOCOL_VERSION,
        qos,
        frame_type: FrameType::UnicastData,
        hop_limit: 12,
        hop_count: 0,
        flags: FrameFlags(FrameFlags::REQ_ACK),
        payload_len: 0,
        packet_id: h.pkt_counter,
        next_hop_hint: 0,
        prev_hop_hint: local_id.next_hop_hint(),
        destination: dst_id,
        source: local_id,
    };

    let ephem: [u8; 32] = rand::random();
    let payload = seal_message(&h.identity, &rx_x, ephem, &hdr.aead_aad(), pt_str.as_bytes());

    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..hdr
        },
        payload,
    };
    // Attach header-bound 16-bit Micro-PoW (`A-05`) so transit repeaters admit frames even before out-of-band contact certs propagate.
    if frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).is_err() {
        return into_c_string(String::new());
    }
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
    let ct_slice = if frame.header.flags.contains(FrameFlags::HAS_POW) {
        let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
            return into_c_string(String::new());
        };
        body
    } else if frame.header.qos == QoSClass::P2Public {
        return into_c_string(String::new());
    } else {
        frame.payload_without_pow()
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
    h.announce_seq = h.announce_seq.wrapping_add(1);
    let now_s = unix_now_s() as u32;
    let announce = AnnouncePayload::sign_new(
        &h.identity,
        capabilities,
        h.announce_seq,
        now_s,
        &alias,
    );
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::Announce,
        5,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        h.pkt_counter,
        announce.encode(),
    ) else {
        return into_c_string(String::new());
    };
    if frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).is_err() {
        return into_c_string(String::new());
    }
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
        timestamp_s: unix_now_s() as u32,
        battery_pct,
        note,
    };
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        7,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        h.pkt_counter,
        checkin.encode(),
    ) else {
        return into_c_string(String::new());
    };
    if frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).is_err() {
        return into_c_string(String::new());
    }
    let _ = PhoneAttestationCert::ENCODED_LEN;
    match frame.encode() {
        Ok(raw) => into_c_string(to_hex(&raw)),
        Err(_) => into_c_string(String::new()),
    }
}

/// Signs an outbound `tx_sms_relay` WebSocket request (`cellfall.sms.v2`, `C-01`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_sign_sms_relay_json(
    handle: *const FfiNodeHandle,
    to_phone_utf8: *const c_char,
    body_utf8: *const c_char,
) -> *mut c_char {
    if handle.is_null() || to_phone_utf8.is_null() || body_utf8.is_null() {
        return into_c_string(String::new());
    }
    let h = &*handle;
    let to_phone = CStr::from_ptr(to_phone_utf8).to_string_lossy();
    let body = CStr::from_ptr(body_utf8).to_string_lossy();
    let clean_phone = to_phone.trim();
    let clean_body = body.trim();
    let ts = unix_now_s();
    let dest_hex = h.identity.destination_id().to_hex();
    let transcript = format!("cellfall.sms.v2:{dest_hex}:{clean_phone}:{ts}:{clean_body}");
    let sig = h.identity.sign(transcript.as_bytes());

    into_c_string(
        json!({
            "type": "tx_sms_relay",
            "senderDestHex": dest_hex,
            "senderEd25519Hex": to_hex(&h.identity.ed25519_public_bytes()),
            "senderX25519Hex": to_hex(&h.identity.x25519_public_bytes()),
            "timestampS": ts,
            "toPhone": clean_phone,
            "body": clean_body,
            "signatureHex": to_hex(&sig),
        })
        .to_string(),
    )
}

/// Decodes, authenticates (PoW / signature / AEAD BEFORE dedup insertion, `B-05`), deduplicates
/// across a 24-hour window (`B-06`), and decrypts an inbound `WireFrame`.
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

    let now_s = unix_now_s();
    if h.is_duplicate(frame.header.source, frame.header.packet_id, now_s) {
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
        fwd.header.prev_hop_hint = h.identity.destination_id().next_hop_hint();
        fwd.encode().ok().map(|b| to_hex(&b))
    } else {
        None
    };

    match frame.header.frame_type {
        FrameType::Announce => {
            let body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return into_c_string(
                        json!({"valid": false, "error": "invalid_pow"}).to_string(),
                    );
                };
                b
            } else {
                frame.payload_without_pow()
            };
            match AnnouncePayload::decode(body) {
                Ok(ann) if ann.verify(frame.header.source).is_ok() => {
                    h.record_validated_packet(frame.header.source, frame.header.packet_id, now_s);
                    into_c_string(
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
                            "announceSeq": ann.announce_seq,
                            "alias": ann.alias,
                            "capabilities": ann.capabilities,
                            "relayWireHex": relay_wire_hex,
                        })
                        .to_string(),
                    )
                }
                _ => into_c_string(
                    json!({"valid": false, "error": "invalid_announce_signature"}).to_string(),
                ),
            }
        }
        FrameType::SosBroadcast => {
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return into_c_string(
                    json!({"valid": false, "error": "missing_or_invalid_sos_pow"}).to_string(),
                );
            };
            match TriageCheckIn::decode(body) {
                Ok(sos) => {
                    h.record_validated_packet(frame.header.source, frame.header.packet_id, now_s);
                    into_c_string(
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
                            "timestampS": sos.timestamp_s,
                            "note": sos.note,
                            "relayWireHex": relay_wire_hex,
                        })
                        .to_string(),
                    )
                }
                Err(_) => {
                    into_c_string(json!({"valid": false, "error": "malformed_sos"}).to_string())
                }
            }
        }
        FrameType::UnicastData => {
            let pow_body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return into_c_string(
                        json!({"valid": false, "error": "invalid_pow"}).to_string(),
                    );
                };
                Some(b)
            } else if frame.header.qos == QoSClass::P2Public {
                return into_c_string(
                    json!({"valid": false, "error": "missing_public_pow"}).to_string(),
                );
            } else {
                None
            };

            let mut decrypted_utf8: Option<String> = None;
            if is_for_me {
                if known_sender_x25519_hex.is_null() {
                    return into_c_string(
                        json!({"valid": false, "error": "unknown_sender_key"}).to_string(),
                    );
                }
                let sx_str = CStr::from_ptr(known_sender_x25519_hex).to_string_lossy();
                let Some(sx_vec) = from_hex(&sx_str) else {
                    return into_c_string(
                        json!({"valid": false, "error": "bad_sender_key"}).to_string(),
                    );
                };
                if sx_vec.len() != 32 {
                    return into_c_string(
                        json!({"valid": false, "error": "bad_sender_key_len"}).to_string(),
                    );
                }
                let mut sx = [0u8; 32];
                sx.copy_from_slice(&sx_vec);
                let ct_slice = pow_body.unwrap_or_else(|| frame.payload_without_pow());
                match open_message(&h.identity, &sx, &frame.header.aead_aad(), ct_slice) {
                    Ok(pt) => {
                        decrypted_utf8 = Some(String::from_utf8_lossy(&pt).into_owned());
                    }
                    Err(_) => {
                        // Do NOT record packet_id on AEAD failure so a forged packet cannot squat on a legitimate packet_id (`B-05`)!
                        return into_c_string(
                            json!({"valid": false, "error": "aead_authentication_failed"})
                                .to_string(),
                        );
                    }
                }
            } else if pow_body.is_none() {
                // Transit frames over unauthenticated BLE/UDP must carry valid 16-bit Micro-PoW (`A-05`).
                return into_c_string(
                    json!({"valid": false, "error": "transit_unicast_requires_pow"}).to_string(),
                );
            }

            h.record_validated_packet(frame.header.source, frame.header.packet_id, now_s);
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
        FrameType::DeliveryAck => {
            let body = frame.payload_without_pow();
            match DeliveryAckReceipt::decode(body) {
                Ok(receipt)
                    if receipt
                        .verify_ack_frame(frame.header.source, frame.header.destination)
                        .is_ok() =>
                {
                    h.record_validated_packet(frame.header.source, frame.header.packet_id, now_s);
                    into_c_string(
                        json!({
                            "valid": true,
                            "duplicate": false,
                            "frameType": "delivery_ack",
                            "ackedPacketId": receipt.acked_packet_id,
                            "hops": frame.header.hop_count + 1,
                            "sourceHex": frame.header.source.to_hex(),
                            "destinationHex": frame.header.destination.to_hex(),
                            "isForMe": is_for_me,
                            "relayWireHex": relay_wire_hex,
                        })
                        .to_string(),
                    )
                }
                _ => into_c_string(
                    json!({"valid": false, "error": "invalid_delivery_ack_receipt"}).to_string(),
                ),
            }
        }
        other => {
            if frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_none() {
                return into_c_string(
                    json!({"valid": false, "error": "unauthenticated_control_frame"}).to_string(),
                );
            }
            h.record_validated_packet(frame.header.source, frame.header.packet_id, now_s);
            into_c_string(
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
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_c_abi_roundtrip_wire_v2_seed_restore_post_validation_dedup_and_sms_sig() {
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

            assert_eq!(alice_info["protocolVersion"], 2);
            let seed_hex = CString::new(alice_info["seedHex"].as_str().unwrap()).unwrap();
            let alice_restored = cellfall_node_from_seed_hex(seed_hex.as_ptr());
            assert!(!alice_restored.is_null());
            let restored_json_ptr = cellfall_node_info_json(alice_restored);
            let restored_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(restored_json_ptr).to_string_lossy()).unwrap();
            assert_eq!(restored_info["destinationId"], alice_info["destinationId"]);
            assert_eq!(restored_info["x25519PubHex"], alice_info["x25519PubHex"]);

            // 1. Signed Announce verification + deduplication
            let alias = CString::new("Alice Pixel-9").unwrap();
            let ann_ptr = cellfall_build_announce_hex(alice, alias.as_ptr(), 0x12);
            let empty = CString::new("").unwrap();

            // B-05 check: Corrupting the signature on the Announce MUST NOT poison Bob's dedup ring!
            let valid_ann_hex = CStr::from_ptr(ann_ptr).to_string_lossy().into_owned();
            let mut corrupted_bytes = from_hex(&valid_ann_hex).unwrap();
            let tail_idx = corrupted_bytes.len() - 6;
            corrupted_bytes[tail_idx] ^= 0xFF;
            let corrupted_c = CString::new(to_hex(&corrupted_bytes)).unwrap();
            let bad_insp_ptr = cellfall_inspect_frame_json(bob, corrupted_c.as_ptr(), empty.as_ptr());
            let bad_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bad_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bad_insp["valid"], false);

            // Legitimate Announce with identical (source, packet_id) still succeeds!
            let insp_ann_ptr = cellfall_inspect_frame_json(bob, ann_ptr, empty.as_ptr());
            let insp_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(insp_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(insp_ann["valid"], true);
            assert_eq!(insp_ann["duplicate"], false);
            assert_eq!(insp_ann["frameType"], "announce");
            assert_eq!(insp_ann["alias"], "Alice Pixel-9");
            assert!(insp_ann["relayWireHex"].as_str().is_some());

            // Second arrival of validated packet ID is flagged as duplicate!
            let dup_ptr = cellfall_inspect_frame_json(bob, ann_ptr, empty.as_ptr());
            let dup_val: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(dup_ptr).to_string_lossy()).unwrap();
            assert_eq!(dup_val["duplicate"], true);

            // 2. Wire v2 DM attaches 16-bit Micro-PoW, transits Carol, and decrypts at Bob
            let bob_dest = CString::new(bob_info["destinationId"].as_str().unwrap()).unwrap();
            let bob_x = CString::new(bob_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let alice_x = CString::new(alice_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let msg = CString::new("Flutter FFI Wire v2 E2EE test across BLE + Wi-Fi Direct + LoRa")
                .unwrap();

            let wire_ptr =
                cellfall_seal_dm_hex(alice, bob_dest.as_ptr(), bob_x.as_ptr(), msg.as_ptr(), 2);

            let carol_insp_ptr = cellfall_inspect_frame_json(carol, wire_ptr, alice_x.as_ptr());
            let carol_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(carol_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(carol_insp["valid"], true);
            assert_eq!(carol_insp["isForMe"], false);
            assert!(carol_insp["decryptedUtf8"].is_null());
            let relayed_hex =
                CString::new(carol_insp["relayWireHex"].as_str().unwrap()).unwrap();

            let bob_insp_ptr =
                cellfall_inspect_frame_json(bob, relayed_hex.as_ptr(), alice_x.as_ptr());
            let bob_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_insp["isForMe"], true);
            assert_eq!(bob_insp["hops"], 2);
            assert_eq!(
                bob_insp["decryptedUtf8"].as_str().unwrap(),
                "Flutter FFI Wire v2 E2EE test across BLE + Wi-Fi Direct + LoRa"
            );

            // 3. P0 SOS Broadcast inspection (requires 16-bit PoW)
            let note = CString::new("SAFE at Lincoln High gym").unwrap();
            let sos_ptr = cellfall_build_sos_hex(alice, 0, 0, 0, 88, note.as_ptr());
            let sos_insp_ptr = cellfall_inspect_frame_json(bob, sos_ptr, empty.as_ptr());
            let sos_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sos_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(sos_insp["frameType"], "sos");
            assert_eq!(sos_insp["triageCode"], 0);
            assert_eq!(sos_insp["note"], "SAFE at Lincoln High gym");

            // 4. Signed SMS relay payload
            let phone = CString::new("+15035550199").unwrap();
            let sms_body = CString::new("Safe in Portland").unwrap();
            let sms_ptr = cellfall_sign_sms_relay_json(alice, phone.as_ptr(), sms_body.as_ptr());
            let sms_val: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sms_ptr).to_string_lossy()).unwrap();
            assert_eq!(sms_val["type"], "tx_sms_relay");
            assert_eq!(sms_val["signatureHex"].as_str().unwrap().len(), 128);

            cellfall_string_free(alice_json_ptr);
            cellfall_string_free(bob_json_ptr);
            cellfall_string_free(restored_json_ptr);
            cellfall_string_free(ann_ptr);
            cellfall_string_free(bad_insp_ptr);
            cellfall_string_free(insp_ann_ptr);
            cellfall_string_free(dup_ptr);
            cellfall_string_free(wire_ptr);
            cellfall_string_free(carol_insp_ptr);
            cellfall_string_free(bob_insp_ptr);
            cellfall_string_free(sos_ptr);
            cellfall_string_free(sos_insp_ptr);
            cellfall_string_free(sms_ptr);
            cellfall_node_free(alice);
            cellfall_node_free(alice_restored);
            cellfall_node_free(bob);
            cellfall_node_free(carol);
        }
    }
}
