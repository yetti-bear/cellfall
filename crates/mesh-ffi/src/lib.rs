use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use mesh_core::crypto::{
    compute_destination_id, open_message, open_signed_message, seal_message, seal_signed_message,
    AnnouncePayload, IdentityKeypair, PhoneAttestationCert, SignedBulletin,
    DEFAULT_PUBLIC_POW_BITS, TRANSFER_PHRASE_WORDS,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    coarsen_coord_e6, DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn,
    TriageCode, WireFrame, PROTOCOL_VERSION,
};
use serde_json::json;

/// Separate post-validation data vs control deduplication rings (`B-05`, `B-06`, `P2-18`)
/// so control-frame floods (`Announce` / `Bulletin` / `CustodySync`) can never evict 24-hour data dedup history.
const DATA_DEDUP_CAPACITY: usize = 2048;
const DATA_DEDUP_WINDOW_SECONDS: u64 = 24 * 3600;
const CONTROL_DEDUP_CAPACITY: usize = 512;
const CONTROL_DEDUP_WINDOW_SECONDS: u64 = 30 * 60;

pub struct FfiNodeHandle {
    identity: IdentityKeypair,
    transfer_phrase: String,
    announce_seq: u32,
    seen_data_packets: VecDeque<(DestinationId, u32, u64)>,
    seen_control_packets: VecDeque<(DestinationId, u32, u64)>,
}

impl FfiNodeHandle {
    fn new(identity: IdentityKeypair, transfer_phrase: String, seq_floor: u32) -> Self {
        let wall_floor = (unix_now_s() & 0x7FFF_FFFF) as u32;
        Self {
            identity,
            transfer_phrase,
            announce_seq: seq_floor.max(wall_floor),
            seen_data_packets: VecDeque::with_capacity(64),
            seen_control_packets: VecDeque::with_capacity(32),
        }
    }

    const fn is_control_type(ft: FrameType) -> bool {
        matches!(
            ft,
            FrameType::Announce | FrameType::Bulletin | FrameType::CustodySync
        )
    }

    fn prune_ring(ring: &mut VecDeque<(DestinationId, u32, u64)>, window_s: u64, now_s: u64) {
        while let Some(&(_, _, ts)) = ring.front() {
            if now_s.saturating_sub(ts) > window_s {
                ring.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_duplicate(
        &mut self,
        ft: FrameType,
        source: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) -> bool {
        if Self::is_control_type(ft) {
            Self::prune_ring(&mut self.seen_control_packets, CONTROL_DEDUP_WINDOW_SECONDS, now_s);
            self.seen_control_packets
                .iter()
                .any(|&(s, pid, _)| s == source && pid == packet_id)
        } else {
            Self::prune_ring(&mut self.seen_data_packets, DATA_DEDUP_WINDOW_SECONDS, now_s);
            self.seen_data_packets
                .iter()
                .any(|&(s, pid, _)| s == source && pid == packet_id)
        }
    }

    /// Records `(source, packet_id)` ONLY AFTER PoW / signature / AEAD authentication succeeds (`B-05`, `P2-18`).
    fn record_validated_packet(
        &mut self,
        ft: FrameType,
        source: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) {
        if self.is_duplicate(ft, source, packet_id, now_s) {
            return;
        }
        if Self::is_control_type(ft) {
            if self.seen_control_packets.len() >= CONTROL_DEDUP_CAPACITY {
                self.seen_control_packets.pop_front();
            }
            self.seen_control_packets.push_back((source, packet_id, now_s));
        } else {
            if self.seen_data_packets.len() >= DATA_DEDUP_CAPACITY {
                self.seen_data_packets.pop_front();
            }
            self.seen_data_packets.push_back((source, packet_id, now_s));
        }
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
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return None;
    }
    let mut v = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().chunks_exact(2) {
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

fn mine_sms_pow(transcript: &str, difficulty_bits: u8) -> u32 {
    if difficulty_bits == 0 {
        return 0;
    }
    for nonce in 0..=u32::MAX {
        let mut hasher = blake3::Hasher::new_derive_key("cellfall.sms.pow.v1");
        hasher.update(transcript.as_bytes());
        hasher.update(&nonce.to_le_bytes());
        let digest = hasher.finalize();
        let mut zeros = 0u32;
        for &b in digest.as_bytes() {
            if b == 0 {
                zeros += 8;
            } else {
                zeros += b.leading_zeros();
                break;
            }
        }
        if zeros >= difficulty_bits as u32 {
            return nonce;
        }
    }
    0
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
        .expect("freshly encoded 12-word phrase always stretches");
    Box::into_raw(Box::new(FfiNodeHandle::new(identity, transfer_phrase, 1)))
}

/// Restores a `FfiNodeHandle` from a 12-word Balloon-32KiB transfer phrase (`A-03`, `P2-33`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_node_from_phrase_utf8(
    phrase_utf8_ptr: *const c_char,
) -> *mut FfiNodeHandle {
    if phrase_utf8_ptr.is_null() {
        return ptr::null_mut();
    }
    let clean = CStr::from_ptr(phrase_utf8_ptr)
        .to_string_lossy()
        .trim()
        .to_string();
    let Ok(identity) = IdentityKeypair::from_transfer_phrase(&clean) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(FfiNodeHandle::new(identity, clean, 1)))
}

/// Restores a persistent `FfiNodeHandle` from a 64-char hex (`32-byte`) master seed + optional
/// persisted original 12-word `transfer_phrase` + `announce_seq` floor (`F-08`, `P2-02`, `P2-33`).
/// NEVER fabricates `encode_transfer_phrase(seed[..12])`, which would stretch to a different keypair!
#[no_mangle]
pub unsafe extern "C" fn cellfall_node_from_seed_and_phrase(
    seed_hex_ptr: *const c_char,
    phrase_utf8_ptr: *const c_char,
    announce_seq_floor: u32,
) -> *mut FfiNodeHandle {
    if seed_hex_ptr.is_null() {
        return ptr::null_mut();
    }
    let seed_str = CStr::from_ptr(seed_hex_ptr).to_string_lossy();
    let Some(seed_vec) = from_hex(&seed_str) else {
        return ptr::null_mut();
    };
    if seed_vec.len() != 32 {
        return ptr::null_mut();
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_vec);
    let identity = IdentityKeypair::from_seed(seed);

    let transfer_phrase = if !phrase_utf8_ptr.is_null() {
        CStr::from_ptr(phrase_utf8_ptr)
            .to_string_lossy()
            .trim()
            .to_string()
    } else {
        String::new()
    };

    Box::into_raw(Box::new(FfiNodeHandle::new(
        identity,
        transfer_phrase,
        announce_seq_floor,
    )))
}

/// Backwards-compatible 1-arg seed restore (`P2-33`: leaves `transfer_phrase` empty when unprovided
/// rather than synthesizing an unrecoverable fake phrase from `seed[..12]`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_node_from_seed_hex(
    seed_hex_ptr: *const c_char,
) -> *mut FfiNodeHandle {
    cellfall_node_from_seed_and_phrase(seed_hex_ptr, ptr::null(), 1)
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
            "announceSeq": h.announce_seq,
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

    let qos = QoSClass::from_u8(qos_level).unwrap_or(QoSClass::P1Verified);
    let local_id = h.identity.destination_id();
    // P2-18: Unpredictable BLAKE3 `packet_id` derived from CSPRNG `nonce_salt` (never sequential 1, 2, 3...)!
    let nonce_salt: u32 = rand::random();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        12,
        FrameFlags(FrameFlags::REQ_ACK),
        0,
        dst_id,
        local_id,
        nonce_salt,
        Vec::new(),
    ) else {
        return into_c_string(String::new());
    };
    let mut hdr = seed_frame.header;
    hdr.prev_hop_hint = local_id.next_hop_hint();

    let ephem: [u8; 32] = rand::random();
    let Ok(payload) = seal_message(&h.identity, &rx_x, ephem, &hdr.aead_aad(), pt_str.as_bytes())
    else {
        return into_c_string(String::new());
    };

    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..hdr
        },
        payload,
    };
    if frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).is_err() {
        return into_c_string(String::new());
    }
    match frame.encode() {
        Ok(raw) => into_c_string(to_hex(&raw)),
        Err(_) => into_c_string(String::new()),
    }
}

/// Seals a KCI-resistant inner-Ed25519-signed unicast DM (`seal_signed_message`, `P2-42`, `§4 #9`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_seal_signed_dm_hex(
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

    let qos = QoSClass::from_u8(qos_level).unwrap_or(QoSClass::P1Verified);
    let local_id = h.identity.destination_id();
    let nonce_salt: u32 = rand::random();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        12,
        FrameFlags(FrameFlags::REQ_ACK),
        0,
        dst_id,
        local_id,
        nonce_salt,
        Vec::new(),
    ) else {
        return into_c_string(String::new());
    };
    let mut hdr = seed_frame.header;
    hdr.prev_hop_hint = local_id.next_hop_hint();

    let ephem: [u8; 32] = rand::random();
    let Ok(payload) = seal_signed_message(
        &h.identity,
        &rx_x,
        ephem,
        &hdr.aead_aad(),
        unix_now_s() as u32,
        pt_str.as_bytes(),
    ) else {
        return into_c_string(String::new());
    };
    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..hdr
        },
        payload,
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

/// Opens and verifies a KCI-resistant inner-Ed25519-signed unicast DM (`open_signed_message`, `P2-42`, `§4 #9`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_open_signed_dm_utf8(
    handle: *const FfiNodeHandle,
    sender_ed25519_hex: *const c_char,
    sender_x25519_hex: *const c_char,
    wire_frame_hex: *const c_char,
) -> *mut c_char {
    if handle.is_null()
        || sender_ed25519_hex.is_null()
        || sender_x25519_hex.is_null()
        || wire_frame_hex.is_null()
    {
        return into_c_string(String::new());
    }
    let h = &*handle;
    let sed_str = CStr::from_ptr(sender_ed25519_hex).to_string_lossy();
    let sx_str = CStr::from_ptr(sender_x25519_hex).to_string_lossy();
    let wf_str = CStr::from_ptr(wire_frame_hex).to_string_lossy();

    let Some(sed_vec) = from_hex(&sed_str) else {
        return into_c_string(String::new());
    };
    let Some(sx_vec) = from_hex(&sx_str) else {
        return into_c_string(String::new());
    };
    let Some(wf_vec) = from_hex(&wf_str) else {
        return into_c_string(String::new());
    };
    if sed_vec.len() != 32 || sx_vec.len() != 32 {
        return into_c_string(String::new());
    }
    let mut sed = [0u8; 32];
    sed.copy_from_slice(&sed_vec);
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

    match open_signed_message(
        &h.identity,
        &sed,
        &sx,
        &frame.header.aead_aad(),
        Some(unix_now_s() as u32),
        ct_slice,
    ) {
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
    let now_s = unix_now_s() as u32;
    // P2-02: Monotonic + wall-clock epoch floor prevents post-restart `announce_seq` regression!
    h.announce_seq = h.announce_seq.max(now_s).saturating_add(1);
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
        7,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        rand::random(),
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
    let note = CStr::from_ptr(note_utf8).to_string_lossy();
    // P2-34 & §4 #5: Ed25519-signed + Euclidean 0.01-deg (~1.1 km) coarsened SOS broadcast!
    let checkin = TriageCheckIn::new_signed(
        &h.identity,
        code,
        coarsen_coord_e6(lat_e6),
        coarsen_coord_e6(lon_e6),
        unix_now_s() as u32,
        battery_pct,
        &note,
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        7,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        h.identity.destination_id(),
        rand::random(),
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

/// Builds a `packet_id`-bound Ed25519-signed `CustodySyncRequest` pull frame (`P2-16`, `§4 #12`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_build_custody_sync_hex(
    handle: *const FfiNodeHandle,
) -> *mut c_char {
    if handle.is_null() {
        return into_c_string(String::new());
    }
    let h = &*handle;
    let req = CustodySyncRequest::sign_pull_with_id(
        &h.identity,
        rand::random(),
        unix_now_s() as u32,
        &[],
        16,
    );
    match req.to_wire_frame(1).and_then(|f| f.encode()) {
        Ok(raw) => into_c_string(to_hex(&raw)),
        Err(_) => into_c_string(String::new()),
    }
}

/// Verifies a `SignedBulletin v2` against a pinned gateway `Ed25519` public key and extracts ONLY
/// the authenticated UTF-8 bulletin body (`P2-22`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_verify_bulletin_json(
    gateway_ed25519_hex: *const c_char,
    signed_payload_hex: *const c_char,
) -> *mut c_char {
    if gateway_ed25519_hex.is_null() || signed_payload_hex.is_null() {
        return into_c_string(json!({"valid": false}).to_string());
    }
    let gw_str = CStr::from_ptr(gateway_ed25519_hex).to_string_lossy();
    let pay_str = CStr::from_ptr(signed_payload_hex).to_string_lossy();
    let (Some(gw_vec), Some(pay_vec)) = (from_hex(&gw_str), from_hex(&pay_str)) else {
        return into_c_string(json!({"valid": false}).to_string());
    };
    if gw_vec.len() != 32 {
        return into_c_string(json!({"valid": false}).to_string());
    }
    let mut gw_ed = [0u8; 32];
    gw_ed.copy_from_slice(&gw_vec);
    let Ok(bul) = SignedBulletin::decode(&pay_vec) else {
        return into_c_string(json!({"valid": false}).to_string());
    };
    if bul.verify(&gw_ed, unix_now_s() as u32).is_err() {
        return into_c_string(json!({"valid": false}).to_string());
    }
    into_c_string(
        json!({
            "valid": true,
            "verifiedText": bul.text,
            "issuedAtS": bul.issued_unix_s,
            "expiresAtS": bul.expires_unix_s,
        })
        .to_string(),
    )
}

/// Cryptographically verifies a 148-byte `DeliveryAckReceipt` against a stored outbound `WireFrame` (`P2-09`, `P2-12`).
#[no_mangle]
pub unsafe extern "C" fn cellfall_verify_delivery_ack_json(
    receipt_hex: *const c_char,
    expected_recipient_dest_hex: *const c_char,
    stored_wire_hex: *const c_char,
) -> *mut c_char {
    if receipt_hex.is_null() || expected_recipient_dest_hex.is_null() || stored_wire_hex.is_null() {
        return into_c_string(json!({"valid": false}).to_string());
    }
    let rec_str = CStr::from_ptr(receipt_hex).to_string_lossy();
    let dst_str = CStr::from_ptr(expected_recipient_dest_hex).to_string_lossy();
    let wf_str = CStr::from_ptr(stored_wire_hex).to_string_lossy();
    let (Some(rec_vec), Some(expected_dest), Some(wf_vec)) = (
        from_hex(&rec_str),
        DestinationId::from_hex(&dst_str),
        from_hex(&wf_str),
    ) else {
        return into_c_string(json!({"valid": false}).to_string());
    };
    let (Ok(receipt), Ok(stored_frame)) =
        (DeliveryAckReceipt::decode(&rec_vec), WireFrame::decode(&wf_vec))
    else {
        return into_c_string(json!({"valid": false}).to_string());
    };
    if compute_destination_id(&receipt.dest_ed25519_pub, &receipt.dest_x25519_pub) != expected_dest
    {
        return into_c_string(json!({"valid": false}).to_string());
    }
    if receipt.verify_against_stored(&stored_frame).is_err() {
        return into_c_string(json!({"valid": false}).to_string());
    }
    into_c_string(
        json!({
            "valid": true,
            "ackedPacketId": receipt.acked_packet_id,
        })
        .to_string(),
    )
}

/// Signs an outbound `tx_sms_relay` WebSocket request using length-prefixed `cellfall.sms.v3` + 16-bit Micro-PoW (`P2-19`, `P2-L9`).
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
    let transcript = format!(
        "cellfall.sms.v3:{dest_hex}:{ts}:{}:{clean_phone}:{}:{clean_body}",
        clean_phone.len(),
        clean_body.len()
    );
    let pow_nonce = mine_sms_pow(&transcript, DEFAULT_PUBLIC_POW_BITS);
    let sig = h.identity.sign(transcript.as_bytes());

    into_c_string(
        json!({
            "type": "tx_sms_relay",
            "senderDestHex": dest_hex,
            "senderEd25519Hex": to_hex(&h.identity.ed25519_public_bytes()),
            "senderX25519Hex": to_hex(&h.identity.x25519_public_bytes()),
            "timestampS": ts,
            "powNonce": pow_nonce,
            "toPhone": clean_phone,
            "body": clean_body,
            "signatureHex": to_hex(&sig),
        })
        .to_string(),
    )
}

/// Decodes, authenticates (PoW + SEAD hop-chain / signature / AEAD BEFORE dedup insertion, `B-05`, `P2-14`, `P2-34`),
/// deduplicates across separated data vs control rings (`P2-18`), and decrypts inbound `WireFrame`s.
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
    let ft = frame.header.frame_type;
    if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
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
    let local_prev_hint = h.identity.destination_id().next_hop_hint();

    let build_relay_hex = |ann_seq_opt: Option<u32>| -> Option<String> {
        if is_for_me || frame.header.hop_limit <= 1 {
            return None;
        }
        let mut fwd = frame.clone();
        if let Some(seq) = ann_seq_opt {
            let src = fwd.header.source;
            if !AnnouncePayload::advance_wire_hop_token(&mut fwd, src, seq) {
                return None;
            }
        }
        fwd.header.hop_limit = fwd.header.hop_limit.saturating_sub(1);
        fwd.header.hop_count = fwd.header.hop_count.saturating_add(1).min(15);
        fwd.header.prev_hop_hint = local_prev_hint;
        fwd.encode().ok().map(|b| to_hex(&b))
    };

    match ft {
        FrameType::Announce => {
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return into_c_string(
                    json!({"valid": false, "error": "missing_or_invalid_announce_pow"}).to_string(),
                );
            };
            match AnnouncePayload::decode(body) {
                Ok(ann)
                    if ann
                        .verify_at_hop(frame.header.source, frame.header.hop_count)
                        .is_ok() =>
                {
                    h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
                    let relay_wire_hex = build_relay_hex(Some(ann.announce_seq));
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
                    json!({"valid": false, "error": "invalid_announce_signature_or_hop_chain"})
                        .to_string(),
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
                Ok(sos)
                    if sos.verify_signature(frame.header.source)
                        && now_s.abs_diff(sos.timestamp_s as u64) <= 3600 =>
                {
                    h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
                    let relay_wire_hex = build_relay_hex(None);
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
                _ => into_c_string(
                    json!({"valid": false, "error": "unsigned_or_stale_sos"}).to_string(),
                ),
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
            let mut ack_wire_hex: Option<String> = None;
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
                        if frame.header.flags.contains(FrameFlags::REQ_ACK) {
                            let receipt = DeliveryAckReceipt::sign_for_frame(&h.identity, &frame);
                            if let Ok(mut ack_frame) = WireFrame::new(
                                frame.header.qos,
                                FrameType::DeliveryAck,
                                10,
                                FrameFlags::NONE,
                                0,
                                frame.header.source,
                                h.identity.destination_id(),
                                rand::random(),
                                receipt.encode(),
                            ) {
                                ack_frame.header.prev_hop_hint =
                                    h.identity.destination_id().next_hop_hint();
                                let _ = ack_frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS);
                                ack_wire_hex = ack_frame.encode().ok().map(|b| to_hex(&b));
                            }
                        }
                    }
                    Err(_) => {
                        return into_c_string(
                            json!({"valid": false, "error": "aead_authentication_failed"})
                                .to_string(),
                        );
                    }
                }
            } else if pow_body.is_none() {
                return into_c_string(
                    json!({"valid": false, "error": "transit_unicast_requires_pow"}).to_string(),
                );
            }

            let _ = open_signed_message;
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(None);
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
                    "ackWireHex": ack_wire_hex,
                    "relayWireHex": relay_wire_hex,
                })
                .to_string(),
            )
        }
        FrameType::DeliveryAck => {
            let body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return into_c_string(
                        json!({"valid": false, "error": "invalid_pow"}).to_string(),
                    );
                };
                b
            } else if !is_for_me {
                // P2-15: Transit DeliveryAck over unauthenticated BLE/UDP requires 16-bit PoW!
                return into_c_string(
                    json!({"valid": false, "error": "transit_delivery_ack_requires_pow"})
                        .to_string(),
                );
            } else {
                frame.payload_without_pow()
            };
            match DeliveryAckReceipt::decode(body) {
                Ok(receipt)
                    if receipt
                        .verify_ack_frame(frame.header.source, frame.header.destination)
                        .is_ok() =>
                {
                    h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
                    let relay_wire_hex = build_relay_hex(None);
                    into_c_string(
                        json!({
                            "valid": true,
                            "duplicate": false,
                            "frameType": "delivery_ack",
                            "ackedPacketId": receipt.acked_packet_id,
                            "receiptHex": to_hex(&receipt.encode()),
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
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(None);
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
    fn ffi_c_abi_roundtrip_phrase_fidelity_sead_hop_chain_split_dedup_signed_sos_and_ack_verify() {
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
            let orig_phrase_str = alice_info["transferPhrase"].as_str().unwrap();
            let orig_phrase_c = CString::new(orig_phrase_str).unwrap();

            // P2-33 proof: Restoring from `transferPhrase` yields the EXACT same `destinationId` & `seedHex`!
            let from_phrase = cellfall_node_from_phrase_utf8(orig_phrase_c.as_ptr());
            assert!(!from_phrase.is_null());
            let fp_json_ptr = cellfall_node_info_json(from_phrase);
            let fp_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(fp_json_ptr).to_string_lossy()).unwrap();
            assert_eq!(fp_info["destinationId"], alice_info["destinationId"]);
            assert_eq!(fp_info["seedHex"], alice_info["seedHex"]);

            // And `cellfall_node_from_seed_and_phrase` preserves the original 12-word phrase verbatim!
            let alice_restored =
                cellfall_node_from_seed_and_phrase(seed_hex.as_ptr(), orig_phrase_c.as_ptr(), 100);
            let restored_json_ptr = cellfall_node_info_json(alice_restored);
            let restored_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(restored_json_ptr).to_string_lossy()).unwrap();
            assert_eq!(restored_info["destinationId"], alice_info["destinationId"]);
            assert_eq!(restored_info["transferPhrase"], orig_phrase_str);

            // 1. Signed + SEAD hop-chained Announce verification across 2 hops (Alice -> Carol -> Bob, `P2-14`)!
            let alias = CString::new("Alice Pixel-9").unwrap();
            let ann_ptr = cellfall_build_announce_hex(alice, alias.as_ptr(), 0x12);
            let empty = CString::new("").unwrap();

            let carol_ann_ptr = cellfall_inspect_frame_json(carol, ann_ptr, empty.as_ptr());
            let carol_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(carol_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(carol_ann["valid"], true);
            let carol_relayed_ann =
                CString::new(carol_ann["relayWireHex"].as_str().unwrap()).unwrap();

            let bob_ann_ptr =
                cellfall_inspect_frame_json(bob, carol_relayed_ann.as_ptr(), empty.as_ptr());
            let bob_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_ann["valid"], true);
            assert_eq!(bob_ann["hops"], 2);
            assert_eq!(bob_ann["alias"], "Alice Pixel-9");

            // 2. Wire v2 DM transits Carol, decrypts at Bob, and generates signed `ackWireHex` verified against stored DM (`P2-09`, `P2-12`)!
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
            let relayed_hex =
                CString::new(carol_insp["relayWireHex"].as_str().unwrap()).unwrap();

            let bob_insp_ptr =
                cellfall_inspect_frame_json(bob, relayed_hex.as_ptr(), alice_x.as_ptr());
            let bob_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_insp["isForMe"], true);
            assert_eq!(
                bob_insp["decryptedUtf8"].as_str().unwrap(),
                "Flutter FFI Wire v2 E2EE test across BLE + Wi-Fi Direct + LoRa"
            );
            let ack_hex = CString::new(bob_insp["ackWireHex"].as_str().unwrap()).unwrap();
            let alice_ack_insp_ptr =
                cellfall_inspect_frame_json(alice, ack_hex.as_ptr(), empty.as_ptr());
            let alice_ack_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(alice_ack_insp_ptr).to_string_lossy())
                    .unwrap();
            assert_eq!(alice_ack_insp["valid"], true);
            assert_eq!(alice_ack_insp["frameType"], "delivery_ack");
            let receipt_c =
                CString::new(alice_ack_insp["receiptHex"].as_str().unwrap()).unwrap();
            let ver_ack_ptr = cellfall_verify_delivery_ack_json(
                receipt_c.as_ptr(),
                bob_dest.as_ptr(),
                wire_ptr,
            );
            let ver_ack: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(ver_ack_ptr).to_string_lossy()).unwrap();
            assert_eq!(ver_ack["valid"], true);

            // 3. Signed + coarsened P0 SOS Broadcast (`P2-34`, `§4 #5`)
            let note = CString::new("SAFE at Lincoln High").unwrap();
            let sos_ptr =
                cellfall_build_sos_hex(alice, 0, 45_523_064, -122_676_483, 88, note.as_ptr());
            let sos_insp_ptr = cellfall_inspect_frame_json(bob, sos_ptr, empty.as_ptr());
            let sos_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sos_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(sos_insp["valid"], true);
            assert_eq!(sos_insp["latE6"], 45_520_000);
            assert_eq!(sos_insp["lonE6"], -122_680_000);

            // 4. Signed SMS v3 + 16-bit PoW (`P2-19`, `P2-L9`) & CustodySync (`§4 #12`)
            let phone = CString::new("+15035550199").unwrap();
            let sms_body = CString::new("Safe in Portland").unwrap();
            let sms_ptr = cellfall_sign_sms_relay_json(alice, phone.as_ptr(), sms_body.as_ptr());
            let sms_val: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sms_ptr).to_string_lossy()).unwrap();
            assert_eq!(sms_val["type"], "tx_sms_relay");
            assert!(sms_val["powNonce"].is_u64());

            let cs_ptr = cellfall_build_custody_sync_hex(alice);
            assert!(!CStr::from_ptr(cs_ptr).to_string_lossy().is_empty());

            cellfall_string_free(alice_json_ptr);
            cellfall_string_free(bob_json_ptr);
            cellfall_string_free(fp_json_ptr);
            cellfall_string_free(restored_json_ptr);
            cellfall_string_free(ann_ptr);
            cellfall_string_free(carol_ann_ptr);
            cellfall_string_free(bob_ann_ptr);
            cellfall_string_free(wire_ptr);
            cellfall_string_free(carol_insp_ptr);
            cellfall_string_free(bob_insp_ptr);
            cellfall_string_free(alice_ack_insp_ptr);
            cellfall_string_free(ver_ack_ptr);
            cellfall_string_free(sos_ptr);
            cellfall_string_free(sos_insp_ptr);
            cellfall_string_free(sms_ptr);
            cellfall_string_free(cs_ptr);
            cellfall_node_free(from_phrase);
            cellfall_node_free(alice_restored);
            cellfall_node_free(alice);
            cellfall_node_free(bob);
            cellfall_node_free(carol);
        }
    }
}
