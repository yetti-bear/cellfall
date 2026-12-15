use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;
use std::time::{SystemTime, UNIX_EPOCH};

use mesh_core::crypto::{
    compute_destination_id, open_signed_message, seal_signed_message, AnnouncePayload,
    IdentityKeypair, PhoneAttestationCert, SignedBulletin, DEFAULT_PUBLIC_POW_BITS,
    DEFAULT_SMS_POW_BITS, SMS_POW_DOMAIN, TRANSFER_PHRASE_WORDS, WS_REGISTRATION_NONCE_LEN,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    coarsen_coord_e6, sos_timestamp_acceptable, DestinationId, FrameFlags, FrameHeader, FrameType,
    QoSClass, TriageCheckIn, TriageCode, WireFrame, CALIBRATED_EPOCH_FLOOR_S,
    DEFAULT_CLIENT_HOP_LIMIT, DEFAULT_SOS_HOP_LIMIT, PROTOCOL_VERSION, UNKNOWN_COORD_E6,
};
use serde_json::json;

/// Separate post-validation data vs control deduplication rings (`B-05`, `B-06`, `P2-18`)
/// so control-frame floods (`Announce` / `Bulletin` / `CustodySync`) can never evict 24-hour data dedup history.
const DATA_DEDUP_CAPACITY: usize = 2048;
const DATA_DEDUP_WINDOW_SECONDS: u64 = 24 * 3600;
const CONTROL_DEDUP_CAPACITY: usize = 512;
const CONTROL_DEDUP_WINDOW_SECONDS: u64 = 30 * 60;
const SOS_DIGEST_DEDUP_CAPACITY: usize = 1024;
const SOS_DIGEST_WINDOW_SECONDS: u64 = 24 * 3600;

pub struct FfiNodeHandle {
    identity: IdentityKeypair,
    transfer_phrase: String,
    announce_seq: u32,
    seen_data_packets: VecDeque<(DestinationId, u32, u64)>,
    seen_control_packets: VecDeque<(DestinationId, u32, u64)>,
    seen_sos_digests: VecDeque<([u8; 16], u64)>,
}

impl FfiNodeHandle {
    fn new(identity: IdentityKeypair, transfer_phrase: String, seq_floor: u32) -> Self {
        let wall_floor = (unix_now_s() & 0x7FFF_FFFF) as u32;
        let canonical_phrase = if transfer_phrase.trim().is_empty() {
            identity.to_recovery_phrase_24()
        } else {
            transfer_phrase
        };
        Self {
            identity,
            transfer_phrase: canonical_phrase,
            announce_seq: seq_floor.max(wall_floor),
            seen_data_packets: VecDeque::with_capacity(64),
            seen_control_packets: VecDeque::with_capacity(32),
            seen_sos_digests: VecDeque::with_capacity(32),
        }
    }

    const fn is_control_type(ft: FrameType) -> bool {
        matches!(
            ft,
            FrameType::Announce
                | FrameType::Bulletin
                | FrameType::CustodySync
                | FrameType::NeighborChallenge
                | FrameType::NeighborResponse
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

    fn prune_sos_digests(&mut self, now_s: u64) {
        while let Some(&(_, ts)) = self.seen_sos_digests.front() {
            if now_s.saturating_sub(ts) > SOS_DIGEST_WINDOW_SECONDS {
                self.seen_sos_digests.pop_front();
            } else {
                break;
            }
        }
    }

    fn is_sos_digest_replayed(&mut self, digest: [u8; 16], now_s: u64) -> bool {
        self.prune_sos_digests(now_s);
        self.seen_sos_digests.iter().any(|&(d, _)| d == digest)
    }

    fn record_sos_digest(&mut self, digest: [u8; 16], now_s: u64) {
        if self.is_sos_digest_replayed(digest, now_s) {
            return;
        }
        if self.seen_sos_digests.len() >= SOS_DIGEST_DEDUP_CAPACITY {
            self.seen_sos_digests.pop_front();
        }
        self.seen_sos_digests.push_back((digest, now_s));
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

    /// Records `(source, packet_id)` ONLY AFTER PoW / signature / AEAD authentication succeeds (`B-05`, `H-7`, `P2-18`).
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
        .unwrap_or(0)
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

/// Leading zero bits of `BLAKE3-derive_key(SMS_POW_DOMAIN, transcript || nonce_le)`: the SMS-relay
/// Micro-PoW work measure, counted the same way as the gateway's `verify_sms_pow` (`H-3`).
fn sms_pow_leading_zero_bits(transcript: &str, nonce: u32) -> u32 {
    let mut hasher = blake3::Hasher::new_derive_key(SMS_POW_DOMAIN);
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
    zeros
}

fn mine_sms_pow(transcript: &str, difficulty_bits: u8) -> u32 {
    if difficulty_bits == 0 {
        return 0;
    }
    for nonce in 0..=u32::MAX {
        if sms_pow_leading_zero_bits(transcript, nonce) >= difficulty_bits as u32 {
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

/// Verifies `Truncated128(BLAKE3("cellfall.dest.v1" || ed25519_pub || x25519_pub)) == dest_id` (`C-4`, `P2-10`, `P2-28`).
/// Returns `1` iff the public keys are non-zero and cryptographically bound to `dest_hex`, else `0`.
#[no_mangle]
pub unsafe extern "C" fn cellfall_verify_peer_binding(
    dest_hex: *const c_char,
    ed25519_hex: *const c_char,
    x25519_hex: *const c_char,
) -> i32 {
    if dest_hex.is_null() || ed25519_hex.is_null() || x25519_hex.is_null() {
        return 0;
    }
    let dst_str = CStr::from_ptr(dest_hex).to_string_lossy();
    let ed_str = CStr::from_ptr(ed25519_hex).to_string_lossy();
    let x_str = CStr::from_ptr(x25519_hex).to_string_lossy();
    let (Some(expected_dest), Some(ed_vec), Some(x_vec)) = (
        DestinationId::from_hex(dst_str.trim()),
        from_hex(&ed_str),
        from_hex(&x_str),
    ) else {
        return 0;
    };
    if ed_vec.len() != 32 || x_vec.len() != 32 {
        return 0;
    }
    let mut ed = [0u8; 32];
    let mut x = [0u8; 32];
    ed.copy_from_slice(&ed_vec);
    x.copy_from_slice(&x_vec);
    if ed == [0u8; 32] || x == [0u8; 32] {
        return 0;
    }
    if compute_destination_id(&ed, &x) == expected_dest {
        1
    } else {
        0
    }
}

/// Generates a fresh 256-bit CSPRNG identity with a lossless 24-word (`256-bit + 8-bit BLAKE3 checksum`)
/// recovery phrase (`M-03`, `P2-33`, `§4 #8`).
#[no_mangle]
pub extern "C" fn cellfall_node_new_random() -> *mut FfiNodeHandle {
    let seed: [u8; 32] = rand::random();
    let identity = IdentityKeypair::from_seed(seed);
    let recovery_phrase = identity.to_recovery_phrase_24();
    let _ = TRANSFER_PHRASE_WORDS;
    Box::into_raw(Box::new(FfiNodeHandle::new(identity, recovery_phrase, 1)))
}

/// Restores a `FfiNodeHandle` from either a lossless 24-word recovery phrase (`M-03`, `§4 #8`)
/// or a compact 12-word Balloon-32KiB cross-device transfer phrase (`A-03`, `P2-33`).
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
    if let Ok(identity) = IdentityKeypair::from_recovery_phrase_24(&clean) {
        let canonical = identity.to_recovery_phrase_24();
        return Box::into_raw(Box::new(FfiNodeHandle::new(identity, canonical, 1)));
    }
    let Ok(identity) = IdentityKeypair::from_transfer_phrase(&clean) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(FfiNodeHandle::new(identity, clean, 1)))
}

/// Restores a persistent `FfiNodeHandle` from a 64-char hex (`32-byte`) master seed + optional
/// persisted 24-word/12-word phrase + `announce_seq` floor (`F-08`, `M-03`, `P2-02`, `P2-33`).
/// When `phrase_utf8_ptr` is empty/null, derives the exact 1:1 lossless 24-word recovery phrase (`to_recovery_phrase_24`).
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

    let provided_phrase = if !phrase_utf8_ptr.is_null() {
        CStr::from_ptr(phrase_utf8_ptr)
            .to_string_lossy()
            .trim()
            .to_string()
    } else {
        String::new()
    };
    let transfer_phrase = if provided_phrase.is_empty() {
        identity.to_recovery_phrase_24()
    } else {
        provided_phrase
    };

    Box::into_raw(Box::new(FfiNodeHandle::new(
        identity,
        transfer_phrase,
        announce_seq_floor,
    )))
}

/// Backwards-compatible 1-arg seed restore (`M-03`: derives the exact 1:1 24-word recovery phrase).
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
    let recovery24 = h.identity.to_recovery_phrase_24();
    into_c_string(
        json!({
            "brandName": mesh_core::BRAND_NAME,
            "brandUpper": mesh_core::BRAND_UPPER,
            "protocolVersion": PROTOCOL_VERSION,
            "destinationId": h.identity.destination_id().to_hex(),
            "ed25519PubHex": to_hex(&h.identity.ed25519_public_bytes()),
            "x25519PubHex": to_hex(&h.identity.x25519_public_bytes()),
            "seedHex": to_hex(h.identity.master_seed()),
            "recoveryPhrase24": recovery24,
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

/// Legacy unsigned (non-KCI) DM sealer, compiled only for this crate's unit tests so the test suite can
/// prove the signed inspectors reject unsigned DMs (`H-10`). It is not exported from release builds (`N-11`).
#[cfg(test)]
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
        DEFAULT_CLIENT_HOP_LIMIT,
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
    let Ok(payload) = mesh_core::crypto::seal_message(
        &h.identity,
        &rx_x,
        ephem,
        &hdr.aead_aad(),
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
        DEFAULT_CLIENT_HOP_LIMIT,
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

/// Opens and verifies a KCI-resistant inner-Ed25519-signed unicast DM (`open_signed_message`, `C-4`, `H-10`, `P2-42`, `§4 #9`).
/// Enforces that `(sender_ed25519, sender_x25519)` cryptographically binds to `frame.header.source`
/// and `frame.header.destination == local_id`. This is the only DM-open export; the legacy unsigned
/// `cellfall_open_dm_utf8` was removed (`N-11`).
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
    if sed == [0u8; 32] || sx == [0u8; 32] {
        return into_c_string(String::new());
    }

    let Ok(frame) = WireFrame::decode(&wf_vec) else {
        return into_c_string(String::new());
    };
    if frame.header.frame_type != FrameType::UnicastData
        || frame.header.destination != h.identity.destination_id()
    {
        return into_c_string(String::new());
    }
    // C-4 & H-10: Reject any frame whose Wire v2 header `source` does not bind to `(sender_ed25519, sender_x25519)`!
    if compute_destination_id(&sed, &sx) != frame.header.source {
        return into_c_string(String::new());
    }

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
        DEFAULT_CLIENT_HOP_LIMIT,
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
    // P2-34 & §4 #5: Ed25519-signed SOS with each axis coarsened to the 0.01-deg (~1.1 km) grid. With no GPS
    // fix on either axis both axes carry `UNKNOWN_COORD_E6` (`N-10`), as in the WASM builder.
    let (lat_c, lon_c) = if lat_e6 == UNKNOWN_COORD_E6 || lon_e6 == UNKNOWN_COORD_E6 {
        (UNKNOWN_COORD_E6, UNKNOWN_COORD_E6)
    } else if !(-90_000_000..=90_000_000).contains(&lat_e6)
        || !(-180_000_000..=180_000_000).contains(&lon_e6)
    {
        return into_c_string(String::new());
    } else {
        (coarsen_coord_e6(lat_e6), coarsen_coord_e6(lon_e6))
    };
    let now_s = unix_now_s();
    let ts_s = if now_s >= CALIBRATED_EPOCH_FLOOR_S {
        now_s as u32
    } else {
        0
    };
    let checkin = TriageCheckIn::new_signed(
        &h.identity,
        code,
        lat_c,
        lon_c,
        ts_s,
        battery_pct,
        &note,
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    // N-15: one SOS hop limit shared with the WASM and firmware clients.
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        DEFAULT_SOS_HOP_LIMIT,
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

/// Cryptographically verifies a 152-byte timestamped `DeliveryAckReceipt` (`L-07`, `P2-09`, `P2-12`)
/// against a stored outbound `WireFrame`.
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
    if !receipt.is_timestamp_sane(unix_now_s()) {
        return into_c_string(json!({"valid": false}).to_string());
    }
    if receipt.verify_against_stored(&stored_frame).is_err() {
        return into_c_string(json!({"valid": false}).to_string());
    }
    into_c_string(
        json!({
            "valid": true,
            "ackedPacketId": receipt.acked_packet_id,
            "timestampS": receipt.timestamp_s,
        })
        .to_string(),
    )
}

/// Signs an outbound `tx_sms_relay` WebSocket request using length-prefixed `cellfall.sms.v3` and mines the
/// SMS-relay Micro-PoW at `DEFAULT_SMS_POW_BITS` (18) under `SMS_POW_DOMAIN` (`H-3`, `P2-19`, `P2-L9`).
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
    let pow_nonce = mine_sms_pow(&transcript, DEFAULT_SMS_POW_BITS);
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

/// Signs the gateway WebSocket registration challenge `"cellfall.ws.reg.v1" || nonce_16b || dest_16b`
/// (`50 B`) with this node's Ed25519 identity key via `IdentityKeypair::sign_ws_registration` (`H-8`).
///
/// `nonce_hex` is the `authNonceHex` (32 hex chars = 16 bytes) from the gateway `welcome` frame of the
/// current WebSocket connection; `dest_16b` is always this node's own `DestinationId`.
/// Returns a heap C string that the caller frees with `cellfall_string_free`: the 128 lowercase hex chars
/// of the Ed25519 signature on success, or an empty string (never a null pointer) when `handle` or
/// `nonce_hex` is null, the nonce is not valid hex, or it does not decode to exactly 16 bytes. Callers must
/// treat the empty string as "do not send `register_portal_client`".
#[no_mangle]
pub unsafe extern "C" fn cellfall_sign_ws_registration_hex(
    handle: *const FfiNodeHandle,
    nonce_hex: *const c_char,
) -> *mut c_char {
    if handle.is_null() || nonce_hex.is_null() {
        return into_c_string(String::new());
    }
    let h = &*handle;
    let nonce_str = CStr::from_ptr(nonce_hex).to_string_lossy();
    let Some(nonce_vec) = from_hex(&nonce_str) else {
        return into_c_string(String::new());
    };
    if nonce_vec.len() != WS_REGISTRATION_NONCE_LEN {
        return into_c_string(String::new());
    }
    let mut nonce = [0u8; WS_REGISTRATION_NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);
    into_c_string(to_hex(&h.identity.sign_ws_registration(&nonce)))
}

fn compute_sos_replay_digest(source: DestinationId, body: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cellfall.sos.dedup.v2");
    hasher.update(&source.0);
    hasher.update(body);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[0..16]);
    out
}

/// Shared cryptographic frame inspector enforcing full PoW / Ed25519 / SEAD / AEAD / DestinationId
/// authentication **STRICTLY BEFORE** `selfEcho` or `is_duplicate` checks (`H-7`, `H-10`, `M-04`, `L-07`).
/// An unauthenticated or corrupted duplicate/self-echo frame ALWAYS returns `"valid": false`!
fn inspect_frame_internal(
    h: &mut FfiNodeHandle,
    raw: &[u8],
    known_sender_ed25519: Option<[u8; 32]>,
    known_sender_x25519: Option<[u8; 32]>,
    require_kci_signed_dm: bool,
) -> serde_json::Value {
    let Ok(frame) = WireFrame::decode(raw) else {
        return json!({"valid": false, "error": "malformed_frame"});
    };

    let now_s = unix_now_s();
    let ft = frame.header.frame_type;
    let local_id = h.identity.destination_id();
    let is_self_echo = frame.header.source == local_id;
    let is_for_me = frame.header.destination == local_id;
    let is_broadcast = frame.header.destination.is_broadcast();
    let local_prev_hint = local_id.next_hop_hint();

    let build_relay_hex = |ann_seq_opt: Option<u32>| -> Option<String> {
        if is_for_me || is_self_echo || frame.header.hop_limit <= 1 {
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
                return json!({"valid": false, "error": "missing_or_invalid_announce_pow"});
            };
            let Ok(ann) = AnnouncePayload::decode(body) else {
                return json!({"valid": false, "error": "malformed_announce_payload"});
            };
            if ann
                .verify_at_hop(frame.header.source, frame.header.hop_count)
                .is_err()
            {
                return json!({"valid": false, "error": "invalid_announce_signature_or_hop_chain"});
            }
            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(Some(ann.announce_seq));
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
        }
        FrameType::SosBroadcast => {
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return json!({"valid": false, "error": "missing_or_invalid_sos_pow"});
            };
            let Ok(sos) = TriageCheckIn::decode(body) else {
                return json!({"valid": false, "error": "malformed_sos_payload"});
            };
            let fresh_ok = sos_timestamp_acceptable(sos.timestamp_s, now_s, false);
            if !sos.verify_signature(frame.header.source) || !fresh_ok {
                return json!({"valid": false, "error": "unsigned_or_stale_sos"});
            }
            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }
            // M-04: Reject re-wrapped SOS broadcasts replaying the same signed payload under a new `packet_id`!
            let sos_digest = compute_sos_replay_digest(frame.header.source, body);
            if h.is_sos_digest_replayed(sos_digest, now_s) {
                return json!({"valid": false, "error": "replayed_sos_payload"});
            }
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            h.record_sos_digest(sos_digest, now_s);
            let relay_wire_hex = build_relay_hex(None);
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
        }
        FrameType::UnicastData => {
            let _ = require_kci_signed_dm;
            let pow_body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return json!({"valid": false, "error": "invalid_pow"});
                };
                Some(b)
            } else if frame.header.qos == QoSClass::P2Public {
                return json!({"valid": false, "error": "missing_public_pow"});
            } else {
                None
            };

            let mut decrypted_utf8: Option<String> = None;
            let mut ack_wire_hex: Option<String> = None;
            if is_for_me {
                let Some(sx) = known_sender_x25519.filter(|k| *k != [0u8; 32]) else {
                    return json!({"valid": false, "error": "unknown_sender_key"});
                };
                let ct_slice = pow_body.unwrap_or_else(|| frame.payload_without_pow());
                let Some(sed) = known_sender_ed25519.filter(|k| *k != [0u8; 32]) else {
                    return json!({"valid": false, "error": "missing_sender_ed25519_key"});
                };
                // C-4 & H-10: Enforce DestinationId binding between header source and pinned keys!
                if compute_destination_id(&sed, &sx) != frame.header.source {
                    return json!({"valid": false, "error": "sender_destination_binding_mismatch"});
                }
                let now_opt = (now_s >= CALIBRATED_EPOCH_FLOOR_S).then_some(now_s as u32);
                let open_res = open_signed_message(
                    &h.identity,
                    &sed,
                    &sx,
                    &frame.header.aead_aad(),
                    now_opt,
                    ct_slice,
                );

                match open_res {
                    Ok(pt) => {
                        decrypted_utf8 = Some(String::from_utf8_lossy(&pt).into_owned());
                        if frame.header.flags.contains(FrameFlags::REQ_ACK) {
                            // N-9: stamp wall-clock seconds only when this device's clock is calibrated,
                            // else 0, matching the router; `is_timestamp_sane` accepts a 0 timestamp.
                            let receipt_ts = if now_s >= CALIBRATED_EPOCH_FLOOR_S {
                                now_s as u32
                            } else {
                                0
                            };
                            let receipt = DeliveryAckReceipt::sign_for_frame_at(
                                &h.identity,
                                &frame,
                                receipt_ts,
                            );
                            if let Ok(mut ack_frame) = WireFrame::new(
                                frame.header.qos,
                                FrameType::DeliveryAck,
                                10,
                                FrameFlags::NONE,
                                0,
                                frame.header.source,
                                local_id,
                                rand::random(),
                                receipt.encode(),
                            ) {
                                ack_frame.header.prev_hop_hint = local_prev_hint;
                                let _ = ack_frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS);
                                ack_wire_hex = ack_frame.encode().ok().map(|b| to_hex(&b));
                            }
                        }
                    }
                    Err(_) => {
                        return json!({"valid": false, "error": "aead_or_kci_signature_failed"});
                    }
                }
            } else if pow_body.is_none() {
                return json!({"valid": false, "error": "transit_unicast_requires_pow"});
            }

            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }

            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(None);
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
        }
        FrameType::DeliveryAck => {
            let body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return json!({"valid": false, "error": "invalid_pow"});
                };
                b
            } else if !is_for_me {
                // P2-15: Transit DeliveryAck over unauthenticated BLE/UDP requires 16-bit PoW!
                return json!({"valid": false, "error": "transit_delivery_ack_requires_pow"});
            } else {
                frame.payload_without_pow()
            };
            let Ok(receipt) = DeliveryAckReceipt::decode(body) else {
                return json!({"valid": false, "error": "invalid_delivery_ack_receipt"});
            };
            if receipt
                .verify_ack_frame(frame.header.source, frame.header.destination)
                .is_err()
                || !receipt.is_timestamp_sane(now_s)
            {
                return json!({"valid": false, "error": "invalid_delivery_ack_receipt"});
            }
            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(None);
            json!({
                "valid": true,
                "duplicate": false,
                "frameType": "delivery_ack",
                "ackedPacketId": receipt.acked_packet_id,
                "timestampS": receipt.timestamp_s,
                "receiptHex": to_hex(&receipt.encode()),
                "hops": frame.header.hop_count + 1,
                "sourceHex": frame.header.source.to_hex(),
                "destinationHex": frame.header.destination.to_hex(),
                "isForMe": is_for_me,
                "relayWireHex": relay_wire_hex,
            })
        }
        FrameType::CustodySync => {
            let body = if frame.header.flags.contains(FrameFlags::HAS_POW) {
                let Some(b) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                    return json!({"valid": false, "error": "invalid_pow"});
                };
                b
            } else {
                frame.payload_without_pow()
            };
            let Ok(req) = CustodySyncRequest::decode(body) else {
                return json!({"valid": false, "error": "invalid_custody_sync"});
            };
            let fresh_ok = req.timestamp_s == 0 || now_s.abs_diff(req.timestamp_s as u64) <= 900;
            if !fresh_ok || req.verify_frame(&frame) != Ok(frame.header.source) {
                return json!({"valid": false, "error": "invalid_custody_sync"});
            }
            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            json!({
                "valid": true,
                "duplicate": false,
                "frameType": "CustodySync",
                "qos": frame.header.qos as u8,
                "hops": frame.header.hop_count + 1,
                "packetId": frame.header.packet_id,
                "sourceHex": frame.header.source.to_hex(),
                "destinationHex": frame.header.destination.to_hex(),
                "isForMe": is_for_me,
                "relayWireHex": Option::<String>::None,
            })
        }
        other => {
            if frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_none() {
                return json!({"valid": false, "error": "unauthenticated_control_frame"});
            }
            if is_self_echo {
                return json!({"valid": true, "selfEcho": true, "duplicate": true});
            }
            if h.is_duplicate(ft, frame.header.source, frame.header.packet_id, now_s) {
                return json!({
                    "valid": true,
                    "selfEcho": false,
                    "duplicate": true,
                    "packetId": frame.header.packet_id,
                    "sourceHex": frame.header.source.to_hex(),
                });
            }
            h.record_validated_packet(ft, frame.header.source, frame.header.packet_id, now_s);
            let relay_wire_hex = build_relay_hex(None);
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
        }
    }
}

fn parse_optional_key32(ptr: *const c_char) -> Option<[u8; 32]> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr).to_string_lossy() };
    let v = from_hex(&s)?;
    if v.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    (out != [0u8; 32]).then_some(out)
}

/// KCI-hardened frame inspector (`C-4`, `H-7`, `H-10`, `N-11`, `P2-42`): enforces `DestinationId` binding
/// (`compute_destination_id(ed25519, x25519) == frame.header.source`) and inner-Ed25519-signed
/// `open_signed_message` on inbound `UnicastData` frames addressed to this node, rejecting unsigned
/// or forged-sender frames BEFORE any dedup or self-echo shortcut!
#[no_mangle]
pub unsafe extern "C" fn cellfall_inspect_signed_frame_json(
    handle: *mut FfiNodeHandle,
    wire_frame_hex: *const c_char,
    known_sender_ed25519_hex: *const c_char,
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
    let sed = parse_optional_key32(known_sender_ed25519_hex);
    let sx = parse_optional_key32(known_sender_x25519_hex);
    into_c_string(inspect_frame_internal(h, &raw, sed, sx, true).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::crypto::verify_ws_registration;

    #[test]
    fn ffi_c_abi_24word_recovery_c4_binding_h7_pre_dedup_auth_h10_kci_signed_dm_m04_sos_replay_and_l07_152b_ack() {
        unsafe {
            let alice = cellfall_node_new_random();
            let bob = cellfall_node_new_random();
            let carol = cellfall_node_new_random();
            let mallory = cellfall_node_new_random();

            let alice_json_ptr = cellfall_node_info_json(alice);
            let bob_json_ptr = cellfall_node_info_json(bob);
            let mallory_json_ptr = cellfall_node_info_json(mallory);
            let alice_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(alice_json_ptr).to_string_lossy()).unwrap();
            let bob_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_json_ptr).to_string_lossy()).unwrap();
            let mallory_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(mallory_json_ptr).to_string_lossy()).unwrap();

            assert_eq!(alice_info["protocolVersion"], 2);
            let seed_hex = CString::new(alice_info["seedHex"].as_str().unwrap()).unwrap();
            let orig_phrase_str = alice_info["transferPhrase"].as_str().unwrap();
            // M-03: Default node phrase is now a lossless 24-word 256-bit recovery phrase!
            assert_eq!(orig_phrase_str.split('-').count(), 24);
            let orig_phrase_c = CString::new(orig_phrase_str).unwrap();

            // M-03 & P2-33 proof: Restoring from 24-word `transferPhrase` yields the EXACT same `destinationId` & `seedHex`!
            let from_phrase = cellfall_node_from_phrase_utf8(orig_phrase_c.as_ptr());
            assert!(!from_phrase.is_null());
            let fp_json_ptr = cellfall_node_info_json(from_phrase);
            let fp_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(fp_json_ptr).to_string_lossy()).unwrap();
            assert_eq!(fp_info["destinationId"], alice_info["destinationId"]);
            assert_eq!(fp_info["seedHex"], alice_info["seedHex"]);

            // Legacy 12-word transfer phrase compatibility check
            let legacy12 = IdentityKeypair::encode_transfer_phrase(&[7u8; 12]);
            let legacy12_c = CString::new(legacy12.as_str()).unwrap();
            let legacy_node = cellfall_node_from_phrase_utf8(legacy12_c.as_ptr());
            assert!(!legacy_node.is_null());
            cellfall_node_free(legacy_node);

            let alice_restored =
                cellfall_node_from_seed_and_phrase(seed_hex.as_ptr(), ptr::null(), 100);
            let restored_json_ptr = cellfall_node_info_json(alice_restored);
            let restored_info: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(restored_json_ptr).to_string_lossy()).unwrap();
            assert_eq!(restored_info["destinationId"], alice_info["destinationId"]);
            assert_eq!(restored_info["transferPhrase"], orig_phrase_str);

            // C-4 proof: `cellfall_verify_peer_binding` accepts authentic `(dest, ed, x)` and rejects relay MITM key substitution!
            let alice_dest = CString::new(alice_info["destinationId"].as_str().unwrap()).unwrap();
            let alice_ed = CString::new(alice_info["ed25519PubHex"].as_str().unwrap()).unwrap();
            let alice_x = CString::new(alice_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let bob_dest = CString::new(bob_info["destinationId"].as_str().unwrap()).unwrap();
            let bob_ed = CString::new(bob_info["ed25519PubHex"].as_str().unwrap()).unwrap();
            let bob_x = CString::new(bob_info["x25519PubHex"].as_str().unwrap()).unwrap();
            let mallory_ed = CString::new(mallory_info["ed25519PubHex"].as_str().unwrap()).unwrap();
            let mallory_x = CString::new(mallory_info["x25519PubHex"].as_str().unwrap()).unwrap();

            assert_eq!(
                cellfall_verify_peer_binding(bob_dest.as_ptr(), bob_ed.as_ptr(), bob_x.as_ptr()),
                1
            );
            assert_eq!(
                cellfall_verify_peer_binding(
                    bob_dest.as_ptr(),
                    bob_ed.as_ptr(),
                    mallory_x.as_ptr()
                ),
                0
            );
            assert_eq!(
                cellfall_verify_peer_binding(
                    bob_dest.as_ptr(),
                    mallory_ed.as_ptr(),
                    bob_x.as_ptr()
                ),
                0
            );

            // 1. Signed + SEAD hop-chained Announce verification across 2 hops + H-7 corrupted duplicate/self-echo rejection!
            let alias = CString::new("Alice Pixel-9").unwrap();
            let ann_ptr = cellfall_build_announce_hex(alice, alias.as_ptr(), 0x12);
            let ann_hex_str = CStr::from_ptr(ann_ptr).to_string_lossy().into_owned();
            let empty = CString::new("").unwrap();

            // H-7a: Corrupted self-echo (Alice's own source ID, corrupted payload/PoW) MUST return `valid: false`!
            let mut bad_self_raw = from_hex(&ann_hex_str).unwrap();
            let last_idx = bad_self_raw.len() - 1;
            bad_self_raw[last_idx] ^= 0xFF;
            let bad_self_c = CString::new(to_hex(&bad_self_raw)).unwrap();
            let bad_self_insp_ptr =
                cellfall_inspect_signed_frame_json(alice, bad_self_c.as_ptr(), empty.as_ptr(), empty.as_ptr());
            let bad_self_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bad_self_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bad_self_insp["valid"], false);
            cellfall_string_free(bad_self_insp_ptr);

            let carol_ann_ptr =
                cellfall_inspect_signed_frame_json(carol, ann_ptr, empty.as_ptr(), empty.as_ptr());
            let carol_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(carol_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(carol_ann["valid"], true);

            // H-7b: Corrupted duplicate (same `(source, packet_id)` already recorded on Carol, but tampered bytes) MUST return `valid: false`!
            let bad_dup_insp_ptr = cellfall_inspect_signed_frame_json(
                carol,
                bad_self_c.as_ptr(),
                empty.as_ptr(),
                empty.as_ptr(),
            );
            let bad_dup_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bad_dup_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bad_dup_insp["valid"], false);
            cellfall_string_free(bad_dup_insp_ptr);

            let carol_relayed_ann =
                CString::new(carol_ann["relayWireHex"].as_str().unwrap()).unwrap();
            let bob_ann_ptr = cellfall_inspect_signed_frame_json(
                bob,
                carol_relayed_ann.as_ptr(),
                empty.as_ptr(),
                empty.as_ptr(),
            );
            let bob_ann: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_ann_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_ann["valid"], true);
            assert_eq!(bob_ann["hops"], 2);
            assert_eq!(bob_ann["alias"], "Alice Pixel-9");

            // 2. H-10 & L-07: KCI-signed DM transits Carol, decrypts at Bob, rejects unsigned/forged-sender DMs, and emits 152B (304-hex) receipt!
            let msg = CString::new("Wire v2 KCI-signed E2EE DM <= 220B LoRa MTU").unwrap();
            let signed_wire_ptr = cellfall_seal_signed_dm_hex(
                alice,
                bob_dest.as_ptr(),
                bob_x.as_ptr(),
                msg.as_ptr(),
                1,
            );
            let unsigned_wire_ptr =
                cellfall_seal_dm_hex(alice, bob_dest.as_ptr(), bob_x.as_ptr(), msg.as_ptr(), 1);

            // Unsigned DM MUST be rejected by `cellfall_inspect_signed_frame_json` (`H-10`)!
            let unsigned_bob_ptr = cellfall_inspect_signed_frame_json(
                bob,
                unsigned_wire_ptr,
                alice_ed.as_ptr(),
                alice_x.as_ptr(),
            );
            let unsigned_bob: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(unsigned_bob_ptr).to_string_lossy()).unwrap();
            assert_eq!(unsigned_bob["valid"], false);
            cellfall_string_free(unsigned_bob_ptr);

            // H-10 & N-11: the signed DM-open export (behind Dart `openDirectMessage`) also refuses an unsigned DM.
            // The unsigned sealer is test-only, so this negative lives here rather than in the Dart suite.
            let unsigned_open_ptr = cellfall_open_signed_dm_utf8(
                bob,
                alice_ed.as_ptr(),
                alice_x.as_ptr(),
                unsigned_wire_ptr,
            );
            assert!(CStr::from_ptr(unsigned_open_ptr).to_bytes().is_empty());
            cellfall_string_free(unsigned_open_ptr);
            cellfall_string_free(unsigned_wire_ptr);

            // Wrong sender keys (Mallory's keys passed for a frame whose header claims Alice) MUST fail DestinationId binding (`H-10`)!
            let wrong_sender_ptr = cellfall_inspect_signed_frame_json(
                bob,
                signed_wire_ptr,
                mallory_ed.as_ptr(),
                mallory_x.as_ptr(),
            );
            let wrong_sender: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(wrong_sender_ptr).to_string_lossy()).unwrap();
            assert_eq!(wrong_sender["valid"], false);
            cellfall_string_free(wrong_sender_ptr);

            let carol_insp_ptr = cellfall_inspect_signed_frame_json(
                carol,
                signed_wire_ptr,
                empty.as_ptr(),
                empty.as_ptr(),
            );
            let carol_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(carol_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(carol_insp["valid"], true);
            let relayed_hex =
                CString::new(carol_insp["relayWireHex"].as_str().unwrap()).unwrap();

            let bob_insp_ptr = cellfall_inspect_signed_frame_json(
                bob,
                relayed_hex.as_ptr(),
                alice_ed.as_ptr(),
                alice_x.as_ptr(),
            );
            let bob_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(bob_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(bob_insp["valid"], true);
            assert_eq!(bob_insp["isForMe"], true);
            assert_eq!(
                bob_insp["decryptedUtf8"].as_str().unwrap(),
                "Wire v2 KCI-signed E2EE DM <= 220B LoRa MTU"
            );

            let ack_hex = CString::new(bob_insp["ackWireHex"].as_str().unwrap()).unwrap();
            let alice_ack_insp_ptr = cellfall_inspect_signed_frame_json(
                alice,
                ack_hex.as_ptr(),
                empty.as_ptr(),
                empty.as_ptr(),
            );
            let alice_ack_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(alice_ack_insp_ptr).to_string_lossy())
                    .unwrap();
            assert_eq!(alice_ack_insp["valid"], true);
            assert_eq!(alice_ack_insp["frameType"], "delivery_ack");
            let receipt_hex_str = alice_ack_insp["receiptHex"].as_str().unwrap();
            // L-07: Timestamped DeliveryAckReceipt is 152 bytes = 304 hex chars!
            assert_eq!(receipt_hex_str.len(), 304);
            let receipt_c = CString::new(receipt_hex_str).unwrap();
            let ver_ack_ptr = cellfall_verify_delivery_ack_json(
                receipt_c.as_ptr(),
                bob_dest.as_ptr(),
                signed_wire_ptr,
            );
            let ver_ack: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(ver_ack_ptr).to_string_lossy()).unwrap();
            assert_eq!(ver_ack["valid"], true);

            // 3. Signed + coarsened P0 SOS Broadcast + M-04 new-packet_id replay rejection!
            let note = CString::new("SAFE at Lincoln High").unwrap();
            let sos_ptr =
                cellfall_build_sos_hex(alice, 0, 45_523_064, -122_676_483, 88, note.as_ptr());
            let sos_hex_str = CStr::from_ptr(sos_ptr).to_string_lossy().into_owned();
            let sos_insp_ptr =
                cellfall_inspect_signed_frame_json(bob, sos_ptr, empty.as_ptr(), empty.as_ptr());
            let sos_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sos_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(sos_insp["valid"], true);
            assert_eq!(sos_insp["latE6"], 45_520_000);
            assert_eq!(sos_insp["lonE6"], -122_680_000);

            // M-04: Re-wrap the exact signed SOS payload in a new outer WireFrame with a new `packet_id` + valid 16-bit PoW!
            let orig_sos_frame = WireFrame::decode(&from_hex(&sos_hex_str).unwrap()).unwrap();
            // N-15: SOS and announce builders stamp the shared mesh-core hop limits.
            assert_eq!(orig_sos_frame.header.hop_limit, DEFAULT_SOS_HOP_LIMIT);
            let orig_ann_frame = WireFrame::decode(&from_hex(&ann_hex_str).unwrap()).unwrap();
            assert_eq!(orig_ann_frame.header.hop_limit, DEFAULT_CLIENT_HOP_LIMIT);
            let orig_sos_body = orig_sos_frame
                .verify_pow(DEFAULT_PUBLIC_POW_BITS)
                .unwrap()
                .to_vec();
            let mut replayed_sos_frame = WireFrame::new(
                QoSClass::P0Sos,
                FrameType::SosBroadcast,
                DEFAULT_SOS_HOP_LIMIT,
                FrameFlags::NONE,
                0,
                DestinationId::BROADCAST,
                orig_sos_frame.header.source,
                orig_sos_frame.header.packet_id.wrapping_add(9999),
                orig_sos_body,
            )
            .unwrap();
            replayed_sos_frame
                .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
                .unwrap();
            let replayed_sos_c =
                CString::new(to_hex(&replayed_sos_frame.encode().unwrap())).unwrap();
            let replay_insp_ptr = cellfall_inspect_signed_frame_json(
                bob,
                replayed_sos_c.as_ptr(),
                empty.as_ptr(),
                empty.as_ptr(),
            );
            let replay_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(replay_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(replay_insp["valid"], false);
            assert_eq!(replay_insp["error"], "replayed_sos_payload");
            cellfall_string_free(replay_insp_ptr);

            // 4. Signed SMS v3 + 18-bit SMS PoW (`H-3`, `P2-19`, `P2-L9`) & CustodySync (`§4 #12`)
            let phone = CString::new("+15035550199").unwrap();
            let sms_body = CString::new("Safe in Portland").unwrap();
            let sms_ptr = cellfall_sign_sms_relay_json(alice, phone.as_ptr(), sms_body.as_ptr());
            let sms_val: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(sms_ptr).to_string_lossy()).unwrap();
            assert_eq!(sms_val["type"], "tx_sms_relay");
            assert!(sms_val["powNonce"].is_u64());
            // H-3: the mined nonce meets `DEFAULT_SMS_POW_BITS` over the exact signed transcript.
            let sms_transcript = format!(
                "cellfall.sms.v3:{}:{}:{}:{}:{}:{}",
                sms_val["senderDestHex"].as_str().unwrap(),
                sms_val["timestampS"].as_u64().unwrap(),
                "+15035550199".len(),
                "+15035550199",
                "Safe in Portland".len(),
                "Safe in Portland"
            );
            let sms_nonce = u32::try_from(sms_val["powNonce"].as_u64().unwrap()).unwrap();
            assert!(
                sms_pow_leading_zero_bits(&sms_transcript, sms_nonce)
                    >= u32::from(DEFAULT_SMS_POW_BITS)
            );

            let cs_ptr = cellfall_build_custody_sync_hex(alice);
            let cs_insp_ptr =
                cellfall_inspect_signed_frame_json(bob, cs_ptr, empty.as_ptr(), empty.as_ptr());
            let cs_insp: serde_json::Value =
                serde_json::from_str(&CStr::from_ptr(cs_insp_ptr).to_string_lossy()).unwrap();
            assert_eq!(cs_insp["valid"], true);
            cellfall_string_free(cs_insp_ptr);

            let _ = alice_dest;
            cellfall_string_free(alice_json_ptr);
            cellfall_string_free(bob_json_ptr);
            cellfall_string_free(mallory_json_ptr);
            cellfall_string_free(fp_json_ptr);
            cellfall_string_free(restored_json_ptr);
            cellfall_string_free(ann_ptr);
            cellfall_string_free(carol_ann_ptr);
            cellfall_string_free(bob_ann_ptr);
            cellfall_string_free(signed_wire_ptr);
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
            cellfall_node_free(mallory);
        }
    }

    #[test]
    fn n10_sos_without_gps_fix_carries_unknown_coord_sentinel_on_both_axes() {
        unsafe {
            let alice = cellfall_node_new_random();
            let bob = cellfall_node_new_random();
            let empty = CString::new("").unwrap();
            let note = CString::new("no fix").unwrap();
            // Distinct battery values keep the three signed payloads distinct, so the M-04 payload-digest
            // replay check (identical signed payloads are refused) does not mask the coordinate check.
            for (battery, lat, lon) in [
                (50u8, UNKNOWN_COORD_E6, UNKNOWN_COORD_E6),
                (51u8, 45_523_064, UNKNOWN_COORD_E6),
                (52u8, UNKNOWN_COORD_E6, -122_676_483),
            ] {
                let sos_ptr = cellfall_build_sos_hex(alice, 1, lat, lon, battery, note.as_ptr());
                assert!(!sos_ptr.is_null());
                assert!(!CStr::from_ptr(sos_ptr).to_bytes().is_empty());
                let insp_ptr =
                    cellfall_inspect_signed_frame_json(bob, sos_ptr, empty.as_ptr(), empty.as_ptr());
                let insp: serde_json::Value =
                    serde_json::from_str(&CStr::from_ptr(insp_ptr).to_string_lossy()).unwrap();
                assert_eq!(insp["valid"], true, "{insp}");
                assert_eq!(insp["latE6"], i64::from(UNKNOWN_COORD_E6));
                assert_eq!(insp["lonE6"], i64::from(UNKNOWN_COORD_E6));
                cellfall_string_free(insp_ptr);
                cellfall_string_free(sos_ptr);
            }
            cellfall_node_free(alice);
            cellfall_node_free(bob);
        }
    }

    #[test]
    fn h8_ws_registration_signature_verifies_and_null_or_garbled_nonce_returns_empty() {
        unsafe {
            let alice = cellfall_node_new_random();
            let bob = cellfall_node_new_random();
            let alice_id = &(*alice).identity;
            let alice_dest = alice_id.destination_id();
            let alice_ed = alice_id.ed25519_public_bytes();
            let alice_x = alice_id.x25519_public_bytes();
            let bob_id = &(*bob).identity;
            let bob_dest = bob_id.destination_id();

            let nonce: [u8; WS_REGISTRATION_NONCE_LEN] = rand::random();
            let nonce_c = CString::new(to_hex(&nonce)).unwrap();
            let sig_ptr = cellfall_sign_ws_registration_hex(alice, nonce_c.as_ptr());
            assert!(!sig_ptr.is_null());
            let sig_hex = CStr::from_ptr(sig_ptr).to_string_lossy().into_owned();
            cellfall_string_free(sig_ptr);
            assert_eq!(sig_hex.len(), 128);
            assert!(sig_hex
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&from_hex(&sig_hex).unwrap());

            // The export signs exactly what mesh-core signs, and the gateway-side verifier accepts it.
            assert_eq!(sig, alice_id.sign_ws_registration(&nonce));
            assert_eq!(
                verify_ws_registration(&alice_dest, &alice_ed, &alice_x, &nonce, &sig),
                Ok(())
            );

            // The proof is bound to this connection's nonce and to the signer's own DestinationId.
            let mut other_nonce = nonce;
            other_nonce[0] ^= 0x01;
            assert!(
                verify_ws_registration(&alice_dest, &alice_ed, &alice_x, &other_nonce, &sig)
                    .is_err()
            );
            assert!(verify_ws_registration(&bob_dest, &alice_ed, &alice_x, &nonce, &sig).is_err());

            // Null or malformed inputs return the empty string (never a null pointer).
            let null_nonce_ptr = cellfall_sign_ws_registration_hex(alice, ptr::null());
            assert!(!null_nonce_ptr.is_null());
            assert!(CStr::from_ptr(null_nonce_ptr).to_bytes().is_empty());
            cellfall_string_free(null_nonce_ptr);

            let null_handle_ptr = cellfall_sign_ws_registration_hex(ptr::null(), nonce_c.as_ptr());
            assert!(!null_handle_ptr.is_null());
            assert!(CStr::from_ptr(null_handle_ptr).to_bytes().is_empty());
            cellfall_string_free(null_handle_ptr);

            let malformed_nonces: [String; 6] = [
                String::new(),
                "zz".repeat(16),
                "g".repeat(32),
                "00".repeat(15),
                "00".repeat(17),
                "0".repeat(31),
            ];
            for bad in &malformed_nonces {
                let bad_c = CString::new(bad.as_str()).unwrap();
                let bad_ptr = cellfall_sign_ws_registration_hex(alice, bad_c.as_ptr());
                assert!(!bad_ptr.is_null());
                assert!(
                    CStr::from_ptr(bad_ptr).to_bytes().is_empty(),
                    "malformed nonce {bad:?} must not be signed"
                );
                cellfall_string_free(bad_ptr);
            }

            cellfall_node_free(alice);
            cellfall_node_free(bob);
        }
    }
}
