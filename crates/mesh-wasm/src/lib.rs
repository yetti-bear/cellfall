use std::alloc::{alloc, dealloc, Layout};
use std::slice;

use mesh_core::crypto::{
    compute_destination_id, open_signed_message, seal_signed_message, verify_ws_registration,
    IdentityKeypair, PhoneAttestationCert, SignedBulletin, DEFAULT_PUBLIC_POW_BITS,
    DEFAULT_SMS_POW_BITS, SMS_POW_DOMAIN, WS_REGISTRATION_NONCE_LEN,
};
// N-11: the legacy unsigned DM seal/open are compiled for unit tests only, never into the shipped cdylib.
#[cfg(test)]
use mesh_core::crypto::{open_message, seal_message};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    coarsen_coord_e6, DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn,
    TriageCode, WireFrame, DEFAULT_CLIENT_HOP_LIMIT, DEFAULT_SOS_HOP_LIMIT, HEADER_LEN,
};

/// Sentinel `lat_e6` / `lon_e6` (`i32::MIN`) for an SOS check-in sent without a GPS fix, so `(0, 0)` never reads
/// as a real fix at Null Island (`N-10`). Shared with the FFI and firmware through `mesh_core::wire` (`L-16`).
pub use mesh_core::wire::UNKNOWN_COORD_E6;

/// Largest accepted `|lat_e6|` (`90.000000 deg`) and `|lon_e6|` (`180.000000 deg`) for a real fix. Bounding the
/// input keeps `coarsen_coord_e6` clear of `i32` overflow under `overflow-checks = true` (`N-10`).
const MAX_ABS_LAT_E6: u32 = 90_000_000;
const MAX_ABS_LON_E6: u32 = 180_000_000;

/// Coarsens a real fix to the `0.01 deg` grid, or maps a fix with either axis equal to `UNKNOWN_COORD_E6` to
/// `(UNKNOWN_COORD_E6, UNKNOWN_COORD_E6)` without coarsening it. `None` for an out-of-range coordinate (`N-10`).
fn sos_coords_e6(lat_e6: i32, lon_e6: i32) -> Option<(i32, i32)> {
    if lat_e6 == UNKNOWN_COORD_E6 || lon_e6 == UNKNOWN_COORD_E6 {
        return Some((UNKNOWN_COORD_E6, UNKNOWN_COORD_E6));
    }
    if lat_e6.unsigned_abs() > MAX_ABS_LAT_E6 || lon_e6.unsigned_abs() > MAX_ABS_LON_E6 {
        return None;
    }
    Some((coarsen_coord_e6(lat_e6), coarsen_coord_e6(lon_e6)))
}

#[no_mangle]
pub extern "C" fn wasm_alloc(size: usize) -> *mut u8 {
    let cap = size.max(1);
    let Ok(layout) = Layout::from_size_align(cap, 8) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `cap >= 1` and alignment `8` is a valid non-zero power-of-two layout.
    unsafe { alloc(layout) }
}

#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, size: usize) {
    if !ptr.is_null() {
        let cap = size.max(1);
        if let Ok(layout) = Layout::from_size_align(cap, 8) {
            dealloc(ptr, layout);
        }
    }
}

/// Exports the single-source-of-truth Micro-PoW difficulty (`16` bits) so `app.js` never drifts (`A-05`).
#[no_mangle]
pub extern "C" fn wasm_default_pow_bits() -> u8 {
    DEFAULT_PUBLIC_POW_BITS
}

/// Exports the SMS-relay Micro-PoW difficulty (`mesh_core::crypto::DEFAULT_SMS_POW_BITS`, `18` bits) that
/// `app.js` mines at, so the portal never drifts below the gateway's floor (`H-3`).
#[no_mangle]
pub extern "C" fn wasm_default_sms_pow_bits() -> u8 {
    DEFAULT_SMS_POW_BITS
}

/// Exports the `Wire v2` header length (`48` bytes).
#[no_mangle]
pub extern "C" fn wasm_wire_header_len() -> u32 {
    HEADER_LEN as u32
}

/// Exports the `PhoneAttestationCert v2` encoded byte length (`164` bytes).
#[no_mangle]
pub extern "C" fn wasm_phone_cert_len() -> u32 {
    PhoneAttestationCert::ENCODED_LEN as u32
}

/// Exports the `DeliveryAckReceipt` encoded byte length (`152` bytes, `L-07`).
#[no_mangle]
pub extern "C" fn wasm_delivery_ack_len() -> u32 {
    DeliveryAckReceipt::ENCODED_LEN as u32
}

/// Cryptographically verifies `Truncated128(BLAKE3("cellfall.dest.v1" || ed25519_pub || x25519_pub)) == dest16`
/// (`C-4`, `P2-10`, `P2-28`) so no untrusted relay or peer list can substitute an encryption key on first contact.
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_peer_binding(
    dest16_ptr: *const u8,
    ed32_ptr: *const u8,
    x32_ptr: *const u8,
) -> i32 {
    if dest16_ptr.is_null() || ed32_ptr.is_null() || x32_ptr.is_null() {
        return -1;
    }
    let mut dest = [0u8; 16];
    dest.copy_from_slice(slice::from_raw_parts(dest16_ptr, 16));
    let mut ed = [0u8; 32];
    ed.copy_from_slice(slice::from_raw_parts(ed32_ptr, 32));
    let mut x = [0u8; 32];
    x.copy_from_slice(slice::from_raw_parts(x32_ptr, 32));
    if dest == [0u8; 16] || ed == [0u8; 32] || x == [0u8; 32] {
        return -2;
    }
    if compute_destination_id(&ed, &x) == DestinationId(dest) {
        0
    } else {
        -3
    }
}

/// Derives `(DestinationId[16], Ed25519_Pub[32], X25519_Pub[32])` from a 32-byte master CSPRNG seed.
#[no_mangle]
pub unsafe extern "C" fn wasm_identity_from_seed(
    seed32_ptr: *const u8,
    out_dest16_ptr: *mut u8,
    out_ed32_ptr: *mut u8,
    out_x32_ptr: *mut u8,
) -> i32 {
    if seed32_ptr.is_null()
        || out_dest16_ptr.is_null()
        || out_ed32_ptr.is_null()
        || out_x32_ptr.is_null()
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let id = IdentityKeypair::from_seed(seed);
    slice::from_raw_parts_mut(out_dest16_ptr, 16).copy_from_slice(&id.destination_id().0);
    slice::from_raw_parts_mut(out_ed32_ptr, 32).copy_from_slice(&id.ed25519_public_bytes());
    slice::from_raw_parts_mut(out_x32_ptr, 32).copy_from_slice(&id.x25519_public_bytes());
    0
}

/// Encodes a 32-byte (`256-bit`) master seed + 8-bit BLAKE3 checksum into a lossless 1:1 24-word recovery phrase
/// over the sorted 2,048-word `CellFall™` wordlist (`M-03`, `P2-33`, `§112(a) #8`).
#[no_mangle]
pub unsafe extern "C" fn wasm_encode_recovery_phrase_24(
    seed32_ptr: *const u8,
    out_buf_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if seed32_ptr.is_null() || out_buf_ptr.is_null() || out_cap == 0 {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let phrase = IdentityKeypair::encode_recovery_phrase_24(&seed);
    let bytes = phrase.as_bytes();
    if bytes.len() > out_cap {
        return -2;
    }
    slice::from_raw_parts_mut(out_buf_ptr, bytes.len()).copy_from_slice(bytes);
    bytes.len() as i32
}

/// Restores a full 32-byte (`256-bit`) master seed and `(DestinationId, Ed25519_Pub, X25519_Pub)`
/// from a 24-word recovery phrase, verifying the constant-time 8-bit BLAKE3 checksum (`M-03`, `P2-33`).
#[no_mangle]
pub unsafe extern "C" fn wasm_identity_from_recovery_phrase_24(
    phrase_ptr: *const u8,
    phrase_len: usize,
    out_seed32_ptr: *mut u8,
    out_dest16_ptr: *mut u8,
    out_ed32_ptr: *mut u8,
    out_x32_ptr: *mut u8,
) -> i32 {
    if phrase_len == 0
        || phrase_ptr.is_null()
        || out_seed32_ptr.is_null()
        || out_dest16_ptr.is_null()
        || out_ed32_ptr.is_null()
        || out_x32_ptr.is_null()
    {
        return -1;
    }
    let Ok(phrase_str) = std::str::from_utf8(slice::from_raw_parts(phrase_ptr, phrase_len)) else {
        return -2;
    };
    let Ok(id) = IdentityKeypair::from_recovery_phrase_24(phrase_str) else {
        return -3;
    };
    slice::from_raw_parts_mut(out_seed32_ptr, 32).copy_from_slice(id.master_seed());
    slice::from_raw_parts_mut(out_dest16_ptr, 16).copy_from_slice(&id.destination_id().0);
    slice::from_raw_parts_mut(out_ed32_ptr, 32).copy_from_slice(&id.ed25519_public_bytes());
    slice::from_raw_parts_mut(out_x32_ptr, 32).copy_from_slice(&id.x25519_public_bytes());
    0
}

/// Encodes 12 random bytes (`96 bits`: 80-bit secret + 16-bit salt) into a 12-word emergency transfer phrase (`A-03`).
#[no_mangle]
pub unsafe extern "C" fn wasm_encode_transfer_phrase(
    entropy12_ptr: *const u8,
    out_buf_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if entropy12_ptr.is_null() || out_buf_ptr.is_null() || out_cap == 0 {
        return -1;
    }
    let mut ent = [0u8; 12];
    ent.copy_from_slice(slice::from_raw_parts(entropy12_ptr, 12));
    let phrase = IdentityKeypair::encode_transfer_phrase(&ent);
    let bytes = phrase.as_bytes();
    if bytes.len() > out_cap {
        return -2;
    }
    slice::from_raw_parts_mut(out_buf_ptr, bytes.len()).copy_from_slice(bytes);
    bytes.len() as i32
}

/// Stretches a 12-word transfer phrase via `32 KiB` Balloon KDF into a 32B seed & keypair (`A-03`).
#[no_mangle]
pub unsafe extern "C" fn wasm_identity_from_transfer_phrase(
    phrase_ptr: *const u8,
    phrase_len: usize,
    out_seed32_ptr: *mut u8,
    out_dest16_ptr: *mut u8,
    out_ed32_ptr: *mut u8,
    out_x32_ptr: *mut u8,
) -> i32 {
    if phrase_len == 0
        || phrase_ptr.is_null()
        || out_seed32_ptr.is_null()
        || out_dest16_ptr.is_null()
        || out_ed32_ptr.is_null()
        || out_x32_ptr.is_null()
    {
        return -1;
    }
    let Ok(phrase_str) = std::str::from_utf8(slice::from_raw_parts(phrase_ptr, phrase_len)) else {
        return -2;
    };
    let Ok(id) = IdentityKeypair::from_transfer_phrase(phrase_str) else {
        return -3;
    };
    slice::from_raw_parts_mut(out_seed32_ptr, 32).copy_from_slice(id.master_seed());
    slice::from_raw_parts_mut(out_dest16_ptr, 16).copy_from_slice(&id.destination_id().0);
    slice::from_raw_parts_mut(out_ed32_ptr, 32).copy_from_slice(&id.ed25519_public_bytes());
    slice::from_raw_parts_mut(out_x32_ptr, 32).copy_from_slice(&id.x25519_public_bytes());
    0
}

/// Signs a non-empty message with the client's `Ed25519` keypair (used for authenticated `tx_sms_relay`, `C-01`, `L-26`).
#[no_mangle]
pub unsafe extern "C" fn wasm_sign_ed25519(
    seed32_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig64_ptr: *mut u8,
) -> i32 {
    if seed32_ptr.is_null() || out_sig64_ptr.is_null() || msg_len == 0 || msg_ptr.is_null() {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let id = IdentityKeypair::from_seed(seed);
    let msg = slice::from_raw_parts(msg_ptr, msg_len);
    let sig = id.sign(msg);
    slice::from_raw_parts_mut(out_sig64_ptr, 64).copy_from_slice(&sig);
    0
}

/// Signs the gateway WebSocket registration challenge (`H-8`): Ed25519 over
/// `"cellfall.ws.reg.v1" || nonce_16b || dest_16b` (`50 B`, `mesh_core::crypto::ws_registration_signing_body`)
/// via `IdentityKeypair::sign_ws_registration`, where `dest` is the `DestinationId` of the identity derived from
/// `seed32` and `nonce16` is the `authNonceHex` of the current connection's gateway `welcome` frame.
///
/// Returns `0` and writes the 64-byte signature to `out_sig64_ptr`; `-1` for a null pointer; `-2` for an
/// all-zero nonce (an unset challenge, never issued by the gateway CSPRNG). Nothing is written on error.
#[no_mangle]
pub unsafe extern "C" fn wasm_sign_ws_registration(
    seed32_ptr: *const u8,
    nonce16_ptr: *const u8,
    out_sig64_ptr: *mut u8,
) -> i32 {
    if seed32_ptr.is_null() || nonce16_ptr.is_null() || out_sig64_ptr.is_null() {
        return -1;
    }
    let mut nonce = [0u8; WS_REGISTRATION_NONCE_LEN];
    nonce.copy_from_slice(slice::from_raw_parts(
        nonce16_ptr,
        WS_REGISTRATION_NONCE_LEN,
    ));
    if nonce == [0u8; WS_REGISTRATION_NONCE_LEN] {
        return -2;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let id = IdentityKeypair::from_seed(seed);
    let sig = id.sign_ws_registration(&nonce);
    slice::from_raw_parts_mut(out_sig64_ptr, 64).copy_from_slice(&sig);
    0
}

/// Verifies a WebSocket registration proof with `mesh_core::crypto::verify_ws_registration` (`H-8`):
/// `0` when `compute_destination_id(ed, x) == dest` and `sig64` is a strict Ed25519 signature over
/// `"cellfall.ws.reg.v1" || nonce_16b || dest_16b`; `-1` for a null pointer; `-2` for any other failure.
/// Exported for the `verify_wasm.mjs` release-artifact gate (`E9`); `app.js` never calls it.
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_ws_registration(
    dest16_ptr: *const u8,
    ed32_ptr: *const u8,
    x32_ptr: *const u8,
    nonce16_ptr: *const u8,
    sig64_ptr: *const u8,
) -> i32 {
    if dest16_ptr.is_null()
        || ed32_ptr.is_null()
        || x32_ptr.is_null()
        || nonce16_ptr.is_null()
        || sig64_ptr.is_null()
    {
        return -1;
    }
    let mut dest = [0u8; 16];
    dest.copy_from_slice(slice::from_raw_parts(dest16_ptr, 16));
    let mut ed = [0u8; 32];
    ed.copy_from_slice(slice::from_raw_parts(ed32_ptr, 32));
    let mut x = [0u8; 32];
    x.copy_from_slice(slice::from_raw_parts(x32_ptr, 32));
    let mut nonce = [0u8; WS_REGISTRATION_NONCE_LEN];
    nonce.copy_from_slice(slice::from_raw_parts(
        nonce16_ptr,
        WS_REGISTRATION_NONCE_LEN,
    ));
    let mut sig = [0u8; 64];
    sig.copy_from_slice(slice::from_raw_parts(sig64_ptr, 64));
    if verify_ws_registration(&DestinationId(dest), &ed, &x, &nonce, &sig).is_ok() {
        0
    } else {
        -2
    }
}

fn check_sms_pow_digest(transcript: &[u8], nonce: u32, difficulty_bits: u8) -> bool {
    let mut hasher = blake3::Hasher::new_derive_key(SMS_POW_DOMAIN);
    hasher.update(transcript);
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
    zeros >= difficulty_bits as u32
}

/// Mines a BLAKE3 Micro-PoW nonce over a `cellfall.sms.v3` transcript in the `"cellfall.sms.pow.v1"` derive-key
/// domain (`L-26`, `H-3`). Returns `0` and writes the nonce (`u32` little-endian) to `out_nonce_u32_ptr`;
/// `-1` for a null/empty argument or a `difficulty_bits` outside `DEFAULT_SMS_POW_BITS..=28` (the gateway refuses
/// SMS requests below `18` bits, so a weaker nonce is never mined); `-2` if no nonce satisfies the target.
/// This is the only SMS PoW miner export; the legacy `wasm_mine_sms_pow` (`0` on error) was removed (`L-26`).
#[no_mangle]
pub unsafe extern "C" fn wasm_mine_sms_pow_checked(
    transcript_ptr: *const u8,
    transcript_len: usize,
    difficulty_bits: u8,
    out_nonce_u32_ptr: *mut u8,
) -> i32 {
    if transcript_len == 0
        || transcript_ptr.is_null()
        || difficulty_bits < DEFAULT_SMS_POW_BITS
        || difficulty_bits > 28
        || out_nonce_u32_ptr.is_null()
    {
        return -1;
    }
    let transcript = slice::from_raw_parts(transcript_ptr, transcript_len);
    for nonce in 0..=u32::MAX {
        if check_sms_pow_digest(transcript, nonce, difficulty_bits) {
            slice::from_raw_parts_mut(out_nonce_u32_ptr, 4)
                .copy_from_slice(&nonce.to_le_bytes());
            return 0;
        }
    }
    -2
}

/// Verifies a mined `cellfall.sms.v3` BLAKE3 Micro-PoW nonce at exactly `difficulty_bits` leading zero bits
/// (`0` valid, `-1` null/empty argument or `difficulty_bits == 0`, `-2` digest misses the target; `EV-9`, `L-26`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_sms_pow(
    transcript_ptr: *const u8,
    transcript_len: usize,
    difficulty_bits: u8,
    nonce: u32,
) -> i32 {
    if transcript_len == 0 || transcript_ptr.is_null() || difficulty_bits == 0 {
        return -1;
    }
    let transcript = slice::from_raw_parts(transcript_ptr, transcript_len);
    if check_sms_pow_digest(transcript, nonce, difficulty_bits) {
        0
    } else {
        -2
    }
}

/// Test-only (`N-11`): legacy UNSIGNED DM seal (Hedged Dual-X25519 ChaCha20-Poly1305 AEAD without the inner
/// Ed25519 KCI signature). Compiled only under `cfg(test)` so the shipped cdylib exports no unsigned DM path; kept
/// for the `H-10` unit test proving `wasm_open_signed_unicast_frame` rejects frames that lack the inner signature.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn wasm_seal_unicast_frame(
    sender_seed32_ptr: *const u8,
    recipient_dest16_ptr: *const u8,
    recipient_x32_ptr: *const u8,
    ephem32_ptr: *const u8,
    qos_raw: u8,
    pow_bits: u8,
    nonce_salt: u32,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_frame_ptr: *mut u8,
    out_cap: usize,
    out_packet_id_ptr: *mut u8,
) -> i32 {
    if sender_seed32_ptr.is_null()
        || recipient_dest16_ptr.is_null()
        || recipient_x32_ptr.is_null()
        || ephem32_ptr.is_null()
        || out_frame_ptr.is_null()
        || plaintext_len == 0
        || plaintext_ptr.is_null()
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(sender_seed32_ptr, 32));
    let sender = IdentityKeypair::from_seed(seed);

    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(slice::from_raw_parts(recipient_dest16_ptr, 16));
    let destination = DestinationId(dst_bytes);

    let mut rcpt_x = [0u8; 32];
    rcpt_x.copy_from_slice(slice::from_raw_parts(recipient_x32_ptr, 32));

    let mut ephem = [0u8; 32];
    ephem.copy_from_slice(slice::from_raw_parts(ephem32_ptr, 32));

    let qos = QoSClass::from_u8(qos_raw).unwrap_or(QoSClass::P2Public);
    let flags = FrameFlags(FrameFlags::REQ_ACK);
    let pt = slice::from_raw_parts(plaintext_ptr, plaintext_len);

    let sender_id = sender.destination_id();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        DEFAULT_CLIENT_HOP_LIMIT,
        flags,
        0,
        destination,
        sender_id,
        nonce_salt,
        Vec::new(),
    ) else {
        return -2;
    };
    let mut header = seed_frame.header;
    header.prev_hop_hint = sender_id.next_hop_hint();

    let Ok(payload) = seal_message(&sender, &rcpt_x, ephem, &header.aead_aad(), pt) else {
        return -2;
    };
    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..header
        },
        payload,
    };
    if pow_bits > 0 && frame.attach_micro_pow(pow_bits).is_err() {
        return -2;
    }

    let Ok(encoded) = frame.encode() else {
        return -2;
    };
    if encoded.len() > out_cap {
        return -3;
    }
    slice::from_raw_parts_mut(out_frame_ptr, encoded.len()).copy_from_slice(&encoded);
    if !out_packet_id_ptr.is_null() {
        slice::from_raw_parts_mut(out_packet_id_ptr, 4)
            .copy_from_slice(&frame.header.packet_id.to_le_bytes());
    }
    encoded.len() as i32
}

/// Seals a KCI-resistant inner-Ed25519-signed unicast DM (`seal_signed_message`, `H-10`, `P2-42`, `§4 #9`).
#[no_mangle]
pub unsafe extern "C" fn wasm_seal_signed_unicast_frame(
    sender_seed32_ptr: *const u8,
    recipient_dest16_ptr: *const u8,
    recipient_x32_ptr: *const u8,
    ephem32_ptr: *const u8,
    qos_raw: u8,
    pow_bits: u8,
    nonce_salt: u32,
    timestamp_s: u32,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_frame_ptr: *mut u8,
    out_cap: usize,
    out_packet_id_ptr: *mut u8,
) -> i32 {
    if sender_seed32_ptr.is_null()
        || recipient_dest16_ptr.is_null()
        || recipient_x32_ptr.is_null()
        || ephem32_ptr.is_null()
        || out_frame_ptr.is_null()
        || plaintext_len == 0
        || plaintext_ptr.is_null()
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(sender_seed32_ptr, 32));
    let sender = IdentityKeypair::from_seed(seed);

    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(slice::from_raw_parts(recipient_dest16_ptr, 16));
    let destination = DestinationId(dst_bytes);

    let mut rcpt_x = [0u8; 32];
    rcpt_x.copy_from_slice(slice::from_raw_parts(recipient_x32_ptr, 32));

    let mut ephem = [0u8; 32];
    ephem.copy_from_slice(slice::from_raw_parts(ephem32_ptr, 32));

    let qos = QoSClass::from_u8(qos_raw).unwrap_or(QoSClass::P1Verified);
    let pt = slice::from_raw_parts(plaintext_ptr, plaintext_len);

    let sender_id = sender.destination_id();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        DEFAULT_CLIENT_HOP_LIMIT,
        FrameFlags(FrameFlags::REQ_ACK),
        0,
        destination,
        sender_id,
        nonce_salt,
        Vec::new(),
    ) else {
        return -2;
    };
    let mut header = seed_frame.header;
    header.prev_hop_hint = sender_id.next_hop_hint();

    let Ok(payload) = seal_signed_message(
        &sender,
        &rcpt_x,
        ephem,
        &header.aead_aad(),
        timestamp_s,
        pt,
    ) else {
        return -2;
    };
    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..header
        },
        payload,
    };
    if pow_bits > 0 && frame.attach_micro_pow(pow_bits).is_err() {
        return -2;
    }
    let Ok(encoded) = frame.encode() else {
        return -2;
    };
    if encoded.len() > out_cap {
        return -3;
    }
    slice::from_raw_parts_mut(out_frame_ptr, encoded.len()).copy_from_slice(&encoded);
    if !out_packet_id_ptr.is_null() {
        slice::from_raw_parts_mut(out_packet_id_ptr, 4)
            .copy_from_slice(&frame.header.packet_id.to_le_bytes());
    }
    encoded.len() as i32
}

/// Test-only (`N-11`): legacy UNSIGNED DM open (Dual-X25519 AEAD without the inner Ed25519 KCI signature or the
/// header-source key binding). Compiled only under `cfg(test)`; the portal receives DMs exclusively through
/// `wasm_open_signed_unicast_frame` (`H-10`).
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn wasm_open_unicast_frame(
    recipient_seed32_ptr: *const u8,
    sender_x32_ptr: *const u8,
    frame_ptr: *const u8,
    frame_len: usize,
    out_pt_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if recipient_seed32_ptr.is_null()
        || sender_x32_ptr.is_null()
        || frame_ptr.is_null()
        || frame_len < HEADER_LEN
        || out_pt_ptr.is_null()
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(recipient_seed32_ptr, 32));
    let recipient = IdentityKeypair::from_seed(seed);

    let mut sender_x = [0u8; 32];
    sender_x.copy_from_slice(slice::from_raw_parts(sender_x32_ptr, 32));

    let raw = slice::from_raw_parts(frame_ptr, frame_len);
    let Ok(frame) = WireFrame::decode(raw) else {
        return -2;
    };
    if frame.header.destination != recipient.destination_id() {
        return -3;
    }

    let ct_slice = frame.payload_without_pow();
    let Ok(pt) = open_message(&recipient, &sender_x, &frame.header.aead_aad(), ct_slice) else {
        return -4;
    };
    if pt.is_empty() {
        return -4;
    }
    if pt.len() > out_cap {
        return -5;
    }
    slice::from_raw_parts_mut(out_pt_ptr, pt.len()).copy_from_slice(&pt);
    pt.len() as i32
}

/// Opens a KCI-resistant inner-Ed25519-signed unicast `WireFrame v2` (`H-10`, `P2-42`), enforcing:
/// 1. `frame.header.destination == recipient.destination_id()`
/// 2. `compute_destination_id(sender_ed, sender_x) == frame.header.source` (rejects header-source spoofing!)
/// 3. Dual-X25519 AEAD + inner `Ed25519` sender signature over `(AAD || timestamp_s || plaintext)`
#[no_mangle]
pub unsafe extern "C" fn wasm_open_signed_unicast_frame(
    recipient_seed32_ptr: *const u8,
    sender_ed32_ptr: *const u8,
    sender_x32_ptr: *const u8,
    now_s: u32,
    frame_ptr: *const u8,
    frame_len: usize,
    out_pt_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if recipient_seed32_ptr.is_null()
        || sender_ed32_ptr.is_null()
        || sender_x32_ptr.is_null()
        || frame_ptr.is_null()
        || frame_len < HEADER_LEN
        || out_pt_ptr.is_null()
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(recipient_seed32_ptr, 32));
    let recipient = IdentityKeypair::from_seed(seed);

    let mut sender_ed = [0u8; 32];
    sender_ed.copy_from_slice(slice::from_raw_parts(sender_ed32_ptr, 32));

    let mut sender_x = [0u8; 32];
    sender_x.copy_from_slice(slice::from_raw_parts(sender_x32_ptr, 32));

    let raw = slice::from_raw_parts(frame_ptr, frame_len);
    let Ok(frame) = WireFrame::decode(raw) else {
        return -2;
    };
    if frame.header.destination != recipient.destination_id() {
        return -3;
    }
    if compute_destination_id(&sender_ed, &sender_x) != frame.header.source {
        return -3;
    }

    let ct_slice = frame.payload_without_pow();
    let now_opt = (now_s > 0).then_some(now_s);
    let Ok(pt) = open_signed_message(
        &recipient,
        &sender_ed,
        &sender_x,
        &frame.header.aead_aad(),
        now_opt,
        ct_slice,
    ) else {
        return -4;
    };
    if pt.is_empty() {
        return -4;
    }
    if pt.len() > out_cap {
        return -5;
    }
    slice::from_raw_parts_mut(out_pt_ptr, pt.len()).copy_from_slice(&pt);
    pt.len() as i32
}

/// Signs a `152-byte` `DeliveryAckReceipt` for an inbound `WireFrame` (`L-07`, `EV-9`).
#[no_mangle]
pub unsafe extern "C" fn wasm_sign_delivery_ack(
    recipient_seed32_ptr: *const u8,
    frame_ptr: *const u8,
    frame_len: usize,
    timestamp_s: u32,
    out_receipt_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if recipient_seed32_ptr.is_null()
        || frame_ptr.is_null()
        || frame_len < HEADER_LEN
        || out_receipt_ptr.is_null()
    {
        return -1;
    }
    if out_cap < DeliveryAckReceipt::ENCODED_LEN {
        return -2;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(recipient_seed32_ptr, 32));
    let recipient = IdentityKeypair::from_seed(seed);
    let Ok(frame) = WireFrame::decode(slice::from_raw_parts(frame_ptr, frame_len)) else {
        return -3;
    };
    if frame.header.destination != recipient.destination_id() {
        return -4;
    }
    let receipt = DeliveryAckReceipt::sign_for_frame_at(&recipient, &frame, timestamp_s);
    let encoded = receipt.encode();
    slice::from_raw_parts_mut(out_receipt_ptr, encoded.len()).copy_from_slice(&encoded);
    encoded.len() as i32
}

/// Cryptographically verifies a `152-byte` `DeliveryAckReceipt` against the exact stored outbound `WireFrame`
/// (`content_hash16` + recipient `DestinationId` key binding + `timestamp_s` + `Ed25519` signature, `L-07`, `P2-12`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_delivery_ack(
    receipt_ptr: *const u8,
    receipt_len: usize,
    expected_recipient_dest16_ptr: *const u8,
    expected_packet_id: u32,
    stored_frame_ptr: *const u8,
    stored_frame_len: usize,
) -> i32 {
    if receipt_ptr.is_null()
        || expected_recipient_dest16_ptr.is_null()
        || receipt_len != DeliveryAckReceipt::ENCODED_LEN
        || (stored_frame_len > 0 && stored_frame_ptr.is_null())
    {
        return -1;
    }
    let Ok(receipt) = DeliveryAckReceipt::decode(slice::from_raw_parts(receipt_ptr, receipt_len))
    else {
        return -2;
    };
    if receipt.acked_packet_id != expected_packet_id {
        return -3;
    }
    let mut exp_dest = [0u8; 16];
    exp_dest.copy_from_slice(slice::from_raw_parts(expected_recipient_dest16_ptr, 16));
    let expected_id = DestinationId(exp_dest);
    if compute_destination_id(&receipt.dest_ed25519_pub, &receipt.dest_x25519_pub) != expected_id {
        return -4;
    }
    if stored_frame_len >= HEADER_LEN {
        let Ok(stored) = WireFrame::decode(slice::from_raw_parts(stored_frame_ptr, stored_frame_len))
        else {
            return -5;
        };
        if receipt.verify_against_stored(&stored).is_ok() {
            0
        } else {
            -6
        }
    } else {
        // Require exact stored frame binding so forged content_hash16 receipts never verify!
        -5
    }
}

/// Verifies a `164-byte` salted `PhoneAttestationCert v2` (`64 KiB x 32` Balloon KDF) offline and outputs
/// the certificate's certified `(DestinationId[16], Ed25519_Pub[32], X25519_Pub[32])` so `app.js` locks
/// the contact strictly to the certified keys (`A-04`, `A-07`, `P2-11`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_phone_cert(
    trust_root_ed32_ptr: *const u8,
    cert_ptr: *const u8,
    cert_len: usize,
    phone_ptr: *const u8,
    phone_len: usize,
    current_day: u16,
    out_dest16_ptr: *mut u8,
    out_ed32_ptr: *mut u8,
    out_x32_ptr: *mut u8,
) -> i32 {
    if trust_root_ed32_ptr.is_null()
        || cert_ptr.is_null()
        || out_dest16_ptr.is_null()
        || (phone_len > 0 && phone_ptr.is_null())
    {
        return -1;
    }
    if cert_len != PhoneAttestationCert::ENCODED_LEN {
        return -2;
    }
    let mut root_ed = [0u8; 32];
    root_ed.copy_from_slice(slice::from_raw_parts(trust_root_ed32_ptr, 32));
    let cert_raw = slice::from_raw_parts(cert_ptr, cert_len);
    let Ok(cert) = PhoneAttestationCert::decode(cert_raw) else {
        return -2;
    };
    let phone_opt = if !phone_ptr.is_null() && phone_len > 0 {
        std::str::from_utf8(slice::from_raw_parts(phone_ptr, phone_len)).ok()
    } else {
        None
    };
    match cert.verify_offline(&root_ed, phone_opt, current_day) {
        Ok(dest) => {
            slice::from_raw_parts_mut(out_dest16_ptr, 16).copy_from_slice(&dest.0);
            if !out_ed32_ptr.is_null() {
                slice::from_raw_parts_mut(out_ed32_ptr, 32)
                    .copy_from_slice(&cert.ed25519_pub);
            }
            if !out_x32_ptr.is_null() {
                slice::from_raw_parts_mut(out_x32_ptr, 32)
                    .copy_from_slice(&cert.x25519_pub);
            }
            0
        }
        Err(_) => -3,
    }
}

/// Verifies a `SignedBulletin v2` payload against the pinned gateway `Ed25519` public key AND copies
/// ONLY the authenticated signed bulletin UTF-8 body into `out_text_ptr` (`A-09`, `P2-22`, `L-26`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_bulletin(
    gateway_ed32_ptr: *const u8,
    payload_ptr: *const u8,
    payload_len: usize,
    now_epoch_s: u32,
    out_text_ptr: *mut u8,
    out_text_cap: usize,
) -> i32 {
    if gateway_ed32_ptr.is_null() || payload_ptr.is_null() || payload_len == 0 {
        return -1;
    }
    let mut gw_ed = [0u8; 32];
    gw_ed.copy_from_slice(slice::from_raw_parts(gateway_ed32_ptr, 32));
    let raw = slice::from_raw_parts(payload_ptr, payload_len);
    let Ok(bul) = SignedBulletin::decode(raw) else {
        return -2;
    };
    if bul.verify(&gw_ed, now_epoch_s).is_err() || bul.text.is_empty() {
        return -3;
    }
    let bytes = bul.text.as_bytes();
    if !out_text_ptr.is_null() {
        if bytes.len() > out_text_cap {
            return -4;
        }
        slice::from_raw_parts_mut(out_text_ptr, bytes.len()).copy_from_slice(bytes);
    }
    bytes.len() as i32
}

/// Builds a `packet_id`-bound Ed25519-signed `CustodySyncRequest` pull frame (`P2-16`, `§4 #12`).
#[no_mangle]
pub unsafe extern "C" fn wasm_build_custody_sync(
    seed32_ptr: *const u8,
    request_id: u32,
    timestamp_s: u32,
    out_frame_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if seed32_ptr.is_null() || out_frame_ptr.is_null() {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let id = IdentityKeypair::from_seed(seed);
    let req = CustodySyncRequest::sign_pull_with_id(&id, request_id, timestamp_s, &[], 16);
    let Ok(frame) = req.to_wire_frame(1) else {
        return -2;
    };
    let Ok(encoded) = frame.encode() else {
        return -2;
    };
    if encoded.len() > out_cap {
        return -3;
    }
    slice::from_raw_parts_mut(out_frame_ptr, encoded.len()).copy_from_slice(&encoded);
    encoded.len() as i32
}

/// Builds an Ed25519-signed, per-axis coarsened (`0.01 deg` ~1.1 km) `P0Sos` `SosBroadcast` frame
/// with random `nonce_salt` and 16-bit header-bound Micro-PoW (`P2-18`, `P2-34`, `M-10`, `§4 #5`),
/// stamped with `mesh_core::wire::DEFAULT_SOS_HOP_LIMIT` (`N-15`). Strips control/bidi chars from `note` (`M-02`).
/// Pass `UNKNOWN_COORD_E6` (`i32::MIN`) for `lat_e6` and `lon_e6` when there is no GPS fix; it is carried
/// uncoarsened on both axes (`N-10`).
///
/// Returns the frame length; `-1` null pointer; `-2` unknown `triage_code`, non-UTF-8 `note`, or a coordinate
/// outside `|lat_e6| <= 90_000_000` / `|lon_e6| <= 180_000_000` that is not the sentinel; `-3`/`-4` frame build
/// or encode failure; `-5` `out_cap` too small.
#[no_mangle]
pub unsafe extern "C" fn wasm_build_sos_triage_frame(
    sender_seed32_ptr: *const u8,
    triage_code: u8,
    lat_e6: i32,
    lon_e6: i32,
    timestamp_s: u32,
    nonce_salt: u32,
    battery_pct: u8,
    note_ptr: *const u8,
    note_len: usize,
    out_frame_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if sender_seed32_ptr.is_null()
        || out_frame_ptr.is_null()
        || (note_len > 0 && note_ptr.is_null())
    {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(sender_seed32_ptr, 32));
    let sender = IdentityKeypair::from_seed(seed);
    let Some(code) = TriageCode::from_u8(triage_code) else {
        return -2;
    };
    let Some((sos_lat_e6, sos_lon_e6)) = sos_coords_e6(lat_e6, lon_e6) else {
        return -2;
    };
    let raw_note = if !note_ptr.is_null() && note_len > 0 {
        let Ok(s) = std::str::from_utf8(slice::from_raw_parts(note_ptr, note_len)) else {
            return -2;
        };
        s
    } else {
        ""
    };
    // Strip ASCII/C1 control and Unicode bidi override characters (`M-02`) before signing
    let sanitized_note: String = raw_note
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200E}'
                        | '\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                )
        })
        .collect();
    let checkin = TriageCheckIn::new_signed(
        &sender,
        code,
        sos_lat_e6,
        sos_lon_e6,
        timestamp_s,
        battery_pct,
        &sanitized_note,
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    let sender_id = sender.destination_id();
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        DEFAULT_SOS_HOP_LIMIT,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        sender_id,
        nonce_salt,
        checkin.encode(),
    ) else {
        return -3;
    };
    frame.header.prev_hop_hint = sender_id.next_hop_hint();
    if frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).is_err() {
        return -3;
    }
    let Ok(encoded) = frame.encode() else {
        return -4;
    };
    if encoded.len() > out_cap {
        return -5;
    }
    slice::from_raw_parts_mut(out_frame_ptr, encoded.len()).copy_from_slice(&encoded);
    encoded.len() as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redteam_c4_m03_h10_l07_l26_wasm_exports_enforce_binding_kci_24word_and_152b_ack() {
        unsafe {
            let alice_seed = [0x21u8; 32];
            let mut phrase_buf = [0u8; 256];
            let p_len = wasm_encode_recovery_phrase_24(
                alice_seed.as_ptr(),
                phrase_buf.as_mut_ptr(),
                phrase_buf.len(),
            );
            assert!(p_len > 80);
            let phrase_str = std::str::from_utf8(&phrase_buf[..p_len as usize]).unwrap();
            assert_eq!(phrase_str.split('-').count(), 24);

            let mut restored_seed = [0u8; 32];
            let mut alice_dest = [0u8; 16];
            let mut alice_ed = [0u8; 32];
            let mut alice_x = [0u8; 32];
            assert_eq!(
                wasm_identity_from_recovery_phrase_24(
                    phrase_buf.as_ptr(),
                    p_len as usize,
                    restored_seed.as_mut_ptr(),
                    alice_dest.as_mut_ptr(),
                    alice_ed.as_mut_ptr(),
                    alice_x.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(restored_seed, alice_seed);

            // Tamper 1 character -> checksum must reject (`M-03`)
            let mut bad_phrase = phrase_str.to_string();
            bad_phrase.replace_range(0..1, if bad_phrase.starts_with('a') { "z" } else { "a" });
            assert!(
                wasm_identity_from_recovery_phrase_24(
                    bad_phrase.as_ptr(),
                    bad_phrase.len(),
                    restored_seed.as_mut_ptr(),
                    alice_dest.as_mut_ptr(),
                    alice_ed.as_mut_ptr(),
                    alice_x.as_mut_ptr(),
                ) < 0
            );

            // C-4 peer destination binding check
            let bob_seed = [0x42u8; 32];
            let mut bob_dest = [0u8; 16];
            let mut bob_ed = [0u8; 32];
            let mut bob_x = [0u8; 32];
            assert_eq!(
                wasm_identity_from_seed(
                    bob_seed.as_ptr(),
                    bob_dest.as_mut_ptr(),
                    bob_ed.as_mut_ptr(),
                    bob_x.as_mut_ptr(),
                ),
                0
            );
            assert_eq!(
                wasm_verify_peer_binding(bob_dest.as_ptr(), bob_ed.as_ptr(), bob_x.as_ptr()),
                0
            );
            let mallory_x = [0x99u8; 32];
            assert!(
                wasm_verify_peer_binding(bob_dest.as_ptr(), bob_ed.as_ptr(), mallory_x.as_ptr())
                    < 0,
                "C-4: relay-substituted X25519 key on first contact must fail destination binding"
            );

            // H-10 KCI-resistant inner-signed DM + header-source binding
            let pt = b"Signed KCI-resistant DM over Wire v2";
            let ephem = [0x77u8; 32];
            let mut frame_buf = [0u8; 512];
            let mut pkt_id_le = [0u8; 4];
            let f_len = wasm_seal_signed_unicast_frame(
                alice_seed.as_ptr(),
                bob_dest.as_ptr(),
                bob_x.as_ptr(),
                ephem.as_ptr(),
                1,
                16,
                0xABCD_1234,
                1_765_750_000,
                pt.as_ptr(),
                pt.len(),
                frame_buf.as_mut_ptr(),
                frame_buf.len(),
                pkt_id_le.as_mut_ptr(),
            );
            assert!(f_len > 48 && f_len <= 220);

            let mut out_pt = [0u8; 256];
            let opened_len = wasm_open_signed_unicast_frame(
                bob_seed.as_ptr(),
                alice_ed.as_ptr(),
                alice_x.as_ptr(),
                1_765_750_050,
                frame_buf.as_ptr(),
                f_len as usize,
                out_pt.as_mut_ptr(),
                out_pt.len(),
            );
            assert_eq!(opened_len, pt.len() as i32);
            assert_eq!(&out_pt[..opened_len as usize], pt);

            // KCI / wrong sender public keys MUST fail
            assert!(
                wasm_open_signed_unicast_frame(
                    bob_seed.as_ptr(),
                    bob_ed.as_ptr(),
                    bob_x.as_ptr(),
                    1_765_750_050,
                    frame_buf.as_ptr(),
                    f_len as usize,
                    out_pt.as_mut_ptr(),
                    out_pt.len(),
                ) < 0
            );

            // L-07: Genuine 152B DeliveryAckReceipt positive + 1-bit tamper rejection
            assert_eq!(wasm_delivery_ack_len(), 152);
            let mut receipt_buf = [0u8; 152];
            let r_len = wasm_sign_delivery_ack(
                bob_seed.as_ptr(),
                frame_buf.as_ptr(),
                f_len as usize,
                1_765_750_060,
                receipt_buf.as_mut_ptr(),
                receipt_buf.len(),
            );
            assert_eq!(r_len, 152);
            let pkt_id = u32::from_le_bytes(pkt_id_le);
            assert_eq!(
                wasm_verify_delivery_ack(
                    receipt_buf.as_ptr(),
                    152,
                    bob_dest.as_ptr(),
                    pkt_id,
                    frame_buf.as_ptr(),
                    f_len as usize,
                ),
                0
            );
            receipt_buf[100] ^= 0x01;
            assert!(
                wasm_verify_delivery_ack(
                    receipt_buf.as_ptr(),
                    152,
                    bob_dest.as_ptr(),
                    pkt_id,
                    frame_buf.as_ptr(),
                    f_len as usize,
                ) < 0
            );

            // L-26 / H-3: len == 0 and a sub-production difficulty both return -1 (never an ambiguous 0 nonce)
            let mut nonce_le = [0u8; 4];
            assert_eq!(wasm_default_sms_pow_bits(), DEFAULT_SMS_POW_BITS);
            assert_eq!(
                wasm_mine_sms_pow_checked(
                    pt.as_ptr(),
                    0,
                    DEFAULT_SMS_POW_BITS,
                    nonce_le.as_mut_ptr()
                ),
                -1
            );
            assert_eq!(
                wasm_mine_sms_pow_checked(
                    pt.as_ptr(),
                    pt.len(),
                    DEFAULT_SMS_POW_BITS - 1,
                    nonce_le.as_mut_ptr()
                ),
                -1
            );
            let mut sig64 = [0u8; 64];
            assert_eq!(
                wasm_sign_ed25519(alice_seed.as_ptr(), pt.as_ptr(), 0, sig64.as_mut_ptr()),
                -1
            );
        }
    }

    /// Builds a `UnicastData` frame whose header claims `header_source`, whose AEAD layer is keyed by
    /// `aead_sender`'s static X25519 key, and whose inner signature is made by `signer` over the
    /// `seal_signed_message` transcript with `claimed_ed` in the sender-key slot (`E9`, `H-10`). With
    /// `aead_sender == signer` and `claimed_ed` = the signer's key it matches `seal_signed_message`; the positive
    /// control in the test below confirms that, so each negative isolates the check that rejects it.
    #[allow(clippy::too_many_arguments)]
    fn build_test_unicast_frame(
        aead_sender: &IdentityKeypair,
        signer: &IdentityKeypair,
        claimed_ed: &[u8; 32],
        header_source: DestinationId,
        recipient_dest: DestinationId,
        recipient_x: &[u8; 32],
        timestamp_s: u32,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let header = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            DEFAULT_CLIENT_HOP_LIMIT,
            FrameFlags(FrameFlags::REQ_ACK),
            0,
            recipient_dest,
            header_source,
            0x0BAD_F00D,
            Vec::new(),
        )
        .expect("seed frame")
        .header;
        let aad = header.aead_aad();
        let ts_bytes = timestamp_s.to_be_bytes();
        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"cellfall.kci.inner.v2:");
        transcript.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        transcript.extend_from_slice(&aad);
        transcript.extend_from_slice(claimed_ed);
        transcript.extend_from_slice(recipient_x);
        transcript.extend_from_slice(&ts_bytes);
        transcript.extend_from_slice(plaintext);
        let mut inner = Vec::new();
        inner.extend_from_slice(&ts_bytes);
        inner.extend_from_slice(&signer.sign(&transcript));
        inner.extend_from_slice(plaintext);
        let payload =
            seal_message(aead_sender, recipient_x, [0x5Au8; 32], &aad, &inner).expect("AEAD seal");
        WireFrame {
            header: FrameHeader {
                payload_len: payload.len() as u16,
                ..header
            },
            payload,
        }
        .encode()
        .expect("encode")
    }

    #[test]
    fn e9_h10_wrong_signer_kci_forgeries_fail_signed_open() {
        let alice = IdentityKeypair::from_seed([0x21u8; 32]);
        let bob_seed = [0x42u8; 32];
        let bob = IdentityKeypair::from_seed(bob_seed);
        let mallory = IdentityKeypair::from_seed([0x99u8; 32]);
        let (alice_ed, alice_x) = (alice.ed25519_public_bytes(), alice.x25519_public_bytes());
        let (mallory_ed, mallory_x) = (
            mallory.ed25519_public_bytes(),
            mallory.x25519_public_bytes(),
        );
        let (alice_dest, bob_dest) = (alice.destination_id(), bob.destination_id());
        let bob_x = bob.x25519_public_bytes();
        let pt = b"E9 wrong-signer negative";
        let ts = 1_765_750_000u32;
        let open = |frame: &[u8], ed: &[u8; 32], x: &[u8; 32]| -> i32 {
            let mut out = [0u8; 256];
            // SAFETY: every pointer refers to a live buffer of the length passed beside it.
            unsafe {
                wasm_open_signed_unicast_frame(
                    bob_seed.as_ptr(),
                    ed.as_ptr(),
                    x.as_ptr(),
                    ts + 10,
                    frame.as_ptr(),
                    frame.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            }
        };

        // Positive control: Alice-keyed AEAD + Alice's own inner signature opens.
        let genuine = build_test_unicast_frame(
            &alice, &alice, &alice_ed, alice_dest, bob_dest, &bob_x, ts, pt,
        );
        assert_eq!(
            open(genuine.as_slice(), &alice_ed, &alice_x),
            pt.len() as i32
        );

        // KCI condition: the AEAD layer is valid under Alice's static X25519 key and header.source is Alice's
        // DestinationId, but the inner signature is Mallory's (over her own key slot, then over Alice's).
        // Only the inner Ed25519 check can reject these, and it must (-4).
        for claimed_ed in [&mallory_ed, &alice_ed] {
            let forged = build_test_unicast_frame(
                &alice, &mallory, claimed_ed, alice_dest, bob_dest, &bob_x, ts, pt,
            );
            assert_eq!(open(forged.as_slice(), &alice_ed, &alice_x), -4);
            // Mallory's Ed25519 key paired with Alice's X25519 key never binds to Alice's DestinationId.
            assert_eq!(open(forged.as_slice(), &mallory_ed, &alice_x), -3);
        }

        // Mallory seals and signs with her own keys but stamps Alice's DestinationId into header.source.
        let spoofed = build_test_unicast_frame(
            &mallory,
            &mallory,
            &mallory_ed,
            alice_dest,
            bob_dest,
            &bob_x,
            ts,
            pt,
        );
        assert_eq!(open(spoofed.as_slice(), &alice_ed, &alice_x), -4);
        assert_eq!(open(spoofed.as_slice(), &mallory_ed, &mallory_x), -3);
        assert_eq!(open(spoofed.as_slice(), &mallory_ed, &alice_x), -3);
    }

    #[test]
    fn n11_h10_unsigned_dm_from_test_only_export_never_passes_signed_open() {
        let alice_seed = [0x21u8; 32];
        let bob_seed = [0x42u8; 32];
        let alice = IdentityKeypair::from_seed(alice_seed);
        let bob = IdentityKeypair::from_seed(bob_seed);
        let (alice_ed, alice_x) = (alice.ed25519_public_bytes(), alice.x25519_public_bytes());
        let (bob_dest, bob_x) = (bob.destination_id().0, bob.x25519_public_bytes());
        let ephem = [0x77u8; 32];
        let pt = b"unsigned legacy DM";
        let mut frame = [0u8; 512];
        let mut out = [0u8; 256];
        unsafe {
            let f_len = wasm_seal_unicast_frame(
                alice_seed.as_ptr(),
                bob_dest.as_ptr(),
                bob_x.as_ptr(),
                ephem.as_ptr(),
                1,
                DEFAULT_PUBLIC_POW_BITS,
                0x1122_3344,
                pt.as_ptr(),
                pt.len(),
                frame.as_mut_ptr(),
                frame.len(),
                std::ptr::null_mut(),
            );
            assert!(f_len > HEADER_LEN as i32);
            // The legacy pair still round-trips, so the rejection below is due to the missing inner signature.
            assert_eq!(
                wasm_open_unicast_frame(
                    bob_seed.as_ptr(),
                    alice_x.as_ptr(),
                    frame.as_ptr(),
                    f_len as usize,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                pt.len() as i32
            );
            assert!(
                wasm_open_signed_unicast_frame(
                    bob_seed.as_ptr(),
                    alice_ed.as_ptr(),
                    alice_x.as_ptr(),
                    1_765_750_010,
                    frame.as_ptr(),
                    f_len as usize,
                    out.as_mut_ptr(),
                    out.len(),
                ) < 0,
                "H-10: a frame without the inner Ed25519 signature must never open as signed"
            );
        }
    }

    #[test]
    fn h8_ws_registration_signature_binds_identity_and_connection_nonce() {
        let alice_seed = [0x21u8; 32];
        let mallory_seed = [0x99u8; 32];
        let alice = IdentityKeypair::from_seed(alice_seed);
        let dest = alice.destination_id().0;
        let (ed, x) = (alice.ed25519_public_bytes(), alice.x25519_public_bytes());
        let nonce = [0x5Cu8; WS_REGISTRATION_NONCE_LEN];
        let mut sig = [0u8; 64];
        let mut mallory_sig = [0u8; 64];
        unsafe {
            assert_eq!(
                wasm_sign_ws_registration(alice_seed.as_ptr(), nonce.as_ptr(), sig.as_mut_ptr()),
                0
            );
            assert_eq!(sig, alice.sign_ws_registration(&nonce));
            assert_eq!(
                wasm_verify_ws_registration(
                    dest.as_ptr(),
                    ed.as_ptr(),
                    x.as_ptr(),
                    nonce.as_ptr(),
                    sig.as_ptr()
                ),
                0
            );

            // A signature over another connection's nonce must not verify.
            let mut other_nonce = nonce;
            other_nonce[0] ^= 0x01;
            assert_eq!(
                wasm_verify_ws_registration(
                    dest.as_ptr(),
                    ed.as_ptr(),
                    x.as_ptr(),
                    other_nonce.as_ptr(),
                    sig.as_ptr()
                ),
                -2
            );

            // A different identity's signature presented under Alice's DestinationId must not verify.
            assert_eq!(
                wasm_sign_ws_registration(
                    mallory_seed.as_ptr(),
                    nonce.as_ptr(),
                    mallory_sig.as_mut_ptr()
                ),
                0
            );
            assert_eq!(
                wasm_verify_ws_registration(
                    dest.as_ptr(),
                    ed.as_ptr(),
                    x.as_ptr(),
                    nonce.as_ptr(),
                    mallory_sig.as_ptr()
                ),
                -2
            );

            let zero_nonce = [0u8; WS_REGISTRATION_NONCE_LEN];
            assert_eq!(
                wasm_sign_ws_registration(
                    alice_seed.as_ptr(),
                    zero_nonce.as_ptr(),
                    sig.as_mut_ptr()
                ),
                -2
            );
            assert_eq!(
                wasm_sign_ws_registration(std::ptr::null(), nonce.as_ptr(), sig.as_mut_ptr()),
                -1
            );
        }
    }

    #[test]
    fn n10_n15_sos_keeps_unknown_coord_sentinel_and_builders_use_shared_hop_limits() {
        let seed = [0x21u8; 32];
        let id = IdentityKeypair::from_seed(seed);
        let note = b"no gps fix";
        let build = |lat_e6: i32, lon_e6: i32, out: &mut [u8]| -> i32 {
            // SAFETY: every pointer refers to a live buffer of the length passed beside it.
            unsafe {
                wasm_build_sos_triage_frame(
                    seed.as_ptr(),
                    1,
                    lat_e6,
                    lon_e6,
                    1_765_750_000,
                    0x1234_5678,
                    80,
                    note.as_ptr(),
                    note.len(),
                    out.as_mut_ptr(),
                    out.len(),
                )
            }
        };
        let mut buf = [0u8; 300];

        // No fix (or one unknown axis) -> both axes carry the i32::MIN sentinel, never (0, 0).
        for (lat_e6, lon_e6) in [
            (UNKNOWN_COORD_E6, UNKNOWN_COORD_E6),
            (45_523_064, UNKNOWN_COORD_E6),
        ] {
            let len = build(lat_e6, lon_e6, &mut buf[..]);
            assert!(len > HEADER_LEN as i32);
            let frame = WireFrame::decode(&buf[..len as usize]).expect("decode SOS");
            assert_eq!(frame.header.hop_limit, DEFAULT_SOS_HOP_LIMIT);
            assert!(frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_some());
            let checkin =
                TriageCheckIn::decode(frame.payload_without_pow()).expect("decode check-in");
            assert_eq!(
                (checkin.lat_e6, checkin.lon_e6),
                (UNKNOWN_COORD_E6, UNKNOWN_COORD_E6)
            );
            assert!(checkin.verify_signature(id.destination_id()));
        }

        // A real fix is still coarsened to the 0.01 deg grid; out-of-range input is refused, not wrapped.
        let len = build(45_523_064, -122_676_483, &mut buf[..]);
        assert!(len > HEADER_LEN as i32);
        let frame = WireFrame::decode(&buf[..len as usize]).expect("decode SOS");
        let checkin = TriageCheckIn::decode(frame.payload_without_pow()).expect("decode check-in");
        assert_eq!((checkin.lat_e6, checkin.lon_e6), (45_520_000, -122_680_000));
        assert_eq!(build(UNKNOWN_COORD_E6 + 1, 0, &mut buf[..]), -2);
        assert_eq!(build(0, 180_000_001, &mut buf[..]), -2);

        // The signed unicast builder stamps DEFAULT_CLIENT_HOP_LIMIT.
        let bob = IdentityKeypair::from_seed([0x42u8; 32]);
        let (bob_dest, bob_x) = (bob.destination_id().0, bob.x25519_public_bytes());
        let ephem = [0x77u8; 32];
        let mut dm = [0u8; 512];
        let dm_len = unsafe {
            wasm_seal_signed_unicast_frame(
                seed.as_ptr(),
                bob_dest.as_ptr(),
                bob_x.as_ptr(),
                ephem.as_ptr(),
                1,
                0,
                0x0102_0304,
                1_765_750_000,
                note.as_ptr(),
                note.len(),
                dm.as_mut_ptr(),
                dm.len(),
                std::ptr::null_mut(),
            )
        };
        assert!(dm_len > HEADER_LEN as i32);
        let dm_frame = WireFrame::decode(&dm[..dm_len as usize]).expect("decode DM");
        assert_eq!(dm_frame.header.hop_limit, DEFAULT_CLIENT_HOP_LIMIT);
    }
}
