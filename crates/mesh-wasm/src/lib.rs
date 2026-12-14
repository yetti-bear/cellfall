use std::alloc::{alloc, dealloc, Layout};
use std::slice;

use mesh_core::crypto::{
    compute_destination_id, open_message, open_signed_message, seal_message, seal_signed_message,
    IdentityKeypair, PhoneAttestationCert, SignedBulletin, DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    coarsen_coord_e6, DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn,
    TriageCode, WireFrame, HEADER_LEN,
};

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
    if (phrase_len > 0 && phrase_ptr.is_null())
        || phrase_len == 0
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

/// Signs an arbitrary message with the client's `Ed25519` keypair (used for authenticated `tx_sms_relay`, `C-01`).
#[no_mangle]
pub unsafe extern "C" fn wasm_sign_ed25519(
    seed32_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig64_ptr: *mut u8,
) -> i32 {
    if seed32_ptr.is_null() || out_sig64_ptr.is_null() || (msg_len > 0 && msg_ptr.is_null()) {
        return -1;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(slice::from_raw_parts(seed32_ptr, 32));
    let id = IdentityKeypair::from_seed(seed);
    let msg = if msg_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(msg_ptr, msg_len)
    };
    let sig = id.sign(msg);
    slice::from_raw_parts_mut(out_sig64_ptr, 64).copy_from_slice(&sig);
    0
}

/// Mines a 16-bit BLAKE3 Micro-PoW nonce for `cellfall.sms.v3` (`P2-19`).
#[no_mangle]
pub unsafe extern "C" fn wasm_mine_sms_pow(
    transcript_ptr: *const u8,
    transcript_len: usize,
    difficulty_bits: u8,
) -> u32 {
    if transcript_len == 0 || transcript_ptr.is_null() || difficulty_bits == 0 {
        return 0;
    }
    let transcript = slice::from_raw_parts(transcript_ptr, transcript_len);
    for nonce in 0..=u32::MAX {
        let mut hasher = blake3::Hasher::new_derive_key("cellfall.sms.pow.v1");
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
        if zeros >= difficulty_bits as u32 {
            return nonce;
        }
    }
    0
}

/// Seals a plaintext DM with Hedged Dual-X25519 ChaCha20-Poly1305 AEAD (`P2-L8`), derives an unpredictable
/// BLAKE3 `packet_id` from `nonce_salt` (`P2-18`), attaches header-bound Micro-PoW (`P2-38`), and writes
/// the resulting `packet_id` (`u32` little-endian) to `out_packet_id_ptr` when non-null.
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
        || (plaintext_len > 0 && plaintext_ptr.is_null())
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

    let pt = if plaintext_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(plaintext_ptr, plaintext_len)
    };

    let sender_id = sender.destination_id();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        10,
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

/// Seals a KCI-resistant inner-Ed25519-signed unicast DM (`seal_signed_message`, `P2-42`, `§4 #9`).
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
        || (plaintext_len > 0 && plaintext_ptr.is_null())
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
    let pt = if plaintext_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(plaintext_ptr, plaintext_len)
    };

    let sender_id = sender.destination_id();
    let Ok(seed_frame) = WireFrame::new(
        qos,
        FrameType::UnicastData,
        10,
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

/// Decodes an incoming `WireFrame v2` and decrypts/authenticates its Dual-X25519 AEAD payload
/// (or KCI-resistant inner-signed payload when `sender_ed32_ptr` is non-null and `now_s > 0`, `P2-42`).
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

    let ct_slice = frame.payload_without_pow();
    let Ok(pt) = open_message(&recipient, &sender_x, &frame.header.aead_aad(), ct_slice) else {
        return -4;
    };
    if pt.len() > out_cap {
        return -5;
    }
    slice::from_raw_parts_mut(out_pt_ptr, pt.len()).copy_from_slice(&pt);
    pt.len() as i32
}

/// Opens a KCI-resistant inner-Ed25519-signed unicast `WireFrame v2` (`P2-42`).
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
    if pt.len() > out_cap {
        return -5;
    }
    slice::from_raw_parts_mut(out_pt_ptr, pt.len()).copy_from_slice(&pt);
    pt.len() as i32
}

/// Cryptographically verifies a 148-byte `DeliveryAckReceipt` against the exact stored outbound `WireFrame`
/// (`content_hash16` + recipient `DestinationId` key binding + `Ed25519` signature, `P2-12`).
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
/// ONLY the authenticated signed bulletin UTF-8 body into `out_text_ptr` (`A-09`, `P2-22`).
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
    if bul.verify(&gw_ed, now_epoch_s).is_err() {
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

/// Builds an Ed25519-signed, Euclidean-coarsened (`0.01 deg` ~1.1 km) `P0Sos` `SosBroadcast` frame
/// with random `nonce_salt` and 16-bit header-bound Micro-PoW (`P2-18`, `P2-34`, `§4 #5`).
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
    let note = if !note_ptr.is_null() && note_len > 0 {
        String::from_utf8_lossy(slice::from_raw_parts(note_ptr, note_len)).into_owned()
    } else {
        String::new()
    };
    let checkin = TriageCheckIn::new_signed(
        &sender,
        code,
        coarsen_coord_e6(lat_e6),
        coarsen_coord_e6(lon_e6),
        timestamp_s,
        battery_pct,
        &note,
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    let sender_id = sender.destination_id();
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        5,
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
