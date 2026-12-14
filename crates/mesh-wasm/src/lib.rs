use std::slice;

use mesh_core::crypto::{
    open_message, seal_message, IdentityKeypair, PhoneAttestationCert, SignedBulletin,
    DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, HEADER_LEN, PROTOCOL_VERSION,
};

#[no_mangle]
pub extern "C" fn wasm_alloc(size: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(size);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn wasm_free(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size > 0 {
        let _ = Vec::from_raw_parts(ptr, 0, size);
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
    if entropy12_ptr.is_null() || out_buf_ptr.is_null() {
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
    if phrase_ptr.is_null()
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

/// Seals a plaintext DM with Hedged Dual-X25519 ChaCha20-Poly1305 AEAD, attaches header-bound
/// BLAKE3 Micro-PoW when `pow_bits > 0` (`A-05`), and encodes a `WireFrame v2` (`48B` header).
#[no_mangle]
pub unsafe extern "C" fn wasm_seal_unicast_frame(
    sender_seed32_ptr: *const u8,
    recipient_dest16_ptr: *const u8,
    recipient_x32_ptr: *const u8,
    ephem32_ptr: *const u8,
    qos_raw: u8,
    pow_bits: u8,
    packet_id: u32,
    plaintext_ptr: *const u8,
    plaintext_len: usize,
    out_frame_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if sender_seed32_ptr.is_null()
        || recipient_dest16_ptr.is_null()
        || recipient_x32_ptr.is_null()
        || ephem32_ptr.is_null()
        || out_frame_ptr.is_null()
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
    let header = FrameHeader {
        version: PROTOCOL_VERSION,
        qos,
        frame_type: FrameType::UnicastData,
        hop_limit: 7,
        hop_count: 0,
        flags,
        payload_len: 0,
        packet_id,
        next_hop_hint: 0,
        prev_hop_hint: sender_id.next_hop_hint(),
        destination,
        source: sender_id,
    };

    let payload = seal_message(&sender, &rcpt_x, ephem, &header.aead_aad(), pt);
    let mut frame = WireFrame {
        header: FrameHeader {
            payload_len: payload.len() as u16,
            ..header
        },
        payload,
    };
    if pow_bits > 0 {
        if frame.attach_micro_pow(pow_bits).is_err() {
            return -2;
        }
    }

    let Ok(encoded) = frame.encode() else {
        return -2;
    };
    if encoded.len() > out_cap {
        return -3;
    }
    slice::from_raw_parts_mut(out_frame_ptr, encoded.len()).copy_from_slice(&encoded);
    encoded.len() as i32
}

/// Decodes an incoming `WireFrame v2` and decrypts/authenticates its Dual-X25519 AEAD payload.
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

/// Verifies a `164-byte` salted `PhoneAttestationCert v2` (`not-before` + `not-after`, `32 KiB` Balloon KDF) offline (`A-04`, `A-07`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_phone_cert(
    trust_root_ed32_ptr: *const u8,
    cert_ptr: *const u8,
    cert_len: usize,
    phone_ptr: *const u8,
    phone_len: usize,
    current_day: u16,
    out_dest16_ptr: *mut u8,
) -> i32 {
    if trust_root_ed32_ptr.is_null() || cert_ptr.is_null() || out_dest16_ptr.is_null() {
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
            0
        }
        Err(_) => -3,
    }
}

/// Verifies a `SignedBulletin v2` payload against the gateway's `Ed25519` public key (`A-09`).
#[no_mangle]
pub unsafe extern "C" fn wasm_verify_bulletin(
    gateway_ed32_ptr: *const u8,
    payload_ptr: *const u8,
    payload_len: usize,
    now_epoch_s: u32,
) -> i32 {
    if gateway_ed32_ptr.is_null() || payload_ptr.is_null() {
        return -1;
    }
    let mut gw_ed = [0u8; 32];
    gw_ed.copy_from_slice(slice::from_raw_parts(gateway_ed32_ptr, 32));
    let raw = slice::from_raw_parts(payload_ptr, payload_len);
    let Ok(bul) = SignedBulletin::decode(raw) else {
        return -2;
    };
    if bul.verify(&gw_ed, now_epoch_s).is_ok() {
        0
    } else {
        -3
    }
}

/// Builds a `P0Sos` broadcast triage frame (`Wire v2`) with `DEFAULT_PUBLIC_POW_BITS` (`16-bit`)
/// header-bound Micro-PoW so unverified captive-portal SOS broadcasts pass router anti-DoS gates (`A-05`, `F-09`).
#[no_mangle]
pub unsafe extern "C" fn wasm_build_sos_triage_frame(
    sender_seed32_ptr: *const u8,
    triage_code: u8,
    lat_e6: i32,
    lon_e6: i32,
    timestamp_s: u32,
    battery_pct: u8,
    note_ptr: *const u8,
    note_len: usize,
    out_frame_ptr: *mut u8,
    out_cap: usize,
) -> i32 {
    if sender_seed32_ptr.is_null() || out_frame_ptr.is_null() {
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
    let checkin = TriageCheckIn {
        code,
        lat_e6,
        lon_e6,
        timestamp_s,
        battery_pct,
        note,
    };
    let sender_id = sender.destination_id();
    let Ok(mut frame) = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        5,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        sender_id,
        timestamp_s,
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
