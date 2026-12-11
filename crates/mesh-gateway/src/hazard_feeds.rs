use mesh_core::crypto::IdentityKeypair;
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameType, QoSClass, WireFrame, LORA_MAX_PAYLOAD_LEN,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HazardBulletin {
    pub source: String,
    pub summary: String,
    pub issued_at: String,
}

/// Compresses and cryptographically signs an authoritative NWS/USGS bulletin into a single
/// `< 176-byte` LoRa `FrameType::Bulletin` wire frame: `[msg_len(1) || msg_utf8 || ed25519_sig(64)]`.
pub fn sign_compact_bulletin(
    gateway_key: &IdentityKeypair,
    bulletin: &HazardBulletin,
    nonce: u32,
) -> WireFrame {
    let text = format!("{}: {}", bulletin.source, bulletin.summary);
    let max_text = LORA_MAX_PAYLOAD_LEN - 65; // 111 bytes text + 1B len + 64B Ed25519 sig = 176B!
    let mut cut = text.len().min(max_text);
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    let slice = text[..cut].as_bytes();
    let sig = gateway_key.sign(slice);

    let mut payload = Vec::with_capacity(1 + slice.len() + 64);
    payload.push(slice.len() as u8);
    payload.extend_from_slice(slice);
    payload.extend_from_slice(&sig);

    WireFrame::new(
        QoSClass::P1Verified,
        FrameType::Bulletin,
        5,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        gateway_key.destination_id(),
        nonce,
        payload,
    )
    .expect("compact bulletin fits 176B LoRa MTU")
}
