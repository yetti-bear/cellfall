use mesh_core::crypto::{IdentityKeypair, SignedBulletin};
use mesh_core::wire::{DestinationId, FrameFlags, FrameType, QoSClass, WireFrame};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HazardBulletin {
    pub bulletin_id: u32,
    pub source: String,
    pub summary: String,
    pub issued_at: String,
    pub issued_epoch_s: u32,
    pub expires_epoch_s: u32,
}

/// Compresses and cryptographically signs an authoritative NWS/USGS bulletin using domain-separated
/// `SignedBulletin` v2 (`issued_at_s` + `expires_at_s` replay protection, `A-09`) inside a single
/// `<= 220-byte` `WireFrame v2` LoRa packet.
pub fn sign_compact_bulletin(
    gateway_key: &IdentityKeypair,
    bulletin: &HazardBulletin,
    nonce: u32,
) -> WireFrame {
    let text = format!("{}: {}", bulletin.source, bulletin.summary);
    let ttl_s = bulletin
        .expires_epoch_s
        .saturating_sub(bulletin.issued_epoch_s)
        .max(3600);
    let signed = SignedBulletin::sign_new(gateway_key, bulletin.issued_epoch_s, ttl_s, &text);
    let mut frame = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::Bulletin,
        5,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        gateway_key.destination_id(),
        nonce,
        signed.encode(),
    )
    .expect("SignedBulletin v2 fits 172B Wire v2 LoRa payload MTU");
    frame.header.prev_hop_hint = gateway_key.destination_id().next_hop_hint();
    frame
}
