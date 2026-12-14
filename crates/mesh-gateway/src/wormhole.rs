use mesh_core::crypto::{AnnouncePayload, SignedBulletin, DEFAULT_PUBLIC_POW_BITS};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    DestinationId, FrameType, QoSClass, TriageCheckIn, WireFrame, HIGH_BW_MAX_FRAME_LEN,
    PROTOCOL_VERSION,
};

/// Filters frames eligible to cross a Starlink/WAN Mesh-to-Mesh Wormhole (`C-06`, `P2-32`, `§4 #13`)
/// so unauthenticated `IS_ATTESTED`-spoofed frames, PoW-missing floods, forged ACKs, and bulk bursts
/// never pollute remote disaster spectrum, while authenticated `Announce` frames propagate cross-island routes.
pub fn should_forward_over_wormhole(frame: &WireFrame) -> bool {
    if frame.header.version != PROTOCOL_VERSION
        || frame.header.hop_limit <= 1
        || frame.wire_len() > HIGH_BW_MAX_FRAME_LEN
    {
        return false;
    }
    match frame.header.frame_type {
        FrameType::Announce => {
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return false;
            };
            let Ok(ann) = AnnouncePayload::decode(body) else {
                return false;
            };
            ann.verify_at_hop(frame.header.source, frame.header.hop_count)
                .is_ok()
        }
        FrameType::DeliveryAck => {
            let Ok(receipt) = DeliveryAckReceipt::decode(frame.payload_without_pow()) else {
                return false;
            };
            receipt
                .verify_ack_frame(frame.header.source, frame.header.destination)
                .is_ok()
        }
        FrameType::UnicastData | FrameType::Fragment => {
            if frame.header.qos == QoSClass::P3Bulk {
                return false;
            }
            // P2-32: NEVER trust the unauthenticated `IS_ATTESTED` header bit as a PoW bypass!
            frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_some()
        }
        FrameType::SosBroadcast => {
            if frame.header.qos != QoSClass::P0Sos {
                return false;
            }
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return false;
            };
            let Ok(triage) = TriageCheckIn::decode(body) else {
                return false;
            };
            triage.verify_signature(frame.header.source)
        }
        FrameType::Bulletin => SignedBulletin::decode(frame.payload_without_pow()).is_ok(),
        FrameType::CustodySync | FrameType::SmsRelay => false,
    }
}

/// Decrements TTL, increments `hop_count` (advancing the SEAD `Announce` per-hop hash token, `P2-14`),
/// and stamps `prev_hop_hint` before transmitting `frame` across an outbound WAN wormhole link.
pub fn prepare_wormhole_forward(frame: &WireFrame, gateway_id: DestinationId) -> Option<WireFrame> {
    if !should_forward_over_wormhole(frame) {
        return None;
    }
    let mut fwd = frame.clone();
    if fwd.header.frame_type == FrameType::Announce {
        let Ok(ann) = AnnouncePayload::decode(fwd.payload_without_pow()) else {
            return None;
        };
        let src = fwd.header.source;
        if !AnnouncePayload::advance_wire_hop_token(&mut fwd, src, ann.announce_seq) {
            return None;
        }
    }
    fwd.header.hop_limit = fwd.header.hop_limit.saturating_sub(1);
    fwd.header.hop_count = fwd.header.hop_count.saturating_add(1).min(15);
    fwd.header.prev_hop_hint = gateway_id.next_hop_hint();
    Some(fwd)
}
