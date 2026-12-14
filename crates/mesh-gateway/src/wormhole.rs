use mesh_core::crypto::DEFAULT_PUBLIC_POW_BITS;
use mesh_core::wire::{
    FrameFlags, FrameType, QoSClass, WireFrame, HIGH_BW_MAX_FRAME_LEN, PROTOCOL_VERSION,
};

/// Filters frames eligible to cross a Starlink/WAN Mesh-to-Mesh Wormhole (`C-06`) so local 1-hop RF
/// beacons, unauthenticated/PoW-missing spam, and bulk bursts never pollute remote disaster spectrum.
pub fn should_forward_over_wormhole(frame: &WireFrame) -> bool {
    if frame.header.version != PROTOCOL_VERSION
        || frame.header.hop_limit <= 1
        || frame.wire_len() > HIGH_BW_MAX_FRAME_LEN
    {
        return false;
    }
    match frame.header.frame_type {
        FrameType::DeliveryAck => true,
        FrameType::UnicastData | FrameType::Fragment => {
            if frame.header.qos == QoSClass::P3Bulk {
                return false;
            }
            // Require either pre-attested flag or valid 16-bit header-bound Micro-PoW before crossing WAN wormhole!
            frame.header.flags.contains(FrameFlags::IS_ATTESTED)
                || frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_some()
        }
        FrameType::SosBroadcast => {
            frame.header.qos == QoSClass::P0Sos
                && (frame.header.flags.contains(FrameFlags::IS_ATTESTED)
                    || frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_some())
        }
        FrameType::Announce
        | FrameType::CustodySync
        | FrameType::Bulletin
        | FrameType::SmsRelay => false,
    }
}
