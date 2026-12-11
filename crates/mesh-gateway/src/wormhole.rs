use mesh_core::wire::{FrameType, QoSClass, WireFrame};

/// Filters frames eligible to cross a Starlink/WAN Mesh-to-Mesh Wormhole so local 1-hop RF
/// beacons and unverified P3 bulk bursts do not pollute remote disaster island spectrum.
pub fn should_forward_over_wormhole(frame: &WireFrame) -> bool {
    if frame.header.hop_limit <= 1 {
        return false;
    }
    match frame.header.frame_type {
        FrameType::UnicastData | FrameType::DeliveryAck | FrameType::Fragment => {
            frame.header.qos != QoSClass::P3Bulk
        }
        FrameType::SosBroadcast => frame.header.qos == QoSClass::P0Sos,
        // Suppress raw discovery flood across WAN wormholes; gateways summarize verified routes instead.
        FrameType::Announce | FrameType::CustodySync | FrameType::Bulletin | FrameType::SmsRelay => {
            false
        }
    }
}
