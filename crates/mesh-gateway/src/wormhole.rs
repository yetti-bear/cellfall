use mesh_core::crypto::{AnnouncePayload, SignedBulletin, DEFAULT_PUBLIC_POW_BITS};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameType, QoSClass, TriageCheckIn, WireFrame,
    HIGH_BW_MAX_FRAME_LEN, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

/// Maximum allowable clock skew (`+/- 60s`) on PSK-authenticated WAN wormhole envelopes (`M-13`, `P2-20`).
pub const WORMHOLE_MAX_SKEW_SECONDS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormholeAuthError {
    MalformedEnvelope,
    OversizedFrame,
    StaleTimestamp,
    InvalidMac,
    ReplayedSequence,
    DisallowedMeshFrame,
}

/// Computes a 32-byte keyed-BLAKE3 MAC over `("cellfall.wormhole.v2" || seq_be8 || ts_be8 || raw_wire)`
/// (`P2-20`, `M-13`, `§112(a) #10/#17`).
pub fn compute_wormhole_mac(
    psk: &[u8; 32],
    seq: u64,
    timestamp_s: u64,
    raw_wire: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(psk);
    hasher.update(b"cellfall.wormhole.v2");
    hasher.update(&seq.to_be_bytes());
    hasher.update(&timestamp_s.to_be_bytes());
    hasher.update(&(raw_wire.len() as u32).to_be_bytes());
    hasher.update(raw_wire);
    *hasher.finalize().as_bytes()
}

/// Wraps an outbound `WireFrame` byte slice in a PSK-authenticated, sequence-numbered, timestamped JSON envelope.
pub fn seal_wormhole_envelope(
    psk: &[u8; 32],
    seq: u64,
    timestamp_s: u64,
    raw_wire: &[u8],
) -> Value {
    let mac = compute_wormhole_mac(psk, seq, timestamp_s, raw_wire);
    json!({
        "type": "wormhole_wire_frame",
        "seq": seq,
        "timestampS": timestamp_s,
        "wireHex": hex_encode(raw_wire),
        "macHex": hex_encode(&mac),
    })
}

/// 128-packet sliding anti-replay window + keyed-BLAKE3 PSK verifier for WAN wormhole peers (`P2-20`, `M-13`).
#[derive(Debug, Clone, Default)]
pub struct WormholeReplayWindow {
    highest_seq: u64,
    window_bitmap: u128,
    initialized: bool,
}

impl WormholeReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn verify_and_accept(
        &mut self,
        psk: &[u8; 32],
        seq: u64,
        timestamp_s: u64,
        now_s: u64,
        raw_wire: &[u8],
        provided_mac: &[u8; 32],
    ) -> Result<WireFrame, WormholeAuthError> {
        if seq == 0 {
            return Err(WormholeAuthError::MalformedEnvelope);
        }
        if raw_wire.is_empty() || raw_wire.len() > HIGH_BW_MAX_FRAME_LEN {
            return Err(WormholeAuthError::OversizedFrame);
        }
        if now_s.abs_diff(timestamp_s) > WORMHOLE_MAX_SKEW_SECONDS {
            return Err(WormholeAuthError::StaleTimestamp);
        }
        let expected_mac = compute_wormhole_mac(psk, seq, timestamp_s, raw_wire);
        if !bool::from(provided_mac.ct_eq(&expected_mac)) {
            return Err(WormholeAuthError::InvalidMac);
        }

        // Sliding 128-sequence anti-replay check BEFORE mutating window state:
        if self.initialized {
            if seq <= self.highest_seq {
                let delta = self.highest_seq - seq;
                if delta >= 128 {
                    return Err(WormholeAuthError::ReplayedSequence);
                }
                let mask = 1u128 << delta;
                if (self.window_bitmap & mask) != 0 {
                    return Err(WormholeAuthError::ReplayedSequence);
                }
            }
        }

        let wf = WireFrame::decode(raw_wire).map_err(|_| WormholeAuthError::MalformedEnvelope)?;
        if !should_forward_over_wormhole(&wf) {
            return Err(WormholeAuthError::DisallowedMeshFrame);
        }

        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.window_bitmap = 1u128;
        } else if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 128 {
                self.window_bitmap = 1u128;
            } else {
                self.window_bitmap = (self.window_bitmap << shift) | 1u128;
            }
            self.highest_seq = seq;
        } else {
            let delta = self.highest_seq - seq;
            self.window_bitmap |= 1u128 << delta;
        }

        Ok(wf)
    }
}

/// Filters frames eligible to cross a Starlink/WAN Mesh-to-Mesh Wormhole (`C-06`, `H-1`, `P2-32`, `§4 #13`)
/// so unauthenticated frames, PoW-missing floods, forged ACKs/bulletins, and bulk bursts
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
        FrameType::Bulletin => {
            // Require 16-bit header-bound Micro-PoW + valid SignedBulletin v2 framing (`H-1`).
            let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
                return false;
            };
            SignedBulletin::decode(body).is_ok()
        }
        FrameType::CustodySync
        | FrameType::SmsRelay
        | FrameType::NeighborChallenge
        | FrameType::NeighborResponse => false,
    }
}

/// Decrements TTL, increments `hop_count` (advancing the SEAD `Announce` per-hop hash token, `P2-14`),
/// sets `FrameFlags::WORMHOLE_TRANSIT`, and stamps `prev_hop_hint` before transmitting `frame` across a WAN wormhole link.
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
    fwd.header.flags = fwd.header.flags.with(FrameFlags::WORMHOLE_TRANSIT);
    fwd.header.prev_hop_hint = gateway_id.next_hop_hint();
    Some(fwd)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}
