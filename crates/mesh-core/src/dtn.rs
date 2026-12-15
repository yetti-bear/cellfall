use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, VerifyingKey};

use crate::crypto::{compute_destination_id, CryptoError, IdentityKeypair};
use crate::wire::{DestinationId, QoSClass, WireError, WireFrame};

pub const DEFAULT_TTL_SECONDS: u64 = 72 * 3600; // 72-hour blackout retention
/// Overhead estimate per `BTreeMap` + `Vec` heap allocation in `#![no_std]` `alloc` so MCU RAM budgets cannot be exceeded.
pub const PER_ENTRY_HEAP_OVERHEAD: usize = 128;
/// Maximum `already_have` exact packet IDs carried in a single LoRa `CustodySyncRequest` (`153 + 4*4 = 169 B <= 172 B`).
pub const MAX_LORA_SYNC_HAVE_IDS: usize = 4;
pub const MAX_HIGH_BW_SYNC_HAVE_IDS: usize = 64;
/// Maximum `P0Sos` entries a single source may hold simultaneously before overwriting its own oldest `P0Sos`.
pub const MAX_P0_PER_SOURCE: usize = 2;

/// Composite DTN custody key `(source, packet_id, content_hash16)` preventing `packet_id` squatting (`P2-17`).
pub type CustodyKey = (DestinationId, u32, [u8; 16]);

/// Statelessly self-authenticating `DeliveryAck` custody-release receipt (`152 bytes` -> `200 B` v2 LoRa frame).
///
/// Any intermediate DTN custodian verifies:
/// 1. `compute_destination_id(dest_ed25519_pub, dest_x25519_pub) == stored_frame.header.destination`
/// 2. `content_hash16 == stored_frame.content_hash16()`
/// 3. `is_timestamp_sane(now_s)` when both nodes carry calibrated wall-clock epochs (`L-07`, `P2-L4`)
/// 4. `Ed25519::verify(dest_ed25519_pub, "cellfall.ack.v2" || packet_id || timestamp_s || content_hash16 || orig_source || orig_dest)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAckReceipt {
    pub acked_packet_id: u32,
    pub timestamp_s: u32,
    pub content_hash16: [u8; 16],
    pub dest_ed25519_pub: [u8; 32],
    pub dest_x25519_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl DeliveryAckReceipt {
    pub const ENCODED_LEN: usize = 4 + 4 + 16 + 32 + 32 + 64; // 152 bytes (fits 172B v2 LoRa payload!)

    pub fn sign_for_frame(recipient: &IdentityKeypair, delivered_frame: &WireFrame) -> Self {
        Self::sign_for_frame_at(recipient, delivered_frame, 0)
    }

    pub fn sign_for_frame_at(
        recipient: &IdentityKeypair,
        delivered_frame: &WireFrame,
        timestamp_s: u32,
    ) -> Self {
        let acked_packet_id = delivered_frame.header.packet_id;
        let content_hash16 = delivered_frame.content_hash16();
        let dest_ed25519_pub = recipient.ed25519_public_bytes();
        let dest_x25519_pub = recipient.x25519_public_bytes();
        let transcript = Self::signing_body(
            acked_packet_id,
            timestamp_s,
            &content_hash16,
            delivered_frame.header.source,
            recipient.destination_id(),
        );
        let signature = recipient.sign(&transcript);
        Self {
            acked_packet_id,
            timestamp_s,
            content_hash16,
            dest_ed25519_pub,
            dest_x25519_pub,
            signature,
        }
    }

    /// Rejects future-dated (`> +300s` skew) or expired (`> DEFAULT_TTL_SECONDS` old) receipts when
    /// both recipient and verifier carry calibrated wall-clock timestamps (`>= 1_700_000_000`, `L-07`).
    pub fn is_timestamp_sane(&self, now_s: u64) -> bool {
        if now_s >= 1_700_000_000 && self.timestamp_s > 0 {
            if self.timestamp_s < 1_700_000_000 {
                return false;
            }
            let ts = self.timestamp_s as u64;
            if ts > now_s.saturating_add(300) {
                return false;
            }
            if now_s.saturating_sub(ts) > DEFAULT_TTL_SECONDS {
                return false;
            }
        }
        true
    }

    fn signing_body(
        acked_packet_id: u32,
        timestamp_s: u32,
        content_hash16: &[u8; 16],
        orig_source: DestinationId,
        orig_dest: DestinationId,
    ) -> [u8; 71] {
        let mut out = [0u8; 71];
        out[0..15].copy_from_slice(b"cellfall.ack.v2");
        out[15..19].copy_from_slice(&acked_packet_id.to_be_bytes());
        out[19..23].copy_from_slice(&timestamp_s.to_be_bytes());
        out[23..39].copy_from_slice(content_hash16);
        out[39..55].copy_from_slice(&orig_source.0);
        out[55..71].copy_from_slice(&orig_dest.0);
        out
    }

    pub fn verify_against_stored(&self, stored_frame: &WireFrame) -> Result<(), CryptoError> {
        if self.acked_packet_id != stored_frame.header.packet_id {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        let derived_dest =
            compute_destination_id(&self.dest_ed25519_pub, &self.dest_x25519_pub);
        if derived_dest != stored_frame.header.destination {
            return Err(CryptoError::InvalidPublicKey);
        }
        if self.content_hash16 != stored_frame.content_hash16() {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        let vk = VerifyingKey::from_bytes(&self.dest_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            self.acked_packet_id,
            self.timestamp_s,
            &self.content_hash16,
            stored_frame.header.source,
            stored_frame.header.destination,
        );
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    /// Statelessly verifies a `FrameType::DeliveryAck` frame (`ack_sender` = original destination,
    /// `ack_recipient` = original message sender) without requiring a locally cached `WireFrame`.
    pub fn verify_ack_frame(
        &self,
        ack_sender: DestinationId,
        ack_recipient: DestinationId,
    ) -> Result<(), CryptoError> {
        let derived_dest =
            compute_destination_id(&self.dest_ed25519_pub, &self.dest_x25519_pub);
        if derived_dest != ack_sender {
            return Err(CryptoError::InvalidPublicKey);
        }
        let vk = VerifyingKey::from_bytes(&self.dest_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            self.acked_packet_id,
            self.timestamp_s,
            &self.content_hash16,
            ack_recipient,
            ack_sender,
        );
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.acked_packet_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.extend_from_slice(&self.content_hash16);
        out.extend_from_slice(&self.dest_ed25519_pub);
        out.extend_from_slice(&self.dest_x25519_pub);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(WireError::MalformedPayload);
        }
        let acked_packet_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let timestamp_s = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut content_hash16 = [0u8; 16];
        content_hash16.copy_from_slice(&buf[8..24]);
        let mut dest_ed25519_pub = [0u8; 32];
        dest_ed25519_pub.copy_from_slice(&buf[24..56]);
        let mut dest_x25519_pub = [0u8; 32];
        dest_x25519_pub.copy_from_slice(&buf[56..88]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[88..152]);
        Ok(Self {
            acked_packet_id,
            timestamp_s,
            content_hash16,
            dest_ed25519_pub,
            dest_x25519_pub,
            signature,
        })
    }
}

/// Authenticated `CUSTODY_SYNC` request (`B-07`, `B-09`, `P2-16`) binding `request_id` (and outer `packet_id`),
/// monotonic/fresh `timestamp_s`, exact `already_have` packet IDs, and `Ed25519` requester ownership
/// (`BROADCAST` pulls unconditionally refused).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodySyncRequest {
    pub target_destination: DestinationId,
    pub request_id: u32,
    pub timestamp_s: u32,
    pub requester_ed25519_pub: [u8; 32],
    pub requester_x25519_pub: [u8; 32],
    pub already_have: Vec<u32>,
    pub signature: [u8; 64],
}

impl CustodySyncRequest {
    pub const BASE_LEN: usize = 16 + 4 + 4 + 32 + 32 + 1 + 64; // 153 bytes + 4 * N (up to 4 IDs = 169B on LoRa!)

    /// Constructs and signs an authenticated mailbox pull for `requester.destination_id()`.
    pub fn sign_pull(
        requester: &IdentityKeypair,
        timestamp_s: u32,
        already_have: &[u32],
        max_ids: usize,
    ) -> Self {
        Self::sign_pull_with_id(
            requester,
            timestamp_s ^ 0xA55A_5AA5,
            timestamp_s,
            already_have,
            max_ids,
        )
    }

    pub fn sign_pull_with_id(
        requester: &IdentityKeypair,
        request_id: u32,
        timestamp_s: u32,
        already_have: &[u32],
        max_ids: usize,
    ) -> Self {
        let cap = max_ids.min(MAX_HIGH_BW_SYNC_HAVE_IDS);
        let ids: Vec<u32> = already_have.iter().copied().take(cap).collect();
        let target_destination = requester.destination_id();
        let requester_ed25519_pub = requester.ed25519_public_bytes();
        let requester_x25519_pub = requester.x25519_public_bytes();
        let body = Self::signing_body(
            target_destination,
            request_id,
            timestamp_s,
            &requester_ed25519_pub,
            &requester_x25519_pub,
            &ids,
        );
        let signature = requester.sign(&body);
        Self {
            target_destination,
            request_id,
            timestamp_s,
            requester_ed25519_pub,
            requester_x25519_pub,
            already_have: ids,
            signature,
        }
    }

    /// Wraps this signed pull request in a `WireFrame` whose deterministic `packet_id` is bound to `self.request_id`.
    pub fn to_wire_frame(&self, hop_limit: u8) -> Result<WireFrame, WireError> {
        let requester_id =
            compute_destination_id(&self.requester_ed25519_pub, &self.requester_x25519_pub);
        WireFrame::new(
            QoSClass::P2Public,
            crate::wire::FrameType::CustodySync,
            hop_limit.min(2).max(1),
            crate::wire::FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            requester_id,
            self.request_id,
            self.encode(),
        )
    }

    /// Internal local query constructor (for in-router opportunistic flush on verified `Announce`).
    pub fn local_for_destination(target_destination: DestinationId) -> Self {
        Self {
            target_destination,
            request_id: 0,
            timestamp_s: 0,
            requester_ed25519_pub: [0u8; 32],
            requester_x25519_pub: [0u8; 32],
            already_have: Vec::new(),
            signature: [0u8; 64],
        }
    }

    fn signing_body(
        target_destination: DestinationId,
        request_id: u32,
        timestamp_s: u32,
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        ids: &[u32],
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(17 + 16 + 8 + 64 + 1 + ids.len() * 4);
        v.extend_from_slice(b"cellfall.sync.v2b");
        v.extend_from_slice(&target_destination.0);
        v.extend_from_slice(&request_id.to_be_bytes());
        v.extend_from_slice(&timestamp_s.to_be_bytes());
        v.extend_from_slice(ed25519_pub);
        v.extend_from_slice(x25519_pub);
        v.push(ids.len() as u8);
        for &id in ids {
            v.extend_from_slice(&id.to_be_bytes());
        }
        v
    }

    /// Verifies cryptographic ownership of the requested mailbox (`BROADCAST` pulls are unconditionally refused, `P2-16`).
    pub fn verify(&self) -> Result<DestinationId, CryptoError> {
        if self.target_destination.is_broadcast() || self.target_destination == DestinationId::ZERO
        {
            return Err(CryptoError::InvalidPublicKey);
        }
        let requester_id =
            compute_destination_id(&self.requester_ed25519_pub, &self.requester_x25519_pub);
        if requester_id != self.target_destination {
            return Err(CryptoError::InvalidPublicKey);
        }

        let vk = VerifyingKey::from_bytes(&self.requester_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            self.target_destination,
            self.request_id,
            self.timestamp_s,
            &self.requester_ed25519_pub,
            &self.requester_x25519_pub,
            &self.already_have,
        );
        vk.verify_strict(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        Ok(requester_id)
    }

    /// Verifies signature, mailbox ownership, AND outer `WireFrame` header binding (`source` and `packet_id`)
    /// so an eavesdropper cannot re-wrap a signed `CustodySyncRequest` under a fresh `packet_id` (`P2-16`).
    pub fn verify_frame(&self, frame: &WireFrame) -> Result<DestinationId, CryptoError> {
        let requester_id = self.verify()?;
        if frame.header.source != requester_id {
            return Err(CryptoError::InvalidPublicKey);
        }
        let expected = WireFrame::new(
            frame.header.qos,
            crate::wire::FrameType::CustodySync,
            1,
            crate::wire::FrameFlags::NONE,
            0,
            frame.header.destination,
            requester_id,
            self.request_id,
            self.encode(),
        )
        .map_err(|_| CryptoError::MalformedEnvelope)?;
        if frame.header.packet_id != expected.header.packet_id {
            return Err(CryptoError::SignatureVerificationFailed);
        }
        Ok(requester_id)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.already_have.len().min(MAX_HIGH_BW_SYNC_HAVE_IDS);
        let mut out = Vec::with_capacity(Self::BASE_LEN + count * 4);
        out.extend_from_slice(&self.target_destination.0);
        out.extend_from_slice(&self.request_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.extend_from_slice(&self.requester_ed25519_pub);
        out.extend_from_slice(&self.requester_x25519_pub);
        out.push(count as u8);
        for &id in self.already_have.iter().take(count) {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::BASE_LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut dest = [0u8; 16];
        dest.copy_from_slice(&buf[0..16]);
        let request_id = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let timestamp_s = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let mut requester_ed25519_pub = [0u8; 32];
        requester_ed25519_pub.copy_from_slice(&buf[24..56]);
        let mut requester_x25519_pub = [0u8; 32];
        requester_x25519_pub.copy_from_slice(&buf[56..88]);
        let count = buf[88] as usize;
        if count > MAX_HIGH_BW_SYNC_HAVE_IDS || buf.len() != Self::BASE_LEN + count * 4 {
            return Err(WireError::MalformedPayload);
        }
        let mut already_have = Vec::with_capacity(count);
        let mut pos = 89;
        for _ in 0..count {
            already_have.push(u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]));
            pos += 4;
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[pos..pos + 64]);
        Ok(Self {
            target_destination: DestinationId(dest),
            request_id,
            timestamp_s,
            requester_ed25519_pub,
            requester_x25519_pub,
            already_have,
            signature,
        })
    }
}

#[derive(Debug, Clone)]
pub struct StoredEnvelope {
    pub frame: WireFrame,
    pub stored_at_s: u64,
    pub last_try_s: u64,
    pub expires_at_s: u64,
    pub accounted_bytes: usize,
    pub retry_count: u8,
}

/// Bounded Store-and-Forward DTN custody mailbox keyed by `(source, packet_id, content_hash16)` (`P2-17`),
/// accounting for both wire bytes and heap node overhead (`D-03`), protecting `P0Sos` life-safety custody
/// from Sybil `P0` eviction, and releasing custody strictly on destination-signed `DeliveryAckReceipt` (`B-03`).
#[derive(Debug, Clone)]
pub struct DtnMailbox {
    max_bytes: usize,
    max_per_dest: usize,
    max_per_source: usize,
    used_bytes: usize,
    entries: BTreeMap<CustodyKey, StoredEnvelope>,
}

impl DtnMailbox {
    pub fn new(max_bytes: usize, max_per_dest: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            max_per_dest: max_per_dest.max(2),
            max_per_source: max_per_dest.max(4),
            used_bytes: 0,
            entries: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    pub fn get(&self, packet_id: u32) -> Option<&StoredEnvelope> {
        self.entries
            .iter()
            .find_map(|(k, v)| (k.1 == packet_id).then_some(v))
    }

    pub fn prune_expired(&mut self, now_s: u64) {
        let mut expired_keys = Vec::new();
        for (&key, env) in &self.entries {
            if now_s >= env.expires_at_s {
                expired_keys.push(key);
            }
        }
        for k in expired_keys {
            if let Some(removed) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
            }
        }
    }

    /// Stores an encrypted transit frame for an offline/sleeping destination.
    pub fn store(&mut self, frame: WireFrame, now_s: u64, ttl_s: u64) -> bool {
        self.store_with_evicted(frame, now_s, ttl_s).0
    }

    /// Stores a frame and returns `(stored, evicted_frames)` while keeping SRAM strictly bounded (`D-03`, `P2-17`).
    pub fn store_with_evicted(
        &mut self,
        frame: WireFrame,
        now_s: u64,
        ttl_s: u64,
    ) -> (bool, Vec<WireFrame>) {
        self.prune_expired(now_s);
        let mut spilled = Vec::new();
        let key: CustodyKey = (
            frame.header.source,
            frame.header.packet_id,
            frame.content_hash16(),
        );
        if self.entries.contains_key(&key) {
            return (true, spilled);
        }
        let accounted_bytes = frame.wire_len() + PER_ENTRY_HEAP_OVERHEAD;
        if accounted_bytes > self.max_bytes {
            return (false, spilled);
        }

        let src = frame.header.source;
        if frame.header.qos == QoSClass::P0Sos {
            let src_p0 = self
                .entries
                .values()
                .filter(|e| e.frame.header.source == src && e.frame.header.qos == QoSClass::P0Sos)
                .count();
            if src_p0 >= MAX_P0_PER_SOURCE {
                if let Some(ev) = self.evict_one_for_source(src, QoSClass::P0Sos) {
                    spilled.push(ev);
                } else {
                    return (false, spilled);
                }
            }
        }

        // Enforce per-source total fairness quota.
        let src_count = self
            .entries
            .values()
            .filter(|e| e.frame.header.source == src)
            .count();
        if src_count >= self.max_per_source {
            if let Some(ev) = self.evict_one_for_source(src, frame.header.qos) {
                spilled.push(ev);
            } else {
                return (false, spilled);
            }
        }

        // Enforce per-destination fairness quota (never evicting another sender's P0Sos!).
        let dest = frame.header.destination;
        let dest_count = self
            .entries
            .values()
            .filter(|e| e.frame.header.destination == dest)
            .count();
        if dest_count >= self.max_per_dest {
            if let Some(ev) = self.evict_one_for_dest(dest, src, frame.header.qos) {
                spilled.push(ev);
            } else {
                return (false, spilled);
            }
        }

        while self.used_bytes + accounted_bytes > self.max_bytes {
            if let Some(ev) = self.evict_lowest_priority(src, frame.header.qos) {
                spilled.push(ev);
            } else {
                return (false, spilled);
            }
        }

        self.used_bytes += accounted_bytes;
        self.entries.insert(
            key,
            StoredEnvelope {
                frame,
                stored_at_s: now_s,
                last_try_s: now_s,
                expires_at_s: now_s.saturating_add(ttl_s),
                accounted_bytes,
                retry_count: 0,
            },
        );
        (true, spilled)
    }

    fn evict_one_for_source(
        &mut self,
        src: DestinationId,
        incoming_qos: QoSClass,
    ) -> Option<WireFrame> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| e.frame.header.source == src && e.frame.header.qos >= incoming_qos)
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k)?;

        let removed = self.entries.remove(&candidate)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed.frame)
    }

    fn evict_one_for_dest(
        &mut self,
        dest: DestinationId,
        incoming_src: DestinationId,
        incoming_qos: QoSClass,
    ) -> Option<WireFrame> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.frame.header.destination == dest
                    && (e.frame.header.qos > QoSClass::P0Sos
                        || (incoming_qos == QoSClass::P0Sos
                            && e.frame.header.source == incoming_src))
                    && e.frame.header.qos >= incoming_qos
            })
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k)?;

        let removed = self.entries.remove(&candidate)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed.frame)
    }

    /// Evicts strictly lower-priority chatter (`P3 -> P2 -> P1`) for `P0Sos`, NEVER allowing
    /// a newcomer/Sybil `P0Sos` to destroy another sender's non-expired `P0Sos` custody (`P2-17`).
    fn evict_lowest_priority(
        &mut self,
        incoming_src: DestinationId,
        incoming_qos: QoSClass,
    ) -> Option<WireFrame> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| {
                if incoming_qos == QoSClass::P0Sos {
                    e.frame.header.qos > QoSClass::P0Sos
                        || e.frame.header.source == incoming_src
                } else {
                    e.frame.header.qos >= incoming_qos
                }
            })
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k)?;

        let removed = self.entries.remove(&candidate)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed.frame)
    }

    /// Releases custody ONLY when `receipt` carries a valid `Ed25519` signature from the stored frame's destination (`B-03`).
    pub fn acknowledge_verified(&mut self, receipt: &DeliveryAckReceipt) -> bool {
        let matched_key = self
            .entries
            .iter()
            .find(|(&(_, pkt_id, hash16), env)| {
                pkt_id == receipt.acked_packet_id
                    && hash16 == receipt.content_hash16
                    && receipt.verify_against_stored(&env.frame).is_ok()
            })
            .map(|(&k, _)| k);
        let Some(key) = matched_key else {
            return false;
        };
        if let Some(removed) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
            true
        } else {
            false
        }
    }

    /// Returns queued frames matching `req.target_destination` (`BROADCAST` never matched, `P2-16`)
    /// that are not in `req.already_have`, ordered strictly by emergency priority (`P0Sos` first, then oldest first).
    pub fn query_sync(
        &mut self,
        req: &CustodySyncRequest,
        now_s: u64,
        limit: usize,
    ) -> Vec<WireFrame> {
        self.prune_expired(now_s);
        if req.target_destination.is_broadcast() || req.target_destination == DestinationId::ZERO {
            return Vec::new();
        }
        let mut matches: Vec<&StoredEnvelope> = self
            .entries
            .values()
            .filter(|env| {
                env.frame.header.destination == req.target_destination
                    && !req.already_have.contains(&env.frame.header.packet_id)
            })
            .collect();

        matches.sort_by_key(|e| (e.frame.header.qos as u8, e.stored_at_s));
        matches
            .into_iter()
            .take(limit)
            .map(|e| e.frame.clone())
            .collect()
    }

    pub fn held_ids_for(&self, dest: DestinationId, max_ids: usize) -> Vec<u32> {
        if dest.is_broadcast() {
            return Vec::new();
        }
        self.entries
            .iter()
            .filter(|(_, env)| env.frame.header.destination == dest)
            .map(|(&(_, id, _), _)| id)
            .take(max_ids)
            .collect()
    }

    /// Peeks up to `limit` unacknowledged locally-originated frames whose last attempt was at least
    /// `min_age_s` ago (`8` retries for life-safety `P0Sos`, `5` for `P1Verified`, `2` for `P2/P3`,
    /// using `>= 95 s` long-backoff spacing once `retry_count >= 4` so post-burst recovery never adds
    /// peak-window congestion) without consuming a retry slot until a route and airtime budget exist (`P2-L2`).
    pub fn peek_due_local_retries(
        &self,
        local_source: DestinationId,
        now_s: u64,
        min_age_s: u64,
        limit: usize,
    ) -> Vec<(CustodyKey, WireFrame)> {
        let mut due: Vec<(u8, u64, CustodyKey)> = self
            .entries
            .iter()
            .filter(|(_, env)| {
                let max_retries = match env.frame.header.qos {
                    QoSClass::P0Sos => 8,
                    QoSClass::P1Verified => 5,
                    _ => 2,
                };
                let effective_min_age_s = if env.retry_count >= 4 {
                    min_age_s.max(95)
                } else {
                    min_age_s
                };
                env.frame.header.source == local_source
                    && env.retry_count < max_retries
                    && now_s < env.expires_at_s
                    && now_s.saturating_sub(env.last_try_s) >= effective_min_age_s
            })
            .map(|(&k, env)| (env.frame.header.qos as u8, env.last_try_s, k))
            .collect();

        due.sort_unstable();
        let mut out = Vec::new();
        for (_, _, key) in due.into_iter().take(limit) {
            if let Some(env) = self.entries.get(&key) {
                out.push((key, env.frame.clone()));
            }
        }
        out
    }

    pub fn mark_local_retried(&mut self, key: &CustodyKey, now_s: u64) {
        if let Some(env) = self.entries.get_mut(key) {
            env.retry_count = env.retry_count.saturating_add(1);
            env.last_try_s = now_s;
        }
    }

    pub fn take_due_local_retries(
        &mut self,
        local_source: DestinationId,
        now_s: u64,
        min_age_s: u64,
        limit: usize,
    ) -> Vec<WireFrame> {
        let due = self.peek_due_local_retries(local_source, now_s, min_age_s, limit);
        let mut out = Vec::with_capacity(due.len());
        for (k, f) in due {
            self.mark_local_retried(&k, now_s);
            out.push(f);
        }
        out
    }

    /// Returns up to `limit` in-custody `P0Sos` and `P1Verified` frames ordered by urgency and arrival time
    /// so bare-metal repeaters (`QspiDtnRing`) can journal life-safety custody to non-volatile flash (`M-16`).
    pub fn snapshot_priority_frames(&self, limit: usize) -> Vec<WireFrame> {
        let mut prio: Vec<&StoredEnvelope> = self
            .entries
            .values()
            .filter(|env| matches!(env.frame.header.qos, QoSClass::P0Sos | QoSClass::P1Verified))
            .collect();
        prio.sort_by_key(|e| (e.frame.header.qos as u8, e.stored_at_s));
        prio.into_iter().take(limit).map(|e| e.frame.clone()).collect()
    }
}
