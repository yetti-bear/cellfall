use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use crate::crypto::{compute_destination_id, CryptoError, IdentityKeypair};
use crate::wire::{DestinationId, QoSClass, WireError, WireFrame};

pub const DEFAULT_TTL_SECONDS: u64 = 72 * 3600; // 72-hour blackout retention
/// Overhead estimate per `BTreeMap` + `Vec` heap allocation in `#![no_std]` `alloc` so MCU RAM budgets cannot be exceeded.
pub const PER_ENTRY_HEAP_OVERHEAD: usize = 96;
/// Maximum `already_have` exact packet IDs carried in a single LoRa `CustodySyncRequest` (`148 + 4*5 = 168 B <= 172 B`).
pub const MAX_LORA_SYNC_HAVE_IDS: usize = 5;
pub const MAX_HIGH_BW_SYNC_HAVE_IDS: usize = 64;

/// Statelessly self-authenticating `DeliveryAck` custody-release receipt (`148 bytes` -> `196 B` v2 LoRa frame).
///
/// Any intermediate DTN custodian verifies:
/// 1. `compute_destination_id(dest_ed25519_pub, dest_x25519_pub) == stored_frame.header.destination`
/// 2. `content_hash16 == stored_frame.content_hash16()`
/// 3. `Ed25519::verify(dest_ed25519_pub, "cellfall.ack.v2" || packet_id || content_hash16 || orig_source || orig_dest)`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryAckReceipt {
    pub acked_packet_id: u32,
    pub content_hash16: [u8; 16],
    pub dest_ed25519_pub: [u8; 32],
    pub dest_x25519_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl DeliveryAckReceipt {
    pub const ENCODED_LEN: usize = 4 + 16 + 32 + 32 + 64; // 148 bytes (fits 172B v2 LoRa payload!)

    pub fn sign_for_frame(recipient: &IdentityKeypair, delivered_frame: &WireFrame) -> Self {
        let acked_packet_id = delivered_frame.header.packet_id;
        let content_hash16 = delivered_frame.content_hash16();
        let dest_ed25519_pub = recipient.ed25519_public_bytes();
        let dest_x25519_pub = recipient.x25519_public_bytes();
        let transcript = Self::signing_body(
            acked_packet_id,
            &content_hash16,
            delivered_frame.header.source,
            recipient.destination_id(),
        );
        let signature = recipient.sign(&transcript);
        Self {
            acked_packet_id,
            content_hash16,
            dest_ed25519_pub,
            dest_x25519_pub,
            signature,
        }
    }

    fn signing_body(
        acked_packet_id: u32,
        content_hash16: &[u8; 16],
        orig_source: DestinationId,
        orig_dest: DestinationId,
    ) -> [u8; 67] {
        let mut out = [0u8; 67];
        out[0..15].copy_from_slice(b"cellfall.ack.v2");
        out[15..19].copy_from_slice(&acked_packet_id.to_be_bytes());
        out[19..35].copy_from_slice(content_hash16);
        out[35..51].copy_from_slice(&orig_source.0);
        out[51..67].copy_from_slice(&orig_dest.0);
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
            &self.content_hash16,
            stored_frame.header.source,
            stored_frame.header.destination,
        );
        vk.verify(&body, &sig)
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
            &self.content_hash16,
            ack_recipient,
            ack_sender,
        );
        vk.verify(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.acked_packet_id.to_be_bytes());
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
        let mut content_hash16 = [0u8; 16];
        content_hash16.copy_from_slice(&buf[4..20]);
        let mut dest_ed25519_pub = [0u8; 32];
        dest_ed25519_pub.copy_from_slice(&buf[20..52]);
        let mut dest_x25519_pub = [0u8; 32];
        dest_x25519_pub.copy_from_slice(&buf[52..84]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&buf[84..148]);
        Ok(Self {
            acked_packet_id,
            content_hash16,
            dest_ed25519_pub,
            dest_x25519_pub,
            signature,
        })
    }
}

/// Authenticated `CUSTODY_SYNC` request replacing the saturating 512-bit Bloom filter (`B-07`, `B-09`)
/// with an exact bounded `already_have` packet-ID list and `Ed25519` requester signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodySyncRequest {
    pub target_destination: DestinationId,
    pub timestamp_s: u32,
    pub requester_ed25519_pub: [u8; 32],
    pub requester_x25519_pub: [u8; 32],
    pub already_have: Vec<u32>,
    pub signature: [u8; 64],
}

impl CustodySyncRequest {
    pub const BASE_LEN: usize = 16 + 4 + 32 + 32 + 1 + 64; // 149 bytes + 4 * N (up to 5 IDs = 169B on LoRa!)

    /// Constructs and signs an authenticated mailbox pull for `requester.destination_id()`.
    pub fn sign_pull(
        requester: &IdentityKeypair,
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
            timestamp_s,
            &requester_ed25519_pub,
            &requester_x25519_pub,
            &ids,
        );
        let signature = requester.sign(&body);
        Self {
            target_destination,
            timestamp_s,
            requester_ed25519_pub,
            requester_x25519_pub,
            already_have: ids,
            signature,
        }
    }

    /// Internal local query constructor (for in-router opportunistic flush on verified `Announce`).
    pub fn local_for_destination(target_destination: DestinationId) -> Self {
        Self {
            target_destination,
            timestamp_s: 0,
            requester_ed25519_pub: [0u8; 32],
            requester_x25519_pub: [0u8; 32],
            already_have: Vec::new(),
            signature: [0u8; 64],
        }
    }

    fn signing_body(
        target_destination: DestinationId,
        timestamp_s: u32,
        ed25519_pub: &[u8; 32],
        x25519_pub: &[u8; 32],
        ids: &[u32],
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(16 + 16 + 4 + 64 + 1 + ids.len() * 4);
        v.extend_from_slice(b"cellfall.sync.v2");
        v.extend_from_slice(&target_destination.0);
        v.extend_from_slice(&timestamp_s.to_be_bytes());
        v.extend_from_slice(ed25519_pub);
        v.extend_from_slice(x25519_pub);
        v.push(ids.len() as u8);
        for &id in ids {
            v.extend_from_slice(&id.to_be_bytes());
        }
        v
    }

    /// Verifies cryptographic ownership of the requested mailbox (`allow_broadcast_carrier` must be `false` on LoRa).
    pub fn verify(&self, allow_broadcast_carrier: bool) -> Result<DestinationId, CryptoError> {
        let requester_id =
            compute_destination_id(&self.requester_ed25519_pub, &self.requester_x25519_pub);
        if self.target_destination.is_broadcast() {
            if !allow_broadcast_carrier {
                return Err(CryptoError::InvalidPublicKey);
            }
        } else if requester_id != self.target_destination {
            return Err(CryptoError::InvalidPublicKey);
        }

        let vk = VerifyingKey::from_bytes(&self.requester_ed25519_pub)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig = Signature::from_bytes(&self.signature);
        let body = Self::signing_body(
            self.target_destination,
            self.timestamp_s,
            &self.requester_ed25519_pub,
            &self.requester_x25519_pub,
            &self.already_have,
        );
        vk.verify(&body, &sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed)?;
        Ok(requester_id)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.already_have.len().min(MAX_HIGH_BW_SYNC_HAVE_IDS);
        let mut out = Vec::with_capacity(Self::BASE_LEN + count * 4);
        out.extend_from_slice(&self.target_destination.0);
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
        let timestamp_s = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let mut requester_ed25519_pub = [0u8; 32];
        requester_ed25519_pub.copy_from_slice(&buf[20..52]);
        let mut requester_x25519_pub = [0u8; 32];
        requester_x25519_pub.copy_from_slice(&buf[52..84]);
        let count = buf[84] as usize;
        if count > MAX_HIGH_BW_SYNC_HAVE_IDS || buf.len() != Self::BASE_LEN + count * 4 {
            return Err(WireError::MalformedPayload);
        }
        let mut already_have = Vec::with_capacity(count);
        let mut pos = 85;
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
    pub expires_at_s: u64,
    pub accounted_bytes: usize,
    pub retried: bool,
}

/// Bounded Store-and-Forward DTN custody mailbox accounting for both wire bytes AND heap structure overhead (`D-03`),
/// with per-source fairness caps and destination-signed `DeliveryAckReceipt` release (`B-03`).
#[derive(Debug, Clone)]
pub struct DtnMailbox {
    max_bytes: usize,
    max_per_dest: usize,
    max_per_source: usize,
    used_bytes: usize,
    entries: BTreeMap<u32, StoredEnvelope>,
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
        self.entries.get(&packet_id)
    }

    pub fn prune_expired(&mut self, now_s: u64) {
        let mut expired_ids = Vec::new();
        for (&pkt_id, env) in &self.entries {
            if now_s >= env.expires_at_s {
                expired_ids.push(pkt_id);
            }
        }
        for id in expired_ids {
            if let Some(removed) = self.entries.remove(&id) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
            }
        }
    }

    /// Stores an encrypted transit frame for an offline/sleeping destination.
    /// Evicts lower-priority (`P3Bulk` -> `P2Public` -> `P1Verified`) or oldest equal-priority
    /// packets when full, guaranteeing `P0Sos` life-safety messages are never evicted by chatter.
    pub fn store(&mut self, frame: WireFrame, now_s: u64, ttl_s: u64) -> bool {
        let _ = self.store_with_evicted(frame, now_s, ttl_s);
        true
    }

    /// Stores a frame and returns `(stored, evicted_frames_for_qspi_overflow)` so firmware can spill
    /// overflow custody frames into external NOR flash (`QspiDtnSlot`) while keeping SRAM strictly bounded (`D-03`).
    pub fn store_with_evicted(
        &mut self,
        frame: WireFrame,
        now_s: u64,
        ttl_s: u64,
    ) -> (bool, Vec<WireFrame>) {
        self.prune_expired(now_s);
        let mut spilled = Vec::new();
        let pkt_id = frame.header.packet_id;
        if self.entries.contains_key(&pkt_id) {
            return (true, spilled);
        }
        let accounted_bytes = frame.wire_len() + PER_ENTRY_HEAP_OVERHEAD;
        if accounted_bytes > self.max_bytes {
            return (false, spilled);
        }

        // Enforce per-source fairness quota so a single sender cannot monopolize custody RAM.
        let src = frame.header.source;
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

        // Enforce per-destination fairness quota.
        let dest = frame.header.destination;
        let dest_count = self
            .entries
            .values()
            .filter(|e| e.frame.header.destination == dest)
            .count();
        if dest_count >= self.max_per_dest {
            if let Some(ev) = self.evict_one_for_dest(dest, frame.header.qos) {
                spilled.push(ev);
            } else {
                return (false, spilled);
            }
        }

        while self.used_bytes + accounted_bytes > self.max_bytes {
            if let Some(ev) = self.evict_lowest_priority(frame.header.qos) {
                spilled.push(ev);
            } else {
                return (false, spilled);
            }
        }

        self.used_bytes += accounted_bytes;
        self.entries.insert(
            pkt_id,
            StoredEnvelope {
                frame,
                stored_at_s: now_s,
                expires_at_s: now_s.saturating_add(ttl_s),
                accounted_bytes,
                retried: false,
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
        incoming_qos: QoSClass,
    ) -> Option<WireFrame> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.frame.header.destination == dest && e.frame.header.qos >= incoming_qos
            })
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k)?;

        let removed = self.entries.remove(&candidate)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed.frame)
    }

    fn evict_lowest_priority(&mut self, incoming_qos: QoSClass) -> Option<WireFrame> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| e.frame.header.qos >= incoming_qos)
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k)?;

        let removed = self.entries.remove(&candidate)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
        Some(removed.frame)
    }

    /// Releases custody ONLY when `receipt` carries a valid `Ed25519` signature from the stored frame's destination (`B-03`).
    pub fn acknowledge_verified(&mut self, receipt: &DeliveryAckReceipt) -> bool {
        let Some(stored) = self.entries.get(&receipt.acked_packet_id) else {
            return false;
        };
        if receipt.verify_against_stored(&stored.frame).is_err() {
            return false;
        }
        if let Some(removed) = self.entries.remove(&receipt.acked_packet_id) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.accounted_bytes);
            true
        } else {
            false
        }
    }

    /// Returns queued frames matching `req.target_destination` that are not in `req.already_have`,
    /// ordered strictly by emergency priority (`P0Sos` first, then oldest first).
    pub fn query_sync(
        &mut self,
        req: &CustodySyncRequest,
        now_s: u64,
        limit: usize,
    ) -> Vec<WireFrame> {
        self.prune_expired(now_s);
        let mut matches: Vec<&StoredEnvelope> = self
            .entries
            .values()
            .filter(|env| {
                let dest_ok = req.target_destination.is_broadcast()
                    || env.frame.header.destination == req.target_destination;
                dest_ok && !req.already_have.contains(&env.frame.header.packet_id)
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
        self.entries
            .iter()
            .filter(|(_, env)| dest.is_broadcast() || env.frame.header.destination == dest)
            .map(|(&id, _)| id)
            .take(max_ids)
            .collect()
    }

    /// Returns up to `limit` unacknowledged locally-originated frames older than `min_age_s`
    /// for a single bounded end-to-end ARQ retransmission if no `DeliveryAckReceipt` arrived.
    pub fn take_due_local_retries(
        &mut self,
        local_source: DestinationId,
        now_s: u64,
        min_age_s: u64,
        limit: usize,
    ) -> Vec<WireFrame> {
        let mut due_ids: Vec<(u8, u64, u32)> = self
            .entries
            .iter()
            .filter(|(_, env)| {
                env.frame.header.source == local_source
                    && !env.retried
                    && now_s < env.expires_at_s
                    && now_s.saturating_sub(env.stored_at_s) >= min_age_s
            })
            .map(|(&id, env)| (env.frame.header.qos as u8, env.stored_at_s, id))
            .collect();

        due_ids.sort_unstable();
        let mut out = Vec::new();
        for (_, _, id) in due_ids.into_iter().take(limit) {
            if let Some(env) = self.entries.get_mut(&id) {
                env.retried = true;
                out.push(env.frame.clone());
            }
        }
        out
    }
}
