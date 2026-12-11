use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::wire::{DestinationId, QoSClass, WireError, WireFrame};

pub const DEFAULT_TTL_SECONDS: u64 = 72 * 3600; // 72-hour blackout retention
pub const BLOOM_BYTES: usize = 64; // 512-bit compact Bloom filter

/// 512-bit (64-byte) 3-hash Bloom filter exchanged during `CUSTODY_SYNC` so waking smartphones
/// or pedestrian BLE carriers only transmit messages the recipient doesn't already hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyBloom(pub [u8; BLOOM_BYTES]);

impl Default for CustodyBloom {
    fn default() -> Self {
        Self([0u8; BLOOM_BYTES])
    }
}

impl CustodyBloom {
    pub fn insert(&mut self, packet_id: u32) {
        for salt in 0u8..3 {
            let bit = Self::hash_bit(packet_id, salt);
            self.0[(bit >> 3) as usize] |= 1 << (bit & 7);
        }
    }

    pub fn might_contain(&self, packet_id: u32) -> bool {
        for salt in 0u8..3 {
            let bit = Self::hash_bit(packet_id, salt);
            if (self.0[(bit >> 3) as usize] & (1 << (bit & 7))) == 0 {
                return false;
            }
        }
        true
    }

    fn hash_bit(packet_id: u32, salt: u8) -> u16 {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.bloom1");
        h.update(&packet_id.to_be_bytes());
        h.update(&[salt]);
        let d = h.finalize();
        let b = d.as_bytes();
        u16::from_be_bytes([b[0], b[1]]) & 0x01FF // 0..511
    }
}

/// Compact `CUSTODY_SYNC` request sent by a waking client or passing BLE smartphone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodySyncRequest {
    /// Specific destination pulling its mailbox (`DestinationId::BROADCAST` = epidemic BLE carrier sync).
    pub target_destination: DestinationId,
    pub already_have: CustodyBloom,
}

impl CustodySyncRequest {
    pub const ENCODED_LEN: usize = 16 + BLOOM_BYTES; // 80 bytes (fits single LoRa frame!)

    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0..16].copy_from_slice(&self.target_destination.0);
        out[16..80].copy_from_slice(&self.already_have.0);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() != Self::ENCODED_LEN {
            return Err(WireError::MalformedPayload);
        }
        let mut dest = [0u8; 16];
        dest.copy_from_slice(&buf[0..16]);
        let mut bloom = [0u8; BLOOM_BYTES];
        bloom.copy_from_slice(&buf[16..80]);
        Ok(Self {
            target_destination: DestinationId(dest),
            already_have: CustodyBloom(bloom),
        })
    }
}

#[derive(Debug, Clone)]
pub struct StoredEnvelope {
    pub frame: WireFrame,
    pub stored_at_s: u64,
    pub expires_at_s: u64,
    pub wire_size: usize,
}

/// Bounded Store-and-Forward DTN custody mailbox designed for MCU NOR-flash ring buffers
/// (e.g. 256 KB on `nRF52840` solar repeaters, 2 MB on `ESP32-S3` portal nodes).
#[derive(Debug, Clone)]
pub struct DtnMailbox {
    max_bytes: usize,
    max_per_dest: usize,
    used_bytes: usize,
    entries: BTreeMap<u32, StoredEnvelope>,
}

impl DtnMailbox {
    pub fn new(max_bytes: usize, max_per_dest: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1024),
            max_per_dest: max_per_dest.max(2),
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

    pub fn prune_expired(&mut self, now_s: u64) {
        let mut expired_ids = Vec::new();
        for (&pkt_id, env) in &self.entries {
            if now_s >= env.expires_at_s {
                expired_ids.push(pkt_id);
            }
        }
        for id in expired_ids {
            if let Some(removed) = self.entries.remove(&id) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.wire_size);
            }
        }
    }

    /// Store an encrypted transit frame for an offline/sleeping destination.
    /// Evicts lower-priority (`P3Bulk` -> `P2Public` -> `P1Verified`) or oldest equal-priority
    /// packets when full, guaranteeing `P0Sos` life-safety messages are never evicted by chatter.
    pub fn store(&mut self, frame: WireFrame, now_s: u64, ttl_s: u64) -> bool {
        self.prune_expired(now_s);
        let pkt_id = frame.header.packet_id;
        if self.entries.contains_key(&pkt_id) {
            return true;
        }
        let wire_size = frame.wire_len();
        if wire_size > self.max_bytes {
            return false;
        }

        // Enforce per-destination fairness quota.
        let dest = frame.header.destination;
        let dest_count = self
            .entries
            .values()
            .filter(|e| e.frame.header.destination == dest)
            .count();
        if dest_count >= self.max_per_dest {
            if !self.evict_one_for_dest(dest, frame.header.qos) {
                return false;
            }
        }

        while self.used_bytes + wire_size > self.max_bytes {
            if !self.evict_lowest_priority(frame.header.qos) {
                return false;
            }
        }

        self.used_bytes += wire_size;
        self.entries.insert(
            pkt_id,
            StoredEnvelope {
                frame,
                stored_at_s: now_s,
                expires_at_s: now_s.saturating_add(ttl_s),
                wire_size,
            },
        );
        true
    }

    fn evict_one_for_dest(&mut self, dest: DestinationId, incoming_qos: QoSClass) -> bool {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.frame.header.destination == dest && e.frame.header.qos >= incoming_qos
            })
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k);

        if let Some(k) = candidate {
            if let Some(removed) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.wire_size);
                return true;
            }
        }
        false
    }

    fn evict_lowest_priority(&mut self, incoming_qos: QoSClass) -> bool {
        // Pick highest numeric QoS (lowest priority: P3=3 > P2=2 > P1=1 > P0=0), breaking ties by oldest.
        let candidate = self
            .entries
            .iter()
            .filter(|(_, e)| e.frame.header.qos >= incoming_qos)
            .max_by_key(|(_, e)| (e.frame.header.qos as u8, u64::MAX - e.stored_at_s))
            .map(|(&k, _)| k);

        if let Some(k) = candidate {
            if let Some(removed) = self.entries.remove(&k) {
                self.used_bytes = self.used_bytes.saturating_sub(removed.wire_size);
                return true;
            }
        }
        false
    }

    /// Acknowledge delivery and purge from custody once an end-to-end `DeliveryAck` is observed.
    pub fn acknowledge(&mut self, packet_id: u32) -> bool {
        if let Some(removed) = self.entries.remove(&packet_id) {
            self.used_bytes = self.used_bytes.saturating_sub(removed.wire_size);
            true
        } else {
            false
        }
    }

    /// Return all queued frames matching a waking destination (or epidemic carrier) not in `bloom`,
    /// ordered strictly by emergency priority (`P0Sos` first, then oldest first).
    pub fn query_sync(&mut self, req: &CustodySyncRequest, now_s: u64, limit: usize) -> Vec<WireFrame> {
        self.prune_expired(now_s);
        let mut matches: Vec<&StoredEnvelope> = self
            .entries
            .values()
            .filter(|env| {
                let dest_ok = req.target_destination.is_broadcast()
                    || env.frame.header.destination == req.target_destination;
                dest_ok && !req.already_have.might_contain(env.frame.header.packet_id)
            })
            .collect();

        matches.sort_by_key(|e| (e.frame.header.qos as u8, e.stored_at_s));
        matches
            .into_iter()
            .take(limit)
            .map(|e| e.frame.clone())
            .collect()
    }

    pub fn build_bloom_for(&self, dest: DestinationId) -> CustodyBloom {
        let mut bloom = CustodyBloom::default();
        for (&pkt_id, env) in &self.entries {
            if dest.is_broadcast() || env.frame.header.destination == dest {
                bloom.insert(pkt_id);
            }
        }
        bloom
    }
}
