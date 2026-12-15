use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::{solve_micro_pow, verify_micro_pow};

pub const PROTOCOL_VERSION: u8 = 2;
pub const HEADER_LEN: usize = 48;
pub const LORA_MAX_FRAME_LEN: usize = 220;
pub const LORA_MAX_PAYLOAD_LEN: usize = LORA_MAX_FRAME_LEN - HEADER_LEN; // 172 bytes

/// Hop limit stamped on locally originated `SosBroadcast` frames by every client (FFI, WASM, firmware) (`N-15`).
pub const DEFAULT_SOS_HOP_LIMIT: u8 = 7;

/// Hop limit stamped on locally originated client unicast / announce frames (FFI, WASM) (`N-15`).
pub const DEFAULT_CLIENT_HOP_LIMIT: u8 = 12;

pub const HIGH_BW_MAX_FRAME_LEN: usize = 1400;
pub const HIGH_BW_MAX_PAYLOAD_LEN: usize = HIGH_BW_MAX_FRAME_LEN - HEADER_LEN; // 1352 bytes
pub const MAX_PAYLOAD_LEN: usize = 2047; // 11-bit length field ceiling
pub const MAX_LORA_FRAGMENTS: u8 = 4;

/// Type-safe millisecond timestamp wrapper preventing seconds-vs-milliseconds unit confusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Millis(pub u64);

impl Millis {
    pub const fn from_ms(ms: u64) -> Self {
        Self(ms)
    }

    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1000))
    }

    pub const fn as_secs(self) -> u64 {
        self.0 / 1000
    }
}

/// 4-tier Emergency Quality of Service priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum QoSClass {
    /// Life-safety SOS & medical/hazard triage (admitted below 45% channel utilization, `P-15`).
    P0Sos = 0,
    /// Verified E2EE direct messages & routing control (admitted below 32% utilization).
    P1Verified = 1,
    /// Unverified captive-portal & public traffic (admitted below 18% utilization).
    P2Public = 2,
    /// Ultra-compressed Codec2 voice memos & bulk media (admitted below 10% util on LoRa, open on Wi-Fi/HaLow).
    P3Bulk = 3,
}

impl QoSClass {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::P0Sos),
            1 => Some(Self::P1Verified),
            2 => Some(Self::P2Public),
            3 => Some(Self::P3Bulk),
            _ => None,
        }
    }
}

/// Wire frame type (4-bit field: 0..=15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    Announce = 0,
    UnicastData = 1,
    Fragment = 2,
    DeliveryAck = 3,
    SosBroadcast = 4,
    CustodySync = 5,
    Bulletin = 6,
    SmsRelay = 7,
    NeighborChallenge = 8,
    NeighborResponse = 9,
}

impl FrameType {
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Announce),
            1 => Some(Self::UnicastData),
            2 => Some(Self::Fragment),
            3 => Some(Self::DeliveryAck),
            4 => Some(Self::SosBroadcast),
            5 => Some(Self::CustodySync),
            6 => Some(Self::Bulletin),
            7 => Some(Self::SmsRelay),
            8 => Some(Self::NeighborChallenge),
            9 => Some(Self::NeighborResponse),
            _ => None,
        }
    }
}

/// 5-bit compact frame flags (`bits 0..=4`, all strictly disjoint) packed alongside the 11-bit payload length (`P2-06`, `M-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(pub u8);

impl FrameFlags {
    pub const NONE: Self = Self(0);
    pub const REQ_ACK: u8 = 1 << 0;
    /// Transit-mutable flag stamped on `Announce` frames that crossed a `BackhaulWormhole` link.
    pub const WORMHOLE_TRANSIT: u8 = 1 << 1;
    pub const HAS_POW: u8 = 1 << 2;
    pub const FALLBACK_ROUTE: u8 = 1 << 3;
    pub const CODEC2_VOICE: u8 = 1 << 4;

    pub const fn contains(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    pub const fn with(self, bit: u8) -> Self {
        Self((self.0 | bit) & 0x1F)
    }

    pub const fn without(self, bit: u8) -> Self {
        Self(self.0 & !bit & 0x1F)
    }
}

/// 128-bit cryptographic node/destination address (`Truncated128(BLAKE3(pubkeys))`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DestinationId(pub [u8; 16]);

impl DestinationId {
    pub const BROADCAST: Self = Self([0xFF; 16]);
    pub const ZERO: Self = Self([0x00; 16]);

    pub const fn is_broadcast(&self) -> bool {
        let mut i = 0;
        while i < 16 {
            if self.0[i] != 0xFF {
                return false;
            }
            i += 1;
        }
        true
    }

    /// 32-bit hop hint placed in transit headers (`next_hop_hint` / `prev_hop_hint`).
    pub const fn next_hop_hint(&self) -> u32 {
        u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
    }

    /// Reconstructs a synthetic hint-only `DestinationId` prefix when only a 32-bit hop hint is known.
    pub const fn from_hint_prefix(hint: u32) -> Self {
        let b = hint.to_be_bytes();
        let mut out = [0u8; 16];
        out[0] = b[0];
        out[1] = b[1];
        out[2] = b[2];
        out[3] = b[3];
        Self(out)
    }

    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(32);
        for &b in &self.0 {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
        out
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            bytes[i] = (hi << 4) | lo;
        }
        Some(Self(bytes))
    }
}

const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl fmt::Debug for DestinationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Dest({})", &self.to_hex()[..12])
    }
}

impl fmt::Display for DestinationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    BufferTooShort,
    UnsupportedVersion(u8),
    InvalidFrameType(u8),
    PayloadTooLarge(usize),
    LengthMismatch { declared: usize, actual: usize },
    MalformedPayload,
}

/// Fixed 48-byte `Wire v2` frame header with dual mutable transit hints (`next_hop_hint` + `prev_hop_hint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub qos: QoSClass,
    pub frame_type: FrameType,
    pub hop_limit: u8,
    pub hop_count: u8,
    pub flags: FrameFlags,
    pub payload_len: u16,
    pub packet_id: u32,
    /// Designated downstream repeater hint (`0` = managed flood / any repeater).
    pub next_hop_hint: u32,
    /// Mutable per-hop upstream transmitter hint stamped on every RF hop so receivers learn reverse routes
    /// over half-duplex LoRa without out-of-band link-layer MAC addresses.
    pub prev_hop_hint: u32,
    pub destination: DestinationId,
    pub source: DestinationId,
}

impl FrameHeader {
    /// 38-byte Additional Authenticated Data (AAD) binding immutable end-to-end fields into AEAD tags.
    /// Excludes mutable transit fields (`hop_limit`, `hop_count`, `WORMHOLE_TRANSIT`, `FALLBACK_ROUTE`, `HAS_POW`, `next_hop_hint`, `prev_hop_hint`).
    pub fn aead_aad(&self) -> [u8; 38] {
        let mut aad = [0u8; 38];
        aad[0] = ((self.version & 0x03) << 6)
            | ((self.qos as u8 & 0x03) << 4)
            | (self.frame_type as u8 & 0x0F);
        aad[1] = self.flags.0
            & !(FrameFlags::WORMHOLE_TRANSIT | FrameFlags::FALLBACK_ROUTE | FrameFlags::HAS_POW);
        aad[2..6].copy_from_slice(&self.packet_id.to_be_bytes());
        aad[6..22].copy_from_slice(&self.destination.0);
        aad[22..38].copy_from_slice(&self.source.0);
        aad
    }

    pub fn encode_into(&self, out: &mut [u8]) -> Result<(), WireError> {
        if out.len() < HEADER_LEN {
            return Err(WireError::BufferTooShort);
        }
        if self.payload_len as usize > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(self.payload_len as usize));
        }
        out[0] = ((self.version & 0x03) << 6)
            | ((self.qos as u8 & 0x03) << 4)
            | (self.frame_type as u8 & 0x0F);
        let clamped_limit = self.hop_limit.min(15);
        let clamped_count = self.hop_count.min(15);
        out[1] = ((clamped_limit & 0x0F) << 4) | (clamped_count & 0x0F);
        let flags_and_len: u16 =
            (((self.flags.0 & 0x1F) as u16) << 11) | (self.payload_len & 0x07FF);
        out[2..4].copy_from_slice(&flags_and_len.to_be_bytes());
        out[4..8].copy_from_slice(&self.packet_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.next_hop_hint.to_be_bytes());
        out[12..16].copy_from_slice(&self.prev_hop_hint.to_be_bytes());
        out[16..32].copy_from_slice(&self.destination.0);
        out[32..48].copy_from_slice(&self.source.0);
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < HEADER_LEN {
            return Err(WireError::BufferTooShort);
        }
        let version = (buf[0] >> 6) & 0x03;
        if version != PROTOCOL_VERSION {
            return Err(WireError::UnsupportedVersion(version));
        }
        let qos = QoSClass::from_u8((buf[0] >> 4) & 0x03).unwrap_or(QoSClass::P2Public);
        let raw_ft = buf[0] & 0x0F;
        let frame_type =
            FrameType::from_u8(raw_ft).ok_or(WireError::InvalidFrameType(raw_ft))?;
        let hop_limit = (buf[1] >> 4) & 0x0F;
        let hop_count = buf[1] & 0x0F;
        let flags_and_len = u16::from_be_bytes([buf[2], buf[3]]);
        let flags = FrameFlags(((flags_and_len >> 11) & 0x1F) as u8);
        let payload_len = flags_and_len & 0x07FF;
        let packet_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let next_hop_hint = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let prev_hop_hint = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let mut destination = [0u8; 16];
        destination.copy_from_slice(&buf[16..32]);
        let mut source = [0u8; 16];
        source.copy_from_slice(&buf[32..48]);

        Ok(Self {
            version,
            qos,
            frame_type,
            hop_limit,
            hop_count,
            flags,
            payload_len,
            packet_id,
            next_hop_hint,
            prev_hop_hint,
            destination: DestinationId(destination),
            source: DestinationId(source),
        })
    }
}

fn immutable_pow_body(frame_type: FrameType, body_without_pow: &[u8]) -> &[u8] {
    // Announce frames carry a trailing 8-byte SEAD per-hop hash-chain token that advances on each relay hop.
    if frame_type == FrameType::Announce && body_without_pow.len() >= 8 {
        &body_without_pow[..body_without_pow.len() - 8]
    } else {
        body_without_pow
    }
}

/// Canonical Micro-PoW context binding immutable header fields (`source`, `destination`, `packet_id`, `qos`, `frame_type`)
/// and immutable `body_without_pow` so a single mined nonce cannot be reused across `packet_id`s or QoS tiers.
pub fn compute_pow_context(header: &FrameHeader, body_without_pow: &[u8]) -> Vec<u8> {
    let body = immutable_pow_body(header.frame_type, body_without_pow);
    let mut ctx = Vec::with_capacity(42 + body.len());
    ctx.extend_from_slice(b"cf.pow2:");
    ctx.extend_from_slice(&header.source.0);
    ctx.extend_from_slice(&header.destination.0);
    ctx.extend_from_slice(&header.packet_id.to_be_bytes());
    ctx.push(header.qos as u8);
    ctx.push(header.frame_type as u8);
    ctx.extend_from_slice(body);
    ctx
}

/// Complete decoded wire frame (`48B v2 header + payload`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireFrame {
    pub header: FrameHeader,
    pub payload: Vec<u8>,
}

impl WireFrame {
    pub fn new(
        qos: QoSClass,
        frame_type: FrameType,
        hop_limit: u8,
        flags: FrameFlags,
        next_hop_hint: u32,
        destination: DestinationId,
        source: DestinationId,
        nonce_salt: u32,
        payload: Vec<u8>,
    ) -> Result<Self, WireError> {
        if payload.len() > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(payload.len()));
        }
        let pkt_body = immutable_pow_body(frame_type, &payload);
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cellfall.pktid.v2");
        hasher.update(&source.0);
        hasher.update(&destination.0);
        hasher.update(&[frame_type as u8, qos as u8]);
        hasher.update(&nonce_salt.to_be_bytes());
        hasher.update(pkt_body);
        let digest = hasher.finalize();
        let hb = digest.as_bytes();
        let packet_id = u32::from_be_bytes([hb[0], hb[1], hb[2], hb[3]]);

        Ok(Self {
            header: FrameHeader {
                version: PROTOCOL_VERSION,
                qos,
                frame_type,
                hop_limit: hop_limit.min(15),
                hop_count: 0,
                flags,
                payload_len: payload.len() as u16,
                packet_id,
                next_hop_hint,
                prev_hop_hint: source.next_hop_hint(),
                destination,
                source,
            },
            payload,
        })
    }

    /// Attaches a header-bound 4-byte trailing `BLAKE3` Micro-PoW nonce without mutating `packet_id` or `aead_aad()`.
    pub fn attach_micro_pow(&mut self, difficulty_bits: u8) -> Result<(), WireError> {
        if difficulty_bits == 0 {
            return Ok(());
        }
        // Strip any prior PoW nonce first if re-attaching.
        if self.header.flags.contains(FrameFlags::HAS_POW) && self.payload.len() >= 4 {
            self.payload.truncate(self.payload.len() - 4);
            self.header.flags = self.header.flags.without(FrameFlags::HAS_POW);
        }
        if self.payload.len() + 4 > MAX_PAYLOAD_LEN {
            return Err(WireError::PayloadTooLarge(self.payload.len() + 4));
        }
        let ctx = compute_pow_context(&self.header, &self.payload);
        let nonce = solve_micro_pow(&ctx, difficulty_bits);
        self.payload.extend_from_slice(&nonce.to_be_bytes());
        self.header.flags = self.header.flags.with(FrameFlags::HAS_POW);
        self.header.payload_len = self.payload.len() as u16;
        Ok(())
    }

    /// Verifies header-bound trailing Micro-PoW and returns the clean payload slice (excluding the 4-byte PoW nonce).
    pub fn verify_pow(&self, required_bits: u8) -> Option<&[u8]> {
        if required_bits == 0 {
            return Some(self.payload_without_pow());
        }
        if !self.header.flags.contains(FrameFlags::HAS_POW) || self.payload.len() < 4 {
            return None;
        }
        let body_len = self.payload.len() - 4;
        let body = &self.payload[..body_len];
        let nonce = u32::from_be_bytes([
            self.payload[body_len],
            self.payload[body_len + 1],
            self.payload[body_len + 2],
            self.payload[body_len + 3],
        ]);
        let ctx = compute_pow_context(&self.header, body);
        if verify_micro_pow(&ctx, nonce, required_bits) {
            Some(body)
        } else {
            None
        }
    }

    /// Returns the end-to-end payload slice with any trailing 4-byte `HAS_POW` suffix removed.
    pub fn payload_without_pow(&self) -> &[u8] {
        if self.header.flags.contains(FrameFlags::HAS_POW) && self.payload.len() >= 4 {
            &self.payload[..self.payload.len() - 4]
        } else {
            &self.payload
        }
    }

    /// 128-bit content digest over `(source, destination, payload_without_pow)` bound into signed `DeliveryAck` receipts.
    pub fn content_hash16(&self) -> [u8; 16] {
        let mut h = blake3::Hasher::new();
        h.update(b"cellfall.content.v2");
        h.update(&self.header.source.0);
        h.update(&self.header.destination.0);
        h.update(self.payload_without_pow());
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d.as_bytes()[..16]);
        out
    }

    pub fn wire_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut buf = Vec::with_capacity(self.wire_len());
        buf.resize(HEADER_LEN, 0);
        let mut hdr = self.header;
        hdr.payload_len = self.payload.len() as u16;
        hdr.encode_into(&mut buf[..HEADER_LEN])?;
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        let header = FrameHeader::decode(buf)?;
        let declared = header.payload_len as usize;
        if buf.len() != HEADER_LEN + declared {
            return Err(WireError::LengthMismatch {
                declared,
                actual: buf.len() - HEADER_LEN,
            });
        }
        Ok(Self {
            header,
            payload: buf[HEADER_LEN..].to_vec(),
        })
    }
}

/// Fragmentation & reassembly helper for payloads spanning up to 4 LoRa frames (e.g. Codec2 voice notes).
/// Each fragment prefixes 6 bytes: `[bundle_id: u32, frag_idx: u8, frag_total: u8]`.
pub const FRAG_META_LEN: usize = 6;

pub fn fragment_payload(
    qos: QoSClass,
    hop_limit: u8,
    flags: FrameFlags,
    next_hop_hint: u32,
    destination: DestinationId,
    source: DestinationId,
    bundle_id: u32,
    full_payload: &[u8],
    max_frame_mtu: usize,
) -> Result<Vec<WireFrame>, WireError> {
    if full_payload.is_empty() {
        return Err(WireError::MalformedPayload);
    }
    let pow_reserve = if flags.contains(FrameFlags::HAS_POW) {
        4
    } else {
        0
    };
    let chunk_cap = max_frame_mtu
        .checked_sub(HEADER_LEN + FRAG_META_LEN + pow_reserve)
        .ok_or(WireError::BufferTooShort)?;
    if chunk_cap == 0 {
        return Err(WireError::BufferTooShort);
    }
    let total_chunks = (full_payload.len() + chunk_cap - 1) / chunk_cap;
    if max_frame_mtu <= LORA_MAX_FRAME_LEN && total_chunks > MAX_LORA_FRAGMENTS as usize {
        return Err(WireError::PayloadTooLarge(full_payload.len()));
    }
    if total_chunks > 32 {
        return Err(WireError::PayloadTooLarge(full_payload.len()));
    }

    let mut frames = Vec::with_capacity(total_chunks);
    for (idx, chunk) in full_payload.chunks(chunk_cap).enumerate() {
        let mut p = Vec::with_capacity(FRAG_META_LEN + chunk.len());
        p.extend_from_slice(&bundle_id.to_be_bytes());
        p.push(idx as u8);
        p.push(total_chunks as u8);
        p.extend_from_slice(chunk);
        frames.push(WireFrame::new(
            qos,
            FrameType::Fragment,
            hop_limit,
            flags.without(FrameFlags::HAS_POW),
            next_hop_hint,
            destination,
            source,
            bundle_id.wrapping_add(idx as u32),
            p,
        )?);
    }
    Ok(frames)
}

#[derive(Debug)]
struct PartialBundle {
    total: u8,
    created_s: u64,
    used_bytes: usize,
    parts: BTreeMap<u8, Vec<u8>>,
}

/// Bounded fragment reassembler protecting repeaters/clients from memory exhaustion.
#[derive(Debug)]
pub struct FragmentAssembler {
    max_inflight: usize,
    max_total_bytes: usize,
    inflight: BTreeMap<(DestinationId, u32), PartialBundle>,
}

impl FragmentAssembler {
    pub fn new(max_inflight: usize) -> Self {
        let cap = max_inflight.max(4);
        Self {
            max_inflight: cap,
            max_total_bytes: cap * 32 * HIGH_BW_MAX_PAYLOAD_LEN,
            inflight: BTreeMap::new(),
        }
    }

    pub fn push_fragment(
        &mut self,
        source: DestinationId,
        frag_payload: &[u8],
        now_s: u64,
    ) -> Result<Option<Vec<u8>>, WireError> {
        if frag_payload.len() < FRAG_META_LEN || frag_payload.len() > HIGH_BW_MAX_PAYLOAD_LEN {
            return Err(WireError::MalformedPayload);
        }
        let bundle_id = u32::from_be_bytes([
            frag_payload[0],
            frag_payload[1],
            frag_payload[2],
            frag_payload[3],
        ]);
        let idx = frag_payload[4];
        let total = frag_payload[5];
        if total == 0 || total > 32 || idx >= total {
            return Err(WireError::MalformedPayload);
        }

        let slice = &frag_payload[FRAG_META_LEN..];

        // Evict expired bundles (> 120s old) or oldest entries until under count and byte caps (P2-L4, FZ-02, FZ-04).
        self.inflight
            .retain(|_, b| now_s.saturating_sub(b.created_s) <= 120);
        let key = (source, bundle_id);
        loop {
            let current_bytes: usize = self.inflight.values().map(|b| b.used_bytes).sum();
            let replaced_bytes = self
                .inflight
                .get(&key)
                .and_then(|b| b.parts.get(&idx))
                .map_or(0, |v| v.len());
            let over_count =
                !self.inflight.contains_key(&key) && self.inflight.len() >= self.max_inflight;
            let over_bytes =
                current_bytes.saturating_sub(replaced_bytes) + slice.len() > self.max_total_bytes;
            if (!over_count && !over_bytes) || self.inflight.is_empty() {
                break;
            }
            if let Some(oldest_key) = self
                .inflight
                .iter()
                .min_by_key(|(_, b)| b.created_s)
                .map(|(k, _)| *k)
            {
                self.inflight.remove(&oldest_key);
            } else {
                break;
            }
        }

        let entry = self.inflight.entry(key).or_insert_with(|| PartialBundle {
            total,
            created_s: now_s,
            used_bytes: 0,
            parts: BTreeMap::new(),
        });
        if entry.total != total {
            return Err(WireError::MalformedPayload);
        }
        if let Some(prev) = entry.parts.insert(idx, slice.to_vec()) {
            entry.used_bytes = entry.used_bytes.saturating_sub(prev.len());
        }
        entry.used_bytes += slice.len();

        if entry.parts.len() == total as usize {
            let done = self.inflight.remove(&key).unwrap();
            let total_bytes: usize = done.parts.values().map(|v| v.len()).sum();
            let mut assembled = Vec::with_capacity(total_bytes);
            for i in 0..total {
                if let Some(part) = done.parts.get(&i) {
                    assembled.extend_from_slice(part);
                }
            }
            return Ok(Some(assembled));
        }
        Ok(None)
    }
}

/// Coordinate value meaning "no GPS fix" in a `TriageCheckIn` (`N-10`, `L-16`). It lies outside every valid
/// latitude/longitude (`|lat| <= 90e6`, `|lon| <= 180e6`), so a receiver never mistakes it for a real fix
/// (for example Null Island `0, 0`).
pub const UNKNOWN_COORD_E6: i32 = i32::MIN;

/// Coarsens a micro-degree (`1e-6°`) latitude or longitude to a `0.01°` (`~1.1 km`) neighborhood grid,
/// per axis and rounding half away from zero, so cleartext `"I'm OKAY"` / privacy-preserving broadcasts
/// never reveal a home street address.
///
/// `UNKNOWN_COORD_E6` is returned unchanged (`N-10`). The rounding is done in `i64`, so no `i32` input can
/// overflow under `overflow-checks = true`; every non-sentinel input maps to a multiple of `10_000` that
/// fits in `i32`.
pub const fn coarsen_coord_e6(coord_e6: i32) -> i32 {
    if coord_e6 == UNKNOWN_COORD_E6 {
        return UNKNOWN_COORD_E6;
    }
    let step = 10_000i64;
    let c = coord_e6 as i64;
    let rounded = if c >= 0 {
        ((c + step / 2) / step) * step
    } else {
        ((c - step / 2) / step) * step
    };
    // |rounded| <= 2_147_480_000 for every `i32` input other than `i32::MIN`, so the cast is lossless.
    rounded as i32
}

/// Returns `true` if `c` is an ASCII/C1 control character (`0x00..=0x1F`, `0x7F..=0x9F`)
/// or a Unicode bidirectional override/embedding/isolate/BOM character (`M-02`, `P2-41`).
pub const fn is_prohibited_mesh_char(c: char) -> bool {
    let u = c as u32;
    u < 0x20
        || (u >= 0x7F && u <= 0x9F)
        || u == 0x200E
        || u == 0x200F
        || (u >= 0x202A && u <= 0x202E)
        || (u >= 0x2066 && u <= 0x2069)
        || u == 0xFEFF
}

/// Validates that `s` contains zero prohibited control/ANSI/NUL or Unicode Bidi spoofing codepoints (`M-02`, `P2-41`).
pub fn validate_safe_mesh_text(s: &str) -> bool {
    !s.chars().any(is_prohibited_mesh_char)
}

/// Strips prohibited control/Bidi characters (converting whitespace controls `\n`/`\r`/`\t` to `' '`)
/// and truncates cleanly on a UTF-8 character boundary (`<= max_bytes`).
pub fn sanitize_mesh_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for c in raw.chars() {
        let mapped = if matches!(c, '\n' | '\r' | '\t') {
            Some(' ')
        } else if is_prohibited_mesh_char(c) {
            None
        } else {
            Some(c)
        };
        if let Some(mc) = mapped {
            if out.len() + mc.len_utf8() > max_bytes {
                break;
            }
            out.push(mc);
        }
    }
    out
}

/// Structured emergency check-in / triage status supporting stateless self-authenticating `Ed25519` sender signatures (`P2-17`, `P2-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TriageCode {
    Safe = 0,
    NeedMedical = 1,
    HazardBlocked = 2,
    ShelterOpen = 3,
}

impl TriageCode {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Safe),
            1 => Some(Self::NeedMedical),
            2 => Some(Self::HazardBlocked),
            3 => Some(Self::ShelterOpen),
            _ => None,
        }
    }
}

/// Optional `128-byte` self-authenticating signature block appended to `TriageCheckIn` when `SIGNED_FLAG` (`0x80`) is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageAuth {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
    pub signature: [u8; 64],
}

impl TriageAuth {
    pub const LEN: usize = 32 + 32 + 64; // 128 bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageCheckIn {
    pub code: TriageCode,
    pub lat_e6: i32,
    pub lon_e6: i32,
    pub timestamp_s: u32,
    pub battery_pct: u8,
    pub note: String,
    pub auth: Option<TriageAuth>,
}

impl TriageCheckIn {
    pub const SIGNED_FLAG: u8 = 0x80;
    pub const MAX_NOTE_BYTES: usize = 96;
    /// Max UTF-8 note bytes in a single unfragmented `220 B` LoRa signed `SosBroadcast` (`15 + 25 + 128 + 4 PoW = 172 B`).
    pub const MAX_SIGNED_LORA_NOTE_BYTES: usize = 25;

    pub fn new_unsigned(
        code: TriageCode,
        lat_e6: i32,
        lon_e6: i32,
        timestamp_s: u32,
        battery_pct: u8,
        note: String,
    ) -> Self {
        Self {
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            battery_pct: battery_pct.min(100),
            note: sanitize_mesh_text(&note, Self::MAX_NOTE_BYTES),
            auth: None,
        }
    }

    /// Creates and signs a self-authenticating `TriageCheckIn` sanitized and truncated cleanly to `max_note_bytes` on a UTF-8 char boundary.
    pub fn new_signed(
        signer: &crate::crypto::IdentityKeypair,
        code: TriageCode,
        lat_e6: i32,
        lon_e6: i32,
        timestamp_s: u32,
        battery_pct: u8,
        raw_note: &str,
        max_note_bytes: usize,
    ) -> Self {
        let cap = max_note_bytes.min(Self::MAX_NOTE_BYTES);
        let clean_note = sanitize_mesh_text(raw_note, cap);
        let clamped_batt = battery_pct.min(100);
        let ed25519_pub = signer.ed25519_public_bytes();
        let x25519_pub = signer.x25519_public_bytes();
        let transcript = Self::signing_body(
            signer.destination_id(),
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            clamped_batt,
            clean_note.as_bytes(),
        );
        let signature = signer.sign(&transcript);
        Self {
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            battery_pct: clamped_batt,
            note: clean_note,
            auth: Some(TriageAuth {
                ed25519_pub,
                x25519_pub,
                signature,
            }),
        }
    }

    fn signing_body(
        source: DestinationId,
        code: TriageCode,
        lat_e6: i32,
        lon_e6: i32,
        timestamp_s: u32,
        battery_pct: u8,
        note_bytes: &[u8],
    ) -> Vec<u8> {
        let mut v = Vec::with_capacity(18 + 16 + 15 + note_bytes.len());
        v.extend_from_slice(b"cellfall.triage.v2");
        v.extend_from_slice(&source.0);
        v.push((code as u8) | Self::SIGNED_FLAG);
        v.extend_from_slice(&lat_e6.to_be_bytes());
        v.extend_from_slice(&lon_e6.to_be_bytes());
        v.extend_from_slice(&timestamp_s.to_be_bytes());
        v.push(battery_pct.min(100));
        v.push(note_bytes.len() as u8);
        v.extend_from_slice(note_bytes);
        v
    }

    /// Verifies that `self.auth` is present, derives to `claimed_source`, and carries a valid `Ed25519` signature.
    pub fn verify_signature(&self, claimed_source: DestinationId) -> bool {
        use ed25519_dalek::{Signature, VerifyingKey};
        let Some(ref auth) = self.auth else {
            return false;
        };
        if !validate_safe_mesh_text(&self.note) {
            return false;
        }
        if crate::crypto::compute_destination_id(&auth.ed25519_pub, &auth.x25519_pub)
            != claimed_source
        {
            return false;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&auth.ed25519_pub) else {
            return false;
        };
        let transcript = Self::signing_body(
            claimed_source,
            self.code,
            self.lat_e6,
            self.lon_e6,
            self.timestamp_s,
            self.battery_pct,
            self.note.as_bytes(),
        );
        vk.verify_strict(&transcript, &Signature::from_bytes(&auth.signature))
            .is_ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        let clean = sanitize_mesh_text(&self.note, Self::MAX_NOTE_BYTES);
        let note_bytes = clean.as_bytes();
        let note_len = note_bytes.len();
        let auth_extra = if self.auth.is_some() {
            TriageAuth::LEN
        } else {
            0
        };
        let mut out = Vec::with_capacity(15 + note_len + auth_extra);
        let code_byte = (self.code as u8)
            | if self.auth.is_some() {
                Self::SIGNED_FLAG
            } else {
                0
            };
        out.push(code_byte);
        out.extend_from_slice(&self.lat_e6.to_be_bytes());
        out.extend_from_slice(&self.lon_e6.to_be_bytes());
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.push(self.battery_pct.min(100));
        out.push(note_len as u8);
        out.extend_from_slice(note_bytes);
        if let Some(ref auth) = self.auth {
            out.extend_from_slice(&auth.ed25519_pub);
            out.extend_from_slice(&auth.x25519_pub);
            out.extend_from_slice(&auth.signature);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 15 {
            return Err(WireError::MalformedPayload);
        }
        let is_signed = (buf[0] & Self::SIGNED_FLAG) != 0;
        let code = TriageCode::from_u8(buf[0] & !Self::SIGNED_FLAG)
            .ok_or(WireError::MalformedPayload)?;
        let lat_e6 = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let lon_e6 = i32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let timestamp_s = u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]);
        if buf[13] > 100 {
            return Err(WireError::MalformedPayload);
        }
        let battery_pct = buf[13];
        let note_len = buf[14] as usize;
        let expected_len = 15 + note_len + if is_signed { TriageAuth::LEN } else { 0 };
        if note_len > Self::MAX_NOTE_BYTES || buf.len() != expected_len {
            return Err(WireError::MalformedPayload);
        }
        let note_str =
            core::str::from_utf8(&buf[15..15 + note_len]).map_err(|_| WireError::MalformedPayload)?;
        if !validate_safe_mesh_text(note_str) {
            return Err(WireError::MalformedPayload);
        }
        let note = String::from(note_str);
        let auth = if is_signed {
            let base = 15 + note_len;
            let mut ed25519_pub = [0u8; 32];
            ed25519_pub.copy_from_slice(&buf[base..base + 32]);
            let mut x25519_pub = [0u8; 32];
            x25519_pub.copy_from_slice(&buf[base + 32..base + 64]);
            let mut signature = [0u8; 64];
            signature.copy_from_slice(&buf[base + 64..base + 128]);
            Some(TriageAuth {
                ed25519_pub,
                x25519_pub,
                signature,
            })
        } else {
            None
        };
        Ok(Self {
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            battery_pct,
            note,
            auth,
        })
    }
}

/// UNIX seconds at or above which a node treats `now_s` as calibrated wall-clock time (`M-04`, `N-9`).
pub const CALIBRATED_EPOCH_FLOOR_S: u64 = 1_700_000_000;
/// `±` wall-clock freshness window for signed `SosBroadcast` / triage check-ins (`M-04`).
pub const SOS_FRESHNESS_WINDOW_S: u64 = 3_600;
/// Retention window of the SOS / Bulletin payload-digest replay cache (`M-04`).
pub const SOS_DIGEST_WINDOW_S: u64 = 86_400;
/// Upper bound on SOS / Bulletin digest-cache entries (router and gateway wormhole ingress) (`M-04`).
pub const SOS_DIGEST_CACHE_MAX: usize = 2_048;

/// Wall-clock freshness rule for a signed check-in `timestamp_s` (`M-04`).
///
/// - Uncalibrated receiver (`now_s < CALIBRATED_EPOCH_FLOOR_S`): accept (no wall clock to compare).
/// - Calibrated receiver, `timestamp_s == 0` (uncalibrated originator): accept only when
///   `require_timestamp_when_calibrated` is `false` (local mesh relay); gateway wormhole ingress passes `true`.
/// - Otherwise `timestamp_s >= CALIBRATED_EPOCH_FLOOR_S` and `|now_s - timestamp_s| <= SOS_FRESHNESS_WINDOW_S`.
pub fn sos_timestamp_acceptable(
    timestamp_s: u32,
    now_s: u64,
    require_timestamp_when_calibrated: bool,
) -> bool {
    if now_s < CALIBRATED_EPOCH_FLOOR_S {
        return true;
    }
    if timestamp_s == 0 {
        return !require_timestamp_when_calibrated;
    }
    let ts = timestamp_s as u64;
    ts >= CALIBRATED_EPOCH_FLOOR_S && now_s.abs_diff(ts) <= SOS_FRESHNESS_WINDOW_S
}

/// Payload digest keyed on `(source, frame_type, payload)` so a re-wrapped SOS / Bulletin with a fresh outer
/// `packet_id` and PoW is still recognized as a replay (`M-04`).
pub fn sos_dedup_digest(source: DestinationId, frame_type: FrameType, payload: &[u8]) -> [u8; 16] {
    let mut h = blake3::Hasher::new();
    h.update(b"cellfall.sos.dedup.v2");
    h.update(&source.0);
    h.update(&[frame_type as u8]);
    h.update(payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.finalize().as_bytes()[0..16]);
    out
}

/// Bounded `24 h` SOS / Bulletin payload-digest replay cache shared by `MeshRouter` and gateway wormhole
/// ingress (`M-04`). Entries older than `SOS_DIGEST_WINDOW_S` are purged on insert; when full the oldest entry
/// is evicted.
#[derive(Debug, Clone)]
pub struct SosDigestCache {
    entries: VecDeque<([u8; 16], u64)>,
    capacity: usize,
}

impl SosDigestCache {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, SOS_DIGEST_CACHE_MAX);
        Self {
            entries: VecDeque::with_capacity(capacity.min(256)),
            capacity,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn contains(
        &self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) -> bool {
        let digest = sos_dedup_digest(source, frame_type, payload);
        self.entries
            .iter()
            .any(|&(d, ts)| d == digest && now_s.saturating_sub(ts) <= SOS_DIGEST_WINDOW_S)
    }

    /// Records the digest; returns `false` when it was already present inside the window.
    pub fn insert(
        &mut self,
        source: DestinationId,
        frame_type: FrameType,
        payload: &[u8],
        now_s: u64,
    ) -> bool {
        self.entries
            .retain(|&(_, ts)| now_s.saturating_sub(ts) <= SOS_DIGEST_WINDOW_S);
        let digest = sos_dedup_digest(source, frame_type, payload);
        if self.entries.iter().any(|&(d, _)| d == digest) {
            return false;
        }
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((digest, now_s));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        NeighborChallengePayload, NeighborResponsePayload, NEIGHBOR_CHALLENGE_POW_BITS,
    };

    const NOW: u64 = 1_765_000_000;

    #[test]
    fn hop_limit_and_frame_size_constants_are_pinned() {
        assert_eq!(DEFAULT_SOS_HOP_LIMIT, 7);
        assert_eq!(DEFAULT_CLIENT_HOP_LIMIT, 12);
        assert_eq!(HEADER_LEN, 48);
        assert_eq!(LORA_MAX_FRAME_LEN, 220);
        assert_eq!(LORA_MAX_PAYLOAD_LEN, 172);
    }

    #[test]
    fn wire_frame_hop_limit_is_capped_at_15() {
        let src = DestinationId([1; 16]);
        let dst = DestinationId([2; 16]);
        let f = WireFrame::new(
            QoSClass::P2Public,
            FrameType::UnicastData,
            40,
            FrameFlags::NONE,
            dst.next_hop_hint(),
            dst,
            src,
            3,
            alloc::vec![0u8; 8],
        )
        .expect("frame");
        assert_eq!(f.header.hop_limit, 15);
        assert_eq!(f.header.hop_count, 0);
    }

    #[test]
    fn neighbor_control_frames_fit_lora_mtu_with_header_bound_pow() {
        let src = DestinationId([1; 16]);
        let dst = DestinationId([2; 16]);
        let mut chal = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::NeighborChallenge,
            1,
            FrameFlags::NONE,
            dst.next_hop_hint(),
            dst,
            src,
            7,
            alloc::vec![0u8; NeighborChallengePayload::LEN],
        )
        .expect("challenge frame");
        assert!(chal.verify_pow(NEIGHBOR_CHALLENGE_POW_BITS).is_none());
        chal.attach_micro_pow(NEIGHBOR_CHALLENGE_POW_BITS)
            .expect("8-bit PoW");
        assert_eq!(chal.wire_len(), 200);
        assert!(chal.wire_len() <= LORA_MAX_FRAME_LEN);
        assert!(chal.verify_pow(NEIGHBOR_CHALLENGE_POW_BITS).is_some());
        assert_eq!(
            chal.payload_without_pow().len(),
            NeighborChallengePayload::LEN
        );
        // prev_hop_hint is transit-mutable and outside the PoW context.
        chal.header.prev_hop_hint ^= 0xFFFF_FFFF;
        assert!(chal.verify_pow(NEIGHBOR_CHALLENGE_POW_BITS).is_some());
        let enc = chal.encode().expect("encode");
        assert_eq!(enc.len(), 200);
        assert_eq!(WireFrame::decode(&enc).expect("decode"), chal);

        let resp = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::NeighborResponse,
            1,
            FrameFlags::NONE,
            src.next_hop_hint(),
            src,
            dst,
            9,
            alloc::vec![0u8; NeighborResponsePayload::LEN],
        )
        .expect("response frame");
        assert_eq!(resp.wire_len(), 212);
        assert!(resp.wire_len() <= LORA_MAX_FRAME_LEN);
    }

    #[test]
    fn sos_timestamp_acceptable_table() {
        // Uncalibrated receiver: no wall clock to compare against.
        assert!(sos_timestamp_acceptable(0, 1_000, true));
        assert!(sos_timestamp_acceptable(
            12_345,
            CALIBRATED_EPOCH_FLOOR_S - 1,
            true
        ));
        // Calibrated receiver, uncalibrated originator (ts == 0): local relay only.
        assert!(sos_timestamp_acceptable(0, NOW, false));
        assert!(!sos_timestamp_acceptable(0, NOW, true));
        // Non-zero pre-floor stamp rejected even when numerically close to now.
        let near_floor = CALIBRATED_EPOCH_FLOOR_S + 10;
        assert!(!sos_timestamp_acceptable(
            (CALIBRATED_EPOCH_FLOOR_S - 1) as u32,
            near_floor,
            false
        ));
        assert!(sos_timestamp_acceptable(
            CALIBRATED_EPOCH_FLOOR_S as u32,
            near_floor,
            true
        ));
        // +/- SOS_FRESHNESS_WINDOW_S boundaries.
        assert!(sos_timestamp_acceptable(NOW as u32, NOW, true));
        assert!(sos_timestamp_acceptable(
            (NOW - SOS_FRESHNESS_WINDOW_S) as u32,
            NOW,
            true
        ));
        assert!(!sos_timestamp_acceptable(
            (NOW - SOS_FRESHNESS_WINDOW_S - 1) as u32,
            NOW,
            false
        ));
        assert!(sos_timestamp_acceptable(
            (NOW + SOS_FRESHNESS_WINDOW_S) as u32,
            NOW,
            true
        ));
        assert!(!sos_timestamp_acceptable(
            (NOW + SOS_FRESHNESS_WINDOW_S + 1) as u32,
            NOW,
            false
        ));
    }

    #[test]
    fn sos_digest_cache_dedups_within_window_and_expires_after() {
        let src = DestinationId([0x42; 16]);
        let mut c = SosDigestCache::new(256);
        assert!(c.is_empty());
        assert!(c.insert(src, FrameType::SosBroadcast, b"sos-a", NOW));
        assert!(!c.insert(src, FrameType::SosBroadcast, b"sos-a", NOW + 10));
        assert_eq!(c.len(), 1);
        assert!(c.contains(
            src,
            FrameType::SosBroadcast,
            b"sos-a",
            NOW + SOS_DIGEST_WINDOW_S
        ));
        // Source, frame type and payload all key the digest.
        assert!(!c.contains(src, FrameType::Bulletin, b"sos-a", NOW));
        assert!(!c.contains(
            DestinationId([0x43; 16]),
            FrameType::SosBroadcast,
            b"sos-a",
            NOW
        ));
        assert!(!c.contains(src, FrameType::SosBroadcast, b"sos-b", NOW));
        // Outside the 24 h window the digest is forgotten and purged on the next insert.
        let later = NOW + SOS_DIGEST_WINDOW_S + 1;
        assert!(!c.contains(src, FrameType::SosBroadcast, b"sos-a", later));
        assert!(c.insert(src, FrameType::SosBroadcast, b"sos-a", later));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn sos_digest_cache_capacity_is_clamped_and_evicts_oldest() {
        assert_eq!(SosDigestCache::new(0).capacity(), 1);
        assert_eq!(SosDigestCache::new(300).capacity(), 300);
        assert_eq!(SosDigestCache::new(10_000).capacity(), SOS_DIGEST_CACHE_MAX);
        assert_eq!(SOS_DIGEST_CACHE_MAX, 2_048);

        let src = DestinationId([0x42; 16]);
        let mut c = SosDigestCache::new(3);
        for i in 0u8..3 {
            assert!(c.insert(src, FrameType::SosBroadcast, &[i], NOW + u64::from(i)));
        }
        assert_eq!(c.len(), 3);
        assert!(c.insert(src, FrameType::SosBroadcast, &[3], NOW + 3));
        assert_eq!(c.len(), 3);
        assert!(!c.contains(src, FrameType::SosBroadcast, &[0], NOW + 3));
        assert!(c.contains(src, FrameType::SosBroadcast, &[1], NOW + 3));
        assert!(c.contains(src, FrameType::SosBroadcast, &[3], NOW + 3));
    }
    #[test]
    fn coarsen_coord_e6_keeps_unknown_sentinel_and_never_overflows() {
        assert_eq!(UNKNOWN_COORD_E6, i32::MIN);
        assert_eq!(coarsen_coord_e6(UNKNOWN_COORD_E6), UNKNOWN_COORD_E6);
        assert_eq!(coarsen_coord_e6(45_523_064), 45_520_000);
        assert_eq!(coarsen_coord_e6(-122_676_483), -122_680_000);
        assert_eq!(coarsen_coord_e6(5_000), 10_000);
        assert_eq!(coarsen_coord_e6(-5_000), -10_000);
        assert_eq!(coarsen_coord_e6(4_999), 0);
        assert_eq!(coarsen_coord_e6(0), 0);
        // Extremes next to the sentinel must not overflow and must not collide with it.
        assert_eq!(coarsen_coord_e6(i32::MIN + 1), -2_147_480_000);
        assert_eq!(coarsen_coord_e6(i32::MAX), 2_147_480_000);
        assert_ne!(coarsen_coord_e6(i32::MIN + 1), UNKNOWN_COORD_E6);
    }

}
