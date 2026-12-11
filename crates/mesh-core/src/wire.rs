use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 44;
pub const LORA_MAX_FRAME_LEN: usize = 220;
pub const LORA_MAX_PAYLOAD_LEN: usize = LORA_MAX_FRAME_LEN - HEADER_LEN; // 176 bytes
pub const HIGH_BW_MAX_FRAME_LEN: usize = 1400;
pub const HIGH_BW_MAX_PAYLOAD_LEN: usize = HIGH_BW_MAX_FRAME_LEN - HEADER_LEN; // 1356 bytes
pub const MAX_PAYLOAD_LEN: usize = 2047; // 11-bit length field ceiling
pub const MAX_LORA_FRAGMENTS: u8 = 4;

/// 4-tier Emergency Quality of Service priority class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum QoSClass {
    /// Life-safety SOS & medical/hazard triage (reserved up to 35% channel utilization).
    P0Sos = 0,
    /// Verified E2EE direct messages & routing control (admitted up to 25% utilization).
    P1Verified = 1,
    /// Unverified captive-portal & public traffic (requires 16-bit PoW, sheds > 18% util).
    P2Public = 2,
    /// Ultra-compressed Codec2 voice memos & bulk media (< 10% util on LoRa, open on Wi-Fi/HaLow).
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
            _ => None,
        }
    }
}

/// 5-bit compact frame flags packed alongside the 11-bit payload length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(pub u8);

impl FrameFlags {
    pub const NONE: Self = Self(0);
    pub const REQ_ACK: u8 = 1 << 0;
    pub const IS_ATTESTED: u8 = 1 << 1;
    pub const HAS_POW: u8 = 1 << 2;
    pub const FALLBACK_ROUTE: u8 = 1 << 3;
    pub const CODEC2_VOICE: u8 = 1 << 4;

    pub const fn contains(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    pub const fn with(self, bit: u8) -> Self {
        Self((self.0 | bit) & 0x1F)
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

    /// 32-bit next-hop hint placed in transit headers so only the designated repeater forwards.
    pub const fn next_hop_hint(&self) -> u32 {
        u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]])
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

/// Fixed 44-byte wire frame header.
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
    pub next_hop_hint: u32,
    pub destination: DestinationId,
    pub source: DestinationId,
}

impl FrameHeader {
    /// Additional Authenticated Data (AAD) binding immutable end-to-end fields into AEAD tags.
    /// Excludes mutable hop_limit, hop_count, FALLBACK_ROUTE flag, and next_hop_hint.
    pub fn aead_aad(&self) -> [u8; 38] {
        let mut aad = [0u8; 38];
        aad[0] = ((self.version & 0x03) << 6)
            | ((self.qos as u8 & 0x03) << 4)
            | (self.frame_type as u8 & 0x0F);
        // Mask out mutable transit flag FALLBACK_ROUTE while authenticating end-to-end flags.
        aad[1] = self.flags.0 & !FrameFlags::FALLBACK_ROUTE;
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
        out[1] = ((self.hop_limit & 0x0F) << 4) | (self.hop_count & 0x0F);
        let flags_and_len: u16 =
            (((self.flags.0 & 0x1F) as u16) << 11) | (self.payload_len & 0x07FF);
        out[2..4].copy_from_slice(&flags_and_len.to_be_bytes());
        out[4..8].copy_from_slice(&self.packet_id.to_be_bytes());
        out[8..12].copy_from_slice(&self.next_hop_hint.to_be_bytes());
        out[12..28].copy_from_slice(&self.destination.0);
        out[28..44].copy_from_slice(&self.source.0);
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
        let mut destination = [0u8; 16];
        destination.copy_from_slice(&buf[12..28]);
        let mut source = [0u8; 16];
        source.copy_from_slice(&buf[28..44]);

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
            destination: DestinationId(destination),
            source: DestinationId(source),
        })
    }
}

/// Complete decoded wire frame (`44B header + payload`).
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
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cellfall.pktid.v1");
        hasher.update(&source.0);
        hasher.update(&destination.0);
        hasher.update(&[frame_type as u8, qos as u8]);
        hasher.update(&nonce_salt.to_be_bytes());
        hasher.update(&payload);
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
                destination,
                source,
            },
            payload,
        })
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
    let chunk_cap = max_frame_mtu
        .checked_sub(HEADER_LEN + FRAG_META_LEN)
        .ok_or(WireError::BufferTooShort)?;
    if chunk_cap == 0 {
        return Err(WireError::BufferTooShort);
    }
    let total_chunks = (full_payload.len() + chunk_cap - 1).max(1) / chunk_cap;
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
            flags,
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
    parts: BTreeMap<u8, Vec<u8>>,
}

/// Bounded fragment reassembler protecting repeaters/clients from memory exhaustion.
#[derive(Debug)]
pub struct FragmentAssembler {
    max_inflight: usize,
    inflight: BTreeMap<(DestinationId, u32), PartialBundle>,
}

impl FragmentAssembler {
    pub fn new(max_inflight: usize) -> Self {
        Self {
            max_inflight: max_inflight.max(4),
            inflight: BTreeMap::new(),
        }
    }

    pub fn push_fragment(
        &mut self,
        source: DestinationId,
        frag_payload: &[u8],
        now_s: u64,
    ) -> Result<Option<Vec<u8>>, WireError> {
        if frag_payload.len() < FRAG_META_LEN {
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

        // Evict expired bundles (> 120s old) or oldest entry if full.
        self.inflight
            .retain(|_, b| now_s.saturating_sub(b.created_s) <= 120);
        let key = (source, bundle_id);
        if !self.inflight.contains_key(&key) && self.inflight.len() >= self.max_inflight {
            if let Some(oldest_key) = self
                .inflight
                .iter()
                .min_by_key(|(_, b)| b.created_s)
                .map(|(k, _)| *k)
            {
                self.inflight.remove(&oldest_key);
            }
        }

        let entry = self.inflight.entry(key).or_insert_with(|| PartialBundle {
            total,
            created_s: now_s,
            parts: BTreeMap::new(),
        });
        if entry.total != total {
            return Err(WireError::MalformedPayload);
        }
        entry.parts.insert(idx, frag_payload[FRAG_META_LEN..].to_vec());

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

/// Structured emergency check-in / triage status (`<= 120 bytes` compact binary encoding).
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriageCheckIn {
    pub code: TriageCode,
    pub lat_e6: i32,
    pub lon_e6: i32,
    pub timestamp_s: u32,
    pub battery_pct: u8,
    pub note: String,
}

impl TriageCheckIn {
    pub fn encode(&self) -> Vec<u8> {
        let note_bytes = self.note.as_bytes();
        let note_len = note_bytes.len().min(96);
        let mut out = Vec::with_capacity(15 + note_len);
        out.push(self.code as u8);
        out.extend_from_slice(&self.lat_e6.to_be_bytes());
        out.extend_from_slice(&self.lon_e6.to_be_bytes());
        out.extend_from_slice(&self.timestamp_s.to_be_bytes());
        out.push(self.battery_pct.min(100));
        out.push(note_len as u8);
        out.extend_from_slice(&note_bytes[..note_len]);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 15 {
            return Err(WireError::MalformedPayload);
        }
        let code = TriageCode::from_u8(buf[0]).ok_or(WireError::MalformedPayload)?;
        let lat_e6 = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let lon_e6 = i32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let timestamp_s = u32::from_be_bytes([buf[9], buf[10], buf[11], buf[12]]);
        let battery_pct = buf[13];
        let note_len = buf[14] as usize;
        if buf.len() < 15 + note_len {
            return Err(WireError::MalformedPayload);
        }
        let note = core::str::from_utf8(&buf[15..15 + note_len])
            .map_err(|_| WireError::MalformedPayload)?;
        Ok(Self {
            code,
            lat_e6,
            lon_e6,
            timestamp_s,
            battery_pct,
            note: String::from(note),
        })
    }
}
