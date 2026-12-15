use std::collections::BTreeMap;

use mesh_core::crypto::{AnnouncePayload, SignedBulletin, DEFAULT_PUBLIC_POW_BITS};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    sos_timestamp_acceptable, DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass,
    SosDigestCache, TriageCheckIn, WireFrame, CALIBRATED_EPOCH_FLOOR_S, HIGH_BW_MAX_FRAME_LEN,
    LORA_MAX_FRAME_LEN, PROTOCOL_VERSION, SOS_FRESHNESS_WINDOW_S,
};
use serde_json::{json, Map, Value};
use subtle::ConstantTimeEq;

/// Maximum allowable clock skew (`+/- 60s`) on PSK-authenticated WAN wormhole envelopes (`M-13`, `P2-20`).
pub const WORMHOLE_MAX_SKEW_SECONDS: u64 = 60;
/// Persisted wormhole replay state inside the gateway state directory (`M-13`, `N-3`).
pub const WORMHOLE_REPLAY_STATE_FILE: &str = "wormhole_replay_state.json";
/// Schema version of `wormhole_replay_state.json` (`M-13`).
pub const WORMHOLE_REPLAY_STATE_VERSION: u64 = 1;
/// Forward jump applied to the persisted sender sequence at every start, so a sequence allocated after
/// the last completed write but before a crash is never issued twice (`M-13`).
pub const WORMHOLE_TX_SEQ_RESTART_GAP: u64 = 1 << 16;
/// Upper bound on distinct wormhole senders tracked by the receive-side replay state (`M-13`).
pub const MAX_WORMHOLE_RX_PEERS: usize = 256;
/// `seq_be8 || timestamp_be8 || mac_32` prefix of every authenticated `--lora-udp` SLIP body (`N-3`, `NEW-GW-4`).
pub const LORA_UDP_AUTH_PREFIX_LEN: usize = 8 + 8 + 32;
/// Dedicated domain separator for authenticated `--lora-udp` links, strictly disjoint from WAN wormholes (`NEW-GW-4`).
pub const LORA_UDP_MAC_DOMAIN: &[u8] = b"cellfall.lora-udp.v1";

/// Explicit link direction byte bound into `compute_lora_udp_mac` so outbound gateway frames reflected back to
/// the gateway's UDP port can never validate as inbound modem frames (`NEW-GW-4`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoraUdpDirection {
    GatewayToModem = 0x01,
    ModemToGateway = 0x02,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormholeAuthError {
    MalformedEnvelope,
    OversizedFrame,
    StaleTimestamp,
    InvalidMac,
    ReplayedSequence,
    DisallowedMeshFrame,
    TooManyPeers,
}

/// Computes a 32-byte keyed-BLAKE3 MAC over `("cellfall.wormhole.v2" || seq_be8 || ts_be8 || len_be4 || raw_wire)`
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

/// Computes a 32-byte direction-separated keyed-BLAKE3 MAC over
/// `("cellfall.lora-udp.v1" || dir_u8 || seq_be8 || ts_be8 || len_be4 || raw_wire)` (`N-3`, `NEW-GW-4`).
pub fn compute_lora_udp_mac(
    psk: &[u8; 32],
    direction: LoraUdpDirection,
    seq: u64,
    timestamp_s: u64,
    raw_wire: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(psk);
    hasher.update(LORA_UDP_MAC_DOMAIN);
    hasher.update(&[direction as u8]);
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

    /// Rebuilds a window from a persisted highest accepted sequence: every `seq <= last_rx_seq` is
    /// treated as already seen, so a restart or reconnect can never re-open old sequences (`M-13`).
    pub fn resume_after(last_rx_seq: u64) -> Self {
        Self {
            highest_seq: last_rx_seq,
            window_bitmap: u128::MAX,
            initialized: true,
        }
    }

    /// Highest sequence accepted so far, if any (`M-13`).
    pub fn highest_accepted(&self) -> Option<u64> {
        self.initialized.then_some(self.highest_seq)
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
        let expected_mac = compute_wormhole_mac(psk, seq, timestamp_s, raw_wire);
        self.authenticate_with_expected_mac(
            seq,
            timestamp_s,
            now_s,
            raw_wire,
            &expected_mac,
            provided_mac,
        )?;
        let wf = WireFrame::decode(raw_wire).map_err(|_| WormholeAuthError::MalformedEnvelope)?;
        if !should_forward_over_wormhole(&wf) {
            return Err(WormholeAuthError::DisallowedMeshFrame);
        }
        self.record(seq);
        Ok(wf)
    }

    /// MAC + freshness + sliding-window check and record for an authenticated `--lora-udp` radio frame
    /// using the dedicated `"cellfall.lora-udp.v1"` domain and expected `LoraUdpDirection` (`N-3`, `NEW-GW-4`).
    pub fn authenticate_and_record_lora_udp(
        &mut self,
        psk: &[u8; 32],
        expected_direction: LoraUdpDirection,
        seq: u64,
        timestamp_s: u64,
        now_s: u64,
        raw_wire: &[u8],
        provided_mac: &[u8; 32],
    ) -> Result<(), WormholeAuthError> {
        let expected_mac =
            compute_lora_udp_mac(psk, expected_direction, seq, timestamp_s, raw_wire);
        self.authenticate_with_expected_mac(
            seq,
            timestamp_s,
            now_s,
            raw_wire,
            &expected_mac,
            provided_mac,
        )?;
        self.record(seq);
        Ok(())
    }

    /// Read-only envelope check: sequence, size, `+/- 60 s` skew, constant-time MAC check, then the sliding
    /// 128-sequence anti-replay window. Never mutates window state.
    fn authenticate_with_expected_mac(
        &self,
        seq: u64,
        timestamp_s: u64,
        now_s: u64,
        raw_wire: &[u8],
        expected_mac: &[u8; 32],
        provided_mac: &[u8; 32],
    ) -> Result<(), WormholeAuthError> {
        if seq == 0 {
            return Err(WormholeAuthError::MalformedEnvelope);
        }
        if raw_wire.is_empty() || raw_wire.len() > HIGH_BW_MAX_FRAME_LEN {
            return Err(WormholeAuthError::OversizedFrame);
        }
        if now_s.abs_diff(timestamp_s) > WORMHOLE_MAX_SKEW_SECONDS {
            return Err(WormholeAuthError::StaleTimestamp);
        }
        if !bool::from(provided_mac.ct_eq(expected_mac)) {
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
        Ok(())
    }

    /// Marks `seq` as accepted; call only after `authenticate_with_expected_mac` succeeded.
    fn record(&mut self, seq: u64) {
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
    }
}

/// MAC-covered sender key of a wormhole envelope: every gateway stamps its own `next_hop_hint` into
/// `prev_hop_hint` in `prepare_wormhole_forward` before sealing, so the key names the sending gateway
/// independently of which socket (outbound `--wormhole-peer` or inbound `/ws/wormhole`) carried it (`M-13`).
pub fn wormhole_sender_hint(raw_wire: &[u8]) -> Option<u32> {
    FrameHeader::decode(raw_wire).ok().map(|h| h.prev_hop_hint)
}

/// Gateway-wide wormhole replay state persisted to `WORMHOLE_REPLAY_STATE_FILE` (`M-13`, `N-3`, `NEW-GW-4`):
/// the wormhole sender sequence counter, a dedicated per-link `--lora-udp` sender sequence counter, one sliding
/// receive window per sending gateway, and the receive window of the authenticated `--lora-udp` link.
#[derive(Debug, Clone)]
pub struct WormholeReplayState {
    tx_seq_next: u64,
    lora_udp_tx_seq_next: u64,
    rx_windows: BTreeMap<u32, WormholeReplayWindow>,
    lora_udp_rx: WormholeReplayWindow,
}

impl Default for WormholeReplayState {
    fn default() -> Self {
        Self::new()
    }
}

impl WormholeReplayState {
    pub fn new() -> Self {
        Self {
            tx_seq_next: 1,
            lora_udp_tx_seq_next: 1,
            rx_windows: BTreeMap::new(),
            lora_udp_rx: WormholeReplayWindow::new(),
        }
    }

    /// Next wormhole sender sequence that `allocate_tx_seq` will hand out.
    #[cfg(test)]
    pub fn next_tx_seq(&self) -> u64 {
        self.tx_seq_next
    }

    /// Next `--lora-udp` sender sequence that `allocate_lora_udp_tx_seq` will hand out (`NEW-GW-4`).
    #[cfg(test)]
    pub fn next_lora_udp_tx_seq(&self) -> u64 {
        self.lora_udp_tx_seq_next
    }

    /// Allocates a strictly increasing sender sequence (never `0`) for WAN wormhole envelopes.
    pub fn allocate_tx_seq(&mut self) -> u64 {
        let seq = self.tx_seq_next.max(1);
        self.tx_seq_next = seq.saturating_add(1);
        seq
    }

    /// Allocates a strictly increasing per-link sender sequence (never `0`) for authenticated `--lora-udp` frames (`NEW-GW-4`).
    pub fn allocate_lora_udp_tx_seq(&mut self) -> u64 {
        let seq = self.lora_udp_tx_seq_next.max(1);
        self.lora_udp_tx_seq_next = seq.saturating_add(1);
        seq
    }

    /// Moves both sender sequence spaces forward by `WORMHOLE_TX_SEQ_RESTART_GAP` after a load, so counters
    /// never go backwards across restarts (`M-13`, `NEW-GW-4`).
    pub fn resume_after_restart(&mut self) {
        self.tx_seq_next = self
            .tx_seq_next
            .max(1)
            .saturating_add(WORMHOLE_TX_SEQ_RESTART_GAP);
        self.lora_udp_tx_seq_next = self
            .lora_udp_tx_seq_next
            .max(1)
            .saturating_add(WORMHOLE_TX_SEQ_RESTART_GAP);
    }

    /// Highest accepted sequence for the sender gateway with `sender_hint`, if any.
    #[cfg(test)]
    pub fn last_rx_seq(&self, sender_hint: u32) -> Option<u64> {
        self.rx_windows
            .get(&sender_hint)
            .and_then(WormholeReplayWindow::highest_accepted)
    }

    /// Verifies an inbound envelope against the sending gateway's persisted window (`M-13`). The window is
    /// only created or advanced after the MAC, freshness and replay checks pass.
    pub fn verify_and_accept(
        &mut self,
        psk: &[u8; 32],
        seq: u64,
        timestamp_s: u64,
        now_s: u64,
        raw_wire: &[u8],
        provided_mac: &[u8; 32],
    ) -> Result<WireFrame, WormholeAuthError> {
        let sender_hint =
            wormhole_sender_hint(raw_wire).ok_or(WormholeAuthError::MalformedEnvelope)?;
        let existing = self.rx_windows.get(&sender_hint);
        if existing.is_none() && self.rx_windows.len() >= MAX_WORMHOLE_RX_PEERS {
            return Err(WormholeAuthError::TooManyPeers);
        }
        let mut window = existing.cloned().unwrap_or_default();
        let wf = window.verify_and_accept(psk, seq, timestamp_s, now_s, raw_wire, provided_mac)?;
        self.rx_windows.insert(sender_hint, window);
        Ok(wf)
    }

    /// Opens an inbound `ModemToGateway` authenticated `--lora-udp` body against the persisted link window (`N-3`, `NEW-GW-4`).
    pub fn open_lora_udp<'a>(
        &mut self,
        psk: &[u8; 32],
        body: &'a [u8],
        now_s: u64,
    ) -> Result<&'a [u8], WormholeAuthError> {
        open_lora_udp_body_directed(
            psk,
            LoraUdpDirection::ModemToGateway,
            &mut self.lora_udp_rx,
            body,
            now_s,
        )
    }

    /// `{"version":1,"txSeq":N,"loraUdpTxSeq":L,"peers":{"<8-hex sender hint>":{"lastRxSeq":M}},"loraUdpLastRxSeq":K}`
    /// snapshot (`M-13`, `N-3`, `NEW-GW-4`).
    pub fn to_json(&self) -> Value {
        let peers: Map<String, Value> = self
            .rx_windows
            .iter()
            .filter_map(|(hint, window)| {
                window
                    .highest_accepted()
                    .map(|last| (format!("{hint:08x}"), json!({ "lastRxSeq": last })))
            })
            .collect();
        let mut out = json!({
            "version": WORMHOLE_REPLAY_STATE_VERSION,
            "txSeq": self.tx_seq_next,
            "loraUdpTxSeq": self.lora_udp_tx_seq_next,
            "peers": Value::Object(peers),
        });
        if let Some(last) = self.lora_udp_rx.highest_accepted() {
            out["loraUdpLastRxSeq"] = json!(last);
        }
        out
    }

    /// Strict parser for `to_json` output; any malformed field is an error so a corrupt file fails closed.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        if v.get("version").and_then(Value::as_u64) != Some(WORMHOLE_REPLAY_STATE_VERSION) {
            return Err("unsupported or missing wormhole replay state version".into());
        }
        let tx_seq_next = v
            .get("txSeq")
            .and_then(Value::as_u64)
            .filter(|&seq| seq >= 1)
            .ok_or_else(|| "missing or invalid txSeq in wormhole replay state".to_string())?;
        let lora_udp_tx_seq_next = match v.get("loraUdpTxSeq") {
            None => 1,
            Some(seq_val) => seq_val
                .as_u64()
                .filter(|&seq| seq >= 1)
                .ok_or_else(|| "invalid loraUdpTxSeq in wormhole replay state".to_string())?,
        };
        let peers = v
            .get("peers")
            .and_then(Value::as_object)
            .ok_or_else(|| "missing peers object in wormhole replay state".to_string())?;
        if peers.len() > MAX_WORMHOLE_RX_PEERS {
            return Err(format!(
                "wormhole replay state lists {} peers (max {MAX_WORMHOLE_RX_PEERS})",
                peers.len()
            ));
        }
        let mut rx_windows = BTreeMap::new();
        for (key, entry) in peers {
            if key.len() != 8 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid sender key '{key}' in wormhole replay state"
                ));
            }
            let hint = u32::from_str_radix(key, 16)
                .map_err(|_| format!("invalid sender key '{key}' in wormhole replay state"))?;
            let last = entry
                .get("lastRxSeq")
                .and_then(Value::as_u64)
                .filter(|&seq| seq >= 1)
                .ok_or_else(|| format!("invalid lastRxSeq for sender '{key}'"))?;
            rx_windows.insert(hint, WormholeReplayWindow::resume_after(last));
        }
        let lora_udp_rx = match v.get("loraUdpLastRxSeq") {
            None => WormholeReplayWindow::new(),
            Some(last) => last
                .as_u64()
                .filter(|&seq| seq >= 1)
                .map(WormholeReplayWindow::resume_after)
                .ok_or_else(|| "invalid loraUdpLastRxSeq in wormhole replay state".to_string())?,
        };
        Ok(Self {
            tx_seq_next,
            lora_udp_tx_seq_next,
            rx_windows,
            lora_udp_rx,
        })
    }
}

/// Seals one raw LoRa `WireFrame` for an authenticated `--lora-udp` link with direction-separated
/// `"cellfall.lora-udp.v1"` keyed-BLAKE3 MAC (`N-3`, `NEW-GW-4`).
/// Body layout before SLIP + CRC-16 framing: `seq_be8 || timestamp_be8 || mac_32 || raw_wire`.
pub fn seal_lora_udp_body_directed(
    psk: &[u8; 32],
    direction: LoraUdpDirection,
    seq: u64,
    timestamp_s: u64,
    raw_wire: &[u8],
) -> Vec<u8> {
    let mac = compute_lora_udp_mac(psk, direction, seq, timestamp_s, raw_wire);
    let mut out = Vec::with_capacity(LORA_UDP_AUTH_PREFIX_LEN + raw_wire.len());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&timestamp_s.to_be_bytes());
    out.extend_from_slice(&mac);
    out.extend_from_slice(raw_wire);
    out
}

/// Convenience wrapper sealing a `ModemToGateway` `--lora-udp` body (`N-3`, `NEW-GW-4`).
pub fn seal_lora_udp_body(psk: &[u8; 32], seq: u64, timestamp_s: u64, raw_wire: &[u8]) -> Vec<u8> {
    seal_lora_udp_body_directed(
        psk,
        LoraUdpDirection::ModemToGateway,
        seq,
        timestamp_s,
        raw_wire,
    )
}

/// Opens an authenticated `--lora-udp` SLIP body expecting `expected_direction` (`N-3`, `NEW-GW-4`).
pub fn open_lora_udp_body_directed<'a>(
    psk: &[u8; 32],
    expected_direction: LoraUdpDirection,
    window: &mut WormholeReplayWindow,
    body: &'a [u8],
    now_s: u64,
) -> Result<&'a [u8], WormholeAuthError> {
    if body.len() <= LORA_UDP_AUTH_PREFIX_LEN {
        return Err(WormholeAuthError::MalformedEnvelope);
    }
    let (prefix, raw_wire) = body.split_at(LORA_UDP_AUTH_PREFIX_LEN);
    if raw_wire.len() > LORA_MAX_FRAME_LEN {
        return Err(WormholeAuthError::OversizedFrame);
    }
    let mut seq_be = [0u8; 8];
    seq_be.copy_from_slice(&prefix[0..8]);
    let mut ts_be = [0u8; 8];
    ts_be.copy_from_slice(&prefix[8..16]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&prefix[16..48]);
    window.authenticate_and_record_lora_udp(
        psk,
        expected_direction,
        u64::from_be_bytes(seq_be),
        u64::from_be_bytes(ts_be),
        now_s,
        raw_wire,
        &mac,
    )?;
    Ok(raw_wire)
}

/// Opens an inbound `ModemToGateway` authenticated `--lora-udp` SLIP body (`N-3`, `NEW-GW-4`).
#[cfg(test)]
pub fn open_lora_udp_body<'a>(
    psk: &[u8; 32],
    window: &mut WormholeReplayWindow,
    body: &'a [u8],
    now_s: u64,
) -> Result<&'a [u8], WormholeAuthError> {
    open_lora_udp_body_directed(
        psk,
        LoraUdpDirection::ModemToGateway,
        window,
        body,
        now_s,
    )
}

/// Reasons an inbound wormhole broadcast is refused before it reaches the radio or the portal (`M-04`, `NEW-GW-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormholeIngressReject {
    MalformedSos,
    InvalidSosSignature,
    StaleOrMissingSosTimestamp,
    MalformedBulletin,
    InvalidBulletinSignature,
    BulletinOutsideValidity,
    ReplayedPayload,
}

/// Admission check for a MAC-verified wormhole frame before it is bridged onto the radio or pushed to the
/// portal (`M-04`, `NEW-GW-5`):
/// - `SosBroadcast`: `TriageCheckIn` must decode, bind `frame.header.source` under Ed25519 `verify_strict`,
///   satisfy `sos_timestamp_acceptable(ts, now_s, true)`, and be unseen in the dedicated `sos_digests` cache.
/// - `Bulletin`: `SignedBulletin` must decode, verify under one of `trusted_bulletin_signers` BEFORE touching
///   any digest cache, fall inside its validity window, and be unseen in the separate `bulletin_digests` cache
///   (so bulletins can NEVER evict `P0_SOS` digests!).
pub fn admit_wormhole_broadcast(
    sos_digests: &mut SosDigestCache,
    bulletin_digests: &mut SosDigestCache,
    trusted_bulletin_signers: &[[u8; 32]],
    frame: &WireFrame,
    now_s: u64,
) -> Result<(), WormholeIngressReject> {
    let body = frame.payload_without_pow();
    match frame.header.frame_type {
        FrameType::SosBroadcast => {
            let triage =
                TriageCheckIn::decode(body).map_err(|_| WormholeIngressReject::MalformedSos)?;
            if !triage.verify_signature(frame.header.source) {
                return Err(WormholeIngressReject::InvalidSosSignature);
            }
            if !sos_timestamp_acceptable(triage.timestamp_s, now_s, true) {
                return Err(WormholeIngressReject::StaleOrMissingSosTimestamp);
            }
            if !sos_digests.insert(frame.header.source, frame.header.frame_type, body, now_s) {
                return Err(WormholeIngressReject::ReplayedPayload);
            }
            Ok(())
        }
        FrameType::Bulletin => {
            let bulletin = SignedBulletin::decode(body)
                .map_err(|_| WormholeIngressReject::MalformedBulletin)?;
            if !trusted_bulletin_signers
                .iter()
                .any(|pk| bulletin.verify_from_trusted(pk))
            {
                return Err(WormholeIngressReject::InvalidBulletinSignature);
            }
            if now_s >= CALIBRATED_EPOCH_FLOOR_S {
                let issued = bulletin.issued_unix_s as u64;
                let expires = bulletin.expires_unix_s as u64;
                if issued < CALIBRATED_EPOCH_FLOOR_S
                    || issued > now_s.saturating_add(SOS_FRESHNESS_WINDOW_S)
                    || expires < now_s
                {
                    return Err(WormholeIngressReject::BulletinOutsideValidity);
                }
            }
            if !bulletin_digests.insert(frame.header.source, frame.header.frame_type, body, now_s) {
                return Err(WormholeIngressReject::ReplayedPayload);
            }
            Ok(())
        }
        _ => Ok(()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::crypto::IdentityKeypair;
    use mesh_core::wire::{TriageCode, SOS_DIGEST_CACHE_MAX};

    const NOW_S: u64 = 1_765_750_000;
    const PSK: [u8; 32] = [0xA5; 32];

    fn trusted_authority() -> IdentityKeypair {
        IdentityKeypair::from_seed([0x41; 32])
    }

    fn forwarded_ack(gateway_seed: u8, salt: u32) -> Vec<u8> {
        let sender = IdentityKeypair::from_seed([0x31; 32]);
        let recipient = IdentityKeypair::from_seed([0x32; 32]);
        let gateway = IdentityKeypair::from_seed([gateway_seed; 32]);
        let delivered = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            6,
            FrameFlags::NONE,
            0,
            recipient.destination_id(),
            sender.destination_id(),
            salt,
            vec![0x5A; 32],
        )
        .unwrap();
        let receipt = DeliveryAckReceipt::sign_for_frame_at(&recipient, &delivered, NOW_S as u32);
        let ack = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::DeliveryAck,
            6,
            FrameFlags::NONE,
            0,
            sender.destination_id(),
            recipient.destination_id(),
            salt,
            receipt.encode(),
        )
        .unwrap();
        prepare_wormhole_forward(&ack, gateway.destination_id())
            .unwrap()
            .encode()
            .unwrap()
    }

    fn accept(
        state: &mut WormholeReplayState,
        seq: u64,
        raw: &[u8],
    ) -> Result<WireFrame, WormholeAuthError> {
        let mac = compute_wormhole_mac(&PSK, seq, NOW_S, raw);
        state.verify_and_accept(&PSK, seq, NOW_S, NOW_S + 1, raw, &mac)
    }

    fn sos_frame(signer: &IdentityKeypair, source: DestinationId, ts: u32, salt: u32) -> WireFrame {
        let checkin = TriageCheckIn::new_signed(
            signer,
            TriageCode::NeedMedical,
            45_520_000,
            -122_680_000,
            ts,
            70,
            "Ankle",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            5,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            source,
            salt,
            checkin.encode(),
        )
        .unwrap()
    }

    fn bulletin_frame_by(authority: &IdentityKeypair, issued: u32, ttl: u32, salt: u32) -> WireFrame {
        let bulletin = SignedBulletin::sign_new(authority, issued, ttl, "Shelter open at school");
        WireFrame::new(
            QoSClass::P1Verified,
            FrameType::Bulletin,
            5,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            authority.destination_id(),
            salt,
            bulletin.encode(),
        )
        .unwrap()
    }

    #[test]
    fn m13_replay_state_json_round_trip_keeps_tx_seq_monotonic() {
        let mut state = WormholeReplayState::new();
        assert_eq!(state.allocate_tx_seq(), 1);
        assert_eq!(state.allocate_tx_seq(), 2);
        assert_eq!(state.allocate_tx_seq(), 3);
        assert_eq!(state.allocate_lora_udp_tx_seq(), 1);
        assert_eq!(state.allocate_lora_udp_tx_seq(), 2);
        let from_a = forwarded_ack(0x51, 1);
        let from_b = forwarded_ack(0x52, 2);
        let hint_a = wormhole_sender_hint(&from_a).unwrap();
        let hint_b = wormhole_sender_hint(&from_b).unwrap();
        assert_ne!(hint_a, hint_b);
        assert!(accept(&mut state, 5, &from_a).is_ok());
        assert!(accept(&mut state, 9, &from_b).is_ok());

        let mut reloaded = WormholeReplayState::from_json(&state.to_json()).unwrap();
        assert_eq!(reloaded.next_tx_seq(), 4);
        assert_eq!(reloaded.next_lora_udp_tx_seq(), 3);
        assert_eq!(reloaded.last_rx_seq(hint_a), Some(5));
        assert_eq!(reloaded.last_rx_seq(hint_b), Some(9));

        reloaded.resume_after_restart();
        let next = reloaded.allocate_tx_seq();
        let next_udp = reloaded.allocate_lora_udp_tx_seq();
        assert_eq!(next, 4 + WORMHOLE_TX_SEQ_RESTART_GAP);
        assert_eq!(next_udp, 3 + WORMHOLE_TX_SEQ_RESTART_GAP);
        assert!(
            next > 3,
            "M-13: tx_seq never goes backwards across a reload"
        );

        // Strict parser: a malformed file fails closed instead of resetting the counters.
        for bad in [
            json!({ "version": 2, "txSeq": 4, "peers": {} }),
            json!({ "version": 1, "txSeq": 0, "peers": {} }),
            json!({ "version": 1, "txSeq": 4, "loraUdpTxSeq": 0, "peers": {} }),
            json!({ "version": 1, "txSeq": 4 }),
            json!({ "version": 1, "txSeq": 4, "peers": { "xyz": { "lastRxSeq": 3 } } }),
            json!({ "version": 1, "txSeq": 4, "peers": { "0000000a": { "lastRxSeq": 0 } } }),
            json!({ "version": 1, "txSeq": 4, "peers": {}, "loraUdpLastRxSeq": "3" }),
        ] {
            assert!(WormholeReplayState::from_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn m13_stale_sequence_rejected_after_reload() {
        let raw = forwarded_ack(0x51, 7);
        let mut state = WormholeReplayState::new();
        assert!(accept(&mut state, 7, &raw).is_ok());
        let mut reloaded = WormholeReplayState::from_json(&state.to_json()).unwrap();

        assert_eq!(
            accept(&mut reloaded, 7, &raw).err(),
            Some(WormholeAuthError::ReplayedSequence)
        );
        assert_eq!(
            accept(&mut reloaded, 3, &raw).err(),
            Some(WormholeAuthError::ReplayedSequence)
        );
        assert!(accept(&mut reloaded, 8, &raw).is_ok());
        // Windows are per sending gateway: another gateway starts its own sequence space.
        assert!(accept(&mut reloaded, 1, &forwarded_ack(0x52, 7)).is_ok());
    }

    #[test]
    fn m13_rx_sender_table_full_refuses_new_sender_without_evicting() {
        let template = WireFrame::decode(&forwarded_ack(0x51, 1)).unwrap();
        let mut state = WormholeReplayState::new();
        for hint in 0..MAX_WORMHOLE_RX_PEERS as u32 {
            let mut frame = template.clone();
            frame.header.prev_hop_hint = hint;
            assert!(accept(&mut state, 1, &frame.encode().unwrap()).is_ok());
        }
        let mut extra = template.clone();
        extra.header.prev_hop_hint = MAX_WORMHOLE_RX_PEERS as u32;
        assert_eq!(
            accept(&mut state, 1, &extra.encode().unwrap()).err(),
            Some(WormholeAuthError::TooManyPeers)
        );
        assert_eq!(state.last_rx_seq(0), Some(1));
    }

    #[test]
    fn n3_and_new_gw4_lora_udp_enforces_domain_and_direction_separation_and_replay_window() {
        let raw = forwarded_ack(0x51, 3);
        let sealed = seal_lora_udp_body(&PSK, 11, NOW_S, &raw);
        assert_eq!(sealed.len(), LORA_UDP_AUTH_PREFIX_LEN + raw.len());

        let mut window = WormholeReplayWindow::new();
        assert_eq!(
            open_lora_udp_body(&PSK, &mut window, &sealed, NOW_S + 2),
            Ok(raw.as_slice())
        );
        assert_eq!(
            open_lora_udp_body(&PSK, &mut window, &sealed, NOW_S + 2),
            Err(WormholeAuthError::ReplayedSequence)
        );

        let mut fresh = WormholeReplayWindow::new();
        // NEW-GW-4: Outbound `GatewayToModem` packet reflected back to the gateway's UDP port MUST fail MAC!
        let reflected = seal_lora_udp_body_directed(
            &PSK,
            LoraUdpDirection::GatewayToModem,
            11,
            NOW_S,
            &raw,
        );
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &reflected, NOW_S),
            Err(WormholeAuthError::InvalidMac)
        );
        // NEW-GW-4: Cross-protocol wormhole MAC under the same PSK MUST also fail on `--lora-udp`!
        let mut wormhole_mac_body = Vec::with_capacity(LORA_UDP_AUTH_PREFIX_LEN + raw.len());
        wormhole_mac_body.extend_from_slice(&11u64.to_be_bytes());
        wormhole_mac_body.extend_from_slice(&NOW_S.to_be_bytes());
        wormhole_mac_body.extend_from_slice(&compute_wormhole_mac(&PSK, 11, NOW_S, &raw));
        wormhole_mac_body.extend_from_slice(&raw);
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &wormhole_mac_body, NOW_S),
            Err(WormholeAuthError::InvalidMac)
        );

        // Missing MAC prefix: a bare frame is never accepted.
        assert!(open_lora_udp_body(&PSK, &mut fresh, &raw, NOW_S).is_err());
        let mut bad_mac = sealed.clone();
        bad_mac[16] ^= 0x01;
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &bad_mac, NOW_S),
            Err(WormholeAuthError::InvalidMac)
        );
        let mut bad_body = sealed.clone();
        *bad_body.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &bad_body, NOW_S),
            Err(WormholeAuthError::InvalidMac)
        );
        assert_eq!(
            open_lora_udp_body(&[0x5A; 32], &mut fresh, &sealed, NOW_S),
            Err(WormholeAuthError::InvalidMac)
        );
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &sealed[..LORA_UDP_AUTH_PREFIX_LEN], NOW_S),
            Err(WormholeAuthError::MalformedEnvelope)
        );
        let oversized = seal_lora_udp_body(&PSK, 12, NOW_S, &[0u8; LORA_MAX_FRAME_LEN + 1]);
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &oversized, NOW_S),
            Err(WormholeAuthError::OversizedFrame)
        );
        // Rejected bodies leave the window unchanged, so the genuine frame still opens once.
        assert_eq!(
            open_lora_udp_body(&PSK, &mut fresh, &sealed, NOW_S),
            Ok(raw.as_slice())
        );

        // The link window is part of the persisted replay state, so a reload keeps rejecting the body.
        let mut state = WormholeReplayState::new();
        assert_eq!(
            state.open_lora_udp(&PSK, &sealed, NOW_S),
            Ok(raw.as_slice())
        );
        let mut reloaded = WormholeReplayState::from_json(&state.to_json()).unwrap();
        assert_eq!(
            reloaded.open_lora_udp(&PSK, &sealed, NOW_S),
            Err(WormholeAuthError::ReplayedSequence)
        );
        let next = seal_lora_udp_body(&PSK, 12, NOW_S, &raw);
        assert_eq!(
            reloaded.open_lora_udp(&PSK, &next, NOW_S),
            Ok(raw.as_slice())
        );
    }

    #[test]
    fn m04_wormhole_sos_admitted_once_when_signed_and_fresh() {
        let signer = IdentityKeypair::from_seed([0x61; 32]);
        let trusted = [trusted_authority().ed25519_public_bytes()];
        let mut sos_cache = SosDigestCache::new(SOS_DIGEST_CACHE_MAX);
        let mut bull_cache = SosDigestCache::new(SOS_DIGEST_CACHE_MAX);
        let sos = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 1);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &sos, NOW_S + 5),
            Ok(())
        );
        // Same payload re-wrapped with a fresh outer packet_id is still a replay.
        let rewrapped = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 2);
        assert_ne!(rewrapped.header.packet_id, sos.header.packet_id);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &rewrapped, NOW_S + 60),
            Err(WormholeIngressReject::ReplayedPayload)
        );
    }

    #[test]
    fn m04_wormhole_sos_with_bad_signature_or_timestamp_rejected_and_not_recorded() {
        let signer = IdentityKeypair::from_seed([0x61; 32]);
        let other = IdentityKeypair::from_seed([0x62; 32]);
        let trusted = [trusted_authority().ed25519_public_bytes()];
        let mut sos_cache = SosDigestCache::new(SOS_DIGEST_CACHE_MAX);
        let mut bull_cache = SosDigestCache::new(SOS_DIGEST_CACHE_MAX);

        let mut malformed = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 1);
        malformed.payload = vec![0xFF; 8];
        malformed.header.payload_len = 8;
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &malformed, NOW_S),
            Err(WormholeIngressReject::MalformedSos)
        );
        let other_signer = sos_frame(&other, signer.destination_id(), NOW_S as u32, 1);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &other_signer, NOW_S),
            Err(WormholeIngressReject::InvalidSosSignature)
        );
        let unsigned =
            TriageCheckIn::new_unsigned(TriageCode::Safe, 0, 0, NOW_S as u32, 50, "ok".into());
        let mut unsigned_frame = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 1);
        unsigned_frame.payload = unsigned.encode();
        unsigned_frame.header.payload_len = unsigned_frame.payload.len() as u16;
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &unsigned_frame, NOW_S),
            Err(WormholeIngressReject::InvalidSosSignature)
        );
        let window = SOS_FRESHNESS_WINDOW_S as u32;
        for ts in [0, NOW_S as u32 - window - 1, NOW_S as u32 + window + 1] {
            let frame = sos_frame(&signer, signer.destination_id(), ts, 1);
            assert_eq!(
                admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &frame, NOW_S),
                Err(WormholeIngressReject::StaleOrMissingSosTimestamp),
                "timestamp {ts}"
            );
        }
        assert!(sos_cache.is_empty(), "rejected frames never record a digest");
    }

    #[test]
    fn m04_and_new_gw5_wormhole_bulletin_verifies_ed25519_and_never_evicts_sos_digests() {
        let auth = trusted_authority();
        let untrusted = IdentityKeypair::from_seed([0x99; 32]);
        let trusted = [auth.ed25519_public_bytes()];
        let mut sos_cache = SosDigestCache::new(4);
        let mut bull_cache = SosDigestCache::new(4);
        let issued = NOW_S as u32 - 60;

        let signer = IdentityKeypair::from_seed([0x61; 32]);
        let sos = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 1);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &sos, NOW_S),
            Ok(())
        );

        // NEW-GW-5: Untrusted / forged Ed25519 bulletin signer is rejected BEFORE touching `bull_cache`!
        let untrusted_bull = bulletin_frame_by(&untrusted, issued, 7200, 1);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &untrusted_bull, NOW_S),
            Err(WormholeIngressReject::InvalidBulletinSignature)
        );
        assert!(bull_cache.is_empty());

        assert_eq!(
            admit_wormhole_broadcast(
                &mut sos_cache,
                &mut bull_cache,
                &trusted,
                &bulletin_frame_by(&auth, issued, 7200, 1),
                NOW_S
            ),
            Ok(())
        );
        assert_eq!(
            admit_wormhole_broadcast(
                &mut sos_cache,
                &mut bull_cache,
                &trusted,
                &bulletin_frame_by(&auth, issued, 7200, 2),
                NOW_S
            ),
            Err(WormholeIngressReject::ReplayedPayload)
        );

        // NEW-GW-5: Flooding `bull_cache` beyond its capacity (10 distinct bulletins > cap 4) NEVER evicts `sos` from `sos_cache`!
        for i in 0..10u32 {
            let b = SignedBulletin::sign_new(&auth, issued + i, 7200, &format!("Bulletin #{i}"));
            let bf = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::Bulletin,
                5,
                FrameFlags::NONE,
                0,
                DestinationId::BROADCAST,
                auth.destination_id(),
                100 + i,
                b.encode(),
            )
            .unwrap();
            assert_eq!(
                admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &bf, NOW_S + 20),
                Ok(())
            );
        }
        let rewrapped_sos = sos_frame(&signer, signer.destination_id(), NOW_S as u32, 77);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &rewrapped_sos, NOW_S + 30),
            Err(WormholeIngressReject::ReplayedPayload),
            "NEW-GW-5: Bulletin flood must never evict SOS digest from sos_cache!"
        );

        let expired = bulletin_frame_by(&auth, NOW_S as u32 - 7200, 3600, 3);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &expired, NOW_S),
            Err(WormholeIngressReject::BulletinOutsideValidity)
        );
        let future = bulletin_frame_by(&auth, NOW_S as u32 + 2 * SOS_FRESHNESS_WINDOW_S as u32, 3600, 4);
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &future, NOW_S),
            Err(WormholeIngressReject::BulletinOutsideValidity)
        );
        let mut malformed = bulletin_frame_by(&auth, issued, 7200, 5);
        malformed.payload = vec![0x01; 4];
        malformed.header.payload_len = 4;
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &malformed, NOW_S),
            Err(WormholeIngressReject::MalformedBulletin)
        );
        let ack = WireFrame::decode(&forwarded_ack(0x51, 9)).unwrap();
        let before = sos_cache.len();
        assert_eq!(
            admit_wormhole_broadcast(&mut sos_cache, &mut bull_cache, &trusted, &ack, NOW_S),
            Ok(())
        );
        assert_eq!(sos_cache.len(), before);
    }
}
