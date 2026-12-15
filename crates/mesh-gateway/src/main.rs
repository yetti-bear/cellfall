mod hazard_feeds;
mod meshtastic_bridge;
mod sms_relay;
mod wormhole;

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::connect_info::ConnectInfo;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{
    compute_destination_id, open_signed_message, seal_signed_message, verify_ws_registration,
    AnnouncePayload, IdentityKeypair, PhoneAttestationCert, SignedBulletin,
    DEFAULT_PUBLIC_POW_BITS, WS_REGISTRATION_DOMAIN, WS_REGISTRATION_NONCE_LEN,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    sos_dedup_digest, sos_timestamp_acceptable, DestinationId, FrameFlags, FrameHeader, FrameType,
    QoSClass, SosDigestCache, TriageCheckIn, WireFrame, LORA_MAX_FRAME_LEN, PROTOCOL_VERSION,
    SOS_DIGEST_CACHE_MAX,
};
use rand::RngCore;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::hazard_feeds::{sign_compact_bulletin, HazardBulletin};
use crate::meshtastic_bridge::{cellfall_sos_to_meshtastic_serial, meshtastic_serial_to_text};
use crate::sms_relay::{
    client_net_key, verify_signed_sms_request, OutboundSmsRecord, SmsCheckInRelay, MAX_SMS_PER_HOUR,
};
use crate::wormhole::{
    admit_wormhole_broadcast, prepare_wormhole_forward, seal_lora_udp_body_directed,
    seal_wormhole_envelope, LoraUdpDirection, WormholeReplayState, LORA_UDP_AUTH_PREFIX_LEN,
    WORMHOLE_REPLAY_STATE_FILE,
};

type RfOutboundItem = (Vec<u8>, Option<oneshot::Sender<bool>>);

/// Maximum concurrent `/ws` sessions (`P2-07` anti-exhaustion cap).
pub const MAX_ACTIVE_WS_CONNECTIONS: usize = 64;
/// Maximum concurrent `/ws` + `/ws/wormhole` sessions per client network: one IPv4 address (`/32`) or one
/// IPv6 `/64`, normalized by `client_net_key` (`H-5`, `P-16`).
pub const MAX_WS_PER_IP: usize = 4;
/// Maximum time allowed for a new `/ws` connection to complete `register_portal_client` (`H-5`).
pub const WS_REGISTER_DEADLINE: Duration = Duration::from_secs(10);
/// Maximum idle time in seconds on `/ws` and `/ws/wormhole` before disconnection (`H-5`, `P-16`).
pub const WS_IDLE_TIMEOUT_S: u64 = 120;
/// `WS_IDLE_TIMEOUT_S` as a `Duration` (`H-5`).
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(WS_IDLE_TIMEOUT_S);
/// Maximum WebSocket text/frame size (`16 KiB`, `P2-07`, `M-13`).
pub const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024;
/// Minimum required byte length for `CELLFALL_SMS_WEBHOOK_SECRET` (`32 B`, `P2-30`).
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
/// Maximum authenticated inbound SMS webhook requests per 60-second window (`P2-30`, `M-plus`).
pub const MAX_WEBHOOK_REQS_PER_MINUTE: usize = 30;
/// Strict Content-Security-Policy applied to all Captive-Portal HTTP responses; the single shared value
/// lives in `mesh-core` (`L-01`, `P2-12`).
pub const PORTAL_CSP_HEADER: &str = mesh_core::CAPTIVE_PORTAL_CSP_VALUE;
/// Fixed `tx_sms_relay` reply message for every authentication failure (`L-24b`): sender mismatch, key or
/// signature encoding, signature, timestamp and PoW failures are indistinguishable to the client.
pub const SMS_AUTH_REJECTED: &str = "sms_auth_rejected";
/// SMS provider HTTP `POST` deadline covering connect, TLS handshake and response status (`H-2`, `N-14`).
pub const SMS_PROVIDER_TIMEOUT_S: u64 = 8;
/// Maximum SMS provider response bytes read while looking for the HTTP status line (`H-2`, `N-14`).
pub const MAX_SMS_PROVIDER_RESPONSE_HEAD_BYTES: usize = 1024;
/// Wormhole PSK file inside the gateway state directory (`M-13`).
pub const WORMHOLE_PSK_FILE: &str = "wormhole.psk";
/// Environment variable carrying an explicit 64-hex wormhole PSK (`M-13`).
pub const WORMHOLE_PSK_ENV: &str = "CELLFALL_WORMHOLE_PSK_HEX";
/// Local bind address of `--lora-udp` when the spec names only the peer (`N-3`).
pub const DEFAULT_LORA_UDP_BIND: &str = "127.0.0.1:19160";

/// RFC 1055 SLIP (`0xC0`) framing with mandatory 2-byte big-endian `CRC-16/CCITT-FALSE` (`init = 0xFFFF`, `poly = 0x1021`)
/// trailer interoperable byte-for-byte with `node-esp32s3-portal` (`heltec_v3.rs`, `L-02`, `P2-13`, `§112 #13`).
pub mod slip {
    use super::LORA_MAX_FRAME_LEN;

    pub const END: u8 = 0xC0;
    pub const ESC: u8 = 0xDB;
    pub const ESC_END: u8 = 0xDC;
    pub const ESC_ESC: u8 = 0xDD;
    pub const CRC_TRAILER_BYTES: usize = 2;
    pub const MAX_DECODED_BYTES: usize = LORA_MAX_FRAME_LEN + CRC_TRAILER_BYTES;

    pub const fn crc16_ccitt_false(bytes: &[u8]) -> u16 {
        let mut crc: u16 = 0xFFFF;
        let mut i = 0;
        while i < bytes.len() {
            crc ^= (bytes[i] as u16) << 8;
            let mut bit = 0;
            while bit < 8 {
                if (crc & 0x8000) != 0 {
                    crc = (crc << 1) ^ 0x1021;
                } else {
                    crc <<= 1;
                }
                bit += 1;
            }
            i += 1;
        }
        crc
    }

    #[inline]
    fn push_escaped(out: &mut Vec<u8>, b: u8) {
        match b {
            END => {
                out.push(ESC);
                out.push(ESC_END);
            }
            ESC => {
                out.push(ESC);
                out.push(ESC_ESC);
            }
            other => out.push(other),
        }
    }

    pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
        let crc = crc16_ccitt_false(payload).to_be_bytes();
        let mut out = Vec::with_capacity(payload.len() + 10);
        out.push(END);
        for &b in payload {
            push_escaped(&mut out, b);
        }
        push_escaped(&mut out, crc[0]);
        push_escaped(&mut out, crc[1]);
        out.push(END);
        out
    }

    pub struct SlipDecoder {
        buf: Vec<u8>,
        in_escape: bool,
        overflowed: bool,
        max_decoded: usize,
    }

    impl Default for SlipDecoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SlipDecoder {
        pub fn new() -> Self {
            Self::with_max_decoded(MAX_DECODED_BYTES)
        }

        /// Decoder accepting up to `max_decoded` bytes (body + CRC trailer) per frame, for links whose
        /// body carries an authentication prefix ahead of the radio frame (`N-3`).
        pub fn with_max_decoded(max_decoded: usize) -> Self {
            Self {
                buf: Vec::with_capacity(max_decoded),
                in_escape: false,
                overflowed: false,
                max_decoded,
            }
        }

        pub fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
            match byte {
                END => {
                    let valid = !self.overflowed
                        && !self.in_escape
                        && self.buf.len() > CRC_TRAILER_BYTES
                        && self.buf.len() <= self.max_decoded;
                    let out = if valid {
                        let body_len = self.buf.len() - CRC_TRAILER_BYTES;
                        let rx_crc =
                            u16::from_be_bytes([self.buf[body_len], self.buf[body_len + 1]]);
                        let body = &self.buf[..body_len];
                        if crc16_ccitt_false(body) == rx_crc {
                            Some(body.to_vec())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    self.buf.clear();
                    self.in_escape = false;
                    self.overflowed = false;
                    out
                }
                ESC => {
                    if self.in_escape {
                        self.overflowed = true;
                    } else {
                        self.in_escape = true;
                    }
                    None
                }
                b => {
                    let decoded = if self.in_escape {
                        self.in_escape = false;
                        match b {
                            ESC_END => END,
                            ESC_ESC => ESC,
                            _ => {
                                self.overflowed = true;
                                return None;
                            }
                        }
                    } else {
                        b
                    };
                    if !self.overflowed {
                        if self.buf.len() < self.max_decoded {
                            self.buf.push(decoded);
                        } else {
                            self.overflowed = true;
                        }
                    }
                    None
                }
            }
        }
    }
}

/// Per-connection token bucket preventing radio injection floods on `/ws` (`H-1`).
struct WsTokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl WsTokenBucket {
    const CAPACITY: f64 = 6.0;
    const REFILL_PER_SEC: f64 = 0.5; // 1 frame per 2s sustained

    fn new() -> Self {
        Self {
            tokens: Self::CAPACITY,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * Self::REFILL_PER_SEC).min(Self::CAPACITY);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Scoped push event so sensitive messages (`inbound_sms_reply`) reach ONLY the bound recipient (`H-8`).
#[derive(Debug, Clone)]
struct PortalPushEvent {
    target_dest: Option<DestinationId>,
    payload_json: String,
}

struct SimulatedMeshPeer {
    alias: String,
    identity: IdentityKeypair,
    hops: u8,
    snr_db: i8,
    trust_tier: &'static str,
    phone_hint: Option<&'static str>,
    cert_hex: Option<String>,
}

#[derive(Debug, Clone)]
struct DiscoveredLivePeer {
    dest_hex: String,
    alias: String,
    ed25519_hex: String,
    x25519_hex: String,
    hops: u8,
    snr_db: i8,
    announce_seq: u32,
    last_seen_s: u64,
}

struct GatewayState {
    portal_dir: PathBuf,
    demo_mode: bool,
    default_senior_mode: bool,
    webhook_secret: String,
    wormhole_psk: [u8; 32],
    sms_provider_url: Option<String>,
    trust_root: IdentityKeypair,
    gateway_key: IdentityKeypair,
    peers: Vec<SimulatedMeshPeer>,
    live_peers: Vec<DiscoveredLivePeer>,
    sms_relay: SmsCheckInRelay,
    bulletins: Vec<HazardBulletin>,
    pkt_seq: u32,
    webhook_timestamps: VecDeque<u64>,
    injected_dedup: VecDeque<((DestinationId, u32), u64)>,
    in_flight_injected: HashSet<(DestinationId, u32)>,
    in_flight_sos_digests: HashSet<[u8; 16]>,
    /// Gateway-owned 24 h SOS payload digest cache shared by client SOS ingress (`N-1`) and wormhole ingress (`M-04`).
    sos_digests: SosDigestCache,
    /// Dedicated 24 h Bulletin payload digest cache isolated from `sos_digests` so bulletins never evict `P0_SOS` (`NEW-GW-5`).
    bulletin_digests: SosDigestCache,
    hardware_battery_volts: Option<String>,
}

#[derive(Clone)]
struct GatewayApp {
    state: Arc<Mutex<GatewayState>>,
    active_ws: Arc<AtomicUsize>,
    per_ip_ws: Arc<Mutex<HashMap<IpAddr, usize>>>,
    next_conn_id: Arc<AtomicU64>,
    /// Sender sequences and per-sender receive windows shared by every wormhole socket and `--lora-udp` (`M-13`, `N-3`, `NEW-GW-4`).
    wormhole_replay: Arc<Mutex<WormholeReplayState>>,
    /// Durable state directory for synchronous fail-closed replay persistence (`NEW-GW-3`); `None` in `--demo-mode`.
    wormhole_state_dir: Option<PathBuf>,
    rf_link_attached: Arc<AtomicBool>,
    wormhole_connected: Arc<AtomicBool>,
    authenticated_wormhole_peers: Arc<AtomicUsize>,
    rf_tx: Option<mpsc::Sender<RfOutboundItem>>,
    wormhole_tx: broadcast::Sender<Vec<u8>>,
    portal_push_tx: broadcast::Sender<PortalPushEvent>,
}

impl GatewayApp {
    fn lock_wormhole_replay(&self) -> MutexGuard<'_, WormholeReplayState> {
        self.wormhole_replay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn persist_replay_candidate(&self, candidate: &WormholeReplayState) -> bool {
        match self.wormhole_state_dir {
            None => true,
            Some(ref dir) => save_wormhole_replay_state(dir, candidate).is_ok(),
        }
    }

    /// Allocates and persists the next WAN wormhole sender sequence (`M-13`, `NEW-GW-3`); fails closed (`None`) if persistence fails.
    fn allocate_wormhole_tx_seq(&self) -> Option<u64> {
        let mut replay = self.lock_wormhole_replay();
        let mut candidate = (*replay).clone();
        let seq = candidate.allocate_tx_seq();
        if !self.persist_replay_candidate(&candidate) {
            return None;
        }
        *replay = candidate;
        Some(seq)
    }

    /// Allocates and persists the next per-link `--lora-udp` sender sequence (`NEW-GW-3`, `NEW-GW-4`); fails closed (`None`) on save error.
    fn allocate_lora_udp_tx_seq(&self) -> Option<u64> {
        let mut replay = self.lock_wormhole_replay();
        let mut candidate = (*replay).clone();
        let seq = candidate.allocate_lora_udp_tx_seq();
        if !self.persist_replay_candidate(&candidate) {
            return None;
        }
        *replay = candidate;
        Some(seq)
    }

    /// Verifies an inbound wormhole envelope and persists the advanced replay window BEFORE accepting (`M-13`, `NEW-GW-3`).
    fn accept_inbound_wormhole_json(
        &self,
        txt: &str,
        psk: &[u8; 32],
        now_s: u64,
    ) -> Option<Vec<u8>> {
        let mut replay = self.lock_wormhole_replay();
        let mut candidate = (*replay).clone();
        let raw = verify_inbound_wormhole_json(txt, psk, &mut candidate, now_s)?;
        if !self.persist_replay_candidate(&candidate) {
            return None;
        }
        *replay = candidate;
        Some(raw)
    }

    /// Opens an authenticated `ModemToGateway` `--lora-udp` SLIP body and persists the advanced replay window BEFORE accepting (`N-3`, `NEW-GW-3`, `NEW-GW-4`).
    fn accept_lora_udp_body(&self, psk: &[u8; 32], body: &[u8], now_s: u64) -> Option<Vec<u8>> {
        let mut replay = self.lock_wormhole_replay();
        let mut candidate = (*replay).clone();
        let raw = candidate.open_lora_udp(psk, body, now_s).ok()?.to_vec();
        if !self.persist_replay_candidate(&candidate) {
            return None;
        }
        *replay = candidate;
        Some(raw)
    }

    fn mark_wormhole_peer_authenticated(&self) {
        self.authenticated_wormhole_peers
            .fetch_add(1, Ordering::AcqRel);
        self.wormhole_connected.store(true, Ordering::Release);
    }

    fn mark_wormhole_peer_disconnected(&self) {
        let prev = self
            .authenticated_wormhole_peers
            .fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            self.wormhole_connected.store(false, Ordering::Release);
        }
    }

    fn has_authenticated_wormhole_peer(&self) -> bool {
        self.authenticated_wormhole_peers.load(Ordering::Acquire) > 0
    }
}

struct WsConnectionGuard {
    counter: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    /// `client_net_key` of the peer address: the `/32` IPv4 address or the IPv6 `/64` (`H-5`).
    client_net: IpAddr,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        let mut map = self
            .per_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cnt) = map.get_mut(&self.client_net) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(&self.client_net);
            }
        }
    }
}

fn unix_now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_796_972_000)
}

fn unix_current_day() -> u16 {
    ((unix_now_s() / 86_400) & 0xFFFF) as u16
}

fn lock_state(st: &Mutex<GatewayState>) -> MutexGuard<'_, GatewayState> {
    st.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim();
    if clean.len() % 2 != 0 {
        return None;
    }
    let mut v = Vec::with_capacity(clean.len() / 2);
    for chunk in clean.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        v.push((hi << 4) | lo);
    }
    Some(v)
}

fn safe_truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Resolves a durable production state directory OUTSIDE `target/` so `cargo clean` never wipes keys (`P2-31`).
fn default_production_state_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("CELLFALL_STATE_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("cellfall").join("gateway-state");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("cellfall")
                .join("gateway-state");
        }
    }
    PathBuf::from("/var/lib/cellfall/gateway-state")
}

/// Atomically writes a `0600` secret file without any world-readable TOCTOU window (`P2-31`),
/// only `chmod 0700`s directories created by us (`L-22`), `fsync`s the parent directory after rename (`L-22`),
/// and fails closed if an existing key file or env var is malformed (`P2-L9`).
fn load_or_create_sealed_seed(
    state_dir: &Path,
    filename: &str,
    env_var: &str,
) -> Result<[u8; 32], String> {
    if let Ok(hex_val) = std::env::var(env_var) {
        let vec = from_hex(&hex_val)
            .ok_or_else(|| format!("{env_var} contains invalid hex (refusing fallback)"))?;
        if vec.len() != 32 {
            return Err(format!(
                "{env_var} must decode to exactly 32 bytes (64 hex chars), got {} bytes",
                vec.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&vec);
        return Ok(arr);
    }

    let dir_existed = state_dir.exists();
    if !dir_existed {
        std::fs::create_dir_all(state_dir).map_err(|e| {
            format!("failed creating gateway state dir {}: {e}", state_dir.display())
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    let key_path = state_dir.join(filename);
    if key_path.exists() {
        let existing = std::fs::read_to_string(&key_path).map_err(|e| {
            format!(
                "failed reading existing sealed key {}: {e}",
                key_path.display()
            )
        })?;
        let vec = from_hex(&existing).ok_or_else(|| {
            format!(
                "corrupt hex in sealed key {} — refusing to overwrite production identity",
                key_path.display()
            )
        })?;
        if vec.len() != 32 {
            return Err(format!(
                "invalid seed length ({} B != 32 B) in {} — refusing to overwrite",
                vec.len(),
                key_path.display()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&vec);
        return Ok(arr);
    }

    let fresh: [u8; 32] = rand::random();
    let tmp_path = state_dir.join(format!(".{filename}.tmp.{}", rand::random::<u32>()));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed creating temp key {}: {e}", tmp_path.display()))?;
        f.write_all(to_hex(&fresh).as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("failed writing temp key {}: {e}", tmp_path.display()))?;
    }
    std::fs::rename(&tmp_path, &key_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("failed atomic key rename to {}: {e}", key_path.display())
    })?;
    #[cfg(unix)]
    if let Ok(dir_handle) = std::fs::File::open(state_dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(fresh)
}

fn load_or_create_webhook_secret(state_dir: &Path, demo_mode: bool) -> Result<String, String> {
    if let Ok(secret) = std::env::var("CELLFALL_SMS_WEBHOOK_SECRET") {
        if secret.trim().len() < MIN_WEBHOOK_SECRET_BYTES {
            return Err(format!(
                "CELLFALL_SMS_WEBHOOK_SECRET must be >= {MIN_WEBHOOK_SECRET_BYTES} bytes (got {} B, P2-30)",
                secret.trim().len()
            ));
        }
        return Ok(secret.trim().to_string());
    }
    if demo_mode {
        let ephemeral: [u8; 32] = rand::random();
        return Ok(to_hex(&ephemeral));
    }
    let secret_bytes = load_or_create_sealed_seed(
        state_dir,
        "sms_webhook.secret",
        "CELLFALL_SMS_WEBHOOK_SECRET_HEX",
    )?;
    Ok(to_hex(&secret_bytes))
}

/// Where the wormhole PSK may come from (`M-13`). Deliberately not `Debug`: it can hold key material.
#[derive(Clone, Default)]
struct WormholePskConfig {
    /// `--wormhole-psk-hex`.
    cli_hex: Option<String>,
    /// `CELLFALL_WORMHOLE_PSK_HEX`.
    env_hex: Option<String>,
    /// At least one `--wormhole-peer` is configured.
    peers_configured: bool,
    /// `--allow-ephemeral-dev-psk`.
    allow_ephemeral_dev_psk: bool,
}

fn parse_psk_hex(hex_str: &str, source: &str) -> Result<[u8; 32], String> {
    let raw = from_hex(hex_str).ok_or_else(|| format!("{source} contains invalid hex"))?;
    if raw.len() != 32 {
        return Err(format!(
            "{source} must be 32 bytes (64 hex chars), got {} B",
            raw.len()
        ));
    }
    let mut psk = [0u8; 32];
    psk.copy_from_slice(&raw);
    Ok(psk)
}

/// Resolves the wormhole PSK (`M-13`). With `--wormhole-peer` configured, startup requires an explicit key:
/// `--wormhole-psk-hex`, `CELLFALL_WORMHOLE_PSK_HEX`, or an existing `wormhole.psk` in the state directory.
/// A generated key is refused unless `--allow-ephemeral-dev-psk` is given, which uses an in-memory key for
/// that run only and logs a warning. Without peers the previous behaviour is kept.
fn resolve_wormhole_psk(
    cfg: &WormholePskConfig,
    state_dir: &Path,
    demo_mode: bool,
) -> Result<[u8; 32], String> {
    if let Some(ref hex_str) = cfg.cli_hex {
        return parse_psk_hex(hex_str, "--wormhole-psk-hex");
    }
    if let Some(ref hex_str) = cfg.env_hex {
        return parse_psk_hex(hex_str, WORMHOLE_PSK_ENV);
    }
    let psk_path = state_dir.join(WORMHOLE_PSK_FILE);
    if !demo_mode && psk_path.exists() {
        return load_or_create_sealed_seed(state_dir, WORMHOLE_PSK_FILE, WORMHOLE_PSK_ENV);
    }
    if cfg.peers_configured {
        if !cfg.allow_ephemeral_dev_psk {
            return Err(format!(
                "--wormhole-peer is configured but no explicit wormhole PSK exists (pass --wormhole-psk-hex, set {WORMHOLE_PSK_ENV}, or provision {}); refusing to start with a generated key (M-13)",
                psk_path.display()
            ));
        }
        eprintln!(
            "WARNING: --allow-ephemeral-dev-psk: using a random in-memory wormhole PSK for this run only. \
             Peers cannot authenticate to it and it is lost on restart. Development use only (M-13)."
        );
        return Ok(rand::random());
    }
    if demo_mode {
        return Ok(rand::random());
    }
    load_or_create_sealed_seed(state_dir, WORMHOLE_PSK_FILE, WORMHOLE_PSK_ENV)
}

/// Atomically replaces `state_dir/filename` (`M-13`): `0600` temp file created with `create_new`, write,
/// `fsync`, `rename`, then `fsync` of the directory. A failed step removes the temp file.
fn write_state_file_atomic(
    state_dir: &Path,
    filename: &str,
    contents: &[u8],
) -> Result<(), String> {
    if !state_dir.exists() {
        std::fs::create_dir_all(state_dir).map_err(|e| {
            format!(
                "failed creating gateway state dir {}: {e}",
                state_dir.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let final_path = state_dir.join(filename);
    let tmp_path = state_dir.join(format!(".{filename}.tmp.{}", rand::random::<u32>()));
    let written = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(contents)?;
        f.sync_all()?;
        std::fs::rename(&tmp_path, &final_path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "failed atomically writing {}: {e}",
            final_path.display()
        ));
    }
    #[cfg(unix)]
    if let Ok(dir_handle) = std::fs::File::open(state_dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// Loads `wormhole_replay_state.json` (`M-13`). A missing file starts fresh; an unreadable or malformed
/// file is an error, so replay protection never silently resets.
fn load_wormhole_replay_state(state_dir: &Path) -> Result<WormholeReplayState, String> {
    let path = state_dir.join(WORMHOLE_REPLAY_STATE_FILE);
    let txt = match std::fs::read_to_string(&path) {
        Ok(txt) => txt,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WormholeReplayState::new());
        }
        Err(e) => return Err(format!("failed reading {}: {e}", path.display())),
    };
    let v: Value = serde_json::from_str(&txt)
        .map_err(|e| format!("corrupt JSON in {}: {e}", path.display()))?;
    WormholeReplayState::from_json(&v).map_err(|e| format!("{}: {e}", path.display()))
}

fn save_wormhole_replay_state(state_dir: &Path, state: &WormholeReplayState) -> Result<(), String> {
    let body = serde_json::to_vec(&state.to_json())
        .map_err(|e| format!("wormhole replay state serialize error: {e}"))?;
    write_state_file_atomic(state_dir, WORMHOLE_REPLAY_STATE_FILE, &body)
}

/// Startup replay state (`M-13`, `NEW-GW-3`): production loads the persisted file, advances the sender
/// sequences by `WORMHOLE_TX_SEQ_RESTART_GAP` and writes it back before any envelope is sent (a write failure
/// is fatal); `--demo-mode` keeps it in memory only. Subsequent sequence allocations and accepted envelopes
/// are persisted synchronously before commit.
fn prepare_wormhole_replay_state(
    state_dir: &Path,
    demo_mode: bool,
) -> Result<WormholeReplayState, String> {
    if demo_mode {
        return Ok(WormholeReplayState::new());
    }
    let mut state = load_wormhole_replay_state(state_dir)?;
    state.resume_after_restart();
    save_wormhole_replay_state(state_dir, &state)?;
    Ok(state)
}

/// Parsed SMS provider endpoint (`N-14`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SmsProviderEndpoint {
    tls: bool,
    /// Host for DNS and TLS server-name checks (IPv6 without brackets).
    host: String,
    port: u16,
    /// Authority exactly as configured, used for the `Host` header.
    authority: String,
    path: String,
}

/// SMS provider URL policy (`N-14`): `https://` for any host; plaintext `http://` only for `127.0.0.1`,
/// `localhost` or `[::1]`. Any other scheme, user-info, or control/whitespace character is refused.
fn parse_sms_provider_url(url: &str) -> Result<SmsProviderEndpoint, String> {
    let trimmed = url.trim();
    let (tls, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err("Unsupported SMS provider URL scheme (use https://, or http:// to 127.0.0.1, localhost or [::1]) (N-14)".into());
    };
    if rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("SMS provider URL contains whitespace or control characters".into());
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("SMS provider URL missing host".into());
    }
    if authority.contains('@') {
        return Err("SMS provider URL must not carry user-info".into());
    }
    let (host, port_str) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (inner, after) = bracketed
            .split_once(']')
            .ok_or_else(|| "SMS provider URL has an unterminated IPv6 literal".to_string())?;
        let port_str = match after {
            "" => None,
            p => Some(
                p.strip_prefix(':')
                    .ok_or_else(|| "SMS provider URL has an invalid port".to_string())?,
            ),
        };
        (inner, port_str)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if host.is_empty() || (!authority.starts_with('[') && host.contains(':')) {
        return Err("SMS provider URL has an invalid host".into());
    }
    let port = match port_str {
        None => {
            if tls {
                443
            } else {
                80
            }
        }
        Some(p) => p
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| format!("SMS provider URL has an invalid port '{p}'"))?,
    };
    let host_lc = host.to_ascii_lowercase();
    if !tls && !matches!(host_lc.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return Err(format!(
            "plaintext http:// SMS provider host '{host}' is not loopback; use https:// (N-14)"
        ));
    }
    Ok(SmsProviderEndpoint {
        tls,
        host: host_lc,
        port,
        authority: authority.to_string(),
        path: path.to_string(),
    })
}

/// rustls client with the `ring` provider, safe default protocol versions and the webpki root set (`N-14`).
///
/// rustls 0.23.48+ marks `ring::default_provider` deprecated because the `ring` backend offers no
/// post-quantum hybrid key exchange (X25519MLKEM768). The classical suites it does offer (TLS 1.3/1.2 with
/// X25519/P-256/P-384 ECDHE and certificate verification against the webpki roots) are what this
/// provider-egress path requires today; moving to the `aws-lc-rs` backend for hybrid key exchange is a
/// separate dependency decision and is tracked as such, so the deprecation is acknowledged here only.
fn sms_provider_tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    use tokio_rustls::rustls;
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("SMS provider TLS configuration error: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// Writes one HTTP/1.1 request and returns the response status code (`H-2`): reads until the status line
/// is complete, the peer closes, or `MAX_SMS_PROVIDER_RESPONSE_HEAD_BYTES` is reached.
async fn exchange_sms_provider_http<S>(stream: &mut S, request: &[u8]) -> Result<u16, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(request)
        .await
        .map_err(|e| format!("SMS provider write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SMS provider flush failed: {e}"))?;

    let mut head = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    while !head.windows(2).any(|w| w == b"\r\n")
        && head.len() < MAX_SMS_PROVIDER_RESPONSE_HEAD_BYTES
    {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("SMS provider read failed: {e}"))?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..n]);
    }
    if head.is_empty() {
        return Err("SMS provider closed connection without HTTP status".into());
    }
    let head_txt = String::from_utf8_lossy(&head);
    let status_line = head_txt.lines().next().unwrap_or("");
    Ok(status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0))
}

/// Real async HTTP/1.1 `POST` dispatcher for carrier/Starlink SMS provider webhooks (`H-2`, `N-14`).
/// `https://` providers are reached over TLS (rustls + webpki roots); plaintext `http://` is accepted only
/// for `127.0.0.1`, `localhost` or `[::1]` and connects only to loopback addresses. Succeeds (`Ok(())`)
/// strictly on HTTP `2xx` responses within `timeout_dur`.
pub async fn post_sms_to_provider_http(
    provider_url: &str,
    rec: &OutboundSmsRecord,
    timeout_dur: Duration,
) -> Result<(), String> {
    let endpoint = parse_sms_provider_url(provider_url)?;
    let body_bytes = serde_json::to_vec(&json!({
        "to": rec.to_phone,
        "text": rec.formatted_sms,
        "replyCode": rec.reply_code,
        "fromMeshDest": rec.from_node,
        "encoding": rec.encoding,
    }))
    .map_err(|e| format!("JSON serialize error: {e}"))?;

    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        endpoint.path,
        endpoint.authority,
        body_bytes.len()
    )
    .into_bytes();
    request.extend_from_slice(&body_bytes);

    let code = tokio::time::timeout(timeout_dur, async move {
        if endpoint.tls {
            let connector = sms_provider_tls_connector()?;
            let server_name =
                tokio_rustls::rustls::pki_types::ServerName::try_from(endpoint.host.clone())
                    .map_err(|e| format!("SMS provider host is not a valid TLS name: {e}"))?;
            let tcp = tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port))
                .await
                .map_err(|e| {
                    format!("SMS provider connect failed ({}): {e}", endpoint.authority)
                })?;
            let mut tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("SMS provider TLS handshake failed: {e}"))?;
            exchange_sms_provider_http(&mut tls, &request).await
        } else {
            // N-14: plaintext is only ever sent to a loopback address, whatever the name resolves to.
            let loopback: Vec<SocketAddr> =
                tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
                    .await
                    .map_err(|e| {
                        format!("SMS provider resolve failed ({}): {e}", endpoint.authority)
                    })?
                    .filter(|addr| addr.ip().is_loopback())
                    .collect();
            if loopback.is_empty() {
                return Err(format!(
                    "plaintext SMS provider {} did not resolve to a loopback address (N-14)",
                    endpoint.authority
                ));
            }
            let mut tcp = tokio::net::TcpStream::connect(&loopback[..])
                .await
                .map_err(|e| {
                    format!("SMS provider connect failed ({}): {e}", endpoint.authority)
                })?;
            exchange_sms_provider_http(&mut tcp, &request).await
        }
    })
    .await
    .map_err(|_| "SMS provider HTTP POST timed out".to_string())??;

    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(format!("SMS provider rejected dispatch (HTTP {code})"))
    }
}

impl GatewayState {
    fn try_new_with_psk(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
        sms_provider_url: Option<String>,
        wormhole_psk_cfg: &WormholePskConfig,
    ) -> Result<Self, String> {
        // N-14: a plaintext provider URL off loopback is a startup error, checked before any key material.
        if let Some(ref url) = sms_provider_url {
            parse_sms_provider_url(url)?;
        }
        let now_s = unix_now_s();
        let today = unix_current_day();

        let (trust_root, gateway_key) = if demo_mode {
            (
                IdentityKeypair::from_seed(rand::random()),
                IdentityKeypair::from_seed(rand::random()),
            )
        } else {
            let trust_root_seed = load_or_create_sealed_seed(
                &state_dir,
                "trust_root.seed",
                "CELLFALL_TRUST_ROOT_HEX",
            )?;
            let gateway_seed = load_or_create_sealed_seed(
                &state_dir,
                "gateway_node.seed",
                "CELLFALL_GATEWAY_KEY_HEX",
            )?;
            (
                IdentityKeypair::from_seed(trust_root_seed),
                IdentityKeypair::from_seed(gateway_seed),
            )
        };

        let webhook_secret = load_or_create_webhook_secret(&state_dir, demo_mode)?;
        let wormhole_psk = resolve_wormhole_psk(wormhole_psk_cfg, &state_dir, demo_mode)?;

        let (peers, bulletins, hardware_battery_volts) = if demo_mode {
            let maya_id = IdentityKeypair::from_seed(rand::random());
            let maya_salt: [u8; 16] = rand::random();
            let maya_cert = PhoneAttestationCert::issue_with_salt(
                &trust_root,
                maya_salt,
                "(503) 555-0142",
                maya_id.ed25519_public_bytes(),
                maya_id.x25519_public_bytes(),
                today.saturating_sub(1),
                today.saturating_add(90),
            )
            .unwrap();

            let shelter_id = IdentityKeypair::from_seed(rand::random());
            let dan_id = IdentityKeypair::from_seed(rand::random());

            let demo_peers = vec![
                SimulatedMeshPeer {
                    alias: "[DEMO] Maya Lin (Family)".into(),
                    identity: maya_id,
                    hops: 3,
                    snr_db: 4,
                    trust_tier: "VerifiedAttested",
                    phone_hint: Some("(503) 555-0142"),
                    cert_hex: Some(to_hex(&maya_cert.encode())),
                },
                SimulatedMeshPeer {
                    alias: "[DEMO] Lincoln High Shelter".into(),
                    identity: shelter_id,
                    hops: 2,
                    snr_db: 9,
                    trust_tier: "VerifiedDirect",
                    phone_hint: Some("Simulated Red Cross / City Shelter"),
                    cert_hex: None,
                },
                SimulatedMeshPeer {
                    alias: "[DEMO] Dan (Neighbor — Apt 4B)".into(),
                    identity: dan_id,
                    hops: 1,
                    snr_db: -3,
                    trust_tier: "UnverifiedEmergency",
                    phone_hint: None,
                    cert_hex: None,
                },
            ];

            let issued_u32 = (now_s & 0xFFFF_FFFF) as u32;
            let demo_bulletins = vec![
                HazardBulletin {
                    bulletin_id: 1,
                    source: "[DEMO] USGS / PNSN".into(),
                    summary: "Simulated M6.8 Crustal Quake drill. Avoid unreinforced masonry."
                        .into(),
                    issued_at: "DRILL".into(),
                    issued_epoch_s: issued_u32,
                    expires_epoch_s: issued_u32.saturating_add(21_600),
                },
                HazardBulletin {
                    bulletin_id: 2,
                    source: "[DEMO] MULTNOMAH EM".into(),
                    summary: "Simulated shelter & potable water drill active at Lincoln High."
                        .into(),
                    issued_at: "DRILL".into(),
                    issued_epoch_s: issued_u32,
                    expires_epoch_s: issued_u32.saturating_add(21_600),
                },
            ];
            let signed_frame = sign_compact_bulletin(&gateway_key, &demo_bulletins[0], 1);
            let decoded_bul = SignedBulletin::decode(&signed_frame.payload).unwrap();
            assert!(decoded_bul
                .verify(&gateway_key.ed25519_public_bytes(), issued_u32)
                .is_ok());
            (demo_peers, demo_bulletins, Some("3.34".into()))
        } else {
            (Vec::new(), Vec::new(), None)
        };

        Ok(Self {
            portal_dir,
            demo_mode,
            default_senior_mode,
            webhook_secret,
            wormhole_psk,
            sms_provider_url,
            trust_root,
            gateway_key,
            peers,
            live_peers: Vec::new(),
            sms_relay: SmsCheckInRelay::new(MAX_SMS_PER_HOUR),
            bulletins,
            pkt_seq: rand::random::<u32>() | 0x1000,
            webhook_timestamps: VecDeque::new(),
            injected_dedup: VecDeque::new(),
            in_flight_injected: HashSet::new(),
            in_flight_sos_digests: HashSet::new(),
            sos_digests: SosDigestCache::new(SOS_DIGEST_CACHE_MAX),
            bulletin_digests: SosDigestCache::new(SOS_DIGEST_CACHE_MAX),
            hardware_battery_volts,
        })
    }

    #[cfg(test)]
    fn try_new(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
        sms_provider_url: Option<String>,
    ) -> Result<Self, String> {
        Self::try_new_with_psk(
            portal_dir,
            state_dir,
            demo_mode,
            default_senior_mode,
            sms_provider_url,
            &WormholePskConfig::default(),
        )
    }

    #[cfg(test)]
    fn new(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
    ) -> Self {
        Self::try_new(portal_dir, state_dir, demo_mode, default_senior_mode, None)
            .expect("valid test GatewayState")
    }

    /// `(source, packet_id)` already relayed within the 10-minute dedup window (`H-1`, `N-1`).
    fn injected_packet_seen(&self, source: DestinationId, packet_id: u32, now_s: u64) -> bool {
        let key = (source, packet_id);
        self.injected_dedup
            .iter()
            .any(|&(k, ts)| k == key && now_s.saturating_sub(ts) <= 600)
    }

    /// Records a relayed `(source, packet_id)` in the bounded 10-minute dedup ring (`H-1`, `N-1`).
    fn record_injected_packet(&mut self, source: DestinationId, packet_id: u32, now_s: u64) {
        while let Some(&(_, ts)) = self.injected_dedup.front() {
            if now_s.saturating_sub(ts) > 600 {
                self.injected_dedup.pop_front();
            } else {
                break;
            }
        }
        if self.injected_dedup.len() >= 1024 {
            self.injected_dedup.pop_front();
        }
        self.injected_dedup.push_back(((source, packet_id), now_s));
    }

    fn ingest_verified_announce(&mut self, frame: &WireFrame, now_s: u64) {
        let Some(body) = frame.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
            return;
        };
        let Ok(ann) = AnnouncePayload::decode(body) else {
            return;
        };
        if ann
            .verify_at_hop(frame.header.source, frame.header.hop_count)
            .is_err()
        {
            return;
        }
        // H-3 & H-4: Only cryptographically verified PoW + Ed25519 + SEAD announces credit maturity!
        self.sms_relay
            .note_verified_identity_seen(frame.header.source, now_s);
        let dest_hex = frame.header.source.to_hex();
        if let Some(existing) = self.live_peers.iter_mut().find(|p| p.dest_hex == dest_hex) {
            if ann.announce_seq > existing.announce_seq
                || now_s.saturating_sub(existing.last_seen_s) > 1800
            {
                existing.alias = ann.alias;
                existing.hops = frame.header.hop_count.saturating_add(1);
                existing.announce_seq = ann.announce_seq;
                existing.last_seen_s = now_s;
            }
            return;
        }
        if self.live_peers.len() >= 256 {
            self.live_peers.remove(0);
        }
        self.live_peers.push(DiscoveredLivePeer {
            dest_hex,
            alias: ann.alias,
            ed25519_hex: to_hex(&ann.ed25519_pub),
            x25519_hex: to_hex(&ann.x25519_pub),
            hops: frame.header.hop_count.saturating_add(1),
            snr_db: 6,
            announce_seq: ann.announce_seq,
            last_seen_s: now_s,
        });
    }
}

/// Validates a client-injected `tx_wire_frame` (`H-1`):
/// - Enforces `<= 220 B` LoRa MTU,
/// - Restricts `FrameType` strictly to `UnicastData | CustodySync | DeliveryAck` (never `Bulletin` or `Announce`!),
/// - Enforces `frame.header.source == registered_client`,
/// - Verifies cryptographic signature or 16-bit PoW appropriate to the frame type.
fn validate_client_tx_wire_frame(
    raw: &[u8],
    registered_client: DestinationId,
    now_s: u64,
) -> Result<WireFrame, &'static str> {
    if raw.len() > LORA_MAX_FRAME_LEN {
        return Err("FrameExceeds220ByteLoRaMtu");
    }
    let wf = WireFrame::decode(raw).map_err(|_| "MalformedWireFrame")?;
    if wf.header.source != registered_client {
        return Err("FrameSourceMismatchWithRegisteredClient");
    }
    match wf.header.frame_type {
        FrameType::UnicastData => {
            if wf.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_none() {
                return Err("MissingOrInvalidMicroPoW");
            }
            Ok(wf)
        }
        FrameType::CustodySync => {
            let req = CustodySyncRequest::decode(wf.payload_without_pow())
                .map_err(|_| "MalformedCustodySync")?;
            if (now_s >= 1_700_000_000 && now_s.abs_diff(req.timestamp_s as u64) > 600)
                || req.verify_frame(&wf) != Ok(wf.header.source)
            {
                return Err("InvalidCustodySyncSignature");
            }
            Ok(wf)
        }
        FrameType::DeliveryAck => {
            let rec = DeliveryAckReceipt::decode(wf.payload_without_pow())
                .map_err(|_| "MalformedDeliveryAck")?;
            if !rec.is_timestamp_sane(now_s)
                || rec
                    .verify_ack_frame(wf.header.source, wf.header.destination)
                    .is_err()
            {
                return Err("InvalidDeliveryAckSignature");
            }
            Ok(wf)
        }
        _ => Err("DisallowedFrameTypeOnPublicSocket"),
    }
}

/// Validates a client-injected `tx_sos_frame` (`H-1`, `M-04`, `P2-34`):
/// - Enforces `<= 220 B` LoRa MTU,
/// - Restricts `FrameType` strictly to `FrameType::SosBroadcast` (`QoSClass::P0Sos`) — never `Bulletin`!,
/// - Enforces `frame.header.source == registered_client`,
/// - Verifies 16-bit header-bound Micro-PoW + `TriageCheckIn` Ed25519 signature + `+/- 3600s` freshness.
fn validate_client_tx_sos_frame(
    raw: &[u8],
    registered_client: DestinationId,
    now_s: u64,
) -> Result<WireFrame, &'static str> {
    if raw.len() > LORA_MAX_FRAME_LEN {
        return Err("SosExceeds220ByteLoRaMtu");
    }
    let wf = WireFrame::decode(raw).map_err(|_| "MalformedWireFrame")?;
    if wf.header.frame_type != FrameType::SosBroadcast || wf.header.qos != QoSClass::P0Sos {
        return Err("DisallowedNonSosFrameType");
    }
    if wf.header.source != registered_client {
        return Err("SosSourceMismatchWithRegisteredClient");
    }
    let Some(body) = wf.verify_pow(DEFAULT_PUBLIC_POW_BITS) else {
        return Err("MissingOrInvalidSosMicroPoW");
    };
    let triage = TriageCheckIn::decode(body).map_err(|_| "MalformedSosPayload")?;
    if !triage.verify_signature(wf.header.source) {
        return Err("InvalidSosEd25519Signature");
    }
    if !sos_timestamp_acceptable(triage.timestamp_s, now_s, true) {
        return Err("StaleSosTimestamp");
    }
    Ok(wf)
}

/// Outcome of one transmit attempt of a validated client frame (`N-1`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ClientTransmitReport {
    rf: bool,
    wormhole: bool,
}

impl ClientTransmitReport {
    fn any(&self) -> bool {
        self.rf || self.wormhole
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientRelayOutcome {
    /// Already relayed: same `(source, packet_id)`, or (SOS) same payload digest. Nothing was transmitted.
    Duplicate,
    /// Transmit attempted; dedup state was recorded only if `report.any()`.
    Relayed(ClientTransmitReport),
}

/// Synchronous validate -> transmit -> commit helper retained for unit testing (`N-1`).
#[cfg(test)]
fn relay_client_frame_once(
    state: &Mutex<GatewayState>,
    frame: &WireFrame,
    track_sos_digest: bool,
    now_s: u64,
    transmit: impl FnOnce() -> ClientTransmitReport,
) -> ClientRelayOutcome {
    let source = frame.header.source;
    let packet_id = frame.header.packet_id;
    let frame_type = frame.header.frame_type;
    let body = frame.payload_without_pow();
    let mut lock = lock_state(state);
    if lock.injected_packet_seen(source, packet_id, now_s)
        || (track_sos_digest && lock.sos_digests.contains(source, frame_type, body, now_s))
    {
        return ClientRelayOutcome::Duplicate;
    }
    let report = transmit();
    if report.any() {
        lock.record_injected_packet(source, packet_id, now_s);
        if track_sos_digest {
            lock.sos_digests.insert(source, frame_type, body, now_s);
        }
    }
    ClientRelayOutcome::Relayed(report)
}

/// Async validate -> reserve -> confirmed-write -> commit for client frames (`N-1`, `NEW-GW-2`):
/// reserves `(source, packet_id)` (and SOS digest) in `in_flight_*` before releasing the mutex, waits for a
/// confirmed serial/UDP write or authenticated wormhole subscriber delivery, and commits permanent dedup ONLY
/// when at least one transport confirmed delivery (rolling back `in_flight_*` on write failure so retries succeed!).
async fn relay_client_frame_once_async(
    app: &GatewayApp,
    raw: &[u8],
    frame: &WireFrame,
    track_sos_digest: bool,
    now_s: u64,
) -> ClientRelayOutcome {
    let source = frame.header.source;
    let packet_id = frame.header.packet_id;
    let frame_type = frame.header.frame_type;
    let body = frame.payload_without_pow();
    let sos_digest = track_sos_digest.then(|| sos_dedup_digest(source, frame_type, body));

    let gw_id = {
        let mut lock = lock_state(&app.state);
        if lock.injected_packet_seen(source, packet_id, now_s)
            || lock.in_flight_injected.contains(&(source, packet_id))
            || (track_sos_digest
                && (lock.sos_digests.contains(source, frame_type, body, now_s)
                    || sos_digest
                        .map(|d| lock.in_flight_sos_digests.contains(&d))
                        .unwrap_or(false)))
        {
            return ClientRelayOutcome::Duplicate;
        }
        lock.in_flight_injected.insert((source, packet_id));
        if let Some(d) = sos_digest {
            lock.in_flight_sos_digests.insert(d);
        }
        lock.gateway_key.destination_id()
    };

    let report = transmit_client_frame(app, raw, frame, gw_id).await;

    {
        let mut lock = lock_state(&app.state);
        lock.in_flight_injected.remove(&(source, packet_id));
        if let Some(d) = sos_digest {
            lock.in_flight_sos_digests.remove(&d);
        }
        if report.any() {
            lock.record_injected_packet(source, packet_id, now_s);
            if track_sos_digest {
                lock.sos_digests.insert(source, frame_type, body, now_s);
            }
        }
    }
    ClientRelayOutcome::Relayed(report)
}

/// Confirmed transmit of a validated client frame onto the radio link and authenticated wormhole subscribers
/// (`N-1`, `NEW-GW-2`). Counts `rf: true` strictly after the serial/UDP bridge confirms write+flush, and counts
/// `wormhole: true` strictly when at least one **authenticated** wormhole subscriber is connected!
async fn transmit_client_frame(
    app: &GatewayApp,
    raw: &[u8],
    frame: &WireFrame,
    gateway_id: DestinationId,
) -> ClientTransmitReport {
    let mut report = ClientTransmitReport::default();
    if app.rf_link_attached.load(Ordering::Acquire) {
        if let Some(ref rf_tx) = app.rf_tx {
            let (ack_tx, ack_rx) = oneshot::channel::<bool>();
            if rf_tx.try_send((raw.to_vec(), Some(ack_tx))).is_ok() {
                report.rf = tokio::time::timeout(Duration::from_secs(2), ack_rx)
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(false);
            }
        }
    }
    if app.has_authenticated_wormhole_peer() {
        if let Some(fwd) = prepare_wormhole_forward(frame, gateway_id) {
            if let Ok(bytes) = fwd.encode() {
                report.wormhole = app.wormhole_tx.send(bytes).is_ok();
            }
        }
    }
    report
}

/// Processes an inbound raw `WireFrame` arriving from either the attached SLIP+CRC16 LoRa radio
/// or a PSK-authenticated WAN wormhole peer (`--wormhole-peer` / `/ws/wormhole`).
fn handle_external_mesh_frame(app: &GatewayApp, raw: &[u8], from_wormhole: bool) {
    let Ok(frame) = WireFrame::decode(raw) else {
        return;
    };
    let now_s = unix_now_s();
    let gw_id = {
        let mut lock = lock_state(&app.state);
        // M-04 & NEW-GW-5: wormhole SosBroadcast and Bulletin frames must pass signature, freshness, and
        // isolated 24 h payload digest caches before reaching the portal or radio.
        if from_wormhole {
            let trusted_signers = [
                lock.gateway_key.ed25519_public_bytes(),
                lock.trust_root.ed25519_public_bytes(),
            ];
            let GatewayState {
                ref mut sos_digests,
                ref mut bulletin_digests,
                ..
            } = *lock;
            if admit_wormhole_broadcast(
                sos_digests,
                bulletin_digests,
                &trusted_signers,
                &frame,
                now_s,
            )
            .is_err()
            {
                return;
            }
        }
        if frame.header.frame_type == FrameType::Announce {
            lock.ingest_verified_announce(&frame, now_s);
        }
        lock.gateway_key.destination_id()
    };

    match frame.header.frame_type {
        FrameType::DeliveryAck => {
            if let Ok(rec) = DeliveryAckReceipt::decode(frame.payload_without_pow()) {
                if rec.is_timestamp_sane(now_s)
                    && rec
                        .verify_ack_frame(frame.header.source, frame.header.destination)
                        .is_ok()
                {
                    let ev = json!({
                        "type": "delivery_ack",
                        "packetId": rec.acked_packet_id,
                        "recipientHex": frame.header.source.to_hex(),
                        "targetDestHex": frame.header.destination.to_hex(),
                        "receiptHex": to_hex(&rec.encode()),
                        "hops": frame.header.hop_count.saturating_add(1),
                        "toaMs": LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000,
                    });
                    let _ = app.portal_push_tx.send(PortalPushEvent {
                        target_dest: Some(frame.header.destination),
                        payload_json: ev.to_string(),
                    });
                }
            }
        }
        FrameType::UnicastData => {
            let (sender_alias, sender_ed_hex, sender_x_hex) = {
                let lock = lock_state(&app.state);
                let src_hex = frame.header.source.to_hex();
                if let Some(lp) = lock.live_peers.iter().find(|p| p.dest_hex == src_hex) {
                    (lp.alias.clone(), lp.ed25519_hex.clone(), lp.x25519_hex.clone())
                } else {
                    (format!("Node {}", &src_hex[..8]), String::new(), String::new())
                }
            };
            let ev = json!({
                "type": "rx_wire_frame",
                "senderAlias": sender_alias,
                "senderDestHex": frame.header.source.to_hex(),
                "senderEd25519Hex": sender_ed_hex,
                "senderX25519Hex": sender_x_hex,
                "hops": frame.header.hop_count.saturating_add(1),
                "wireHex": to_hex(raw),
            });
            let _ = app.portal_push_tx.send(PortalPushEvent {
                target_dest: Some(frame.header.destination),
                payload_json: ev.to_string(),
            });
        }
        FrameType::SosBroadcast | FrameType::Announce => {
            let (sender_alias, sender_ed_hex, sender_x_hex) = {
                let lock = lock_state(&app.state);
                let src_hex = frame.header.source.to_hex();
                if let Some(lp) = lock.live_peers.iter().find(|p| p.dest_hex == src_hex) {
                    (lp.alias.clone(), lp.ed25519_hex.clone(), lp.x25519_hex.clone())
                } else {
                    (format!("Node {}", &src_hex[..8]), String::new(), String::new())
                }
            };
            let ev = json!({
                "type": "rx_wire_frame",
                "senderAlias": sender_alias,
                "senderDestHex": frame.header.source.to_hex(),
                "senderEd25519Hex": sender_ed_hex,
                "senderX25519Hex": sender_x_hex,
                "hops": frame.header.hop_count.saturating_add(1),
                "wireHex": to_hex(raw),
            });
            let _ = app.portal_push_tx.send(PortalPushEvent {
                target_dest: None,
                payload_json: ev.to_string(),
            });
        }
        _ => {}
    }

    if from_wormhole {
        if let Some(ref rf_tx) = app.rf_tx {
            if let Some(fwd) = prepare_wormhole_forward(&frame, gw_id) {
                if let Ok(bytes) = fwd.encode() {
                    let _ = rf_tx.try_send((bytes, None));
                }
            }
        }
    } else if app.has_authenticated_wormhole_peer() {
        if let Some(fwd) = prepare_wormhole_forward(&frame, gw_id) {
            if let Ok(bytes) = fwd.encode() {
                let _ = app.wormhole_tx.send(bytes);
            }
        }
    }
}

/// Persistent SLIP+CRC16 USB-serial bridge with exponential-backoff auto-reconnect and confirmed-write feedback (`M-12`, `L-02`, `NEW-GW-2`).
fn spawn_slip_serial_bridge(app: GatewayApp, serial_path: PathBuf) -> mpsc::Sender<RfOutboundItem> {
    let (tx, mut rx) = mpsc::channel::<RfOutboundItem>(128);
    tokio::spawn(async move {
        let mut backoff_s = 1u64;
        loop {
            #[cfg(target_os = "linux")]
            {
                let _ = std::process::Command::new("stty")
                    .args(["-F"])
                    .arg(&serial_path)
                    .args(["115200", "raw", "-echo"])
                    .status();
            }
            match tokio::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&serial_path)
                .await
            {
                Ok(file) => {
                    backoff_s = 1;
                    app.rf_link_attached.store(true, Ordering::Release);
                    let (mut reader, mut writer) = tokio::io::split(file);
                    let (eof_tx, mut eof_rx) = mpsc::channel::<()>(1);
                    let app_rx = app.clone();
                    let read_task = tokio::spawn(async move {
                        let mut dec = slip::SlipDecoder::new();
                        let mut buf = [0u8; 256];
                        while let Ok(n) = reader.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            for &b in &buf[..n] {
                                if let Some(pkt) = dec.push_byte(b) {
                                    handle_external_mesh_frame(&app_rx, &pkt, false);
                                }
                            }
                        }
                        let _ = eof_tx.try_send(());
                    });

                    let mut channel_closed = false;
                    loop {
                        tokio::select! {
                            _ = eof_rx.recv() => {
                                break;
                            }
                            maybe_frame = rx.recv() => {
                                match maybe_frame {
                                    Some((raw_frame, ack_opt)) => {
                                        let encoded = slip::encode_frame(&raw_frame);
                                        let write_ok = writer.write_all(&encoded).await.is_ok()
                                            && writer.flush().await.is_ok();
                                        if let Some(ack) = ack_opt {
                                            let _ = ack.send(write_ok);
                                        }
                                        if !write_ok {
                                            break;
                                        }
                                    }
                                    None => {
                                        channel_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    app.rf_link_attached.store(false, Ordering::Release);
                    read_task.abort();
                    if channel_closed {
                        return;
                    }
                }
                Err(e) => {
                    app.rf_link_attached.store(false, Ordering::Release);
                    eprintln!(
                        "WARNING: LoRa SLIP serial {} unavailable ({e}); retrying in {backoff_s}s",
                        serial_path.display()
                    );
                }
            }
            tokio::time::sleep(Duration::from_secs(backoff_s)).await;
            backoff_s = (backoff_s * 2).min(30);
        }
    });
    tx
}

/// Parsed `--lora-udp [bind@]peer` link (`N-3`). Deliberately not `Debug`: it can hold key material.
struct LoraUdpConfig {
    bind: SocketAddr,
    peer: String,
    /// `--lora-udp-psk-hex`: when set, every SLIP body carries the direction-separated `"cellfall.lora-udp.v1"` MAC.
    psk: Option<[u8; 32]>,
}

fn normalize_socket_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Checks that an inbound `--lora-udp` datagram arrived from the configured peer address (`NEW-GW-4`).
fn lora_udp_sender_matches(src: &SocketAddr, allowed_peers: &[SocketAddr]) -> bool {
    let src_ip = normalize_socket_ip(src.ip());
    allowed_peers
        .iter()
        .any(|peer| peer.port() == src.port() && normalize_socket_ip(peer.ip()) == src_ip)
}

/// `--lora-udp` policy (`N-3`): without `--lora-udp-psk-hex` both the bind and the peer address must be
/// IP-literal loopback addresses (`127.0.0.0/8` or `::1`); any other link must be authenticated.
fn parse_lora_udp_config(spec: &str, psk_hex: Option<&str>) -> Result<LoraUdpConfig, String> {
    let (bind_str, peer_str) = spec
        .split_once('@')
        .unwrap_or((DEFAULT_LORA_UDP_BIND, spec));
    let bind: SocketAddr = bind_str
        .trim()
        .parse()
        .map_err(|_| format!("--lora-udp bind address '{bind_str}' must be an IP:port literal"))?;
    let peer = peer_str.trim().to_string();
    if peer.is_empty() {
        return Err("--lora-udp is missing the peer address".into());
    }
    let psk = psk_hex
        .map(|hex_str| parse_psk_hex(hex_str, "--lora-udp-psk-hex"))
        .transpose()?;
    let peer_is_loopback = peer
        .parse::<SocketAddr>()
        .map(|addr| addr.ip().is_loopback())
        .unwrap_or(false);
    if psk.is_none() && !(bind.ip().is_loopback() && peer_is_loopback) {
        return Err(format!(
            "--lora-udp {spec} leaves loopback without authentication; pass --lora-udp-psk-hex (N-3)"
        ));
    }
    Ok(LoraUdpConfig { bind, peer, psk })
}

fn spawn_slip_udp_bridge(app: GatewayApp, link: LoraUdpConfig) -> mpsc::Sender<RfOutboundItem> {
    let (tx, mut rx) = mpsc::channel::<RfOutboundItem>(128);
    tokio::spawn(async move {
        let allowed_peers: Vec<SocketAddr> = match link.peer.parse::<SocketAddr>() {
            Ok(sa) => vec![sa],
            Err(_) => match tokio::net::lookup_host(link.peer.as_str()).await {
                Ok(iter) => iter.collect(),
                Err(e) => {
                    eprintln!(
                        "WARNING: Failed resolving --lora-udp peer '{}': {e}",
                        link.peer
                    );
                    app.rf_link_attached.store(false, Ordering::Release);
                    return;
                }
            },
        };
        let Some(&primary_peer) = allowed_peers.first() else {
            eprintln!("WARNING: --lora-udp peer '{}' resolved to 0 addresses", link.peer);
            app.rf_link_attached.store(false, Ordering::Release);
            return;
        };

        match tokio::net::UdpSocket::bind(link.bind).await {
            Ok(sock) => {
                let sock = Arc::new(sock);
                app.rf_link_attached.store(true, Ordering::Release);
                let sock_rx = Arc::clone(&sock);
                let app_rx = app.clone();
                let rx_psk = link.psk;
                tokio::spawn(async move {
                    let mut dec = if rx_psk.is_some() {
                        slip::SlipDecoder::with_max_decoded(
                            slip::MAX_DECODED_BYTES + LORA_UDP_AUTH_PREFIX_LEN,
                        )
                    } else {
                        slip::SlipDecoder::new()
                    };
                    let mut buf = [0u8; 1024];
                    while let Ok((n, src_addr)) = sock_rx.recv_from(&mut buf).await {
                        // NEW-GW-4: Drop datagrams arriving from any address/port other than the configured peer!
                        if !lora_udp_sender_matches(&src_addr, &allowed_peers) {
                            continue;
                        }
                        for &b in &buf[..n] {
                            let Some(body) = dec.push_byte(b) else {
                                continue;
                            };
                            match rx_psk {
                                // N-3 & NEW-GW-4: only `ModemToGateway` MAC-verified, fresh, unseen bodies pass.
                                Some(ref psk) => {
                                    if let Some(raw) =
                                        app_rx.accept_lora_udp_body(psk, &body, unix_now_s())
                                    {
                                        handle_external_mesh_frame(&app_rx, &raw, false);
                                    }
                                }
                                None => handle_external_mesh_frame(&app_rx, &body, false),
                            }
                        }
                    }
                });
                while let Some((raw_frame, ack_opt)) = rx.recv().await {
                    let encoded = match link.psk {
                        Some(ref psk) => {
                            let Some(seq) = app.allocate_lora_udp_tx_seq() else {
                                if let Some(ack) = ack_opt {
                                    let _ = ack.send(false);
                                }
                                continue;
                            };
                            slip::encode_frame(&seal_lora_udp_body_directed(
                                psk,
                                LoraUdpDirection::GatewayToModem,
                                seq,
                                unix_now_s(),
                                &raw_frame,
                            ))
                        }
                        None => slip::encode_frame(&raw_frame),
                    };
                    let sent_ok = sock.send_to(&encoded, primary_peer).await.is_ok();
                    if let Some(ack) = ack_opt {
                        let _ = ack.send(sent_ok);
                    }
                }
            }
            Err(e) => {
                eprintln!("WARNING: Failed binding --lora-udp {}: {e}", link.bind);
                app.rf_link_attached.store(false, Ordering::Release);
            }
        }
    });
    tx
}

/// Verifies a JSON `wormhole_wire_frame` envelope against the gateway's 32-byte PSK and sliding replay bitmap (`M-13`, `P2-20`).
fn verify_inbound_wormhole_json(
    txt: &str,
    psk: &[u8; 32],
    replay: &mut WormholeReplayState,
    now_s: u64,
) -> Option<Vec<u8>> {
    if txt.len() > MAX_WS_MESSAGE_BYTES {
        return None;
    }
    let v: Value = serde_json::from_str(txt).ok()?;
    if v.get("type").and_then(|t| t.as_str()) != Some("wormhole_wire_frame") {
        return None;
    }
    let seq = v.get("seq").and_then(|s| s.as_u64())?;
    let ts = v.get("timestampS").and_then(|t| t.as_u64())?;
    let wire_hex = v.get("wireHex").and_then(|h| h.as_str())?;
    let mac_hex = v.get("macHex").and_then(|m| m.as_str())?;
    let raw = from_hex(wire_hex)?;
    let mac_vec = from_hex(mac_hex)?;
    if mac_vec.len() != 32 {
        return None;
    }
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&mac_vec);
    replay
        .verify_and_accept(psk, seq, ts, now_s, &raw, &mac)
        .ok()?;
    Some(raw)
}

/// Outbound WAN wormhole client enforcing explicit `16 KiB` WebSocket frame/message caps and keyed-BLAKE3 PSK MAC (`M-13`, `NEW-GW-2`, `NEW-GW-3`).
fn spawn_outbound_wormhole_peer(app: GatewayApp, peer_ws_url: String) {
    tokio::spawn(async move {
        let psk = lock_state(&app.state).wormhole_psk;
        let mut backoff_s = 2u64;
        let ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(MAX_WS_MESSAGE_BYTES),
            max_frame_size: Some(MAX_WS_MESSAGE_BYTES),
            accept_unmasked_frames: false,
            ..Default::default()
        };

        loop {
            match tokio_tungstenite::connect_async_with_config(&peer_ws_url, Some(ws_cfg), false)
                .await
            {
                Ok((ws_stream, _)) => {
                    backoff_s = 2;
                    let (mut write, mut read) = ws_stream.split();
                    let mut wh_rx: Option<broadcast::Receiver<Vec<u8>>> = None;
                    let mut peer_authenticated = false;

                    loop {
                        tokio::select! {
                            outbound = async {
                                match wh_rx.as_mut() {
                                    Some(rx) => rx.recv().await.ok(),
                                    None => std::future::pending().await,
                                }
                            }, if peer_authenticated => {
                                let Some(raw_bytes) = outbound else {
                                    break;
                                };
                                let Some(seq) = app.allocate_wormhole_tx_seq() else {
                                    break;
                                };
                                let env = seal_wormhole_envelope(&psk, seq, unix_now_s(), &raw_bytes);
                                if write
                                    .send(tokio_tungstenite::tungstenite::Message::Text(
                                        env.to_string(),
                                    ))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            maybe_msg = read.next() => {
                                let Some(Ok(msg)) = maybe_msg else {
                                    break;
                                };
                                if let tokio_tungstenite::tungstenite::Message::Text(txt) = msg {
                                    if let Some(raw) =
                                        app.accept_inbound_wormhole_json(&txt, &psk, unix_now_s())
                                    {
                                        if !peer_authenticated {
                                            peer_authenticated = true;
                                            wh_rx = Some(app.wormhole_tx.subscribe());
                                            app.mark_wormhole_peer_authenticated();
                                        }
                                        handle_external_mesh_frame(&app, &raw, true);
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if peer_authenticated {
                        app.mark_wormhole_peer_disconnected();
                    }
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_secs(backoff_s)).await;
            backoff_s = (backoff_s * 2).min(60);
        }
    });
}

/// Default captive-portal directory, resolved the same way as `web-portal/build_portal.sh` writes it (`Lx-5`):
/// `PORTAL_DIST_DIR`, else `$CARGO_TARGET_DIR/portal-dist`, else `target/portal-dist`. Nothing is read
/// from or written into the source tree's `web-portal/dist`.
fn default_portal_dir_from(portal_dist_dir: Option<String>, cargo_target_dir: Option<String>) -> PathBuf {
    if let Some(dir) = portal_dist_dir.filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    match cargo_target_dir.filter(|d| !d.is_empty()) {
        Some(target) => PathBuf::from(target).join("portal-dist"),
        None => PathBuf::from("target").join("portal-dist"),
    }
}

fn default_portal_dir() -> PathBuf {
    default_portal_dir_from(
        std::env::var("PORTAL_DIST_DIR").ok(),
        std::env::var("CARGO_TARGET_DIR").ok(),
    )
}

fn parse_cli_args(args: &[String]) -> Result<CliConfig, String> {
    let mut cfg = CliConfig {
        bind_host: "127.0.0.1".to_string(),
        port: 8080,
        portal_dir: default_portal_dir(),
        state_dir: default_production_state_dir(),
        demo_mode: false,
        default_senior_mode: false,
        lora_serial: None,
        lora_udp: None,
        wormhole_peers: Vec::new(),
        wormhole_psk_hex: None,
        allow_ephemeral_dev_psk: false,
        sms_provider_url: std::env::var("CELLFALL_SMS_PROVIDER_URL").ok(),
    };
    let mut lora_udp_spec: Option<String> = None;
    let mut lora_udp_psk_hex: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --bind".to_string())?;
                cfg.bind_host = val.clone();
            }
            "--port" | "--portal-port" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --port".to_string())?;
                cfg.port = val
                    .parse()
                    .map_err(|_| format!("invalid port number: {val}"))?;
            }
            "--portal-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --portal-dir".to_string())?;
                cfg.portal_dir = PathBuf::from(val);
            }
            "--state-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --state-dir".to_string())?;
                cfg.state_dir = PathBuf::from(val);
            }
            "--lora-serial" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --lora-serial".to_string())?;
                cfg.lora_serial = Some(PathBuf::from(val));
            }
            "--lora-udp" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --lora-udp".to_string())?;
                lora_udp_spec = Some(val.clone());
            }
            "--lora-udp-psk-hex" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --lora-udp-psk-hex".to_string())?;
                lora_udp_psk_hex = Some(val.clone());
            }
            "--allow-ephemeral-dev-psk" => {
                cfg.allow_ephemeral_dev_psk = true;
            }
            "--wormhole-peer" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --wormhole-peer".to_string())?;
                cfg.wormhole_peers.push(val.clone());
            }
            "--wormhole-psk-hex" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --wormhole-psk-hex".to_string())?;
                cfg.wormhole_psk_hex = Some(val.clone());
            }
            "--sms-provider-url" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "missing value after --sms-provider-url".to_string())?;
                cfg.sms_provider_url = Some(val.clone());
            }
            "--demo-mode" => {
                cfg.demo_mode = true;
            }
            "--default-senior-mode" => {
                cfg.default_senior_mode = true;
            }
            other => {
                return Err(format!("unknown CLI flag '{other}' (refusing to ignore unknown flags)"));
            }
        }
        i += 1;
    }
    // N-3: the --lora-udp link policy is checked at startup, whatever the flag order.
    match (lora_udp_spec, lora_udp_psk_hex) {
        (Some(spec), psk_hex) => {
            cfg.lora_udp = Some(parse_lora_udp_config(&spec, psk_hex.as_deref())?);
        }
        (None, Some(_)) => {
            return Err("--lora-udp-psk-hex requires --lora-udp".into());
        }
        (None, None) => {}
    }
    Ok(cfg)
}

struct CliConfig {
    bind_host: String,
    port: u16,
    portal_dir: PathBuf,
    state_dir: PathBuf,
    demo_mode: bool,
    default_senior_mode: bool,
    lora_serial: Option<PathBuf>,
    lora_udp: Option<LoraUdpConfig>,
    wormhole_peers: Vec<String>,
    wormhole_psk_hex: Option<String>,
    allow_ephemeral_dev_psk: bool,
    sms_provider_url: Option<String>,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = parse_cli_args(&args).unwrap_or_else(|err| {
        eprintln!("FATAL: Invalid CLI configuration: {err}");
        std::process::exit(1);
    });

    let wormhole_psk_cfg = WormholePskConfig {
        cli_hex: cfg.wormhole_psk_hex.clone(),
        env_hex: std::env::var(WORMHOLE_PSK_ENV).ok(),
        peers_configured: !cfg.wormhole_peers.is_empty(),
        allow_ephemeral_dev_psk: cfg.allow_ephemeral_dev_psk,
    };
    let state_dir = cfg.state_dir.clone();
    let gw_state = GatewayState::try_new_with_psk(
        cfg.portal_dir,
        cfg.state_dir,
        cfg.demo_mode,
        cfg.default_senior_mode,
        cfg.sms_provider_url,
        &wormhole_psk_cfg,
    )
    .unwrap_or_else(|err| {
        eprintln!("FATAL: Gateway initialization failed closed: {err}");
        std::process::exit(1);
    });
    // M-13: load + advance + persist the wormhole replay state before any envelope is sent.
    let replay_state =
        prepare_wormhole_replay_state(&state_dir, cfg.demo_mode).unwrap_or_else(|err| {
            eprintln!("FATAL: Wormhole replay state unavailable: {err}");
            std::process::exit(1);
        });
    let wormhole_replay = Arc::new(Mutex::new(replay_state));
    let wormhole_state_dir = (!cfg.demo_mode).then_some(state_dir.clone());

    let (wormhole_tx, _) = broadcast::channel::<Vec<u8>>(128);
    let (portal_push_tx, _) = broadcast::channel::<PortalPushEvent>(128);

    let mut app_ctx = GatewayApp {
        state: Arc::new(Mutex::new(gw_state)),
        active_ws: Arc::new(AtomicUsize::new(0)),
        per_ip_ws: Arc::new(Mutex::new(HashMap::new())),
        next_conn_id: Arc::new(AtomicU64::new(1)),
        wormhole_replay,
        wormhole_state_dir,
        rf_link_attached: Arc::new(AtomicBool::new(false)),
        wormhole_connected: Arc::new(AtomicBool::new(false)),
        authenticated_wormhole_peers: Arc::new(AtomicUsize::new(0)),
        rf_tx: None,
        wormhole_tx,
        portal_push_tx,
    };

    if let Some(serial_dev) = cfg.lora_serial {
        app_ctx.rf_tx = Some(spawn_slip_serial_bridge(app_ctx.clone(), serial_dev));
    } else if let Some(udp_link) = cfg.lora_udp {
        app_ctx.rf_tx = Some(spawn_slip_udp_bridge(app_ctx.clone(), udp_link));
    }

    for peer_url in cfg.wormhole_peers {
        spawn_outbound_wormhole_peer(app_ctx.clone(), peer_url);
    }

    let app = build_router(app_ctx);

    let bind_addr = format!("{}:{}", cfg.bind_host, cfg.port);
    println!(
        "{} Gateway listening on http://{bind_addr} (mode={})",
        mesh_core::BRAND_NAME,
        if cfg.demo_mode { "DEMO" } else { "PRODUCTION" }
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("bind gateway HTTP/WS port");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("gateway server");
}

fn with_portal_security_headers(mut resp: Response) -> Response {
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PORTAL_CSP_HEADER),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn serve_not_found() -> Response {
    with_portal_security_headers((StatusCode::NOT_FOUND, "Not Found").into_response())
}

fn build_router(app_ctx: GatewayApp) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/mesh_wasm.wasm", get(serve_wasm))
        .route("/healthz", get(serve_health))
        .route("/api/health", get(serve_health))
        .route("/api/sms/inbound", post(handle_inbound_sms))
        .route("/ws", get(ws_handler))
        .route("/ws/wormhole", get(wormhole_ws_handler))
        .fallback(serve_not_found)
        .with_state(app_ctx)
}

async fn handle_inbound_sms(
    State(app): State<GatewayApp>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let provided_token = headers
        .get("x-cellfall-webhook-token")
        .or_else(|| headers.get("x-cellfall-secret"))
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    let now_s = unix_now_s();
    let outcome = {
        let mut lock = lock_state(&app.state);

        // M-plus: Verify webhook secret in constant time BEFORE incrementing the rate-limiter
        // so unauthenticated probes can NEVER DoS legitimate family SMS replies!
        let secret_bytes = lock.webhook_secret.as_bytes();
        let provided_bytes = provided_token.as_bytes();
        let token_valid = provided_bytes.len() >= MIN_WEBHOOK_SECRET_BYTES
            && provided_bytes.len() == secret_bytes.len()
            && bool::from(provided_bytes.ct_eq(secret_bytes));

        if !token_valid {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "status": "rejected",
                    "reason": "MissingOrInvalidWebhookToken",
                })),
            )
                .into_response();
        }

        while let Some(&front) = lock.webhook_timestamps.front() {
            if now_s.saturating_sub(front) >= 60 {
                lock.webhook_timestamps.pop_front();
            } else {
                break;
            }
        }
        if lock.webhook_timestamps.len() >= MAX_WEBHOOK_REQS_PER_MINUTE {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "status": "rejected",
                    "reason": "WebhookRateLimitExceeded",
                })),
            )
                .into_response();
        }
        lock.webhook_timestamps.push_back(now_s);

        let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
        let from_phone = body.get("fromPhone").and_then(|v| v.as_str());
        lock.sms_relay.resolve_inbound_reply(text, from_phone, now_s)
    };

    match outcome {
        Ok((dest, clean_reply)) => {
            let push_ev = json!({
                "type": "inbound_sms_reply",
                "destinationHex": dest.to_hex(),
                "message": clean_reply,
            });
            // H-8: Scoped strictly to `Some(dest)` — never broadcast to unrelated sockets!
            let _ = app.portal_push_tx.send(PortalPushEvent {
                target_dest: Some(dest),
                payload_json: push_ev.to_string(),
            });
            (
                StatusCode::OK,
                Json(json!({
                    "status": "routed_to_mesh",
                    "destination": dest.to_hex(),
                })),
            )
                .into_response()
        }
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "status": "rejected",
                "reason": format!("{err:?}"),
            })),
        )
            .into_response(),
    }
}

async fn serve_file(dir: &Path, name: &str, content_type: &'static str) -> Response {
    let path = dir.join(name);
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            with_portal_security_headers(([(header::CONTENT_TYPE, content_type)], bytes).into_response())
        }
        Err(_) => with_portal_security_headers(
            (
                StatusCode::NOT_FOUND,
                format!("Missing {name}; run ./web-portal/build_portal.sh first"),
            )
                .into_response(),
        ),
    }
}

async fn serve_index(State(app): State<GatewayApp>) -> Response {
    let dir = lock_state(&app.state).portal_dir.clone();
    serve_file(&dir, "index.html", "text/html; charset=utf-8").await
}

async fn serve_css(State(app): State<GatewayApp>) -> Response {
    let dir = lock_state(&app.state).portal_dir.clone();
    serve_file(&dir, "styles.css", "text/css; charset=utf-8").await
}

async fn serve_js(State(app): State<GatewayApp>) -> Response {
    let dir = lock_state(&app.state).portal_dir.clone();
    serve_file(&dir, "app.js", "application/javascript; charset=utf-8").await
}

async fn serve_wasm(State(app): State<GatewayApp>) -> Response {
    let dir = lock_state(&app.state).portal_dir.clone();
    serve_file(&dir, "mesh_wasm.wasm", "application/wasm").await
}

/// Minimal liveness endpoint (`/healthz` and `/api/health`) omitting spoofable status or internal counters (`L-10`, `P2-L8`).
async fn serve_health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "status": "ok",
        "brand": mesh_core::BRAND_NAME,
        "protocol_version": PROTOCOL_VERSION,
    }))
}

/// Reserves one WebSocket slot under the global cap and the per-network cap (`H-5`, `P-16`): sockets are
/// counted per `client_net_key(client_ip)`, i.e. per IPv4 address or per IPv6 `/64`.
fn try_acquire_ws_slot(app: &GatewayApp, client_ip: IpAddr) -> Result<WsConnectionGuard, Response> {
    let client_net = client_net_key(client_ip);
    {
        let mut ip_map = app
            .per_ip_ws
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = ip_map.entry(client_net).or_insert(0);
        if *entry >= MAX_WS_PER_IP {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Per-IP WebSocket connection limit reached",
            )
                .into_response());
        }
        *entry += 1;
    }

    let prev = app.active_ws.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_ACTIVE_WS_CONNECTIONS {
        app.active_ws.fetch_sub(1, Ordering::AcqRel);
        let mut ip_map = app
            .per_ip_ws
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cnt) = ip_map.get_mut(&client_net) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                ip_map.remove(&client_net);
            }
        }
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway WebSocket connection capacity reached",
        )
            .into_response());
    }

    Ok(WsConnectionGuard {
        counter: Arc::clone(&app.active_ws),
        per_ip: Arc::clone(&app.per_ip_ws),
        client_net,
    })
}

/// Dedicated PSK-authenticated `/ws/wormhole` endpoint for inbound gateway-to-gateway wormhole links (`H-1`, `M-13`, `NEW-GW-2`).
async fn wormhole_ws_handler(
    ws: WebSocketUpgrade,
    maybe_addr: Option<ConnectInfo<SocketAddr>>,
    State(app): State<GatewayApp>,
) -> Response {
    let client_ip = maybe_addr
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let guard = match try_acquire_ws_slot(&app, client_ip) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_wormhole_ws(socket, app, guard))
        .into_response()
}

async fn handle_wormhole_ws(socket: WebSocket, app: GatewayApp, _guard: WsConnectionGuard) {
    let psk = lock_state(&app.state).wormhole_psk;
    let (mut sender, mut receiver) = socket.split();
    // NEW-GW-2: Pre-auth `/ws/wormhole` connections hold ZERO `broadcast::Receiver` handles and do not count toward wormhole subscribers!
    let mut wh_rx: Option<broadcast::Receiver<Vec<u8>>> = None;
    let mut authenticated = false;

    loop {
        tokio::select! {
            outbound = async {
                match wh_rx.as_mut() {
                    Some(rx) => rx.recv().await.ok(),
                    None => std::future::pending().await,
                }
            }, if authenticated => {
                let Some(raw_bytes) = outbound else {
                    break;
                };
                let Some(seq) = app.allocate_wormhole_tx_seq() else {
                    break;
                };
                let env = seal_wormhole_envelope(&psk, seq, unix_now_s(), &raw_bytes);
                if sender.send(Message::Text(env.to_string())).await.is_err() {
                    break;
                }
            }
            incoming = tokio::time::timeout(WS_IDLE_TIMEOUT, receiver.next()) => {
                let Ok(Some(Ok(Message::Text(txt)))) = incoming else {
                    break;
                };
                if let Some(raw) = app.accept_inbound_wormhole_json(&txt, &psk, unix_now_s()) {
                    if !authenticated {
                        authenticated = true;
                        wh_rx = Some(app.wormhole_tx.subscribe());
                        app.mark_wormhole_peer_authenticated();
                    }
                    handle_external_mesh_frame(&app, &raw, true);
                } else {
                    // Reject unauthenticated or replayed frames immediately on `/ws/wormhole`!
                    break;
                }
            }
        }
    }
    if authenticated {
        app.mark_wormhole_peer_disconnected();
    }
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    maybe_addr: Option<ConnectInfo<SocketAddr>>,
    State(app): State<GatewayApp>,
) -> Response {
    let client_ip = maybe_addr
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let guard = match try_acquire_ws_slot(&app, client_ip) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let conn_id = app.next_conn_id.fetch_add(1, Ordering::Relaxed);

    ws.max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| handle_ws(socket, app, conn_id, guard))
        .into_response()
}

/// Fresh per-connection 16-byte registration challenge from the OS CSPRNG (`H-8`).
fn fresh_ws_auth_nonce() -> Result<[u8; WS_REGISTRATION_NONCE_LEN], rand::Error> {
    let mut nonce = [0u8; WS_REGISTRATION_NONCE_LEN];
    rand::rngs::OsRng.try_fill_bytes(&mut nonce)?;
    Ok(nonce)
}

/// `welcome` frame sent immediately after the `/ws` upgrade (`H-8`).
fn ws_welcome_frame(nonce: &[u8; WS_REGISTRATION_NONCE_LEN]) -> String {
    json!({
        "type": "welcome",
        "authNonceHex": to_hex(nonce),
        "regDomain": String::from_utf8_lossy(WS_REGISTRATION_DOMAIN),
    })
    .to_string()
}

fn decode_hex_array<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    from_hex(hex_str)?.try_into().ok()
}

/// `register_portal_client` check (`H-8`): returns the destination only when `destHex` is derived from
/// `ed25519Hex` + `x25519Hex` and `authSigHex` is an Ed25519 signature by that key over
/// `WS_REGISTRATION_DOMAIN || nonce || dest` for this connection's nonce (`verify_ws_registration`).
fn verify_portal_registration(
    msg: &Value,
    nonce: &[u8; WS_REGISTRATION_NONCE_LEN],
) -> Option<DestinationId> {
    let dest = DestinationId::from_hex(msg.get("destHex")?.as_str()?)?;
    let ed25519_pub: [u8; 32] = decode_hex_array(msg.get("ed25519Hex")?.as_str()?)?;
    let x25519_pub: [u8; 32] = decode_hex_array(msg.get("x25519Hex")?.as_str()?)?;
    let signature: [u8; 64] = decode_hex_array(msg.get("authSigHex")?.as_str()?)?;
    verify_ws_registration(&dest, &ed25519_pub, &x25519_pub, nonce, &signature).ok()?;
    Some(dest)
}

/// A `tx_sms_relay` request whose sender, Ed25519 signature, timestamp and 18-bit PoW verified (`H-3`).
struct AuthenticatedSmsRequest {
    sender: DestinationId,
    digest: [u8; 32],
    to_phone: String,
    body: String,
}

fn json_str_field<'a>(msg: &'a Value, name: &str) -> &'a str {
    msg.get(name).and_then(Value::as_str).unwrap_or("")
}

/// The single reply for every `tx_sms_relay` authentication failure (`L-24b`).
fn sms_auth_rejected_reply() -> Value {
    json!({
        "type": "sms_relay_result",
        "accepted": false,
        "message": SMS_AUTH_REJECTED,
    })
}

/// Authenticates a `tx_sms_relay` message for the registered client (`H-3`, `L-24b`). Every failure,
/// whatever its cause, yields the same `sms_auth_rejected_reply()` and reveals no quota.
fn authenticate_sms_relay_request(
    msg: &Value,
    registered_client: DestinationId,
    now_s: u64,
) -> Result<AuthenticatedSmsRequest, Value> {
    let field = |name: &str| json_str_field(msg, name);
    let verified = (|| -> Option<AuthenticatedSmsRequest> {
        let sender = DestinationId::from_hex(field("senderDestHex"))?;
        if sender != registered_client {
            return None;
        }
        let ed25519_pub: [u8; 32] = decode_hex_array(field("senderEd25519Hex"))?;
        let x25519_pub: [u8; 32] = decode_hex_array(field("senderX25519Hex"))?;
        let signature: [u8; 64] = decode_hex_array(field("signatureHex"))?;
        let req_ts = msg.get("timestampS").and_then(Value::as_u64).unwrap_or(0);
        let pow_nonce = u32::try_from(msg.get("powNonce").and_then(Value::as_u64)?).ok()?;
        let to_phone = field("toPhone");
        let body = field("body");
        let digest = verify_signed_sms_request(
            sender,
            &ed25519_pub,
            &x25519_pub,
            to_phone,
            body,
            req_ts,
            pow_nonce,
            now_s,
            &signature,
        )
        .ok()?;
        Some(AuthenticatedSmsRequest {
            sender,
            digest,
            to_phone: to_phone.to_string(),
            body: body.to_string(),
        })
    })();
    verified.ok_or_else(sms_auth_rejected_reply)
}

async fn handle_ws(socket: WebSocket, app: GatewayApp, conn_id: u64, guard: WsConnectionGuard) {
    // H-3: SMS relay quotas are keyed on the same /32 (IPv4) or /64 (IPv6) network as the socket cap.
    let client_net = guard.client_net;
    let (mut sender, mut receiver) = socket.split();
    let mut push_rx = app.portal_push_tx.subscribe();
    let mut registered_client: Option<DestinationId> = None;
    let mut rate_bucket = WsTokenBucket::new();
    let register_deadline = tokio::time::Instant::now() + WS_REGISTER_DEADLINE;

    // H-8: per-connection registration challenge; the client must sign it to bind a destination.
    let Ok(auth_nonce) = fresh_ws_auth_nonce() else {
        return;
    };
    if sender
        .send(Message::Text(ws_welcome_frame(&auth_nonce)))
        .await
        .is_err()
    {
        return;
    }

    loop {
        let wait_timeout = if registered_client.is_some() {
            WS_IDLE_TIMEOUT
        } else {
            register_deadline.saturating_duration_since(tokio::time::Instant::now())
        };
        if wait_timeout.is_zero() && registered_client.is_none() {
            break;
        }

        tokio::select! {
            pushed = push_rx.recv(), if registered_client.is_some() => {
                if let Ok(ev) = pushed {
                    // H-8: Deliver scoped push events (`inbound_sms_reply`, `delivery_ack`, unicast `rx_wire_frame`)
                    // ONLY to the registered recipient socket!
                    let allowed = match ev.target_dest {
                        None => true,
                        Some(target) => registered_client == Some(target),
                    };
                    if allowed && sender.send(Message::Text(ev.payload_json)).await.is_err() {
                        break;
                    }
                }
            }
            timed_in = tokio::time::timeout(wait_timeout, receiver.next()) => {
                let Ok(maybe_msg) = timed_in else {
                    // H-5: Registration deadline or idle timeout expired -> disconnect idle socket!
                    break;
                };
                let Some(Ok(ws_msg)) = maybe_msg else {
                    if maybe_msg.is_none() {
                        break;
                    }
                    continue;
                };
                let Message::Text(txt) = ws_msg else {
                    continue;
                };
                if txt.len() > MAX_WS_MESSAGE_BYTES {
                    continue;
                }
                let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
                    continue;
                };
                let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");

                match msg_type {
                    "register_portal_client" => {
                        let Some(bound_dest) = verify_portal_registration(&msg, &auth_nonce) else {
                            // H-8, H-5 & C-4: close without binding on any unproven registration.
                            break;
                        };
                        // H-3 & H-4: Do NOT credit SMS identity maturity or insert into tracking map on unauthenticated registration!
                        registered_client = Some(bound_dest);

                        let payload = {
                            let lock = lock_state(&app.state);
                            let mut peers_json: Vec<Value> = lock
                                .peers
                                .iter()
                                .map(|p| {
                                    json!({
                                        "destHex": p.identity.destination_id().to_hex(),
                                        "alias": p.alias,
                                        "ed25519Hex": to_hex(&p.identity.ed25519_public_bytes()),
                                        "x25519Hex": to_hex(&p.identity.x25519_public_bytes()),
                                        "hops": p.hops,
                                        "snrDb": p.snr_db,
                                        "trustTier": p.trust_tier,
                                        "phoneHint": p.phone_hint,
                                        "certHex": p.cert_hex,
                                    })
                                })
                                .collect();
                            for lp in &lock.live_peers {
                                peers_json.push(json!({
                                    "destHex": lp.dest_hex,
                                    "alias": lp.alias,
                                    "ed25519Hex": lp.ed25519_hex,
                                    "x25519Hex": lp.x25519_hex,
                                    "hops": lp.hops,
                                    "snrDb": lp.snr_db,
                                    "trustTier": "LiveAnnounced",
                                    "phoneHint": Value::Null,
                                    "certHex": Value::Null,
                                }));
                            }
                            let bulls: Vec<Value> = lock
                                .bulletins
                                .iter()
                                .enumerate()
                                .map(|(idx, b)| {
                                    let signed_wire =
                                        sign_compact_bulletin(&lock.gateway_key, b, 10 + idx as u32);
                                    json!({
                                        "bulletinId": b.bulletin_id,
                                        "issuedAt": b.issued_at,
                                        "signedPayloadHex": to_hex(&signed_wire.payload),
                                    })
                                })
                                .collect();

                            let rf_attached = app.rf_link_attached.load(Ordering::Acquire);
                            let wh_attached = app.has_authenticated_wormhole_peer();
                            let sms_ready = lock.demo_mode || lock.sms_provider_url.is_some();

                            json!({
                                "type": "mesh_state",
                                "demoMode": lock.demo_mode,
                                "defaultSeniorMode": lock.default_senior_mode,
                                "rfLinkAttached": rf_attached,
                                "wormholeConnected": wh_attached,
                                "smsProviderReady": sms_ready,
                                "gatewayEd25519Hex": to_hex(&lock.gateway_key.ed25519_public_bytes()),
                                "trustRootEd25519Hex": to_hex(&lock.trust_root.ed25519_public_bytes()),
                                "channelUtilPct": if lock.demo_mode { 7 } else if rf_attached { 1 } else { 0 },
                                "batteryVolts": lock.hardware_battery_volts,
                                "activeRepeaters": peers_json.len(),
                                "peers": peers_json,
                                "bulletins": bulls,
                            })
                        };
                        if sender.send(Message::Text(payload.to_string())).await.is_err() {
                            break;
                        }
                    }
                    "tx_wire_frame" => {
                        let Some(reg_dest) = registered_client else {
                            break;
                        };
                        if !rate_bucket.try_consume() {
                            let rej = json!({
                                "type": "relay_unavailable",
                                "reason": "ConnectionFrameRateLimitExceeded",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
                        }

                        let wire_hex = msg.get("wireHex").and_then(|v| v.as_str()).unwrap_or("");
                        let sender_x_hex = msg
                            .get("senderX25519Hex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let sender_ed_hex = msg
                            .get("senderEd25519Hex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let Some(raw) = from_hex(wire_hex) else {
                            continue;
                        };
                        let Some(sender_x_vec) = from_hex(sender_x_hex) else {
                            continue;
                        };
                        if sender_x_vec.len() != 32 {
                            continue;
                        }
                        let mut sender_x = [0u8; 32];
                        sender_x.copy_from_slice(&sender_x_vec);
                        let sender_ed_opt: Option<[u8; 32]> = from_hex(sender_ed_hex)
                            .filter(|v| v.len() == 32)
                            .map(|v| {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&v);
                                arr
                            });

                        let now_s = unix_now_s();
                        let in_frame = match validate_client_tx_wire_frame(&raw, reg_dest, now_s) {
                            Ok(wf) => wf,
                            Err(reason) => {
                                let rej = json!({
                                    "type": "relay_unavailable",
                                    "reason": reason,
                                });
                                let _ = sender.send(Message::Text(rej.to_string())).await;
                                continue;
                            }
                        };

                        let toa_ms = LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000;
                        // H-1, N-1 & NEW-GW-2: gateway-wide `(source, packet_id)` dedup committed strictly after
                        // confirmed radio write or authenticated wormhole delivery; duplicates receive an explicit reply.
                        let report = match relay_client_frame_once_async(&app, &raw, &in_frame, false, now_s).await {
                            ClientRelayOutcome::Duplicate => {
                                let dup_notice = json!({
                                    "type": "rf_tx_queued",
                                    "packetId": in_frame.header.packet_id,
                                    "recipientHex": in_frame.header.destination.to_hex(),
                                    "duplicate": true,
                                    "rfDispatched": false,
                                    "wormholeForwarded": false,
                                    "toaMs": toa_ms,
                                });
                                let _ = sender.send(Message::Text(dup_notice.to_string())).await;
                                continue;
                            }
                            ClientRelayOutcome::Relayed(report) => report,
                        };
                        let transmitted_rf = report.rf;
                        let transmitted_wormhole = report.wormhole;

                        let is_demo = lock_state(&app.state).demo_mode;
                        if !is_demo && !transmitted_rf && !transmitted_wormhole {
                            let unavail = json!({
                                "type": "relay_unavailable",
                                "packetId": in_frame.header.packet_id,
                                "recipientHex": in_frame.header.destination.to_hex(),
                                "isBroadcast": false,
                                "reason": "NO RF RADIO OR WAN WORMHOLE ATTACHED — NOT TRANSMITTED",
                            });
                            let _ = sender.send(Message::Text(unavail.to_string())).await;
                            continue;
                        }

                        let rf_queued = json!({
                            "type": "rf_tx_queued",
                            "packetId": in_frame.header.packet_id,
                            "recipientHex": in_frame.header.destination.to_hex(),
                            "rfDispatched": transmitted_rf || is_demo,
                            "wormholeForwarded": transmitted_wormhole,
                            "toaMs": toa_ms,
                        });
                        let _ = sender.send(Message::Text(rf_queued.to_string())).await;

                        let demo_reply_opt = {
                            let mut lock = lock_state(&app.state);
                            if !lock.demo_mode {
                                None
                            } else {
                                lock.pkt_seq = lock.pkt_seq.wrapping_add(1);
                                let seq = lock.pkt_seq;
                                if let Some(peer) = lock.peers.iter().find(|p| {
                                    p.identity.destination_id() == in_frame.header.destination
                                }) {
                                    let ct_slice = in_frame.payload_without_pow();
                                    let aad = in_frame.header.aead_aad();
                                    // H-10 & C-4: Even `--demo-mode` requires a DestinationId-bound Ed25519 key and
                                    // KCI-signed `open_signed_message` — unsigned DMs are never opened!
                                    let opened_pt = sender_ed_opt
                                        .filter(|s_ed| {
                                            compute_destination_id(s_ed, &sender_x)
                                                == in_frame.header.source
                                        })
                                        .and_then(|s_ed| {
                                            open_signed_message(
                                                &peer.identity,
                                                &s_ed,
                                                &sender_x,
                                                &aad,
                                                None,
                                                ct_slice,
                                            )
                                            .ok()
                                        });
                                    if let Some(pt) = opened_pt {
                                        let receipt = DeliveryAckReceipt::sign_for_frame_at(
                                            &peer.identity,
                                            &in_frame,
                                            now_s as u32,
                                        );
                                        let received_str = String::from_utf8_lossy(&pt);
                                        // Safe UTF-8 char-boundary truncation (`<= 18 B`) so demo reply stays `<= 220 B` and NEVER panics (`main.rs:1347`)!
                                        let preview = safe_truncate_utf8(&received_str, 18);
                                        let reply_text = format!("[DEMO] Copy (\"{preview}\") 3.34V OK");
                                        let peer_dest_id = peer.identity.destination_id();
                                        let mut reply_hdr = FrameHeader {
                                            version: PROTOCOL_VERSION,
                                            qos: QoSClass::P1Verified,
                                            frame_type: FrameType::UnicastData,
                                            hop_limit: 6,
                                            hop_count: peer.hops,
                                            flags: FrameFlags::NONE,
                                            payload_len: 0,
                                            packet_id: seq,
                                            next_hop_hint: 0,
                                            prev_hop_hint: peer_dest_id.next_hop_hint(),
                                            destination: in_frame.header.source,
                                            source: peer_dest_id,
                                        };
                                        if let Ok(reply_ct) = seal_signed_message(
                                            &peer.identity,
                                            &sender_x,
                                            rand::random::<[u8; 32]>(),
                                            &reply_hdr.aead_aad(),
                                            now_s as u32,
                                            reply_text.as_bytes(),
                                        ) {
                                            reply_hdr.payload_len = reply_ct.len() as u16;
                                            let reply_frame = WireFrame {
                                                header: reply_hdr,
                                                payload: reply_ct,
                                            };
                                            if let Ok(encoded_reply) = reply_frame.encode() {
                                                Some((
                                                    peer.hops,
                                                    toa_ms,
                                                    peer.alias.clone(),
                                                    peer_dest_id.to_hex(),
                                                    to_hex(&peer.identity.ed25519_public_bytes()),
                                                    to_hex(&peer.identity.x25519_public_bytes()),
                                                    to_hex(&receipt.encode()),
                                                    to_hex(&encoded_reply),
                                                ))
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            }
                        };

                        if let Some((
                            hops,
                            toa_ms,
                            alias,
                            peer_dest,
                            peer_ed,
                            peer_x,
                            receipt_hex,
                            reply_hex,
                        )) = demo_reply_opt
                        {
                            let ack = json!({
                                "type": "delivery_ack",
                                "packetId": in_frame.header.packet_id,
                                "recipientHex": peer_dest,
                                "receiptHex": receipt_hex,
                                "hops": hops,
                                "toaMs": toa_ms,
                            });
                            let _ = sender.send(Message::Text(ack.to_string())).await;

                            let rx_msg = json!({
                                "type": "rx_wire_frame",
                                "senderAlias": alias,
                                "senderDestHex": peer_dest,
                                "senderEd25519Hex": peer_ed,
                                "senderX25519Hex": peer_x,
                                "hops": hops,
                                "wireHex": reply_hex,
                            });
                            let _ = sender.send(Message::Text(rx_msg.to_string())).await;
                        }
                    }
                    "tx_sos_frame" => {
                        let Some(reg_dest) = registered_client else {
                            break;
                        };
                        if !rate_bucket.try_consume() {
                            let rej = json!({
                                "type": "relay_unavailable",
                                "isBroadcast": true,
                                "reason": "ConnectionFrameRateLimitExceeded",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
                        }

                        let wire_hex = msg.get("wireHex").and_then(|v| v.as_str()).unwrap_or("");
                        let Some(raw) = from_hex(wire_hex) else {
                            continue;
                        };
                        let now_s = unix_now_s();
                        let sos_frame = match validate_client_tx_sos_frame(&raw, reg_dest, now_s) {
                            Ok(wf) => wf,
                            Err(reason) => {
                                let rej = json!({
                                    "type": "relay_unavailable",
                                    "isBroadcast": true,
                                    "reason": reason,
                                });
                                let _ = sender.send(Message::Text(rej.to_string())).await;
                                continue;
                            }
                        };

                        let toa_ms = LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000;
                        // H-1, M-04, N-1 & NEW-GW-2: duplicate `(source, packet_id)` and replayed SOS digests are
                        // recorded strictly after confirmed RF write or authenticated wormhole delivery, with a reply on duplicates.
                        let report = match relay_client_frame_once_async(&app, &raw, &sos_frame, true, now_s).await {
                            ClientRelayOutcome::Duplicate => {
                                let dup_notice = json!({
                                    "type": "rf_tx_queued",
                                    "packetId": sos_frame.header.packet_id,
                                    "isBroadcast": true,
                                    "duplicate": true,
                                    "rfDispatched": false,
                                    "wormholeForwarded": false,
                                    "toaMs": toa_ms,
                                });
                                let _ = sender.send(Message::Text(dup_notice.to_string())).await;
                                continue;
                            }
                            ClientRelayOutcome::Relayed(report) => report,
                        };
                        let transmitted_rf = report.rf;
                        let wormhole_sent = report.wormhole;

                        let is_demo = lock_state(&app.state).demo_mode;
                        if !is_demo && !transmitted_rf && !wormhole_sent {
                            let unavail = json!({
                                "type": "relay_unavailable",
                                "packetId": sos_frame.header.packet_id,
                                "isBroadcast": true,
                                "reason": "NO RF RADIO OR WAN WORMHOLE ATTACHED — SOS NOT TRANSMITTED",
                            });
                            let _ = sender.send(Message::Text(unavail.to_string())).await;
                            continue;
                        }

                        let bridged_len = cellfall_sos_to_meshtastic_serial(&sos_frame)
                            .map(|b| {
                                debug_assert!(meshtastic_serial_to_text(&b).is_none());
                                b.len()
                            })
                            .unwrap_or(0);
                        let tx_notice = json!({
                            "type": "rf_tx_queued",
                            "packetId": sos_frame.header.packet_id,
                            "isBroadcast": true,
                            "rfDispatched": transmitted_rf || is_demo,
                            "wormholeForwarded": wormhole_sent,
                            "meshtasticBridgedBytes": bridged_len,
                            "toaMs": toa_ms,
                        });
                        let _ = sender.send(Message::Text(tx_notice.to_string())).await;
                    }
                    "tx_sms_relay" => {
                        let Some(reg_dest) = registered_client else {
                            break;
                        };
                        let now_s = unix_now_s();
                        // L-24b: every authentication failure gets the same fixed reply, without quota.
                        let auth = match authenticate_sms_relay_request(&msg, reg_dest, now_s) {
                            Ok(auth) => auth,
                            Err(rej) => {
                                let _ = sender.send(Message::Text(rej.to_string())).await;
                                continue;
                            }
                        };
                        let sender_id = auth.sender;
                        let digest = auth.digest;
                        let to_phone = auth.to_phone.as_str();
                        let body = auth.body.as_str();

                        // Phase 1: Atomically reserve transcript digest + all quota counters BEFORE HTTP POST (`H-2`, `H-3`)
                        let prep = {
                            let mut lock = lock_state(&app.state);
                            if !lock.demo_mode && lock.sms_provider_url.is_none() {
                                Err((
                                    lock.sms_relay.quota_remaining(&sender_id, now_s),
                                    "NoSmsProviderConfigured: No carrier SMS uplink attached on this gateway".to_string(),
                                ))
                            } else {
                                match lock.sms_relay.prepare_outbound_with_conn(
                                    sender_id,
                                    Some(conn_id),
                                    Some(client_net),
                                    Some(digest),
                                    to_phone,
                                    body,
                                    now_s,
                                ) {
                                    Ok(rec) => Ok((
                                        lock.demo_mode,
                                        lock.sms_provider_url.clone(),
                                        rec,
                                    )),
                                    Err(err) => Err((
                                        lock.sms_relay.quota_remaining(&sender_id, now_s),
                                        format!("Blocked by Gateway Policy: {err:?}"),
                                    )),
                                }
                            }
                        };

                        let resp_json = match prep {
                            Err((rem, err_msg)) => json!({
                                "type": "sms_relay_result",
                                "accepted": false,
                                "quotaRemaining": rem,
                                "message": err_msg,
                            }),
                            Ok((is_demo, provider_url_opt, prepared_rec)) => {
                                // H-2 & N-14: real async HTTP(S) POST to `sms_provider_url` with an 8 s timeout;
                                // report `accepted: true` ONLY on HTTP 2xx (or explicit `--demo-mode`)!
                                let dispatch_res = if let Some(ref url) = provider_url_opt {
                                    post_sms_to_provider_http(
                                        url,
                                        &prepared_rec,
                                        Duration::from_secs(SMS_PROVIDER_TIMEOUT_S),
                                    )
                                    .await
                                } else if is_demo {
                                    Ok(())
                                } else {
                                    Err("NoSmsProviderConfigured".to_string())
                                };

                                match dispatch_res {
                                    Ok(()) => {
                                        let mut lock = lock_state(&app.state);
                                        match lock.sms_relay.commit_dispatched_outbound(
                                            sender_id,
                                            Some(conn_id),
                                            Some(client_net),
                                            Some(digest),
                                            prepared_rec,
                                            unix_now_s(),
                                        ) {
                                            Ok((rec, rem)) => json!({
                                                "type": "sms_relay_result",
                                                "accepted": true,
                                                "quotaRemaining": rem,
                                                "replyCode": rec.reply_code,
                                                "message": format!(
                                                    "Dispatched via Starlink SMS -> {} (one-time reply code #{}, {:?})",
                                                    rec.to_phone, rec.reply_code, rec.encoding
                                                ),
                                            }),
                                            Err(err) => json!({
                                                "type": "sms_relay_result",
                                                "accepted": false,
                                                "message": format!("Blocked by Gateway Policy: {err:?}"),
                                            }),
                                        }
                                    }
                                    Err(http_err) => {
                                        let rem = {
                                            let mut lock = lock_state(&app.state);
                                            // H-3: a failed dispatch rolls back every reserved counter and transcript digest.
                                            lock.sms_relay.release_prepared_outbound(
                                                sender_id,
                                                Some(conn_id),
                                                Some(client_net),
                                                Some(digest),
                                                &prepared_rec,
                                                unix_now_s(),
                                            );
                                            lock.sms_relay.quota_remaining(&sender_id, unix_now_s())
                                        };
                                        json!({
                                            "type": "sms_relay_result",
                                            "accepted": false,
                                            "quotaRemaining": rem,
                                            "message": format!("SMS Uplink Dispatch Failed: {http_err}"),
                                        })
                                    }
                                }
                            }
                        };
                        let _ = sender.send(Message::Text(resp_json.to_string())).await;
                    }
                    // H-1: `wormhole_wire_frame` is intentionally NOT accepted on public `/ws`!
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meshtastic_bridge::meshtastic_serial_to_text;
    use crate::sms_relay::{
        canonical_sms_transcript, mine_sms_pow, sms_transcript_digest, verify_sms_pow, SmsEncoding,
        SmsRelayError, MAX_TRACKED_IDENTITIES, SMS_RELAY_POW_BITS,
    };
    use crate::wormhole::{
        prepare_wormhole_forward, seal_lora_udp_body, seal_wormhole_envelope,
        should_forward_over_wormhole, WormholeAuthError, WormholeReplayWindow,
        WORMHOLE_TX_SEQ_RESTART_GAP,
    };
    use mesh_core::crypto::ws_registration_signing_body;
    use mesh_core::wire::{TriageCheckIn, TriageCode, SOS_FRESHNESS_WINDOW_S};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("cellfall_gw_{tag}_{}", rand::random::<u32>()))
    }

    /// Demo-mode state: ephemeral keys, nothing written to disk.
    fn demo_state() -> GatewayState {
        GatewayState::new(
            PathBuf::from("web-portal/dist"),
            unique_temp_dir("demo"),
            true,
            false,
        )
    }

    fn test_app(state: GatewayState, rf_tx: Option<mpsc::Sender<RfOutboundItem>>) -> GatewayApp {
        let (wormhole_tx, _) = broadcast::channel(16);
        let (portal_push_tx, _) = broadcast::channel(16);
        GatewayApp {
            state: Arc::new(Mutex::new(state)),
            active_ws: Arc::new(AtomicUsize::new(0)),
            per_ip_ws: Arc::new(Mutex::new(HashMap::new())),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            wormhole_replay: Arc::new(Mutex::new(WormholeReplayState::new())),
            wormhole_state_dir: None,
            rf_link_attached: Arc::new(AtomicBool::new(rf_tx.is_some())),
            wormhole_connected: Arc::new(AtomicBool::new(false)),
            authenticated_wormhole_peers: Arc::new(AtomicUsize::new(0)),
            rf_tx,
            wormhole_tx,
            portal_push_tx,
        }
    }

    fn signed_sos_frame(signer: &IdentityKeypair, ts: u32, salt: u32, with_pow: bool) -> WireFrame {
        let checkin = TriageCheckIn::new_signed(
            signer,
            TriageCode::NeedMedical,
            45_520_000,
            -122_680_000,
            ts,
            75,
            "Ankle",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let mut frame = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            5,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            signer.destination_id(),
            salt,
            checkin.encode(),
        )
        .unwrap();
        if with_pow {
            frame.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).unwrap();
        }
        frame
    }

    /// Signed `DeliveryAck` as forwarded over a wormhole by `gateway` (passes the wormhole filter without PoW).
    fn forwarded_ack_wire(gateway: &IdentityKeypair, salt: u32, now_s: u64) -> Vec<u8> {
        let sender = IdentityKeypair::from_seed([0x31; 32]);
        let recipient = IdentityKeypair::from_seed([0x32; 32]);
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
        let receipt = DeliveryAckReceipt::sign_for_frame_at(&recipient, &delivered, now_s as u32);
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

    fn registration_msg(
        dest: DestinationId,
        keys: &IdentityKeypair,
        auth_sig: Option<[u8; 64]>,
    ) -> Value {
        let mut msg = json!({
            "type": "register_portal_client",
            "destHex": dest.to_hex(),
            "ed25519Hex": to_hex(&keys.ed25519_public_bytes()),
            "x25519Hex": to_hex(&keys.x25519_public_bytes()),
        });
        if let Some(sig) = auth_sig {
            msg["authSigHex"] = json!(to_hex(&sig));
        }
        msg
    }

    fn sample_outbound_record() -> OutboundSmsRecord {
        OutboundSmsRecord {
            reply_code: 481516,
            from_node: "0123456789abcdef0123456789abcdef".into(),
            to_phone: "15035550142".into(),
            formatted_sms: "(CellFall(TM) Off-Grid #481516) Safe here".into(),
            gsm7_septets: 41,
            encoding: SmsEncoding::Gsm7 { septets: 41 },
            timestamp_s: 1_765_750_000,
        }
    }

    #[test]
    fn lx5_default_portal_dir_follows_build_portal_output_not_the_source_tree() {
        assert_eq!(
            default_portal_dir_from(Some("/srv/portal".into()), Some("/tmp/t".into())),
            PathBuf::from("/srv/portal")
        );
        assert_eq!(
            default_portal_dir_from(None, Some("/tmp/cellfall-target".into())),
            PathBuf::from("/tmp/cellfall-target/portal-dist")
        );
        assert_eq!(
            default_portal_dir_from(Some(String::new()), None),
            PathBuf::from("target/portal-dist")
        );
        assert_ne!(default_portal_dir_from(None, None), PathBuf::from("web-portal/dist"));
    }

    #[test]
    fn redteam_c02_and_p2_30_inbound_sms_requires_from_phone_and_never_panics_utf8() {
        let mut relay = SmsCheckInRelay::new(3);
        for input in ["#12€", "#1€€", "#€€€€", "#", "", "#1234567890", "#410123"] {
            assert_eq!(
                relay.resolve_inbound_reply(input, None, 1000),
                Err(SmsRelayError::MissingSenderPhone)
            );
            assert!(relay
                .resolve_inbound_reply(input, Some("+15035550142"), 1000)
                .is_err());
        }
    }

    #[test]
    fn redteam_a02_p2_04_p2_31_p2_l9_l22_production_honesty_corrupt_seed_fail_closed_and_cli_flags() {
        let tmp =
            std::env::temp_dir().join(format!("cellfall_gw_test_{}", rand::random::<u32>()));
        let prod = GatewayState::new(PathBuf::from("web-portal/dist"), tmp.clone(), false, false);
        assert!(!prod.demo_mode);
        assert!(prod.peers.is_empty());
        assert!(prod.bulletins.is_empty());
        assert_eq!(prod.hardware_battery_volts, None);
        let prod_root_pub = prod.trust_root.ed25519_public_bytes();

        // Demo mode uses ephemeral keys and never touches production trust_root.seed
        let demo = GatewayState::new(PathBuf::from("web-portal/dist"), tmp.clone(), true, false);
        assert_ne!(demo.trust_root.ed25519_public_bytes(), prod_root_pub);

        // Corrupting an existing seed file MUST fail closed
        std::fs::write(tmp.join("trust_root.seed"), "corrupt-not-64-hex").unwrap();
        let err =
            GatewayState::try_new(PathBuf::from("web-portal/dist"), tmp.clone(), false, false, None)
                .err()
                .expect("corrupt production seed must fail closed");
        assert!(err.contains("refusing to overwrite"));

        // Unknown CLI flags MUST fail closed and default bind host MUST be 127.0.0.1
        let default_cli = parse_cli_args(&["mesh-gateway".into()]).unwrap();
        assert_eq!(default_cli.bind_host, "127.0.0.1");
        assert!(parse_cli_args(&["mesh-gateway".into(), "--typo-unknown-flag".into()]).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sms_relay_enforces_v3_pow_transcript_replay_bounded_identities_and_constant_time_reply() {
        let mut relay = SmsCheckInRelay::new(3);
        let alice_kp = IdentityKeypair::from_seed([0x42; 32]);
        let alice = alice_kp.destination_id();
        relay.note_verified_identity_seen(alice, 100); // Mature identity (>= 600s before t=1000)

        let transcript =
            canonical_sms_transcript(alice, "(503) 555-0142", "Safe at Lincoln High!", 1000);
        // H-3: the relay requires the 18-bit SMS PoW, above the 16-bit frame-level PoW.
        let nonce = mine_sms_pow(&transcript, SMS_RELAY_POW_BITS);
        let sig = alice_kp.sign(transcript.as_bytes());
        let digest = verify_signed_sms_request(
            alice,
            &alice_kp.ed25519_public_bytes(),
            &alice_kp.x25519_public_bytes(),
            "(503) 555-0142",
            "Safe at Lincoln High!",
            1000,
            nonce,
            1020,
            &sig,
        )
        .expect("valid signed SMS request");
        assert_eq!(digest, sms_transcript_digest(&transcript));

        // H-3: Non-evictable transcript replay cache blocks second submission of identical digest
        assert!(relay.check_and_record_transcript(&digest, 1020).is_ok());
        assert_eq!(
            relay.check_and_record_transcript(&digest, 1200),
            Err(SmsRelayError::ReplayedRequest)
        );

        // H-4: Tracked identity map is strictly bounded to MAX_TRACKED_IDENTITIES (4096) and fails closed
        for i in 0..(MAX_TRACKED_IDENTITIES + 500) {
            let mut id_bytes = [0u8; 16];
            id_bytes[0..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            relay.note_verified_identity_seen(DestinationId(id_bytes), 1020);
        }
        assert_eq!(relay.tracked_identity_count(), MAX_TRACKED_IDENTITIES);

        let (r1, rem1) = relay
            .relay_outbound(alice, "(503) 555-0142", "Safe at St. Mary. Call mom!", 1000)
            .unwrap();
        assert_eq!(rem1, 2);
        assert!(matches!(r1.encoding, SmsEncoding::Gsm7 { .. }));

        let (r_ucs2, rem2) = relay
            .relay_outbound(alice, "+15035550199", "妈妈我们安全 José safe", 1100)
            .unwrap();
        assert_eq!(rem2, 1);
        assert!(matches!(r_ucs2.encoding, SmsEncoding::Ucs2 { code_units } if code_units <= 70));

        // L-21 & P2-30: Constant-time `(phone, code)` lookup + one-time consumption
        let inbound = format!("#{} Thank goodness, stay put!", r1.reply_code);
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+15035559999"), 2000),
            Err(SmsRelayError::UnknownReplyCode)
        );
        let (target, clean_msg) = relay
            .resolve_inbound_reply(&inbound, Some("+1 (503) 555-0142"), 2000)
            .unwrap();
        assert_eq!(target, alice);
        assert_eq!(clean_msg, "Thank goodness, stay put!");
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+1 (503) 555-0142"), 2001),
            Err(SmsRelayError::UnknownReplyCode)
        );
    }

    #[test]
    fn wormhole_psk_mac_replay_window_h1_client_validation_and_slip_crc16_hold() {
        let sender = IdentityKeypair::from_seed([0x77; 32]);
        let gw = IdentityKeypair::from_seed([0x88; 32]);
        let psk = [0xA5u8; 32];

        // 1. SLIP CRC-16/CCITT-FALSE standard vector + tamper rejection (`L-02`, `P2-13`, `§112 #13`)
        assert_eq!(slip::crc16_ccitt_false(b"123456789"), 0x29B1);

        // 2. Unauthenticated unicast without 16-bit PoW is rejected by both wormhole & public `/ws` (`H-1`)
        let no_pow_unicast = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            6,
            FrameFlags(FrameFlags::WORMHOLE_TRANSIT),
            0,
            DestinationId([0x11; 16]),
            sender.destination_id(),
            42,
            vec![0xAA; 64],
        )
        .unwrap();
        assert!(!should_forward_over_wormhole(&no_pow_unicast));
        assert!(validate_client_tx_wire_frame(
            &no_pow_unicast.encode().unwrap(),
            sender.destination_id(),
            1_765_750_000
        )
        .is_err());

        // 3. H-1: Forged Bulletin or oversized (>220B) frame injected on public `/ws` MUST be rejected!
        let mut forged_bul = sign_compact_bulletin(
            &sender,
            &HazardBulletin {
                bulletin_id: 9,
                source: "FAKE".into(),
                summary: "Forged evacuation".into(),
                issued_at: "NOW".into(),
                issued_epoch_s: 1_765_750_000,
                expires_epoch_s: 1_765_760_000,
            },
            1,
        );
        forged_bul.attach_micro_pow(DEFAULT_PUBLIC_POW_BITS).unwrap();
        let bul_raw = forged_bul.encode().unwrap();
        assert_eq!(
            validate_client_tx_wire_frame(&bul_raw, sender.destination_id(), 1_765_750_000)
                .unwrap_err(),
            "DisallowedFrameTypeOnPublicSocket"
        );
        assert_eq!(
            validate_client_tx_sos_frame(&bul_raw, sender.destination_id(), 1_765_750_000)
                .unwrap_err(),
            "DisallowedNonSosFrameType"
        );
        let oversized = vec![0u8; 221];
        assert_eq!(
            validate_client_tx_wire_frame(&oversized, sender.destination_id(), 1_765_750_000)
                .unwrap_err(),
            "FrameExceeds220ByteLoRaMtu"
        );

        // 4. Signed SosBroadcast + 16-bit PoW passes validation, wormhole PSK MAC, SLIP+CRC16, and Meshtastic
        let checkin = TriageCheckIn::new_signed(
            &sender,
            TriageCode::NeedMedical,
            45_520_000,
            -122_680_000,
            1_765_750_000,
            75,
            "Sprained ankle",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let mut sos_frame = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            5,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            sender.destination_id(),
            1,
            checkin.encode(),
        )
        .unwrap();
        sos_frame
            .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
            .unwrap();
        let sos_raw = sos_frame.encode().unwrap();
        assert!(
            validate_client_tx_sos_frame(&sos_raw, sender.destination_id(), 1_765_750_010).is_ok()
        );

        // M-13 & P2-20: Keyed-BLAKE3 PSK wormhole envelope + sliding anti-replay window
        let env = seal_wormhole_envelope(&psk, 1, 1_765_750_010, &sos_raw);
        let env_txt = env.to_string();
        let mut replay_win = WormholeReplayState::new();
        assert_eq!(
            verify_inbound_wormhole_json(&env_txt, &psk, &mut replay_win, 1_765_750_015)
                .as_deref(),
            Some(sos_raw.as_slice())
        );
        // Replaying identical `seq = 1` envelope MUST be rejected!
        assert!(
            verify_inbound_wormhole_json(&env_txt, &psk, &mut replay_win, 1_765_750_016).is_none()
        );
        // Wrong PSK MUST be rejected!
        let wrong_psk = [0x5Au8; 32];
        let mut win2 = WormholeReplayWindow::new();
        assert_eq!(
            win2.verify_and_accept(
                &wrong_psk,
                1,
                1_765_750_010,
                1_765_750_015,
                &sos_raw,
                &from_hex(env["macHex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            ),
            Err(WormholeAuthError::InvalidMac)
        );

        // PoW-authenticated SEAD Announce forwards across wormhole and stamps WORMHOLE_TRANSIT
        let ann = AnnouncePayload::sign_new(&sender, 0, 1, 1_765_750_000, "WestPeer");
        let mut ann_frame = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::Announce,
            8,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            sender.destination_id(),
            9,
            ann.encode(),
        )
        .unwrap();
        ann_frame
            .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
            .unwrap();
        let fwd_ann = prepare_wormhole_forward(&ann_frame, gw.destination_id()).unwrap();
        assert!(fwd_ann.header.flags.contains(FrameFlags::WORMHOLE_TRANSIT));
        assert_eq!(fwd_ann.header.hop_count, 1);

        // SLIP + CRC16 round-trip + 1-bit flip rejection (`L-02`)
        let raw_bytes = fwd_ann.encode().unwrap();
        let mut slip_bytes = slip::encode_frame(&raw_bytes);
        let mut dec = slip::SlipDecoder::new();
        let mut out = None;
        for &b in &slip_bytes {
            if let Some(p) = dec.push_byte(b) {
                out = Some(p);
            }
        }
        assert_eq!(out.as_deref(), Some(raw_bytes.as_slice()));

        slip_bytes[5] ^= 0x01;
        let mut dec_bad = slip::SlipDecoder::new();
        for b in slip_bytes {
            assert!(
                dec_bad.push_byte(b).is_none(),
                "L-02: 1-bit SLIP corruption must be rejected by CRC-16/CCITT-FALSE"
            );
        }

        let serial = cellfall_sos_to_meshtastic_serial(&sos_frame).unwrap();
        assert_eq!(&serial[0..2], &[0x94, 0xC3]);
        assert_eq!(meshtastic_serial_to_text(&serial), None);
    }

    #[tokio::test]
    async fn redteam_h2_l01_l10_mplus_real_http_sms_dispatch_csp_healthz_and_webhook_preauth() {
        // 1. H-2: Stub HTTP SMS provider returning 200 OK vs 503 Service Unavailable
        let listener_ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = listener_ok.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(String::new()));
        let cap_clone = Arc::clone(&captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_ok.accept().await {
                let mut buf = vec![0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    *cap_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    .await;
            }
        });

        let sample_rec = OutboundSmsRecord {
            reply_code: 481516,
            from_node: "0123456789abcdef0123456789abcdef".into(),
            to_phone: "15035550142".into(),
            formatted_sms: "(CellFall(TM) Off-Grid #481516) Safe here".into(),
            gsm7_septets: 41,
            encoding: SmsEncoding::Gsm7 { septets: 41 },
            timestamp_s: 1_765_750_000,
        };
        assert!(post_sms_to_provider_http(
            &format!("http://{addr_ok}/v1/sms"),
            &sample_rec,
            Duration::from_secs(3),
        )
        .await
        .is_ok());
        assert!(captured.lock().unwrap().contains("481516"));

        // Non-2xx (503) MUST fail closed (`Err`) so UI never reports false confirmation (`H-2`)!
        let listener_503 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_503 = listener_503.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener_503.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        assert!(post_sms_to_provider_http(
            &format!("http://{addr_503}/v1/sms"),
            &sample_rec,
            Duration::from_secs(3),
        )
        .await
        .is_err());

        // 2. L-01 (`/index.html` CSP header), L-10 (`/healthz`), and M-plus (40 unauth webhook probes do NOT exhaust 30/min limit!)
        let tmp =
            std::env::temp_dir().join(format!("cellfall_http_test_{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("index.html"), "<html>CellFall™</html>").unwrap();

        let mut gw_state = GatewayState::new(tmp.clone(), tmp.join("state"), false, false);
        let secret = gw_state.webhook_secret.clone();
        let alice = IdentityKeypair::from_seed([0x33; 32]).destination_id();
        let (sms_rec, _) = gw_state
            .sms_relay
            .relay_outbound(alice, "+15035550142", "Safe", unix_now_s())
            .unwrap();

        let (wh_tx, _) = broadcast::channel(16);
        let (push_tx, mut push_rx) = broadcast::channel(16);
        let app_ctx = GatewayApp {
            state: Arc::new(Mutex::new(gw_state)),
            active_ws: Arc::new(AtomicUsize::new(0)),
            per_ip_ws: Arc::new(Mutex::new(HashMap::new())),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            wormhole_replay: Arc::new(Mutex::new(WormholeReplayState::new())),
            wormhole_state_dir: None,
            rf_link_attached: Arc::new(AtomicBool::new(false)),
            wormhole_connected: Arc::new(AtomicBool::new(false)),
            authenticated_wormhole_peers: Arc::new(AtomicUsize::new(0)),
            rf_tx: None,
            wormhole_tx: wh_tx,
            portal_push_tx: push_tx,
        };

        // L-01 & NEW-WEB-1: Strict CSP header (`connect-src 'self'`) present on both 200 static HTML AND 404 responses!
        let idx_resp = serve_index(State(app_ctx.clone())).await;
        assert_eq!(idx_resp.status(), StatusCode::OK);
        assert_eq!(
            idx_resp
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            PORTAL_CSP_HEADER
        );
        assert!(PORTAL_CSP_HEADER.contains("connect-src 'self';"));
        assert!(!PORTAL_CSP_HEADER.contains("ws:"));
        let missing_css = serve_css(State(app_ctx.clone())).await;
        assert_eq!(missing_css.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            missing_css
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            PORTAL_CSP_HEADER
        );
        let fallback_404 = serve_not_found().await;
        assert_eq!(fallback_404.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            fallback_404
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap(),
            PORTAL_CSP_HEADER
        );

        // L-10: `/healthz` omits spoofable counters
        let Json(health_val) = serve_health().await;
        assert_eq!(health_val["ok"], Value::Bool(true));
        assert!(health_val.get("wormhole_connected").is_none());

        // M-plus: Fire 45 unauthenticated webhook requests (> MAX_WEBHOOK_REQS_PER_MINUTE = 30)
        for _ in 0..45 {
            let mut bad_hdrs = HeaderMap::new();
            bad_hdrs.insert(
                "x-cellfall-webhook-token",
                HeaderValue::from_static("wrong_token_0000000000000000000000000000"),
            );
            let r = handle_inbound_sms(
                State(app_ctx.clone()),
                bad_hdrs,
                Json(json!({"fromPhone": "+15035550142", "text": "#000000 hi"})),
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }

        // Valid authenticated webhook reply STILL succeeds (`200 OK`, NOT `429 Too Many Requests`!)
        // AND push event is scoped strictly to `Some(alice)` (`H-8`)!
        let mut good_hdrs = HeaderMap::new();
        good_hdrs.insert(
            "x-cellfall-webhook-token",
            HeaderValue::from_str(&secret).unwrap(),
        );
        let ok_resp = handle_inbound_sms(
            State(app_ctx.clone()),
            good_hdrs,
            Json(json!({
                "fromPhone": "+15035550142",
                "text": format!("#{} On our way!", sms_rec.reply_code),
            })),
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let pushed = push_rx.try_recv().expect("scoped push event emitted");
        assert_eq!(pushed.target_dest, Some(alice));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    const H8_NONCE: [u8; WS_REGISTRATION_NONCE_LEN] = [0x5C; WS_REGISTRATION_NONCE_LEN];

    #[test]
    fn h8_welcome_frame_carries_fresh_csprng_nonce_and_domain() {
        let a = fresh_ws_auth_nonce().unwrap();
        let b = fresh_ws_auth_nonce().unwrap();
        assert_ne!(a, b, "every connection gets its own nonce");
        let v: Value = serde_json::from_str(&ws_welcome_frame(&a)).unwrap();
        assert_eq!(v["type"], "welcome");
        assert_eq!(v["regDomain"], "cellfall.ws.reg.v1");
        let nonce_hex = v["authNonceHex"].as_str().unwrap();
        assert_eq!(nonce_hex.len(), 2 * WS_REGISTRATION_NONCE_LEN);
        assert!(nonce_hex
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
        assert_eq!(from_hex(nonce_hex).unwrap(), a.to_vec());
    }

    #[test]
    fn h8_registration_without_auth_sig_rejected() {
        let client = IdentityKeypair::from_seed([0x21; 32]);
        let dest = client.destination_id();
        assert_eq!(
            verify_portal_registration(&registration_msg(dest, &client, None), &H8_NONCE),
            None
        );
        let mut truncated = registration_msg(dest, &client, None);
        truncated["authSigHex"] = json!(to_hex(&client.sign_ws_registration(&H8_NONCE)[..63]));
        assert_eq!(verify_portal_registration(&truncated, &H8_NONCE), None);
    }

    #[test]
    fn h8_registration_signed_by_other_identity_rejected() {
        let client = IdentityKeypair::from_seed([0x21; 32]);
        let other = IdentityKeypair::from_seed([0x22; 32]);
        let dest = client.destination_id();
        let other_sig = other.sign(&ws_registration_signing_body(&H8_NONCE, &dest));
        assert_eq!(
            verify_portal_registration(
                &registration_msg(dest, &client, Some(other_sig)),
                &H8_NONCE
            ),
            None
        );
        let other_own_sig = other.sign_ws_registration(&H8_NONCE);
        assert_eq!(
            verify_portal_registration(
                &registration_msg(dest, &client, Some(other_own_sig)),
                &H8_NONCE
            ),
            None
        );
    }

    #[test]
    fn h8_registration_signed_over_other_nonce_rejected() {
        let client = IdentityKeypair::from_seed([0x21; 32]);
        let stale_sig = client.sign_ws_registration(&[0x11; WS_REGISTRATION_NONCE_LEN]);
        let msg = registration_msg(client.destination_id(), &client, Some(stale_sig));
        assert_eq!(verify_portal_registration(&msg, &H8_NONCE), None);
    }

    #[test]
    fn h8_registration_dest_not_derived_from_keys_rejected() {
        let client = IdentityKeypair::from_seed([0x21; 32]);
        let other_dest = IdentityKeypair::from_seed([0x22; 32]).destination_id();
        let sig = client.sign(&ws_registration_signing_body(&H8_NONCE, &other_dest));
        let msg = registration_msg(other_dest, &client, Some(sig));
        assert_eq!(verify_portal_registration(&msg, &H8_NONCE), None);
    }

    #[test]
    fn h8_correct_registration_accepted_and_reregistration_signs_same_nonce() {
        let client = IdentityKeypair::from_seed([0x21; 32]);
        let msg = registration_msg(
            client.destination_id(),
            &client,
            Some(client.sign_ws_registration(&H8_NONCE)),
        );
        assert_eq!(
            verify_portal_registration(&msg, &H8_NONCE),
            Some(client.destination_id())
        );
        // Re-registration on the same connection signs the same per-connection nonce.
        assert_eq!(
            verify_portal_registration(&msg, &H8_NONCE),
            Some(client.destination_id())
        );
    }

    #[test]
    fn h5_ws_socket_cap_keys_ipv6_by_64_and_ipv4_by_32() {
        assert_eq!(MAX_WS_PER_IP, 4);
        assert_eq!(WS_IDLE_TIMEOUT, Duration::from_secs(120));
        let app = test_app(demo_state(), None);
        let v6 = |text: &str| IpAddr::V6(text.parse().unwrap());
        let mut held = Vec::new();
        for i in 1..=MAX_WS_PER_IP {
            let ip = v6(&format!("2001:db8:0:7::{i:x}"));
            held.push(try_acquire_ws_slot(&app, ip).ok().expect("slot within cap"));
        }
        let refused = try_acquire_ws_slot(&app, v6("2001:db8:0:7:ffff:ffff:ffff:ffff"))
            .err()
            .expect("another address in the same /64 is over the cap");
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(try_acquire_ws_slot(&app, v6("2001:db8:0:8::1")).is_ok());

        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        for _ in 0..MAX_WS_PER_IP {
            held.push(
                try_acquire_ws_slot(&app, v4)
                    .ok()
                    .expect("IPv4 slot within cap"),
            );
        }
        assert!(try_acquire_ws_slot(&app, v4).is_err());
        assert!(try_acquire_ws_slot(&app, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))).is_ok());

        // Closing one socket frees exactly one slot for its /64.
        drop(held.remove(0));
        assert!(try_acquire_ws_slot(&app, v6("2001:db8:0:7::99")).is_ok());
    }

    #[test]
    fn n1_failed_transmit_leaves_dedup_and_sos_digest_unrecorded() {
        let state = Mutex::new(demo_state());
        let signer = IdentityKeypair::from_seed([0x71; 32]);
        let now_s = 1_765_750_000u64;
        let sos = signed_sos_frame(&signer, now_s as u32, 1, false);
        let (source, packet_id) = (sos.header.source, sos.header.packet_id);
        let body = sos.payload_without_pow().to_vec();
        let attempts = std::cell::Cell::new(0u32);
        let sent = ClientTransmitReport {
            rf: true,
            wormhole: false,
        };

        let failed = relay_client_frame_once(&state, &sos, true, now_s, || {
            attempts.set(attempts.get() + 1);
            ClientTransmitReport::default()
        });
        assert_eq!(
            failed,
            ClientRelayOutcome::Relayed(ClientTransmitReport::default())
        );
        {
            let lock = lock_state(&state);
            assert!(!lock.injected_packet_seen(source, packet_id, now_s));
            assert!(!lock
                .sos_digests
                .contains(source, FrameType::SosBroadcast, &body, now_s));
        }

        // The retry transmits and only then records both entries.
        let retried = relay_client_frame_once(&state, &sos, true, now_s, || {
            attempts.set(attempts.get() + 1);
            sent
        });
        assert_eq!(retried, ClientRelayOutcome::Relayed(sent));
        {
            let lock = lock_state(&state);
            assert!(lock.injected_packet_seen(source, packet_id, now_s));
            assert!(lock
                .sos_digests
                .contains(source, FrameType::SosBroadcast, &body, now_s));
        }

        // Same packet, or same payload under a fresh packet_id: refused without a transmit.
        let rewrapped = signed_sos_frame(&signer, now_s as u32, 2, false);
        assert_ne!(rewrapped.header.packet_id, packet_id);
        for frame in [&sos, &rewrapped] {
            let outcome = relay_client_frame_once(&state, frame, true, now_s + 1, || {
                attempts.set(attempts.get() + 1);
                sent
            });
            assert_eq!(outcome, ClientRelayOutcome::Duplicate);
        }
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn m04_wormhole_ingress_bridges_only_admitted_sos() {
        let (rf_tx, mut rf_rx) = mpsc::channel(8);
        let app = test_app(demo_state(), Some(rf_tx));
        let mut push_rx = app.portal_push_tx.subscribe();
        let signer = IdentityKeypair::from_seed([0x72; 32]);
        let now = unix_now_s() as u32;

        let fresh = signed_sos_frame(&signer, now, 1, true).encode().unwrap();
        handle_external_mesh_frame(&app, &fresh, true);
        assert!(
            rf_rx.try_recv().is_ok(),
            "admitted SOS is bridged to the radio"
        );
        assert!(
            push_rx.try_recv().is_ok(),
            "admitted SOS reaches the portal"
        );

        // The same SOS arriving again over the wormhole is dropped before the portal and the radio.
        handle_external_mesh_frame(&app, &fresh, true);
        assert!(rf_rx.try_recv().is_err());
        assert!(push_rx.try_recv().is_err());

        let stale_ts = now - 2 * SOS_FRESHNESS_WINDOW_S as u32;
        let stale = signed_sos_frame(&signer, stale_ts, 2, true)
            .encode()
            .unwrap();
        handle_external_mesh_frame(&app, &stale, true);
        assert!(rf_rx.try_recv().is_err());
        assert!(push_rx.try_recv().is_err());
    }

    #[test]
    fn m13_startup_refuses_wormhole_peers_without_explicit_psk() {
        let tmp = unique_temp_dir("psk");
        let peers = WormholePskConfig {
            peers_configured: true,
            ..WormholePskConfig::default()
        };
        let err = resolve_wormhole_psk(&peers, &tmp, false).unwrap_err();
        assert!(err.contains("M-13"), "{err}");
        for demo_mode in [false, true] {
            assert!(GatewayState::try_new_with_psk(
                PathBuf::from("web-portal/dist"),
                tmp.clone(),
                demo_mode,
                false,
                None,
                &peers,
            )
            .is_err());
        }
        assert!(!tmp.join(WORMHOLE_PSK_FILE).exists(), "no key is generated");

        let cli = WormholePskConfig {
            cli_hex: Some("ab".repeat(32)),
            ..peers.clone()
        };
        assert_eq!(resolve_wormhole_psk(&cli, &tmp, false).unwrap(), [0xAB; 32]);
        let env = WormholePskConfig {
            env_hex: Some("cd".repeat(32)),
            ..peers.clone()
        };
        assert_eq!(resolve_wormhole_psk(&env, &tmp, false).unwrap(), [0xCD; 32]);
        let bad_cli = WormholePskConfig {
            cli_hex: Some("zz".into()),
            ..peers.clone()
        };
        assert!(resolve_wormhole_psk(&bad_cli, &tmp, false).is_err());

        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join(WORMHOLE_PSK_FILE), "ef".repeat(32)).unwrap();
        assert_eq!(
            resolve_wormhole_psk(&peers, &tmp, false).unwrap(),
            [0xEF; 32]
        );

        // Development override: random in-memory key, nothing written.
        let dev_dir = tmp.join("dev");
        let dev = WormholePskConfig {
            allow_ephemeral_dev_psk: true,
            ..peers.clone()
        };
        assert!(resolve_wormhole_psk(&dev, &dev_dir, false).is_ok());
        assert!(!dev_dir.exists());

        let cli_flags =
            parse_cli_args(&["mesh-gateway".into(), "--allow-ephemeral-dev-psk".into()]).unwrap();
        assert!(cli_flags.allow_ephemeral_dev_psk);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn m13_replay_state_file_round_trip_and_stale_sequence_rejected_after_reload() {
        let tmp = unique_temp_dir("replay");
        let psk = [0x3C; 32];
        let now_s = 1_765_750_000u64;
        let raw = forwarded_ack_wire(&IdentityKeypair::from_seed([0x73; 32]), 5, now_s);
        let envelope = |seq: u64| seal_wormhole_envelope(&psk, seq, now_s, &raw).to_string();

        let mut first = prepare_wormhole_replay_state(&tmp, false).unwrap();
        let sent_before_restart = first.allocate_tx_seq();
        assert!(sent_before_restart > WORMHOLE_TX_SEQ_RESTART_GAP);
        assert!(verify_inbound_wormhole_json(&envelope(7), &psk, &mut first, now_s).is_some());
        save_wormhole_replay_state(&tmp, &first).unwrap();

        let names: Vec<String> = std::fs::read_dir(&tmp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![WORMHOLE_REPLAY_STATE_FILE.to_string()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(tmp.join(WORMHOLE_REPLAY_STATE_FILE)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        let mut second = prepare_wormhole_replay_state(&tmp, false).unwrap();
        assert!(
            second.allocate_tx_seq() > sent_before_restart,
            "tx_seq never goes backwards across a restart"
        );
        for stale in [7, 6] {
            assert!(
                verify_inbound_wormhole_json(&envelope(stale), &psk, &mut second, now_s + 1)
                    .is_none()
            );
        }
        assert!(verify_inbound_wormhole_json(&envelope(8), &psk, &mut second, now_s + 1).is_some());

        // A corrupt file fails closed; demo mode keeps the state in memory only.
        std::fs::write(tmp.join(WORMHOLE_REPLAY_STATE_FILE), "{not json").unwrap();
        assert!(prepare_wormhole_replay_state(&tmp, false).is_err());
        let demo_dir = tmp.join("demo");
        assert!(prepare_wormhole_replay_state(&demo_dir, true).is_ok());
        assert!(!demo_dir.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn n3_lora_udp_unauthenticated_bridge_loopback_only() {
        let psk_hex = "11".repeat(32);
        for ok in [
            "127.0.0.1:19161",
            "127.0.0.1:19160@127.0.0.2:19161",
            "[::1]:19160@[::1]:19161",
        ] {
            let link = parse_lora_udp_config(ok, None).unwrap();
            assert_eq!(link.psk, None);
        }
        for off_loopback in [
            "192.0.2.50:19161",
            "0.0.0.0:19160@127.0.0.1:19161",
            "127.0.0.1:19160@192.0.2.50:19161",
            "[::]:19160@[::1]:19161",
            "[::ffff:127.0.0.1]:19160@127.0.0.1:19161",
            "127.0.0.1:19160@radio.local:19161",
        ] {
            assert!(
                parse_lora_udp_config(off_loopback, None).is_err(),
                "{off_loopback}"
            );
            let link = parse_lora_udp_config(off_loopback, Some(psk_hex.as_str())).unwrap();
            assert_eq!(link.psk, Some([0x11; 32]));
        }
        assert!(parse_lora_udp_config("127.0.0.1:1@127.0.0.1:2", Some("zz")).is_err());
        assert!(parse_lora_udp_config("radio.local:1@127.0.0.1:2", None).is_err());

        let args = |flags: &[&str]| -> Vec<String> {
            std::iter::once("mesh-gateway")
                .chain(flags.iter().copied())
                .map(String::from)
                .collect()
        };
        let remote = "0.0.0.0:19160@192.0.2.50:19161";
        assert!(parse_cli_args(&args(&["--lora-udp", remote])).is_err());
        assert!(parse_cli_args(&args(&[
            "--lora-udp-psk-hex",
            psk_hex.as_str(),
            "--lora-udp",
            remote
        ]))
        .is_ok());
        assert!(parse_cli_args(&args(&["--lora-udp-psk-hex", psk_hex.as_str()])).is_err());
        assert!(parse_cli_args(&args(&["--lora-udp", "127.0.0.1:19161"])).is_ok());

        // An authenticated body fits the widened SLIP decoder but not the plain radio decoder.
        let sealed = seal_lora_udp_body(&[0x11; 32], 1, 1_765_750_000, &[0x42; LORA_MAX_FRAME_LEN]);
        let encoded = slip::encode_frame(&sealed);
        let decode = |mut dec: slip::SlipDecoder| encoded.iter().find_map(|&b| dec.push_byte(b));
        assert_eq!(decode(slip::SlipDecoder::new()), None);
        assert_eq!(
            decode(slip::SlipDecoder::with_max_decoded(
                slip::MAX_DECODED_BYTES + LORA_UDP_AUTH_PREFIX_LEN
            )),
            Some(sealed.clone())
        );
    }

    #[test]
    fn n14_sms_provider_url_policy_requires_https_off_loopback() {
        for ok in [
            "https://x",
            "https://sms.example.org/v1/send",
            "https://[2001:db8::1]:8443/x",
            "http://127.0.0.1:8080/v1/sms",
            "http://localhost/sms",
            "http://LOCALHOST:9000",
            "http://[::1]:8080/x",
        ] {
            assert!(parse_sms_provider_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.org/sms",
            "http://10.0.0.5:8080/",
            "http://127.0.0.2/",
            "http://localhost.example.org/",
            "http://[::2]/",
            "ftp://127.0.0.1/",
            "sms.example.org",
            "https://",
            "http://user@127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:99999/",
            "https://x/a b",
            "http://127.0.0.1/\r\nX-Injected: 1",
        ] {
            assert!(parse_sms_provider_url(bad).is_err(), "{bad:?}");
        }
        let tls = parse_sms_provider_url("https://Sms.Example.org/v1").unwrap();
        assert!(tls.tls);
        assert_eq!(
            (tls.host.as_str(), tls.port, tls.path.as_str()),
            ("sms.example.org", 443, "/v1")
        );
        let lo = parse_sms_provider_url("http://[::1]:8080").unwrap();
        assert!(!lo.tls);
        assert_eq!(
            (lo.host.as_str(), lo.port, lo.path.as_str()),
            ("::1", 8080, "/")
        );
    }

    #[tokio::test]
    async fn n14_plaintext_non_loopback_provider_refused_without_connecting() {
        let err = post_sms_to_provider_http(
            "http://example.org/sms",
            &sample_outbound_record(),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(err.contains("N-14"), "{err}");

        let tmp = unique_temp_dir("n14");
        let startup = |url: &str| {
            GatewayState::try_new_with_psk(
                PathBuf::from("web-portal/dist"),
                tmp.clone(),
                true,
                false,
                Some(url.to_string()),
                &WormholePskConfig::default(),
            )
        };
        assert!(startup("http://example.org/sms").is_err());
        assert!(startup("https://sms.example.org/v1").is_ok());
        assert!(startup("http://127.0.0.1:8080/v1").is_ok());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Builds a `tx_sms_relay` message signed by `signer` over `(claimed_sender, ts)`.
    fn sms_relay_msg(
        signer: &IdentityKeypair,
        claimed_sender: &IdentityKeypair,
        ts: u64,
        valid_pow: bool,
    ) -> Value {
        let (to_phone, body) = ("(503) 555-0142", "Safe at Lincoln High");
        let transcript =
            canonical_sms_transcript(claimed_sender.destination_id(), to_phone, body, ts);
        let pow_nonce = if valid_pow {
            mine_sms_pow(&transcript, SMS_RELAY_POW_BITS)
        } else {
            (0u32..)
                .find(|&n| !verify_sms_pow(&transcript, n, SMS_RELAY_POW_BITS))
                .unwrap()
        };
        json!({
            "type": "tx_sms_relay",
            "senderDestHex": claimed_sender.destination_id().to_hex(),
            "senderEd25519Hex": to_hex(&claimed_sender.ed25519_public_bytes()),
            "senderX25519Hex": to_hex(&claimed_sender.x25519_public_bytes()),
            "signatureHex": to_hex(&signer.sign(transcript.as_bytes())),
            "timestampS": ts,
            "powNonce": pow_nonce,
            "toPhone": to_phone,
            "body": body,
        })
    }

    #[test]
    fn l24b_sms_auth_failures_share_one_fixed_reply() {
        let alice = IdentityKeypair::from_seed([0x42; 32]);
        let mallory = IdentityKeypair::from_seed([0x43; 32]);
        let now_s = 1_765_750_000u64;
        let registered = alice.destination_id();
        let valid = sms_relay_msg(&alice, &alice, now_s, true);

        let mut missing_pow = valid.clone();
        missing_pow.as_object_mut().unwrap().remove("powNonce");
        let mut bad_key_hex = valid.clone();
        bad_key_hex["senderEd25519Hex"] = json!("00");
        let failures = [
            sms_relay_msg(&mallory, &mallory, now_s, false), // sender is not the registered client
            sms_relay_msg(&mallory, &alice, now_s, true),    // signature by another key
            sms_relay_msg(&alice, &alice, now_s, false),     // PoW below 18 bits
            sms_relay_msg(&alice, &alice, now_s - 3600, true), // stale timestamp
            missing_pow,
            bad_key_hex,
        ];
        let replies: Vec<Value> = failures
            .iter()
            .map(|msg| {
                authenticate_sms_relay_request(msg, registered, now_s)
                    .err()
                    .unwrap()
            })
            .collect();
        for reply in &replies {
            assert_eq!(reply, &replies[0]);
            assert_eq!(reply["message"], SMS_AUTH_REJECTED);
            assert!(reply.get("quotaRemaining").is_none());
        }
        assert_eq!(replies[0], sms_auth_rejected_reply());

        let auth = authenticate_sms_relay_request(&valid, registered, now_s)
            .ok()
            .expect("valid request authenticates");
        assert_eq!(auth.sender, registered);
        assert_eq!(auth.to_phone, "(503) 555-0142");
        assert_eq!(auth.body, "Safe at Lincoln High");
        let transcript =
            canonical_sms_transcript(registered, "(503) 555-0142", "Safe at Lincoln High", now_s);
        assert_eq!(auth.digest, sms_transcript_digest(&transcript));
    }

    #[tokio::test]
    async fn new_gw2_and_new_gw3_confirmed_rf_write_authenticated_wormhole_and_fail_closed_replay_save() {
        // 1. NEW-GW-2: Pre-auth subscriber on `wormhole_tx` does NOT count when `authenticated_wormhole_peers == 0`,
        // and an RF write error (`ack.send(false)`) leaves `(source, packet_id)` and SOS digest UNRECORDED!
        let (rf_tx, mut rf_rx) = mpsc::channel::<RfOutboundItem>(4);
        let app = test_app(demo_state(), Some(rf_tx));
        let _preauth_sub = app.wormhole_tx.subscribe();
        let signer = IdentityKeypair::from_seed([0x7A; 32]);
        let now_s = 1_765_750_000u64;
        let sos = signed_sos_frame(&signer, now_s as u32, 11, true);
        let raw = sos.encode().unwrap();

        tokio::spawn(async move {
            // Simulate serial write failure on attempt #1, then confirmed write on attempt #2:
            if let Some((_, Some(ack))) = rf_rx.recv().await {
                let _ = ack.send(false);
            }
            if let Some((_, Some(ack))) = rf_rx.recv().await {
                let _ = ack.send(true);
            }
        });

        let first = relay_client_frame_once_async(&app, &raw, &sos, true, now_s).await;
        assert_eq!(
            first,
            ClientRelayOutcome::Relayed(ClientTransmitReport {
                rf: false,
                wormhole: false,
            })
        );
        {
            let lock = lock_state(&app.state);
            assert!(!lock.injected_packet_seen(sos.header.source, sos.header.packet_id, now_s));
        }

        // Retry #2 gets confirmed RF write -> now recorded, and #3 returns `ClientRelayOutcome::Duplicate`!
        let second = relay_client_frame_once_async(&app, &raw, &sos, true, now_s + 1).await;
        assert_eq!(
            second,
            ClientRelayOutcome::Relayed(ClientTransmitReport {
                rf: true,
                wormhole: false,
            })
        );
        let third = relay_client_frame_once_async(&app, &raw, &sos, true, now_s + 2).await;
        assert_eq!(third, ClientRelayOutcome::Duplicate);

        // 2. NEW-GW-3: Pointing `wormhole_state_dir` at a regular file (so atomic save fails) MUST fail closed
        // without advancing in-memory sequences or accepting an inbound wormhole envelope!
        let tmp_file = unique_temp_dir("replay_blocked_file");
        std::fs::write(&tmp_file, b"not_a_directory").unwrap();
        let mut strict_app = test_app(demo_state(), None);
        strict_app.wormhole_state_dir = Some(tmp_file.clone());
        let psk = [0x4D; 32];
        let ack_wire = forwarded_ack_wire(&IdentityKeypair::from_seed([0x7B; 32]), 3, now_s);
        let env = seal_wormhole_envelope(&psk, 1, now_s, &ack_wire).to_string();

        assert_eq!(strict_app.allocate_wormhole_tx_seq(), None);
        assert_eq!(strict_app.allocate_lora_udp_tx_seq(), None);
        assert_eq!(
            strict_app.accept_inbound_wormhole_json(&env, &psk, now_s),
            None
        );
        assert_eq!(strict_app.lock_wormhole_replay().next_tx_seq(), 1);
        let _ = std::fs::remove_file(&tmp_file);

        // 3. NEW-GW-4: `lora_udp_sender_matches` accepts only the configured peer IP + port!
        let allowed = vec!["192.0.2.50:19161".parse::<SocketAddr>().unwrap()];
        assert!(lora_udp_sender_matches(
            &"192.0.2.50:19161".parse().unwrap(),
            &allowed
        ));
        assert!(lora_udp_sender_matches(
            &"[::ffff:192.0.2.50]:19161".parse().unwrap(),
            &allowed
        ));
        assert!(!lora_udp_sender_matches(
            &"192.0.2.50:19162".parse().unwrap(),
            &allowed
        ));
        assert!(!lora_udp_sender_matches(
            &"192.0.2.51:19161".parse().unwrap(),
            &allowed
        ));
    }
}
