mod hazard_feeds;
mod meshtastic_bridge;
mod sms_relay;
mod wormhole;

use std::collections::{HashMap, VecDeque};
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
    compute_destination_id, open_message, open_signed_message, seal_signed_message,
    AnnouncePayload, IdentityKeypair, PhoneAttestationCert, SignedBulletin,
    DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, WireFrame,
    LORA_MAX_FRAME_LEN, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};

use crate::hazard_feeds::{sign_compact_bulletin, HazardBulletin};
use crate::meshtastic_bridge::{cellfall_sos_to_meshtastic_serial, meshtastic_serial_to_text};
use crate::sms_relay::{
    verify_signed_sms_request, OutboundSmsRecord, SmsCheckInRelay, SmsRelayError, MAX_SMS_PER_HOUR,
};
use crate::wormhole::{
    prepare_wormhole_forward, seal_wormhole_envelope, WormholeReplayWindow,
};

/// Maximum concurrent `/ws` sessions (`P2-07` anti-exhaustion cap).
pub const MAX_ACTIVE_WS_CONNECTIONS: usize = 64;
/// Maximum concurrent `/ws` sessions per client IP (`H-5` anti-lockout cap).
pub const MAX_WS_PER_IP: usize = 8;
/// Maximum time allowed for a new `/ws` connection to complete `register_portal_client` (`H-5`).
pub const WS_REGISTER_DEADLINE: Duration = Duration::from_secs(10);
/// Maximum idle time on `/ws` before disconnection (`H-5`).
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// Maximum WebSocket text/frame size (`16 KiB`, `P2-07`, `M-13`).
pub const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024;
/// Minimum required byte length for `CELLFALL_SMS_WEBHOOK_SECRET` (`32 B`, `P2-30`).
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
/// Maximum authenticated inbound SMS webhook requests per 60-second window (`P2-30`, `M-plus`).
pub const MAX_WEBHOOK_REQS_PER_MINUTE: usize = 30;
/// Strict Content-Security-Policy applied to all Captive-Portal HTTP responses (`L-01`, `P2-12`).
pub const PORTAL_CSP_HEADER: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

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
    }

    impl Default for SlipDecoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SlipDecoder {
        pub fn new() -> Self {
            Self {
                buf: Vec::with_capacity(MAX_DECODED_BYTES),
                in_escape: false,
                overflowed: false,
            }
        }

        pub fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
            match byte {
                END => {
                    let valid = !self.overflowed
                        && !self.in_escape
                        && self.buf.len() > CRC_TRAILER_BYTES
                        && self.buf.len() <= MAX_DECODED_BYTES;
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
                        if self.buf.len() < MAX_DECODED_BYTES {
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
    injected_sos_digests: VecDeque<([u8; 16], u64)>,
    hardware_battery_volts: Option<String>,
}

#[derive(Clone)]
struct GatewayApp {
    state: Arc<Mutex<GatewayState>>,
    active_ws: Arc<AtomicUsize>,
    per_ip_ws: Arc<Mutex<HashMap<IpAddr, usize>>>,
    next_conn_id: Arc<AtomicU64>,
    wormhole_seq: Arc<AtomicU64>,
    rf_link_attached: Arc<AtomicBool>,
    wormhole_connected: Arc<AtomicBool>,
    rf_tx: Option<mpsc::Sender<Vec<u8>>>,
    wormhole_tx: broadcast::Sender<Vec<u8>>,
    portal_push_tx: broadcast::Sender<PortalPushEvent>,
}

struct WsConnectionGuard {
    counter: Arc<AtomicUsize>,
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    client_ip: IpAddr,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        let mut map = self
            .per_ip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(cnt) = map.get_mut(&self.client_ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                map.remove(&self.client_ip);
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

fn lock_state(st: &Arc<Mutex<GatewayState>>) -> MutexGuard<'_, GatewayState> {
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

fn resolve_wormhole_psk(
    explicit_hex: Option<&str>,
    state_dir: &Path,
    demo_mode: bool,
) -> Result<[u8; 32], String> {
    if let Some(hex_str) = explicit_hex {
        let raw = from_hex(hex_str)
            .ok_or_else(|| "--wormhole-psk-hex contains invalid hex".to_string())?;
        if raw.len() != 32 {
            return Err(format!(
                "--wormhole-psk-hex must be 32 bytes (64 hex chars), got {} B",
                raw.len()
            ));
        }
        let mut psk = [0u8; 32];
        psk.copy_from_slice(&raw);
        return Ok(psk);
    }
    if demo_mode {
        return Ok(rand::random());
    }
    load_or_create_sealed_seed(state_dir, "wormhole.psk", "CELLFALL_WORMHOLE_PSK_HEX")
}

/// Real async HTTP/1.1 `POST` dispatcher for carrier/Starlink SMS provider webhooks (`H-2`).
/// Succeeds (`Ok(())`) strictly on HTTP `2xx` responses within `timeout_dur`.
pub async fn post_sms_to_provider_http(
    provider_url: &str,
    rec: &OutboundSmsRecord,
    timeout_dur: Duration,
) -> Result<(), String> {
    let trimmed = provider_url.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(
            "Unsupported SMS provider URL scheme (configure local http:// relay or TLS reverse-proxy)"
                .into(),
        );
    };
    let (host_port, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() {
        return Err("SMS provider URL missing host".into());
    }
    let connect_addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };
    let body_bytes = serde_json::to_vec(&json!({
        "to": rec.to_phone,
        "text": rec.formatted_sms,
        "replyCode": rec.reply_code,
        "fromMeshDest": rec.from_node,
        "encoding": rec.encoding,
    }))
    .map_err(|e| format!("JSON serialize error: {e}"))?;

    let req_bytes = format!(
        "POST {raw_path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );

    tokio::time::timeout(timeout_dur, async move {
        let mut stream = tokio::net::TcpStream::connect(&connect_addr)
            .await
            .map_err(|e| format!("SMS provider connect failed ({connect_addr}): {e}"))?;
        stream
            .write_all(req_bytes.as_bytes())
            .await
            .map_err(|e| format!("SMS provider write header failed: {e}"))?;
        stream
            .write_all(&body_bytes)
            .await
            .map_err(|e| format!("SMS provider write body failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("SMS provider flush failed: {e}"))?;

        let mut resp_buf = vec![0u8; 1024];
        let n = stream
            .read(&mut resp_buf)
            .await
            .map_err(|e| format!("SMS provider read failed: {e}"))?;
        if n == 0 {
            return Err("SMS provider closed connection without HTTP status".into());
        }
        let head = String::from_utf8_lossy(&resp_buf[..n]);
        let status_line = head.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(format!("SMS provider rejected dispatch (HTTP {code})"))
        }
    })
    .await
    .map_err(|_| "SMS provider HTTP POST timed out".to_string())?
}

impl GatewayState {
    fn try_new_with_psk(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
        sms_provider_url: Option<String>,
        explicit_wormhole_psk_hex: Option<&str>,
    ) -> Result<Self, String> {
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
        let wormhole_psk = resolve_wormhole_psk(explicit_wormhole_psk_hex, &state_dir, demo_mode)?;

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
            injected_sos_digests: VecDeque::new(),
            hardware_battery_volts,
        })
    }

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
            None,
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

    /// Checks and records `(source, packet_id)` in a bounded 10-minute dedup ring (`H-1`).
    fn check_and_record_injected_packet(
        &mut self,
        source: DestinationId,
        packet_id: u32,
        now_s: u64,
    ) -> bool {
        while let Some(&(_, ts)) = self.injected_dedup.front() {
            if now_s.saturating_sub(ts) > 600 {
                self.injected_dedup.pop_front();
            } else {
                break;
            }
        }
        let key = (source, packet_id);
        if self.injected_dedup.iter().any(|&(k, _)| k == key) {
            return false;
        }
        if self.injected_dedup.len() >= 1024 {
            self.injected_dedup.pop_front();
        }
        self.injected_dedup.push_back((key, now_s));
        true
    }

    /// Rejects replayed `SosBroadcast` bodies even if re-wrapped in a fresh `packet_id` + PoW (`M-04`, `H-1`).
    fn check_and_record_injected_sos_body(
        &mut self,
        source: DestinationId,
        body_without_pow: &[u8],
        now_s: u64,
    ) -> bool {
        while let Some(&(_, ts)) = self.injected_sos_digests.front() {
            if now_s.saturating_sub(ts) > 86_400 {
                self.injected_sos_digests.pop_front();
            } else {
                break;
            }
        }
        let mut h = blake3::Hasher::new_derive_key("cellfall.gw.sos.replay.v1");
        h.update(&source.0);
        h.update(body_without_pow);
        let mut d16 = [0u8; 16];
        d16.copy_from_slice(&h.finalize().as_bytes()[..16]);
        if self
            .injected_sos_digests
            .iter()
            .any(|(seen, _)| bool::from(seen.ct_eq(&d16)))
        {
            return false;
        }
        if self.injected_sos_digests.len() >= 512 {
            self.injected_sos_digests.pop_front();
        }
        self.injected_sos_digests.push_back((d16, now_s));
        true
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
    if now_s >= 1_700_000_000
        && (triage.timestamp_s < 1_700_000_000
            || now_s.abs_diff(triage.timestamp_s as u64) > 3600)
    {
        return Err("StaleSosTimestamp");
    }
    Ok(wf)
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
                    let _ = rf_tx.try_send(bytes);
                }
            }
        }
    } else if app.wormhole_connected.load(Ordering::Acquire) {
        if let Some(fwd) = prepare_wormhole_forward(&frame, gw_id) {
            if let Ok(bytes) = fwd.encode() {
                let _ = app.wormhole_tx.send(bytes);
            }
        }
    }
}

/// Persistent SLIP+CRC16 USB-serial bridge with exponential-backoff auto-reconnect (`M-12`, `L-02`).
fn spawn_slip_serial_bridge(app: GatewayApp, serial_path: PathBuf) -> mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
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
                                    Some(raw_frame) => {
                                        let encoded = slip::encode_frame(&raw_frame);
                                        if writer.write_all(&encoded).await.is_err()
                                            || writer.flush().await.is_err()
                                        {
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

fn spawn_slip_udp_bridge(app: GatewayApp, spec: String) -> mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
    tokio::spawn(async move {
        let (bind_addr, peer_addr) = spec
            .split_once('@')
            .unwrap_or(("127.0.0.1:19160", spec.as_str()));
        match tokio::net::UdpSocket::bind(bind_addr).await {
            Ok(sock) => {
                let sock = Arc::new(sock);
                app.rf_link_attached.store(true, Ordering::Release);
                let sock_rx = Arc::clone(&sock);
                let app_rx = app.clone();
                tokio::spawn(async move {
                    let mut dec = slip::SlipDecoder::new();
                    let mut buf = [0u8; 1024];
                    while let Ok((n, _)) = sock_rx.recv_from(&mut buf).await {
                        for &b in &buf[..n] {
                            if let Some(pkt) = dec.push_byte(b) {
                                handle_external_mesh_frame(&app_rx, &pkt, false);
                            }
                        }
                    }
                });
                let peer_owned = peer_addr.to_string();
                while let Some(raw_frame) = rx.recv().await {
                    let encoded = slip::encode_frame(&raw_frame);
                    let _ = sock.send_to(&encoded, &peer_owned).await;
                }
            }
            Err(e) => {
                eprintln!("WARNING: Failed binding --lora-udp {bind_addr}: {e}");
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
    replay_win: &mut WormholeReplayWindow,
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
    replay_win
        .verify_and_accept(psk, seq, ts, now_s, &raw, &mac)
        .ok()?;
    Some(raw)
}

/// Outbound WAN wormhole client enforcing explicit `16 KiB` WebSocket frame/message caps and keyed-BLAKE3 PSK MAC (`M-13`, `P2-20`).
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
                    let mut wh_rx = app.wormhole_tx.subscribe();
                    let seq_counter = Arc::clone(&app.wormhole_seq);

                    let write_task = tokio::spawn(async move {
                        while let Ok(raw_bytes) = wh_rx.recv().await {
                            let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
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
                    });

                    let mut replay_win = WormholeReplayWindow::new();
                    let mut peer_authenticated = false;
                    while let Some(Ok(msg)) = read.next().await {
                        if let tokio_tungstenite::tungstenite::Message::Text(txt) = msg {
                            if let Some(raw) = verify_inbound_wormhole_json(
                                &txt,
                                &psk,
                                &mut replay_win,
                                unix_now_s(),
                            ) {
                                if !peer_authenticated {
                                    peer_authenticated = true;
                                    app.wormhole_connected.store(true, Ordering::Release);
                                }
                                handle_external_mesh_frame(&app, &raw, true);
                            }
                        }
                    }

                    write_task.abort();
                    app.wormhole_connected.store(false, Ordering::Release);
                }
                Err(_) => {
                    app.wormhole_connected.store(false, Ordering::Release);
                }
            }
            tokio::time::sleep(Duration::from_secs(backoff_s)).await;
            backoff_s = (backoff_s * 2).min(60);
        }
    });
}

fn parse_cli_args(args: &[String]) -> Result<CliConfig, String> {
    let mut cfg = CliConfig {
        bind_host: "127.0.0.1".to_string(),
        port: 8080,
        portal_dir: PathBuf::from("web-portal/dist"),
        state_dir: default_production_state_dir(),
        demo_mode: false,
        default_senior_mode: false,
        lora_serial: None,
        lora_udp: None,
        wormhole_peers: Vec::new(),
        wormhole_psk_hex: None,
        sms_provider_url: std::env::var("CELLFALL_SMS_PROVIDER_URL").ok(),
    };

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
                cfg.lora_udp = Some(val.clone());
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
    lora_udp: Option<String>,
    wormhole_peers: Vec<String>,
    wormhole_psk_hex: Option<String>,
    sms_provider_url: Option<String>,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg = parse_cli_args(&args).unwrap_or_else(|err| {
        eprintln!("FATAL: Invalid CLI configuration: {err}");
        std::process::exit(1);
    });

    let gw_state = GatewayState::try_new_with_psk(
        cfg.portal_dir,
        cfg.state_dir,
        cfg.demo_mode,
        cfg.default_senior_mode,
        cfg.sms_provider_url,
        cfg.wormhole_psk_hex.as_deref(),
    )
    .unwrap_or_else(|err| {
        eprintln!("FATAL: Gateway initialization failed closed: {err}");
        std::process::exit(1);
    });

    let (wormhole_tx, _) = broadcast::channel::<Vec<u8>>(128);
    let (portal_push_tx, _) = broadcast::channel::<PortalPushEvent>(128);

    let mut app_ctx = GatewayApp {
        state: Arc::new(Mutex::new(gw_state)),
        active_ws: Arc::new(AtomicUsize::new(0)),
        per_ip_ws: Arc::new(Mutex::new(HashMap::new())),
        next_conn_id: Arc::new(AtomicU64::new(1)),
        wormhole_seq: Arc::new(AtomicU64::new(1)),
        rf_link_attached: Arc::new(AtomicBool::new(false)),
        wormhole_connected: Arc::new(AtomicBool::new(false)),
        rf_tx: None,
        wormhole_tx,
        portal_push_tx,
    };

    if let Some(serial_dev) = cfg.lora_serial {
        app_ctx.rf_tx = Some(spawn_slip_serial_bridge(app_ctx.clone(), serial_dev));
    } else if let Some(udp_spec) = cfg.lora_udp {
        app_ctx.rf_tx = Some(spawn_slip_udp_bridge(app_ctx.clone(), udp_spec));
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
            let mut resp = ([(header::CONTENT_TYPE, content_type)], bytes).into_response();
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
        Err(_) => (
            StatusCode::NOT_FOUND,
            format!("Missing {name}; run ./web-portal/build_portal.sh first"),
        )
            .into_response(),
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

fn try_acquire_ws_slot(app: &GatewayApp, client_ip: IpAddr) -> Result<WsConnectionGuard, Response> {
    {
        let mut ip_map = app
            .per_ip_ws
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = ip_map.entry(client_ip).or_insert(0);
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
        if let Some(cnt) = ip_map.get_mut(&client_ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                ip_map.remove(&client_ip);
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
        client_ip,
    })
}

/// Dedicated PSK-authenticated `/ws/wormhole` endpoint for inbound gateway-to-gateway wormhole links (`H-1`, `M-13`, `P2-20`).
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
    let mut wh_rx = app.wormhole_tx.subscribe();
    let mut replay_win = WormholeReplayWindow::new();
    let mut authenticated = false;

    loop {
        tokio::select! {
            outbound = wh_rx.recv(), if authenticated => {
                if let Ok(raw_bytes) = outbound {
                    let seq = app.wormhole_seq.fetch_add(1, Ordering::Relaxed);
                    let env = seal_wormhole_envelope(&psk, seq, unix_now_s(), &raw_bytes);
                    if sender.send(Message::Text(env.to_string())).await.is_err() {
                        break;
                    }
                }
            }
            incoming = tokio::time::timeout(WS_IDLE_TIMEOUT, receiver.next()) => {
                let Ok(Some(Ok(Message::Text(txt)))) = incoming else {
                    break;
                };
                if let Some(raw) = verify_inbound_wormhole_json(&txt, &psk, &mut replay_win, unix_now_s()) {
                    if !authenticated {
                        authenticated = true;
                        app.wormhole_connected.store(true, Ordering::Release);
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
        app.wormhole_connected.store(false, Ordering::Release);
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

async fn handle_ws(
    socket: WebSocket,
    app: GatewayApp,
    conn_id: u64,
    _guard: WsConnectionGuard,
) {
    let (mut sender, mut receiver) = socket.split();
    let mut push_rx = app.portal_push_tx.subscribe();
    let mut registered_client: Option<DestinationId> = None;
    let mut rate_bucket = WsTokenBucket::new();
    let register_deadline = tokio::time::Instant::now() + WS_REGISTER_DEADLINE;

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
                        let verified_reg = (|| -> Option<DestinationId> {
                            let d_hex = msg.get("destHex")?.as_str()?;
                            let ed_hex = msg.get("ed25519Hex")?.as_str()?;
                            let x_hex = msg.get("x25519Hex")?.as_str()?;
                            let d_id = DestinationId::from_hex(d_hex)?;
                            let ed_v = from_hex(ed_hex)?;
                            let x_v = from_hex(x_hex)?;
                            if ed_v.len() != 32 || x_v.len() != 32 {
                                return None;
                            }
                            let mut ed = [0u8; 32];
                            ed.copy_from_slice(&ed_v);
                            let mut xp = [0u8; 32];
                            xp.copy_from_slice(&x_v);
                            (compute_destination_id(&ed, &xp) == d_id).then_some(d_id)
                        })();

                        let Some(bound_dest) = verified_reg else {
                            // H-5 & C-4: Reject malformed/unbound client registrations!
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
                            let wh_attached = app.wormhole_connected.load(Ordering::Acquire);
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

                        // H-1: Gateway-wide `(source, packet_id)` deduplication before hitting RF!
                        {
                            let mut lock = lock_state(&app.state);
                            if !lock.check_and_record_injected_packet(
                                in_frame.header.source,
                                in_frame.header.packet_id,
                                now_s,
                            ) {
                                continue;
                            }
                        }

                        let mut transmitted_rf = false;
                        if app.rf_link_attached.load(Ordering::Acquire) {
                            if let Some(ref rf_tx) = app.rf_tx {
                                transmitted_rf = rf_tx.try_send(raw.clone()).is_ok();
                            }
                        }

                        let gw_id = lock_state(&app.state).gateway_key.destination_id();
                        let mut transmitted_wormhole = false;
                        if app.wormhole_connected.load(Ordering::Acquire) {
                            if let Some(fwd) = prepare_wormhole_forward(&in_frame, gw_id) {
                                if let Ok(bytes) = fwd.encode() {
                                    transmitted_wormhole = app.wormhole_tx.send(bytes).is_ok();
                                }
                            }
                        }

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

                        let toa_ms = LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000;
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
                                    let opened_pt = if let Some(ref s_ed) = sender_ed_opt {
                                        open_signed_message(
                                            &peer.identity,
                                            s_ed,
                                            &sender_x,
                                            &aad,
                                            None,
                                            ct_slice,
                                        )
                                        .or_else(|_| {
                                            open_message(&peer.identity, &sender_x, &aad, ct_slice)
                                        })
                                    } else {
                                        open_message(&peer.identity, &sender_x, &aad, ct_slice)
                                    };
                                    if let Ok(pt) = opened_pt {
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

                        // H-1 & M-04: Reject duplicate `(source, packet_id)` AND replayed SOS payload digests!
                        {
                            let mut lock = lock_state(&app.state);
                            if !lock.check_and_record_injected_packet(
                                sos_frame.header.source,
                                sos_frame.header.packet_id,
                                now_s,
                            ) || !lock.check_and_record_injected_sos_body(
                                sos_frame.header.source,
                                sos_frame.payload_without_pow(),
                                now_s,
                            ) {
                                continue;
                            }
                        }

                        let mut transmitted_rf = false;
                        if app.rf_link_attached.load(Ordering::Acquire) {
                            if let Some(ref rf_tx) = app.rf_tx {
                                transmitted_rf = rf_tx.try_send(raw.clone()).is_ok();
                            }
                        }

                        let gw_id = lock_state(&app.state).gateway_key.destination_id();
                        let mut wormhole_sent = false;
                        if app.wormhole_connected.load(Ordering::Acquire) {
                            if let Some(fwd) = prepare_wormhole_forward(&sos_frame, gw_id) {
                                if let Ok(bytes) = fwd.encode() {
                                    wormhole_sent = app.wormhole_tx.send(bytes).is_ok();
                                }
                            }
                        }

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
                            "toaMs": LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000,
                        });
                        let _ = sender.send(Message::Text(tx_notice.to_string())).await;
                    }
                    "tx_sms_relay" => {
                        let Some(reg_dest) = registered_client else {
                            break;
                        };
                        let sender_hex = msg
                            .get("senderDestHex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let ed_hex = msg
                            .get("senderEd25519Hex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let x_hex = msg
                            .get("senderX25519Hex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let sig_hex = msg
                            .get("signatureHex")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let req_ts = msg.get("timestampS").and_then(|v| v.as_u64()).unwrap_or(0);
                        let pow_nonce = msg
                            .get("powNonce")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0) as u32;
                        let to_phone = msg.get("toPhone").and_then(|v| v.as_str()).unwrap_or("");
                        let body = msg.get("body").and_then(|v| v.as_str()).unwrap_or("");

                        let now_s = unix_now_s();
                        let Some(sender_id) = DestinationId::from_hex(sender_hex)
                            .filter(|&id| id == reg_dest)
                        else {
                            let rej = json!({
                                "type": "sms_relay_result",
                                "accepted": false,
                                "message": "Blocked by Gateway Policy: InvalidSenderDestinationId",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
                        };

                        let verified_digest = (|| -> Result<[u8; 32], SmsRelayError> {
                            let ed_v =
                                from_hex(ed_hex).ok_or(SmsRelayError::InvalidSenderSignature)?;
                            let x_v =
                                from_hex(x_hex).ok_or(SmsRelayError::InvalidSenderSignature)?;
                            let sig_v =
                                from_hex(sig_hex).ok_or(SmsRelayError::InvalidSenderSignature)?;
                            if ed_v.len() != 32 || x_v.len() != 32 || sig_v.len() != 64 {
                                return Err(SmsRelayError::InvalidSenderSignature);
                            }
                            let mut ed = [0u8; 32];
                            ed.copy_from_slice(&ed_v);
                            let mut xp = [0u8; 32];
                            xp.copy_from_slice(&x_v);
                            let mut sig = [0u8; 64];
                            sig.copy_from_slice(&sig_v);
                            verify_signed_sms_request(
                                sender_id, &ed, &xp, to_phone, body, req_ts, pow_nonce, now_s,
                                &sig,
                            )
                        })();

                        // L-24b: Never leak `quotaRemaining` on authentication/PoW failure!
                        let digest = match verified_digest {
                            Ok(d) => d,
                            Err(auth_err) => {
                                let rej = json!({
                                    "type": "sms_relay_result",
                                    "accepted": false,
                                    "message": format!("Blocked by Gateway Policy: {auth_err:?}"),
                                });
                                let _ = sender.send(Message::Text(rej.to_string())).await;
                                continue;
                            }
                        };

                        // Phase 1: Check quotas & replay cache BEFORE dispatching HTTP POST (`H-2`, `H-3`)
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
                                // H-2: Perform real async HTTP POST to `sms_provider_url` with 8s timeout;
                                // report `accepted: true` ONLY on HTTP 2xx (or explicit `--demo-mode`)!
                                let dispatch_res = if let Some(ref url) = provider_url_opt {
                                    post_sms_to_provider_http(
                                        url,
                                        &prepared_rec,
                                        Duration::from_secs(8),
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
                                        let rem = lock_state(&app.state)
                                            .sms_relay
                                            .quota_remaining(&sender_id, unix_now_s());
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
        canonical_sms_transcript, mine_sms_pow, sms_transcript_digest, SmsEncoding, SmsRelayError,
        MAX_TRACKED_IDENTITIES,
    };
    use crate::wormhole::{
        prepare_wormhole_forward, seal_wormhole_envelope, should_forward_over_wormhole,
        WormholeAuthError, WormholeReplayWindow,
    };
    use mesh_core::wire::{TriageCheckIn, TriageCode};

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
        let nonce = mine_sms_pow(&transcript, DEFAULT_PUBLIC_POW_BITS);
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
        let mut replay_win = WormholeReplayWindow::new();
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
            wormhole_seq: Arc::new(AtomicU64::new(1)),
            rf_link_attached: Arc::new(AtomicBool::new(false)),
            wormhole_connected: Arc::new(AtomicBool::new(false)),
            rf_tx: None,
            wormhole_tx: wh_tx,
            portal_push_tx: push_tx,
        };

        // L-01: CSP header present on static HTML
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
}
