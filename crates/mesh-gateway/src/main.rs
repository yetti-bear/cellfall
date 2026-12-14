mod hazard_feeds;
mod meshtastic_bridge;
mod sms_relay;
mod wormhole;

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{
    compute_destination_id, open_message, seal_message, AnnouncePayload, IdentityKeypair,
    PhoneAttestationCert, SignedBulletin, DEFAULT_PUBLIC_POW_BITS,
};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, WireFrame, LORA_MAX_FRAME_LEN,
    PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{broadcast, mpsc};

use crate::hazard_feeds::{sign_compact_bulletin, HazardBulletin};
use crate::meshtastic_bridge::{cellfall_sos_to_meshtastic_serial, meshtastic_serial_to_text};
use crate::sms_relay::{
    verify_signed_sms_request, SmsCheckInRelay, SmsRelayError, MAX_SMS_PER_HOUR,
};
use crate::wormhole::{prepare_wormhole_forward, should_forward_over_wormhole};

/// Maximum concurrent `/ws` sessions (`P2-07` anti-exhaustion cap).
pub const MAX_ACTIVE_WS_CONNECTIONS: usize = 64;
/// Maximum WebSocket text/frame size (`16 KiB`, `P2-07`).
pub const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024;
/// Minimum required byte length for `CELLFALL_SMS_WEBHOOK_SECRET` (`32 B`, `P2-30`).
pub const MIN_WEBHOOK_SECRET_BYTES: usize = 32;
/// Maximum inbound SMS webhook requests per 60-second window (`P2-30` brute-force throttle).
pub const MAX_WEBHOOK_REQS_PER_MINUTE: usize = 30;

/// RFC 1055 SLIP (`0xC0`) framing interoperable with `node-esp32s3-portal` (`heltec_v3.rs`, `P2-04`, `P2-06`).
pub mod slip {
    use super::LORA_MAX_FRAME_LEN;

    pub const END: u8 = 0xC0;
    pub const ESC: u8 = 0xDB;
    pub const ESC_END: u8 = 0xDC;
    pub const ESC_ESC: u8 = 0xDD;

    pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 8);
        out.push(END);
        for &b in payload {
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
        out.push(END);
        out
    }

    #[derive(Default)]
    pub struct SlipDecoder {
        buf: Vec<u8>,
        in_escape: bool,
        overflowed: bool,
    }

    impl SlipDecoder {
        pub fn new() -> Self {
            Self {
                buf: Vec::with_capacity(LORA_MAX_FRAME_LEN),
                in_escape: false,
                overflowed: false,
            }
        }

        pub fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
            match byte {
                END => {
                    let valid = !self.overflowed && !self.in_escape && !self.buf.is_empty();
                    let out = if valid {
                        Some(std::mem::take(&mut self.buf))
                    } else {
                        self.buf.clear();
                        None
                    };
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
                        if self.buf.len() < LORA_MAX_FRAME_LEN {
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
    sms_provider_url: Option<String>,
    trust_root: IdentityKeypair,
    gateway_key: IdentityKeypair,
    peers: Vec<SimulatedMeshPeer>,
    live_peers: Vec<DiscoveredLivePeer>,
    sms_relay: SmsCheckInRelay,
    bulletins: Vec<HazardBulletin>,
    pkt_seq: u32,
    webhook_timestamps: VecDeque<u64>,
    hardware_battery_volts: Option<String>,
}

#[derive(Clone)]
struct GatewayApp {
    state: Arc<Mutex<GatewayState>>,
    active_ws: Arc<AtomicUsize>,
    next_conn_id: Arc<AtomicU64>,
    rf_link_attached: Arc<AtomicBool>,
    wormhole_connected: Arc<AtomicBool>,
    rf_tx: Option<mpsc::Sender<Vec<u8>>>,
    wormhole_tx: broadcast::Sender<Vec<u8>>,
    portal_push_tx: broadcast::Sender<String>,
}

struct WsConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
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
/// and fails closed with an error if an existing key file or env var is malformed (`P2-L9`).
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

    std::fs::create_dir_all(state_dir)
        .map_err(|e| format!("failed creating gateway state dir {}: {e}", state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(state_dir, std::fs::Permissions::from_mode(0o700));
    }

    let key_path = state_dir.join(filename);
    if key_path.exists() {
        // P2-L9: Fail closed if an existing production key file is unreadable or corrupt — NEVER overwrite!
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

impl GatewayState {
    fn try_new(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
        sms_provider_url: Option<String>,
    ) -> Result<Self, String> {
        let now_s = unix_now_s();
        let today = unix_current_day();

        // P2-31: `--demo-mode` NEVER loads or touches production `trust_root.seed` / `gateway_node.seed`!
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
            // P2-04: Production mode starts with `None` battery telemetry (never fabricated "3.34")!
            (Vec::new(), Vec::new(), None)
        };

        Ok(Self {
            portal_dir,
            demo_mode,
            default_senior_mode,
            webhook_secret,
            sms_provider_url,
            trust_root,
            gateway_key,
            peers,
            live_peers: Vec::new(),
            sms_relay: SmsCheckInRelay::new(MAX_SMS_PER_HOUR),
            bulletins,
            pkt_seq: rand::random::<u32>() | 0x1000,
            webhook_timestamps: VecDeque::new(),
            hardware_battery_volts,
        })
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
        self.sms_relay.note_identity_seen(frame.header.source, now_s);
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

/// Processes an inbound raw `WireFrame` arriving from either the attached SLIP LoRa radio (`--lora-serial` / `--lora-udp`)
/// or an authenticated WAN wormhole peer (`--wormhole-peer`), forwarding to local WebSocket clients and cross-bridging (`P2-04`, `P2-32`).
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

    // Push frame to attached Captive-Portal / Mobile WebSocket clients:
    match frame.header.frame_type {
        FrameType::DeliveryAck => {
            if let Ok(rec) = DeliveryAckReceipt::decode(frame.payload_without_pow()) {
                if rec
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
                    let _ = app.portal_push_tx.send(ev.to_string());
                }
            }
        }
        FrameType::UnicastData | FrameType::SosBroadcast | FrameType::Announce => {
            let (sender_alias, sender_x_hex) = {
                let lock = lock_state(&app.state);
                let src_hex = frame.header.source.to_hex();
                if let Some(lp) = lock.live_peers.iter().find(|p| p.dest_hex == src_hex) {
                    (lp.alias.clone(), lp.x25519_hex.clone())
                } else {
                    (format!("Node {}", &src_hex[..8]), String::new())
                }
            };
            let ev = json!({
                "type": "rx_wire_frame",
                "senderAlias": sender_alias,
                "senderDestHex": frame.header.source.to_hex(),
                "senderX25519Hex": sender_x_hex,
                "hops": frame.header.hop_count.saturating_add(1),
                "wireHex": to_hex(raw),
            });
            let _ = app.portal_push_tx.send(ev.to_string());
        }
        _ => {}
    }

    // Cross-bridge RF <-> WAN Wormhole when TTL > 1 and frame passes wormhole PoW/auth filter (`P2-32`):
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

fn spawn_slip_serial_bridge(app: GatewayApp, serial_path: PathBuf) -> mpsc::Sender<Vec<u8>> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(128);
    tokio::spawn(async move {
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
                app.rf_link_attached.store(true, Ordering::Release);
                let (mut reader, mut writer) = tokio::io::split(file);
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
                    app_rx.rf_link_attached.store(false, Ordering::Release);
                });

                while let Some(raw_frame) = rx.recv().await {
                    let encoded = slip::encode_frame(&raw_frame);
                    if writer.write_all(&encoded).await.is_err() {
                        break;
                    }
                    let _ = writer.flush().await;
                }
                app.rf_link_attached.store(false, Ordering::Release);
                read_task.abort();
            }
            Err(e) => {
                eprintln!(
                    "WARNING: Failed opening LoRa SLIP serial device {}: {e} (RF link stays fail-closed)",
                    serial_path.display()
                );
                app.rf_link_attached.store(false, Ordering::Release);
            }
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

fn spawn_outbound_wormhole_peer(app: GatewayApp, peer_ws_url: String) {
    tokio::spawn(async move {
        let mut backoff_s = 2u64;
        loop {
            match tokio_tungstenite::connect_async(&peer_ws_url).await {
                Ok((ws_stream, _)) => {
                    backoff_s = 2;
                    app.wormhole_connected.store(true, Ordering::Release);
                    let (mut write, mut read) = ws_stream.split();
                    let mut wh_rx = app.wormhole_tx.subscribe();

                    let write_task = tokio::spawn(async move {
                        while let Ok(raw_bytes) = wh_rx.recv().await {
                            let msg = json!({
                                "type": "wormhole_wire_frame",
                                "wireHex": to_hex(&raw_bytes),
                            });
                            if write
                                .send(tokio_tungstenite::tungstenite::Message::Text(
                                    msg.to_string(),
                                ))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    });

                    while let Some(Ok(msg)) = read.next().await {
                        if let tokio_tungstenite::tungstenite::Message::Text(txt) = msg {
                            if txt.len() <= MAX_WS_MESSAGE_BYTES {
                                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                                    if v.get("type").and_then(|t| t.as_str())
                                        == Some("wormhole_wire_frame")
                                    {
                                        if let Some(hex) =
                                            v.get("wireHex").and_then(|h| h.as_str())
                                        {
                                            if let Some(raw) = from_hex(hex) {
                                                if let Ok(wf) = WireFrame::decode(&raw) {
                                                    if should_forward_over_wormhole(&wf) {
                                                        handle_external_mesh_frame(
                                                            &app, &raw, true,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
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

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut portal_dir = PathBuf::from("web-portal/dist");
    let mut state_dir = default_production_state_dir();
    let mut demo_mode = false;
    let mut default_senior_mode = false;
    let mut lora_serial: Option<PathBuf> = None;
    let mut lora_udp: Option<String> = None;
    let mut wormhole_peers: Vec<String> = Vec::new();
    let mut sms_provider_url: Option<String> = std::env::var("CELLFALL_SMS_PROVIDER_URL").ok();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" | "--portal-port" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(8080);
                i += 1;
            }
            "--portal-dir" if i + 1 < args.len() => {
                portal_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--state-dir" if i + 1 < args.len() => {
                state_dir = PathBuf::from(&args[i + 1]);
                i += 1;
            }
            "--lora-serial" if i + 1 < args.len() => {
                lora_serial = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--lora-udp" if i + 1 < args.len() => {
                lora_udp = Some(args[i + 1].clone());
                i += 1;
            }
            "--wormhole-peer" if i + 1 < args.len() => {
                wormhole_peers.push(args[i + 1].clone());
                i += 1;
            }
            "--sms-provider-url" if i + 1 < args.len() => {
                sms_provider_url = Some(args[i + 1].clone());
                i += 1;
            }
            "--demo-mode" => {
                demo_mode = true;
            }
            "--default-senior-mode" => {
                default_senior_mode = true;
            }
            _ => {}
        }
        i += 1;
    }

    let gw_state = GatewayState::try_new(
        portal_dir,
        state_dir,
        demo_mode,
        default_senior_mode,
        sms_provider_url,
    )
    .unwrap_or_else(|err| {
        eprintln!("FATAL: Gateway initialization failed closed: {err}");
        std::process::exit(1);
    });

    let (wormhole_tx, _) = broadcast::channel::<Vec<u8>>(128);
    let (portal_push_tx, _) = broadcast::channel::<String>(128);

    let mut app_ctx = GatewayApp {
        state: Arc::new(Mutex::new(gw_state)),
        active_ws: Arc::new(AtomicUsize::new(0)),
        next_conn_id: Arc::new(AtomicU64::new(1)),
        rf_link_attached: Arc::new(AtomicBool::new(false)),
        wormhole_connected: Arc::new(AtomicBool::new(false)),
        rf_tx: None,
        wormhole_tx,
        portal_push_tx,
    };

    if let Some(serial_dev) = lora_serial {
        app_ctx.rf_tx = Some(spawn_slip_serial_bridge(app_ctx.clone(), serial_dev));
    } else if let Some(udp_spec) = lora_udp {
        app_ctx.rf_tx = Some(spawn_slip_udp_bridge(app_ctx.clone(), udp_spec));
    }

    for peer_url in wormhole_peers {
        spawn_outbound_wormhole_peer(app_ctx.clone(), peer_url);
    }

    let app = build_router(app_ctx);

    let bind_addr = format!("0.0.0.0:{port}");
    println!(
        "{} Gateway listening on http://{bind_addr} (mode={})",
        mesh_core::BRAND_NAME,
        if demo_mode { "DEMO" } else { "PRODUCTION" }
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("bind gateway HTTP/WS port");
    axum::serve(listener, app).await.expect("gateway server");
}

fn build_router(app_ctx: GatewayApp) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/mesh_wasm.wasm", get(serve_wasm))
        .route("/api/health", get(serve_health))
        .route("/api/sms/inbound", post(handle_inbound_sms))
        .route("/ws", get(ws_handler))
        .with_state(app_ctx)
}

async fn handle_inbound_sms(
    State(app): State<GatewayApp>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let provided_token = headers
        .get("x-cellfall-webhook-token")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    let now_s = unix_now_s();
    let outcome = {
        let mut lock = lock_state(&app.state);

        // P2-30: Sliding 60-second webhook rate limit BEFORE reply-code lookup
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
            let _ = app.portal_push_tx.send(push_ev.to_string());
            (
                StatusCode::OK,
                Json(json!({
                    "status": "routed_to_mesh",
                    "destination": dest.to_hex(),
                    "message": clean_reply,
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
        Ok(bytes) => ([(header::CONTENT_TYPE, content_type)], bytes).into_response(),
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

async fn serve_health(State(app): State<GatewayApp>) -> Json<Value> {
    let lock = lock_state(&app.state);
    Json(json!({
        "brand": mesh_core::BRAND_NAME,
        "status": "ok",
        "demo_mode": lock.demo_mode,
        "protocol_version": PROTOCOL_VERSION,
        "gateway_id": lock.gateway_key.destination_id().to_hex(),
        "rf_link_attached": app.rf_link_attached.load(Ordering::Acquire),
        "wormhole_connected": app.wormhole_connected.load(Ordering::Acquire),
        "sms_provider_ready": lock.demo_mode || lock.sms_provider_url.is_some(),
        "active_ws_connections": app.active_ws.load(Ordering::Acquire),
        "peers": lock.peers.len() + lock.live_peers.len(),
        "sms_relayed": lock.sms_relay.outbox_log.len(),
    }))
}

async fn ws_handler(ws: WebSocketUpgrade, State(app): State<GatewayApp>) -> Response {
    // P2-07: Enforce bounded active WebSocket concurrency (`<= 64`) and 16 KiB frame/message caps!
    let prev = app.active_ws.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_ACTIVE_WS_CONNECTIONS {
        app.active_ws.fetch_sub(1, Ordering::AcqRel);
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Gateway WebSocket connection capacity reached",
        )
            .into_response();
    }
    let guard = WsConnectionGuard {
        counter: Arc::clone(&app.active_ws),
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

    loop {
        tokio::select! {
            pushed = push_rx.recv() => {
                if let Ok(text) = pushed {
                    if sender.send(Message::Text(text)).await.is_err() {
                        break;
                    }
                }
            }
            incoming = receiver.next() => {
                let Some(Ok(Message::Text(txt))) = incoming else {
                    if incoming.is_none() {
                        break;
                    }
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
                    "wormhole_wire_frame" => {
                        if let Some(hex) = msg.get("wireHex").and_then(|v| v.as_str()) {
                            if let Some(raw) = from_hex(hex) {
                                if let Ok(wf) = WireFrame::decode(&raw) {
                                    if should_forward_over_wormhole(&wf) {
                                        app.wormhole_connected.store(true, Ordering::Release);
                                        handle_external_mesh_frame(&app, &raw, true);
                                    }
                                }
                            }
                        }
                    }
                    "register_portal_client" => {
                        let payload = {
                            let mut lock = lock_state(&app.state);
                            if let (Some(d_hex), Some(ed_hex), Some(x_hex)) = (
                                msg.get("destHex").and_then(|v| v.as_str()),
                                msg.get("ed25519Hex").and_then(|v| v.as_str()),
                                msg.get("x25519Hex").and_then(|v| v.as_str()),
                            ) {
                                if let (Some(d_id), Some(ed_v), Some(x_v)) =
                                    (DestinationId::from_hex(d_hex), from_hex(ed_hex), from_hex(x_hex))
                                {
                                    if ed_v.len() == 32 && x_v.len() == 32 {
                                        let mut ed = [0u8; 32];
                                        ed.copy_from_slice(&ed_v);
                                        let mut xp = [0u8; 32];
                                        xp.copy_from_slice(&x_v);
                                        if compute_destination_id(&ed, &xp) == d_id {
                                            lock.sms_relay.note_identity_seen(d_id, unix_now_s());
                                        }
                                    }
                                }
                            }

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
                        let wire_hex = msg.get("wireHex").and_then(|v| v.as_str()).unwrap_or("");
                        let sender_x_hex = msg
                            .get("senderX25519Hex")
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

                        let Ok(in_frame) = WireFrame::decode(&raw) else {
                            continue;
                        };
                        if in_frame.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_none() {
                            let rej = json!({
                                "type": "relay_unavailable",
                                "packetId": in_frame.header.packet_id,
                                "recipientHex": in_frame.header.destination.to_hex(),
                                "reason": "MissingOrInvalidMicroPoW",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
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
                        // P2-04: Fail closed with honest `relay_unavailable` when no physical RF or WAN wormhole is attached!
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
                                    if let Ok(pt) = open_message(
                                        &peer.identity,
                                        &sender_x,
                                        &in_frame.header.aead_aad(),
                                        ct_slice,
                                    ) {
                                        let receipt = DeliveryAckReceipt::sign_for_frame(
                                            &peer.identity,
                                            &in_frame,
                                        );
                                        let received_str = String::from_utf8_lossy(&pt);
                                        let reply_text = format!(
                                            "[DEMO] Copy that (\"{}\") — solar LoRa node holding steady at 3.34V.",
                                            received_str
                                        );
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
                                        if let Ok(reply_ct) = seal_message(
                                            &peer.identity,
                                            &sender_x,
                                            rand::random::<[u8; 32]>(),
                                            &reply_hdr.aead_aad(),
                                            reply_text.as_bytes(),
                                        ) {
                                            reply_hdr.payload_len = reply_ct.len() as u16;
                                            let reply_frame = WireFrame {
                                                header: reply_hdr,
                                                payload: reply_ct,
                                            };
                                            Some((
                                                peer.hops,
                                                toa_ms,
                                                peer.alias.clone(),
                                                peer_dest_id.to_hex(),
                                                to_hex(&peer.identity.x25519_public_bytes()),
                                                to_hex(&receipt.encode()),
                                                to_hex(&reply_frame.encode().unwrap()),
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
                            }
                        };

                        if let Some((
                            hops,
                            toa_ms,
                            alias,
                            peer_dest,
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
                                "senderX25519Hex": peer_x,
                                "hops": hops,
                                "wireHex": reply_hex,
                            });
                            let _ = sender.send(Message::Text(rx_msg.to_string())).await;
                        }
                    }
                    "tx_sos_frame" => {
                        let wire_hex = msg.get("wireHex").and_then(|v| v.as_str()).unwrap_or("");
                        let Some(raw) = from_hex(wire_hex) else {
                            continue;
                        };
                        let Ok(sos_frame) = WireFrame::decode(&raw) else {
                            continue;
                        };
                        if !should_forward_over_wormhole(&sos_frame) {
                            let rej = json!({
                                "type": "relay_unavailable",
                                "packetId": sos_frame.header.packet_id,
                                "isBroadcast": true,
                                "reason": "InvalidSosSignatureOrPow",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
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
                        // P2-04: Never report SOS transmitted on 915 MHz if neither RF nor WAN wormhole is attached!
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
                        let Some(sender_id) = DestinationId::from_hex(sender_hex) else {
                            let rej = json!({
                                "type": "sms_relay_result",
                                "accepted": false,
                                "quotaRemaining": 0,
                                "message": "Blocked by Gateway Policy: InvalidSenderDestinationId",
                            });
                            let _ = sender.send(Message::Text(rej.to_string())).await;
                            continue;
                        };

                        let parsed_sig = (|| -> Result<[u8; 64], SmsRelayError> {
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
                            )?;
                            Ok(sig)
                        })();

                        let resp_json = {
                            let mut lock = lock_state(&app.state);
                            match parsed_sig {
                                Err(auth_err) => {
                                    let rem = lock.sms_relay.quota_remaining(&sender_id, now_s);
                                    json!({
                                        "type": "sms_relay_result",
                                        "accepted": false,
                                        "quotaRemaining": rem,
                                        "message": format!("Blocked by Gateway Policy: {auth_err:?}"),
                                    })
                                }
                                Ok(sig) => {
                                    // P2-04: Fail closed in production when no carrier SMS provider is configured!
                                    if !lock.demo_mode && lock.sms_provider_url.is_none() {
                                        let rem =
                                            lock.sms_relay.quota_remaining(&sender_id, now_s);
                                        json!({
                                            "type": "sms_relay_result",
                                            "accepted": false,
                                            "quotaRemaining": rem,
                                            "message": "NoSmsProviderConfigured: No carrier SMS uplink attached on this gateway",
                                        })
                                    } else if let Err(rep_err) =
                                        lock.sms_relay.check_and_record_signature(&sig, now_s)
                                    {
                                        let rem =
                                            lock.sms_relay.quota_remaining(&sender_id, now_s);
                                        json!({
                                            "type": "sms_relay_result",
                                            "accepted": false,
                                            "quotaRemaining": rem,
                                            "message": format!("Blocked by Gateway Policy: {rep_err:?}"),
                                        })
                                    } else {
                                        match lock.sms_relay.relay_outbound_with_conn(
                                            sender_id,
                                            Some(conn_id),
                                            to_phone,
                                            body,
                                            now_s,
                                        ) {
                                            Ok((rec, rem)) => json!({
                                                "type": "sms_relay_result",
                                                "accepted": true,
                                                "quotaRemaining": rem,
                                                "replyCode": rec.reply_code,
                                                "message": format!(
                                                    "Queued for Starlink SMS -> {} (one-time reply code #{}, {:?})",
                                                    rec.to_phone, rec.reply_code, rec.encoding
                                                ),
                                            }),
                                            Err(err) => {
                                                let rem = lock
                                                    .sms_relay
                                                    .quota_remaining(&sender_id, now_s);
                                                json!({
                                                    "type": "sms_relay_result",
                                                    "accepted": false,
                                                    "quotaRemaining": rem,
                                                    "message": format!("Blocked by Gateway Policy: {err:?}"),
                                                })
                                            }
                                        }
                                    }
                                }
                            }
                        };
                        let _ = sender.send(Message::Text(resp_json.to_string())).await;
                    }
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
    use crate::sms_relay::{canonical_sms_transcript, mine_sms_pow, SmsEncoding, SmsRelayError};
    use crate::wormhole::{prepare_wormhole_forward, should_forward_over_wormhole};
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
    fn redteam_a02_p2_04_p2_31_p2_l9_production_honesty_corrupt_seed_fail_closed_and_demo_isolation() {
        let tmp =
            std::env::temp_dir().join(format!("cellfall_gw_test_{}", rand::random::<u32>()));
        let prod = GatewayState::new(PathBuf::from("web-portal/dist"), tmp.clone(), false, false);
        assert!(!prod.demo_mode);
        assert!(prod.peers.is_empty());
        assert!(prod.bulletins.is_empty());
        assert_eq!(
            prod.hardware_battery_volts, None,
            "P2-04: production must never report fabricated 3.34V telemetry"
        );
        let prod_root_pub = prod.trust_root.ed25519_public_bytes();

        // P2-31: Demo mode uses ephemeral keys and never reuses or mutates production trust_root.seed!
        let demo = GatewayState::new(PathBuf::from("web-portal/dist"), tmp.clone(), true, false);
        assert_ne!(demo.trust_root.ed25519_public_bytes(), prod_root_pub);

        // P2-L9: Corrupting an existing seed file on disk MUST fail closed rather than silently regenerating!
        std::fs::write(tmp.join("trust_root.seed"), "corrupt-not-64-hex").unwrap();
        let err =
            GatewayState::try_new(PathBuf::from("web-portal/dist"), tmp.clone(), false, false, None)
                .err()
                .expect("corrupt production seed must fail closed");
        assert!(err.contains("refusing to overwrite"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sms_relay_enforces_v3_pow_replay_cache_one_time_reply_ucs2_and_domain_url_filter() {
        let mut relay = SmsCheckInRelay::new(3);
        let alice_kp = IdentityKeypair::from_seed([0x42; 32]);
        let alice = alice_kp.destination_id();
        relay.note_identity_seen(alice, 100); // Mature identity (>= 600s before t=1000)

        // Length-prefixed `cellfall.sms.v3` + 16-bit Micro-PoW (`P2-19`, `P2-L9`)
        let transcript =
            canonical_sms_transcript(alice, "(503) 555-0142", "Safe at Lincoln High!", 1000);
        let nonce = mine_sms_pow(&transcript, DEFAULT_PUBLIC_POW_BITS);
        let sig = alice_kp.sign(transcript.as_bytes());
        assert!(verify_signed_sms_request(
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
        .is_ok());

        // Missing/wrong PoW rejected (`P2-19`)
        assert_eq!(
            verify_signed_sms_request(
                alice,
                &alice_kp.ed25519_public_bytes(),
                &alice_kp.x25519_public_bytes(),
                "(503) 555-0142",
                "Safe at Lincoln High!",
                1000,
                nonce.wrapping_add(1),
                1020,
                &sig,
            ),
            Err(SmsRelayError::MissingOrInvalidPow)
        );

        // 10-minute replay cache rejects second submission of identical signature (`P2-19`)
        assert!(relay.check_and_record_signature(&sig, 1020).is_ok());
        assert_eq!(
            relay.check_and_record_signature(&sig, 1200),
            Err(SmsRelayError::ReplayedRequest)
        );

        // Domain-pattern URL blocking without false-positiving normal sentences (`P2-43`)
        for bad in [
            "fetch https://example.com",
            "visit evil.com/payload",
            "proxy bit.ly/abc",
            "open www.bank.org",
        ] {
            assert_eq!(
                relay.relay_outbound(alice, "+15035550199", bad, 1000).unwrap_err(),
                SmsRelayError::BlockedRawUrlOrProxyTraffic,
                "expected URL block on: {bad}"
            );
        }

        let (r1, rem1) = relay
            .relay_outbound(alice, "(503) 555-0142", "Safe at St. Mary. Call mom!", 1000)
            .unwrap();
        assert_eq!(rem1, 2);
        assert!(matches!(r1.encoding, SmsEncoding::Gsm7 { .. }));

        // P2-43: Non-GSM-7 Unicode check-in falls back cleanly to <= 70-unit single-segment UCS-2!
        let (r_ucs2, rem2) = relay
            .relay_outbound(alice, "+15035550199", "妈妈我们安全 José safe", 1100)
            .unwrap();
        assert_eq!(rem2, 1);
        assert!(matches!(r_ucs2.encoding, SmsEncoding::Ucs2 { code_units } if code_units <= 70));

        // P2-30: Inbound reply requires matching `fromPhone` AND consumes the one-time code!
        let inbound = format!("#{} Thank goodness, stay put!", r1.reply_code);
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, None, 2000),
            Err(SmsRelayError::MissingSenderPhone)
        );
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+15035559999"), 2000),
            Err(SmsRelayError::UnknownReplyCode)
        );
        let (target, clean_msg) = relay
            .resolve_inbound_reply(&inbound, Some("+1 (503) 555-0142"), 2000)
            .unwrap();
        assert_eq!(target, alice);
        assert_eq!(clean_msg, "Thank goodness, stay put!");

        // Second replay of the same one-time code MUST fail (`P2-30`)!
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+1 (503) 555-0142"), 2001),
            Err(SmsRelayError::UnknownReplyCode)
        );
    }

    #[test]
    fn wormhole_rejects_is_attested_pow_spoof_and_forwards_sead_announces_and_slip_frames() {
        let sender = IdentityKeypair::from_seed([0x77; 32]);
        let gw = IdentityKeypair::from_seed([0x88; 32]);

        // P2-32: Setting unauthenticated `FrameFlags::IS_ATTESTED` without 16-bit PoW MUST be rejected!
        let spoof_unicast = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            6,
            FrameFlags(FrameFlags::IS_ATTESTED),
            0,
            DestinationId([0x11; 16]),
            sender.destination_id(),
            42,
            vec![0xAA; 64],
        )
        .unwrap();
        assert!(!should_forward_over_wormhole(&spoof_unicast));

        // Signed SosBroadcast + 16-bit PoW passes wormhole & Meshtastic bridge (`P2-32`, `P2-34`)
        let checkin = TriageCheckIn::new_signed(
            &sender,
            TriageCode::NeedMedical,
            45_520_000,
            -122_680_000,
            100,
            75,
            "Sprained ankle",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let mut sos_frame = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            5,
            FrameFlags(FrameFlags::IS_ATTESTED),
            0,
            DestinationId::BROADCAST,
            sender.destination_id(),
            1,
            checkin.encode(),
        )
        .unwrap();
        assert!(!should_forward_over_wormhole(&sos_frame));
        sos_frame
            .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
            .unwrap();
        assert!(should_forward_over_wormhole(&sos_frame));

        // P2-32 / §4 #13: PoW-authenticated SEAD Announce forwards across wormhole and advances hop_token!
        let ann = AnnouncePayload::sign_new(&sender, 0, 1, 500, "WestPeer");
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
        assert_eq!(fwd_ann.header.hop_count, 1);
        assert_eq!(fwd_ann.header.hop_limit, 7);
        assert!(fwd_ann.verify_pow(DEFAULT_PUBLIC_POW_BITS).is_some());
        let decoded_fwd = AnnouncePayload::decode(fwd_ann.payload_without_pow()).unwrap();
        assert!(decoded_fwd
            .verify_at_hop(sender.destination_id(), 1)
            .is_ok());

        // SLIP framing round-trip (`P2-04`)
        let raw_bytes = fwd_ann.encode().unwrap();
        let slip_bytes = slip::encode_frame(&raw_bytes);
        let mut dec = slip::SlipDecoder::new();
        let mut out = None;
        for b in slip_bytes {
            if let Some(p) = dec.push_byte(b) {
                out = Some(p);
            }
        }
        assert_eq!(out.as_deref(), Some(raw_bytes.as_slice()));

        let serial = cellfall_sos_to_meshtastic_serial(&sos_frame).unwrap();
        assert_eq!(&serial[0..2], &[0x94, 0xC3]);
        assert_eq!(meshtastic_serial_to_text(&serial), None);
    }
}
