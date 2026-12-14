mod hazard_feeds;
mod meshtastic_bridge;
mod sms_relay;
mod wormhole;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{
    open_message, seal_message, IdentityKeypair, PhoneAttestationCert, SignedBulletin,
};
use mesh_core::dtn::DeliveryAckReceipt;
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, WireFrame, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;

use crate::hazard_feeds::{sign_compact_bulletin, HazardBulletin};
use crate::meshtastic_bridge::{cellfall_sos_to_meshtastic_serial, meshtastic_serial_to_text};
use crate::sms_relay::{verify_signed_sms_request, SmsCheckInRelay, MAX_SMS_PER_HOUR};
use crate::wormhole::should_forward_over_wormhole;

struct SimulatedMeshPeer {
    alias: String,
    identity: IdentityKeypair,
    hops: u8,
    snr_db: i8,
    trust_tier: &'static str,
    phone_hint: Option<&'static str>,
    cert_hex: Option<String>,
}

struct GatewayState {
    portal_dir: PathBuf,
    demo_mode: bool,
    default_senior_mode: bool,
    webhook_secret: String,
    trust_root: IdentityKeypair,
    gateway_key: IdentityKeypair,
    peers: Vec<SimulatedMeshPeer>,
    sms_relay: SmsCheckInRelay,
    bulletins: Vec<HazardBulletin>,
    pkt_seq: u32,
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

/// Non-poisoning mutex lock helper (`C-02`): recovers inner state cleanly even if a worker panicked.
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

fn load_or_create_sealed_seed(state_dir: &PathBuf, filename: &str, env_var: &str) -> [u8; 32] {
    if let Ok(hex_val) = std::env::var(env_var) {
        if let Some(vec) = from_hex(&hex_val) {
            if vec.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&vec);
                return arr;
            }
        }
    }
    let _ = std::fs::create_dir_all(state_dir);
    let key_path = state_dir.join(filename);
    if let Ok(existing) = std::fs::read_to_string(&key_path) {
        if let Some(vec) = from_hex(&existing) {
            if vec.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&vec);
                return arr;
            }
        }
    }
    let fresh: [u8; 32] = rand::random();
    let _ = std::fs::write(&key_path, to_hex(&fresh));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    fresh
}

impl GatewayState {
    fn new(
        portal_dir: PathBuf,
        state_dir: PathBuf,
        demo_mode: bool,
        default_senior_mode: bool,
    ) -> Self {
        let now_s = unix_now_s();
        let today = unix_current_day();

        // Production mode NEVER uses hardcoded `[0xA5; 32]` / `[0x5A; 32]` seeds or fake contacts (`A-02`)!
        let trust_root_seed =
            load_or_create_sealed_seed(&state_dir, "trust_root.seed", "CELLFALL_TRUST_ROOT_HEX");
        let gateway_seed =
            load_or_create_sealed_seed(&state_dir, "gateway_node.seed", "CELLFALL_GATEWAY_KEY_HEX");
        let trust_root = IdentityKeypair::from_seed(trust_root_seed);
        let gateway_key = IdentityKeypair::from_seed(gateway_seed);

        let webhook_secret = std::env::var("CELLFALL_SMS_WEBHOOK_SECRET").unwrap_or_else(|_| {
            let secret_bytes = load_or_create_sealed_seed(
                &state_dir,
                "sms_webhook.secret",
                "CELLFALL_SMS_WEBHOOK_SECRET",
            );
            to_hex(&secret_bytes)
        });

        let (peers, bulletins) = if demo_mode {
            // Ephemeral per-boot random demo keys + explicit `[DEMO]` prefix so training drills are unmistakable (`A-02`)!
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
            (demo_peers, demo_bulletins)
        } else {
            (Vec::new(), Vec::new())
        };

        Self {
            portal_dir,
            demo_mode,
            default_senior_mode,
            webhook_secret,
            trust_root,
            gateway_key,
            peers,
            sms_relay: SmsCheckInRelay::new(MAX_SMS_PER_HOUR),
            bulletins,
            pkt_seq: rand::random::<u32>() | 0x1000,
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut portal_dir = PathBuf::from("web-portal/dist");
    let mut state_dir = std::env::var("CELLFALL_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("target/gateway-sealed-state"));
    let mut demo_mode = false;
    let mut default_senior_mode = false;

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

    let shared = Arc::new(Mutex::new(GatewayState::new(
        portal_dir,
        state_dir,
        demo_mode,
        default_senior_mode,
    )));

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/index.html", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/mesh_wasm.wasm", get(serve_wasm))
        .route("/api/health", get(serve_health))
        .route("/api/sms/inbound", post(handle_inbound_sms))
        .route("/ws", get(ws_handler))
        .with_state(shared);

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

async fn handle_inbound_sms(
    State(st): State<Arc<Mutex<GatewayState>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let provided_token = headers
        .get("x-cellfall-webhook-token")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");

    let lock = lock_state(&st);
    let secret_bytes = lock.webhook_secret.as_bytes();
    let provided_bytes = provided_token.as_bytes();
    let token_valid = provided_bytes.len() == secret_bytes.len()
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
    let now_s = unix_now_s();

    match lock.sms_relay.resolve_inbound_reply(text, from_phone, now_s) {
        Ok((dest, clean_reply)) => (
            StatusCode::OK,
            Json(json!({
                "status": "routed_to_mesh",
                "destination": dest.to_hex(),
                "message": clean_reply,
            })),
        )
            .into_response(),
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

async fn serve_file(dir: &PathBuf, name: &str, content_type: &'static str) -> Response {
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

async fn serve_index(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = lock_state(&st).portal_dir.clone();
    serve_file(&dir, "index.html", "text/html; charset=utf-8").await
}

async fn serve_css(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = lock_state(&st).portal_dir.clone();
    serve_file(&dir, "styles.css", "text/css; charset=utf-8").await
}

async fn serve_js(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = lock_state(&st).portal_dir.clone();
    serve_file(&dir, "app.js", "application/javascript; charset=utf-8").await
}

async fn serve_wasm(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = lock_state(&st).portal_dir.clone();
    serve_file(&dir, "mesh_wasm.wasm", "application/wasm").await
}

async fn serve_health(State(st): State<Arc<Mutex<GatewayState>>>) -> Json<Value> {
    let lock = lock_state(&st);
    Json(json!({
        "brand": mesh_core::BRAND_NAME,
        "status": "ok",
        "demo_mode": lock.demo_mode,
        "protocol_version": PROTOCOL_VERSION,
        "gateway_id": lock.gateway_key.destination_id().to_hex(),
        "peers": lock.peers.len(),
        "sms_relayed": lock.sms_relay.outbox_log.len(),
    }))
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(st): State<Arc<Mutex<GatewayState>>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws(socket, st))
}

async fn handle_ws(socket: WebSocket, st: Arc<Mutex<GatewayState>>) {
    let (mut sender, mut receiver) = socket.split();

    while let Some(Ok(Message::Text(txt))) = receiver.next().await {
        if txt.len() > 16_384 {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
            continue;
        };
        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");

        match msg_type {
            "register_portal_client" => {
                let payload = {
                    let lock = lock_state(&st);
                    let peers_json: Vec<Value> = lock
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
                    let bulls: Vec<Value> = lock
                        .bulletins
                        .iter()
                        .enumerate()
                        .map(|(idx, b)| {
                            let signed_wire =
                                sign_compact_bulletin(&lock.gateway_key, b, 10 + idx as u32);
                            json!({
                                "bulletinId": b.bulletin_id,
                                "source": b.source,
                                "summary": b.summary,
                                "issuedAt": b.issued_at,
                                "signedPayloadHex": to_hex(&signed_wire.payload),
                            })
                        })
                        .collect();
                    json!({
                        "type": "mesh_state",
                        "demoMode": lock.demo_mode,
                        "currentDay": unix_current_day(),
                        "defaultSeniorMode": lock.default_senior_mode,
                        "gatewayEd25519Hex": to_hex(&lock.gateway_key.ed25519_public_bytes()),
                        "trustRootEd25519Hex": to_hex(&lock.trust_root.ed25519_public_bytes()),
                        "channelUtilPct": if lock.demo_mode { 7 } else { 1 },
                        "batteryVolts": "3.34",
                        "activeRepeaters": lock.peers.len(),
                        "peers": peers_json,
                        "bulletins": bulls,
                    })
                };
                let _ = sender.send(Message::Text(payload.to_string())).await;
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

                // Honest relay notification: first report that the gateway accepted the frame for RF transmission (`C-04`),
                // NEVER fabricating a `delivery_ack` unless a simulated `--demo-mode` peer actually decrypts and signs a `DeliveryAckReceipt`!
                let toa_ms = LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000;
                let rf_queued = json!({
                    "type": "rf_tx_queued",
                    "packetId": in_frame.header.packet_id,
                    "recipientHex": in_frame.header.destination.to_hex(),
                    "toaMs": toa_ms,
                });
                let _ = sender.send(Message::Text(rf_queued.to_string())).await;

                let demo_reply_opt = {
                    let mut lock = lock_state(&st);
                    if !lock.demo_mode {
                        None
                    } else {
                        lock.pkt_seq = lock.pkt_seq.wrapping_add(1);
                        let seq = lock.pkt_seq;
                        if let Some(peer) = lock
                            .peers
                            .iter()
                            .find(|p| p.identity.destination_id() == in_frame.header.destination)
                        {
                            let ct_slice = in_frame.payload_without_pow();
                            if let Ok(pt) = open_message(
                                &peer.identity,
                                &sender_x,
                                &in_frame.header.aead_aad(),
                                ct_slice,
                            ) {
                                // Sign a real destination-authenticated `DeliveryAckReceipt` (`B-03`, `C-04`)!
                                let receipt =
                                    DeliveryAckReceipt::sign_for_frame(&peer.identity, &in_frame);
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
                                // CSPRNG ephemeral entropy (`rand::random()`, never `[seq as u8; 32]`, `A-01`)!
                                let reply_ct = seal_message(
                                    &peer.identity,
                                    &sender_x,
                                    rand::random::<[u8; 32]>(),
                                    &reply_hdr.aead_aad(),
                                    reply_text.as_bytes(),
                                );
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
                    }
                };

                if let Some((hops, toa_ms, alias, peer_dest, peer_x, receipt_hex, reply_hex)) =
                    demo_reply_opt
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
                if let Some(raw) = from_hex(wire_hex) {
                    if let Ok(sos_frame) = WireFrame::decode(&raw) {
                        let wormhole_eligible = should_forward_over_wormhole(&sos_frame);
                        let bridged_len = cellfall_sos_to_meshtastic_serial(&sos_frame)
                            .map(|b| {
                                debug_assert!(meshtastic_serial_to_text(&b).is_none());
                                b.len()
                            })
                            .unwrap_or(0);
                        // Honest broadcast confirmation (`rf_tx_queued`, NOT fabricated end-to-end `delivery_ack`, `C-04`)!
                        let tx_notice = json!({
                            "type": "rf_tx_queued",
                            "isBroadcast": true,
                            "wormholeForwarded": wormhole_eligible,
                            "meshtasticBridgedBytes": bridged_len,
                            "toaMs": LoRaModulation::DTS_SF9_500K.time_on_air_us(raw.len()) / 1000,
                        });
                        let _ = sender.send(Message::Text(tx_notice.to_string())).await;
                    }
                }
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

                let auth_ok = (|| -> Result<(), crate::sms_relay::SmsRelayError> {
                    let ed_v = from_hex(ed_hex)
                        .ok_or(crate::sms_relay::SmsRelayError::InvalidSenderSignature)?;
                    let x_v = from_hex(x_hex)
                        .ok_or(crate::sms_relay::SmsRelayError::InvalidSenderSignature)?;
                    let sig_v = from_hex(sig_hex)
                        .ok_or(crate::sms_relay::SmsRelayError::InvalidSenderSignature)?;
                    if ed_v.len() != 32 || x_v.len() != 32 || sig_v.len() != 64 {
                        return Err(crate::sms_relay::SmsRelayError::InvalidSenderSignature);
                    }
                    let mut ed = [0u8; 32];
                    ed.copy_from_slice(&ed_v);
                    let mut xp = [0u8; 32];
                    xp.copy_from_slice(&x_v);
                    let mut sig = [0u8; 64];
                    sig.copy_from_slice(&sig_v);
                    verify_signed_sms_request(
                        sender_id, &ed, &xp, to_phone, body, req_ts, now_s, &sig,
                    )
                })();

                let resp_json = {
                    let mut lock = lock_state(&st);
                    match auth_ok {
                        Err(auth_err) => {
                            let rem = lock.sms_relay.quota_remaining(&sender_id, now_s);
                            json!({
                                "type": "sms_relay_result",
                                "accepted": false,
                                "quotaRemaining": rem,
                                "message": format!("Blocked by Gateway Policy: {:?}", auth_err),
                            })
                        }
                        Ok(()) => match lock.sms_relay.relay_outbound(sender_id, to_phone, body, now_s)
                        {
                            Ok((rec, rem)) => json!({
                                "type": "sms_relay_result",
                                "accepted": true,
                                "quotaRemaining": rem,
                                "replyCode": rec.reply_code,
                                "message": format!(
                                    "Queued for Starlink SMS -> {} (6-digit reply code #{}, {} GSM-7 septets)",
                                    rec.to_phone, rec.reply_code, rec.gsm7_septets
                                ),
                            }),
                            Err(err) => {
                                let rem = lock.sms_relay.quota_remaining(&sender_id, now_s);
                                json!({
                                    "type": "sms_relay_result",
                                    "accepted": false,
                                    "quotaRemaining": rem,
                                    "message": format!("Blocked by Gateway Policy: {:?}", err),
                                })
                            }
                        },
                    }
                };
                let _ = sender.send(Message::Text(resp_json.to_string())).await;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meshtastic_bridge::meshtastic_serial_to_text;
    use crate::sms_relay::SmsRelayError;
    use crate::wormhole::should_forward_over_wormhole;
    use mesh_core::crypto::DEFAULT_PUBLIC_POW_BITS;
    use mesh_core::wire::{TriageCheckIn, TriageCode};

    #[test]
    fn redteam_c02_inbound_sms_non_ascii_never_panics() {
        let relay = SmsCheckInRelay::new(3);
        // Exact Kill-Shot #4 payload ("#12€") where byte index 4 is mid-UTF-8 Euro sign (0xE2 0x82 0xAC)!
        for input in ["#12€", "#1€€", "#€€€€", "#", "", "#1234567890", "#410123"] {
            assert!(relay.resolve_inbound_reply(input, None, 1000).is_err());
        }
    }

    #[test]
    fn redteam_a02_production_mode_has_zero_demo_keys_or_peers() {
        let tmp = std::env::temp_dir().join(format!("cellfall_gw_test_{}", rand::random::<u32>()));
        let prod = GatewayState::new(PathBuf::from("web-portal/dist"), tmp.clone(), false, false);
        assert!(!prod.demo_mode);
        assert!(prod.peers.is_empty(), "Production gateway must start with zero fake peers");
        assert!(prod.bulletins.is_empty());
        assert_ne!(prod.trust_root.master_seed(), &[0xA5; 32]);
        assert_ne!(prod.gateway_key.master_seed(), &[0x5A; 32]);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sms_relay_enforces_signed_requests_gsm7_septets_and_6digit_expiring_codes() {
        let mut relay = SmsCheckInRelay::new(3);
        let alice_kp = IdentityKeypair::from_seed([0x42; 32]);
        let alice = alice_kp.destination_id();

        // Ed25519 request authentication (`C-01`)
        let transcript = format!(
            "cellfall.sms.v2:{}:{}:{}:{}",
            alice.to_hex(),
            "(503) 555-0142",
            1000,
            "Safe at Lincoln High!"
        );
        let sig = alice_kp.sign(transcript.as_bytes());
        assert!(verify_signed_sms_request(
            alice,
            &alice_kp.ed25519_public_bytes(),
            &alice_kp.x25519_public_bytes(),
            "(503) 555-0142",
            "Safe at Lincoln High!",
            1000,
            1020,
            &sig,
        )
        .is_ok());

        // Reject HTTP/WS proxy attempts!
        assert_eq!(
            relay
                .relay_outbound(alice, "+15035550199", "fetch https://example.com", 1000)
                .unwrap_err(),
            SmsRelayError::BlockedRawUrlOrProxyTraffic
        );

        let (r1, rem1) = relay
            .relay_outbound(alice, "(503) 555-0142", "Safe at Lincoln High!", 1000)
            .unwrap();
        assert_eq!(rem1, 2);
        assert!((100_000..=999_999).contains(&r1.reply_code));
        assert!(r1.formatted_sms.starts_with("(CellFall(TM) Off-Grid #"));
        assert!(r1.gsm7_septets <= 160);

        let (_, rem2) = relay
            .relay_outbound(alice, "+15035550199", "Battery 80%", 1100)
            .unwrap();
        assert_eq!(rem2, 1);
        let (_, rem3) = relay
            .relay_outbound(alice, "+15035550199", "Heading home at dawn", 1200)
            .unwrap();
        assert_eq!(rem3, 0);

        assert_eq!(
            relay
                .relay_outbound(alice, "+15035550199", "Fourth message", 1300)
                .unwrap_err(),
            SmsRelayError::QuotaExceeded { remaining: 0 }
        );

        // Inbound reply from matching phone resolves cleanly; wrong phone or expired (>24h) rejects!
        let inbound = format!("#{} Thank goodness, stay put!", r1.reply_code);
        let (target, clean_msg) = relay
            .resolve_inbound_reply(&inbound, Some("+1 (503) 555-0142"), 2000)
            .unwrap();
        assert_eq!(target, alice);
        assert_eq!(clean_msg, "Thank goodness, stay put!");

        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+15035559999"), 2000),
            Err(SmsRelayError::UnknownReplyCode)
        );
        assert_eq!(
            relay.resolve_inbound_reply(&inbound, Some("+15035550142"), 1000 + 90_000),
            Err(SmsRelayError::UnknownReplyCode)
        );
    }

    #[test]
    fn meshtastic_bridge_and_wormhole_filter_enforce_pow_and_prevent_loops() {
        let sender = IdentityKeypair::from_seed([0x77; 32]);
        let checkin = TriageCheckIn {
            code: TriageCode::NeedMedical,
            lat_e6: 45_520_000,
            lon_e6: -122_670_000,
            timestamp_s: 100,
            battery_pct: 75,
            note: "Sprained ankle on Hawthorne".into(),
        };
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

        // Unattested SOS without PoW must NOT cross Starlink wormhole (`C-06`)!
        assert!(!should_forward_over_wormhole(&sos_frame));
        sos_frame
            .attach_micro_pow(DEFAULT_PUBLIC_POW_BITS)
            .unwrap();
        assert!(should_forward_over_wormhole(&sos_frame));

        let serial = cellfall_sos_to_meshtastic_serial(&sos_frame).unwrap();
        assert_eq!(&serial[0..2], &[0x94, 0xC3]);
        assert_eq!(meshtastic_serial_to_text(&serial), None);

        let ext_body = b"External Meshtastic neighbor: Hawthorne Bridge clear on foot";
        let mut ext_pkt = vec![0x94, 0xC3];
        ext_pkt.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext_pkt.extend_from_slice(ext_body);
        assert_eq!(
            meshtastic_serial_to_text(&ext_pkt).as_deref(),
            Some("External Meshtastic neighbor: Hawthorne Bridge clear on foot")
        );
    }
}
