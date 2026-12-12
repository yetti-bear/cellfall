mod hazard_feeds;
mod meshtastic_bridge;
mod sms_relay;
mod wormhole;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{
    open_message, seal_message, IdentityKeypair, PhoneAttestationCert,
};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, WireFrame, PROTOCOL_VERSION,
};
use serde_json::{json, Value};

use crate::hazard_feeds::{sign_compact_bulletin, HazardBulletin};
use crate::meshtastic_bridge::{cellfall_sos_to_meshtastic_serial, meshtastic_serial_to_text};
use crate::sms_relay::{SmsCheckInRelay, MAX_SMS_PER_HOUR};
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
    default_senior_mode: bool,
    trust_root: IdentityKeypair,
    gateway_key: IdentityKeypair,
    peers: Vec<SimulatedMeshPeer>,
    sms_relay: SmsCheckInRelay,
    bulletins: Vec<HazardBulletin>,
    pkt_seq: u32,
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
    if s.len() % 2 != 0 {
        return None;
    }
    let mut v = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        v.push((hi << 4) | lo);
    }
    Some(v)
}

impl GatewayState {
    fn new(portal_dir: PathBuf, default_senior_mode: bool) -> Self {
        let trust_root = IdentityKeypair::from_seed([0xA5; 32]);
        let gateway_key = IdentityKeypair::from_seed([0x5A; 32]);

        let maya_id = IdentityKeypair::from_seed([0x11; 32]);
        let maya_cert = PhoneAttestationCert::issue(
            &trust_root,
            "(503) 555-0142",
            maya_id.ed25519_public_bytes(),
            maya_id.x25519_public_bytes(),
            100,
            600,
        )
        .unwrap();

        let shelter_id = IdentityKeypair::from_seed([0x22; 32]);
        let dan_id = IdentityKeypair::from_seed([0x33; 32]);

        let peers = vec![
            SimulatedMeshPeer {
                alias: "Maya Lin (Family — Verified)".into(),
                identity: maya_id,
                hops: 3,
                snr_db: 4,
                trust_tier: "VerifiedAttested",
                phone_hint: Some("(503) 555-0142"),
                cert_hex: Some(to_hex(&maya_cert.encode())),
            },
            SimulatedMeshPeer {
                alias: "Lincoln High Emergency Shelter".into(),
                identity: shelter_id,
                hops: 2,
                snr_db: 9,
                trust_tier: "VerifiedDirect",
                phone_hint: Some("Official Red Cross / City Shelter"),
                cert_hex: None,
            },
            SimulatedMeshPeer {
                alias: "Dan (Neighbor — Apt 4B)".into(),
                identity: dan_id,
                hops: 1,
                snr_db: -3,
                trust_tier: "UnverifiedEmergency",
                phone_hint: None,
                cert_hex: None,
            },
        ];

        let bulletins = vec![
            HazardBulletin {
                source: "USGS / PNSN".into(),
                summary: "M6.8 Crustal Quake 14km WSW of Portland. Expect M5+ aftershocks; avoid unreinforced masonry.".into(),
                issued_at: "22:14 PST".into(),
            },
            HazardBulletin {
                source: "MULTNOMAH EM".into(),
                summary: "Burnside & Morrison bridges closed for inspection. Potable water & medical triage open at Lincoln High.".into(),
                issued_at: "22:31 PST".into(),
            },
        ];

        // Pre-verify signed bulletin encoding.
        let _signed = sign_compact_bulletin(&gateway_key, &bulletins[0], 1);

        Self {
            portal_dir,
            default_senior_mode,
            trust_root,
            gateway_key,
            peers,
            sms_relay: SmsCheckInRelay::new(MAX_SMS_PER_HOUR),
            bulletins,
            pkt_seq: 900,
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut portal_dir = PathBuf::from("web-portal/dist");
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
            "--default-senior-mode" => {
                default_senior_mode = true;
            }
            _ => {}
        }
        i += 1;
    }

    let shared = Arc::new(Mutex::new(GatewayState::new(portal_dir, default_senior_mode)));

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
        "{} Gateway & Captive-Portal AP Simulator listening on http://{bind_addr}",
        mesh_core::BRAND_NAME
    );
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("bind gateway HTTP/WS port");
    axum::serve(listener, app).await.expect("gateway server");
}

async fn handle_inbound_sms(
    State(st): State<Arc<Mutex<GatewayState>>>,
    Json(body): Json<Value>,
) -> Json<Value> {
    let text = body.get("text").and_then(|v| v.as_str()).unwrap_or("");
    let lock = st.lock().unwrap();
    match lock.sms_relay.resolve_inbound_reply(text) {
        Ok((dest, clean_reply)) => Json(json!({
            "status": "routed_to_mesh",
            "destination": dest.to_hex(),
            "message": clean_reply,
        })),
        Err(err) => Json(json!({
            "status": "rejected",
            "reason": format!("{err:?}"),
        })),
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
    let dir = st.lock().unwrap().portal_dir.clone();
    serve_file(&dir, "index.html", "text/html; charset=utf-8").await
}

async fn serve_css(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = st.lock().unwrap().portal_dir.clone();
    serve_file(&dir, "styles.css", "text/css; charset=utf-8").await
}

async fn serve_js(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = st.lock().unwrap().portal_dir.clone();
    serve_file(&dir, "app.js", "application/javascript; charset=utf-8").await
}

async fn serve_wasm(State(st): State<Arc<Mutex<GatewayState>>>) -> Response {
    let dir = st.lock().unwrap().portal_dir.clone();
    serve_file(&dir, "mesh_wasm.wasm", "application/wasm").await
}

async fn serve_health(State(st): State<Arc<Mutex<GatewayState>>>) -> Json<Value> {
    let lock = st.lock().unwrap();
    Json(json!({
        "brand": mesh_core::BRAND_NAME,
        "status": "ok",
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
        let Ok(msg) = serde_json::from_str::<Value>(&txt) else {
            continue;
        };
        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");

        match msg_type {
            "register_portal_client" => {
                let payload = {
                    let lock = st.lock().unwrap();
                    let peers_json: Vec<Value> = lock
                        .peers
                        .iter()
                        .map(|p| {
                            json!({
                                "destHex": p.identity.destination_id().to_hex(),
                                "alias": p.alias,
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
                        .map(|b| {
                            json!({
                                "source": b.source,
                                "summary": b.summary,
                                "issuedAt": b.issued_at,
                            })
                        })
                        .collect();
                    json!({
                        "type": "mesh_state",
                        "defaultSeniorMode": lock.default_senior_mode,
                        "trustRootEd25519Hex": to_hex(&lock.trust_root.ed25519_public_bytes()),
                        "channelUtilPct": 7,
                        "batteryVolts": "3.34",
                        "activeRepeaters": 20,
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

                // Decrypt end-to-end on the simulated remote neighborhood node and craft a real E2EE reply!
                let reply_opt = {
                    let mut lock = st.lock().unwrap();
                    lock.pkt_seq += 1;
                    let seq = lock.pkt_seq;
                    if let Some(peer) = lock
                        .peers
                        .iter()
                        .find(|p| p.identity.destination_id() == in_frame.header.destination)
                    {
                        let mut ct_slice: &[u8] = &in_frame.payload;
                        if in_frame.header.qos == QoSClass::P2Public
                            && in_frame.header.flags.contains(FrameFlags::HAS_POW)
                            && ct_slice.len() >= 4
                        {
                            ct_slice = &ct_slice[..ct_slice.len() - 4];
                        }
                        if let Ok(pt) = open_message(
                            &peer.identity,
                            &sender_x,
                            &in_frame.header.aead_aad(),
                            ct_slice,
                        ) {
                            let received_str = String::from_utf8_lossy(&pt);
                            let reply_text = format!(
                                "Copy that (\"{}\") — power is out here too, solar LoRa node holding steady at 3.34V.",
                                received_str
                            );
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
                                destination: in_frame.header.source,
                                source: peer.identity.destination_id(),
                            };
                            let reply_ct = seal_message(
                                &peer.identity,
                                &sender_x,
                                [seq as u8; 32],
                                &reply_hdr.aead_aad(),
                                reply_text.as_bytes(),
                            );
                            reply_hdr.payload_len = reply_ct.len() as u16;
                            let reply_frame = WireFrame {
                                header: reply_hdr,
                                payload: reply_ct,
                            };
                            let toa_ms =
                                LoRaModulation::URBAN_SF9_250K.time_on_air_us(raw.len()) / 1000;
                            Some((
                                peer.hops,
                                toa_ms,
                                peer.alias.clone(),
                                peer.identity.destination_id().to_hex(),
                                to_hex(&peer.identity.x25519_public_bytes()),
                                to_hex(&reply_frame.encode().unwrap()),
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                if let Some((hops, toa_ms, alias, peer_dest, peer_x, reply_hex)) = reply_opt {
                    let ack = json!({
                        "type": "delivery_ack",
                        "recipientHex": peer_dest,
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
                        // Bridge P0 SOS automatically into Meshtastic serial format & verify loop guard!
                        let bridged_len = cellfall_sos_to_meshtastic_serial(&sos_frame)
                            .map(|b| {
                                debug_assert!(meshtastic_serial_to_text(&b).is_none());
                                b.len()
                            })
                            .unwrap_or(0);
                        let ack = json!({
                            "type": "delivery_ack",
                            "hops": if wormhole_eligible { 4 } else { 1 },
                            "toaMs": LoRaModulation::URBAN_SF9_250K.time_on_air_us(raw.len()) / 1000 + bridged_len as u64,
                        });
                        let _ = sender.send(Message::Text(ack.to_string())).await;
                    }
                }
            }
            "tx_sms_relay" => {
                let sender_hex = msg
                    .get("senderDestHex")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let to_phone = msg.get("toPhone").and_then(|v| v.as_str()).unwrap_or("");
                let body = msg.get("body").and_then(|v| v.as_str()).unwrap_or("");
                let sender_id = DestinationId::from_hex(sender_hex).unwrap_or(DestinationId::ZERO);

                let resp_json = {
                    let mut lock = st.lock().unwrap();
                    let now_s = 1_796_972_000;
                    match lock.sms_relay.relay_outbound(sender_id, to_phone, body, now_s) {
                        Ok((rec, rem)) => json!({
                            "type": "sms_relay_result",
                            "quotaRemaining": rem,
                            "message": format!("Relayed via Starlink -> {} (Reply code #{} active)", rec.to_phone, rec.reply_code),
                        }),
                        Err(err) => {
                            let rem = lock.sms_relay.quota_remaining(&sender_id, now_s);
                            json!({
                                "type": "sms_relay_result",
                                "quotaRemaining": rem,
                                "message": format!("Blocked by Gateway Policy: {:?}", err),
                            })
                        }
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
    use mesh_core::wire::{TriageCheckIn, TriageCode};

    #[test]
    fn sms_relay_enforces_hourly_quota_blocks_http_proxies_and_routes_replies() {
        let mut relay = SmsCheckInRelay::new(3);
        let alice = DestinationId([0x42; 16]);

        // Reject raw HTTP/SOCKS proxy attempts over LoRa->Starlink SMS relay!
        assert_eq!(
            relay.relay_outbound(alice, "+15035550199", "fetch https://example.com", 1000).unwrap_err(),
            SmsRelayError::BlockedRawUrlOrProxyTraffic
        );

        let (r1, rem1) = relay
            .relay_outbound(alice, "(503) 555-0142", "Safe at Lincoln High!", 1000)
            .unwrap();
        assert_eq!(rem1, 2);
        assert!(r1.formatted_sms.starts_with("[CellFall(TM) Off-Grid #"));
        assert!(
            r1.formatted_sms.is_ascii(),
            "Outbound carrier SMS must stay strict 7-bit GSM-7 ASCII to preserve 160-char capacity"
        );
        let (_, rem2) = relay
            .relay_outbound(alice, "+15035550199", "Battery 80%", 1100)
            .unwrap();
        assert_eq!(rem2, 1);
        let (_, rem3) = relay
            .relay_outbound(alice, "+15035550199", "Heading home at dawn", 1200)
            .unwrap();
        assert_eq!(rem3, 0);

        // 4th SMS within same hour is rate-limited!
        assert_eq!(
            relay.relay_outbound(alice, "+15035550199", "Fourth message", 1300).unwrap_err(),
            SmsRelayError::QuotaExceeded { remaining: 0 }
        );

        // Inbound reply from off-mesh family member resolves back to Alice's DestinationId!
        let inbound = format!("#{} Thank goodness, stay put!", r1.reply_code);
        let (target, clean_msg) = relay.resolve_inbound_reply(&inbound).unwrap();
        assert_eq!(target, alice);
        assert_eq!(clean_msg, "Thank goodness, stay put!");
    }

    #[test]
    fn meshtastic_bridge_and_wormhole_filter_prevent_loops_and_floods() {
        let sender = IdentityKeypair::from_seed([0x77; 32]);
        let checkin = TriageCheckIn {
            code: TriageCode::NeedMedical,
            lat_e6: 45_523_064,
            lon_e6: -122_676_483,
            timestamp_s: 100,
            battery_pct: 75,
            note: "Sprained ankle on Hawthorne".into(),
        };
        let sos_frame = WireFrame::new(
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

        assert!(should_forward_over_wormhole(&sos_frame));

        let serial = cellfall_sos_to_meshtastic_serial(&sos_frame).unwrap();
        assert_eq!(&serial[0..2], &[0x94, 0xC3]);
        // Echoed packet containing [CF-SOS] tag must be suppressed to prevent cross-mesh loops!
        assert_eq!(meshtastic_serial_to_text(&serial), None);

        // Genuine external Meshtastic packet without [CF-SOS] passes cleanly!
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
