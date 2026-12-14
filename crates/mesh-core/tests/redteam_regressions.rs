//! Adversarial Red-Team Regression Suite (Claude Opus 5.5 Appendix B + Track A/B Security Proofs).

use mesh_core::crypto::{open_message, seal_message, AnnouncePayload, IdentityKeypair, TrustTier};
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, PROTOCOL_VERSION,
};
use mesh_core::TransportClass;

fn first_tx(v: Vec<RouterAction>) -> WireFrame {
    v.into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("expected a Transmit action")
}

fn node(seed: u8, caps: u8) -> MeshRouter {
    let mut r = MeshRouter::new(IdentityKeypair::from_seed([seed; 32]), "n", caps, 65_536, 128);
    r.pow_difficulty_bits = 0;
    r.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);
    r
}

const REP: u8 = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;

/// B-01 (KS-1): Firmware passes `prev_hop = None`. Both 2-hop and 4-hop unicasts must forward and deliver cleanly.
#[test]
fn redteam_b01_multi_hop_unicast_with_unknown_prev_hop_is_forwarded_and_delivered() {
    // 1. Verbatim 2-hop test from Appendix B
    let (mut a, mut r, mut b) = (node(1, 0), node(2, REP), node(3, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb = first_tx(r.handle_incoming(InterfaceId(0), None, 5, ann, 100_000));
    a.handle_incoming(InterfaceId(0), None, 5, reb, 100_100);
    let dm = first_tx(
        a.originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags::NONE,
            b.local_id(),
            b"hi".to_vec(),
            101,
        )
        .unwrap(),
    );
    let out = r.handle_incoming(InterfaceId(0), None, 5, dm, 101_000);
    let fwd_to_b = first_tx(out);
    let b_out = b.handle_incoming(InterfaceId(0), None, 5, fwd_to_b, 101_050);
    assert!(
        b_out.iter().any(|x| matches!(x, RouterAction::DeliverLocal { payload, .. } if payload == b"hi")),
        "2-hop unicast with prev_hop=None must deliver to B"
    );

    // 2. 4-hop chain: A <-> R1 <-> R2 <-> R3 <-> B (all `prev_hop = None`, zero prior repeater announces!)
    let (mut a4, mut r1, mut r2, mut r3, mut b4) = (
        node(11, 0),
        node(12, REP),
        node(13, REP),
        node(14, REP),
        node(15, 0),
    );
    let ann0 = first_tx(b4.originate_announce(200));
    let ann1 = first_tx(r3.handle_incoming(InterfaceId(0), None, 6, ann0, 200_000));
    let ann2 = first_tx(r2.handle_incoming(InterfaceId(0), None, 6, ann1, 200_100));
    let ann3 = first_tx(r1.handle_incoming(InterfaceId(0), None, 6, ann2, 200_200));
    a4.handle_incoming(InterfaceId(0), None, 6, ann3, 200_300);

    let dm0 = first_tx(
        a4.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags::NONE,
            b4.local_id(),
            b"4-hop oracle-free SOS DM".to_vec(),
            205,
        )
        .unwrap(),
    );
    let dm1 = first_tx(r1.handle_incoming(InterfaceId(0), None, 6, dm0, 205_000));
    let dm2 = first_tx(r2.handle_incoming(InterfaceId(0), None, 6, dm1, 205_100));
    let dm3 = first_tx(r3.handle_incoming(InterfaceId(0), None, 6, dm2, 205_200));
    let delivered = b4.handle_incoming(InterfaceId(0), None, 6, dm3, 205_300);
    assert!(delivered.iter().any(|x| matches!(
        x,
        RouterAction::DeliverLocal { payload, .. } if payload == b"4-hop oracle-free SOS DM"
    )));
}

/// B-03 (KS-3): An unauthenticated `DeliveryAck` from a stranger must not delete DTN custody.
#[test]
fn redteam_b03_forged_delivery_ack_must_not_delete_custody() {
    let mut r = node(2, REP);
    let unknown_dest = IdentityKeypair::from_seed([9; 32]).destination_id();
    let src = IdentityKeypair::from_seed([1; 32]).destination_id();
    let sos = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        unknown_dest,
        src,
        1,
        b"SOS: trapped".to_vec(),
    )
    .unwrap();
    let pid = sos.header.packet_id;
    r.handle_incoming(InterfaceId(0), None, 0, sos, 1_000);
    assert_eq!(
        r.dtn.len(),
        1,
        "precondition: designated no-route frame held in custody"
    );
    let attacker = IdentityKeypair::from_seed([66; 32]).destination_id();
    let forged = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        4,
        FrameFlags::NONE,
        0,
        r.local_id(),
        attacker,
        7,
        pid.to_be_bytes().to_vec(),
    )
    .unwrap();
    r.handle_incoming(InterfaceId(0), None, 0, forged, 2_000);
    assert_eq!(
        r.dtn.len(),
        1,
        "custody deleted by an unauthenticated DeliveryAck"
    );
}

/// A-05 (KS-3): Labelling spam as `P0Sos` must not bypass Micro-PoW for an unverified source,
/// and one mined PoW nonce cannot be reused with a mutated `packet_id` or upgraded `QoSClass`.
#[test]
fn redteam_a05_p0_label_does_not_bypass_pow_and_pow_binds_header() {
    let mut r = node(2, REP);
    r.pow_difficulty_bits = 12;
    let spam = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        IdentityKeypair::from_seed([9; 32]).destination_id(),
        IdentityKeypair::from_seed([77; 32]).destination_id(),
        1,
        vec![0u8; 120],
    )
    .unwrap();
    let out = r.handle_incoming(InterfaceId(0), None, 0, spam, 1_000);
    assert!(
        out.iter().any(|x| matches!(
            x,
            RouterAction::Dropped {
                reason: DropReason::MissingOrInvalidPow,
                ..
            }
        )),
        "unverified P0 frame without PoW was accepted"
    );

    // Proof that a mined PoW nonce cannot be replayed across a new packet_id or QoS tier:
    let mut mined = WireFrame::new(
        QoSClass::P2Public,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        IdentityKeypair::from_seed([9; 32]).destination_id(),
        IdentityKeypair::from_seed([77; 32]).destination_id(),
        2,
        b"hello".to_vec(),
    )
    .unwrap();
    mined.attach_micro_pow(12).unwrap();
    assert!(mined.verify_pow(12).is_some());

    let mut mutated_pid = mined.clone();
    mutated_pid.header.packet_id = mutated_pid.header.packet_id.wrapping_add(1);
    assert!(
        mutated_pid.verify_pow(12).is_none(),
        "PoW must fail if attacker mutates packet_id"
    );

    let mut upgraded_qos = mined;
    upgraded_qos.header.qos = QoSClass::P0Sos;
    assert!(
        upgraded_qos.verify_pow(12).is_none(),
        "PoW must fail if attacker upgrades QoS tier"
    );
}

/// B-05: A frame that fails PoW must not poison dedup for a later legitimate frame with the same `packet_id`.
#[test]
fn redteam_b05_invalid_pow_frame_does_not_poison_dedup() {
    let mut r = node(2, REP);
    r.pow_difficulty_bits = 10;
    let dest = IdentityKeypair::from_seed([9; 32]).destination_id();
    let legit_src = IdentityKeypair::from_seed([1; 32]).destination_id();
    let mut legit = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        dest,
        legit_src,
        5,
        b"real".to_vec(),
    )
    .unwrap();
    legit.attach_micro_pow(10).unwrap();

    // Attacker spoofs legit_src AND legit.header.packet_id with junk lacking valid PoW!
    let mut poison = WireFrame::new(
        QoSClass::P2Public,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        dest,
        legit_src,
        6,
        b"junk".to_vec(),
    )
    .unwrap();
    poison.header.packet_id = legit.header.packet_id;

    let drop_poison = r.handle_incoming(InterfaceId(0), None, 0, poison, 1_000);
    assert!(drop_poison.iter().any(|x| matches!(
        x,
        RouterAction::Dropped {
            reason: DropReason::MissingOrInvalidPow,
            ..
        }
    )));

    let out = r.handle_incoming(InterfaceId(0), None, 0, legit, 1_100);
    assert!(
        !out.iter().any(|x| matches!(
            x,
            RouterAction::Dropped {
                reason: DropReason::Duplicate,
                ..
            }
        )),
        "legit frame dropped as Duplicate after a PoW-invalid frame pre-poisoned dedup"
    );
}

/// B-04 & B-07 & B-08: Forged implicit ACK cannot disarm backup repeater, unauthenticated CustodySync is rejected,
/// and Verified routes cannot be evicted by Sybil announces.
#[test]
fn redteam_b04_b07_b08_control_plane_defenses_hold() {
    let (mut a, mut r_pri, mut r_bak, mut b) =
        (node(1, 0), node(2, REP), node(3, REP), node(4, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb1 = first_tx(r_pri.handle_incoming(InterfaceId(0), None, 8, ann.clone(), 100_000));
    let reb2 = first_tx(r_bak.handle_incoming(InterfaceId(0), None, -3, ann, 100_000));
    a.handle_incoming(InterfaceId(0), None, -3, reb2, 100_100);
    a.handle_incoming(InterfaceId(0), None, 8, reb1, 100_150);
    a.set_trust_tier(b.local_id(), TrustTier::VerifiedDirect);

    // Arm r_bak's backup fallback
    let dm = first_tx(
        a.originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags::NONE,
            b.local_id(),
            b"urgent insulin needed".to_vec(),
            105,
        )
        .unwrap(),
    );
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, -3, dm.clone(), 105_000)
        .is_empty());

    // B-04: Attacker transmits a junk frame spoofing `dm.header.packet_id` to try disarming r_bak!
    let mut fake_implicit_ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::UnicastData,
        5,
        FrameFlags::NONE,
        0,
        b.local_id(),
        a.local_id(),
        99,
        b"attacker junk".to_vec(),
    )
    .unwrap();
    fake_implicit_ack.header.packet_id = dm.header.packet_id;
    fake_implicit_ack.header.hop_count = 1;
    r_bak.handle_incoming(InterfaceId(0), None, 5, fake_implicit_ack, 105_050);

    // Backup fallback MUST still fire because payload did not match!
    assert_eq!(
        r_bak.poll_timers(108_000).len(),
        1,
        "forged implicit ACK disarmed backup repeater!"
    );

    // B-07: Unauthenticated CustodySync pull over LoRa is dropped with zero amplification.
    let unauth_sync = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::CustodySync,
        2,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        DestinationId([0x66; 16]),
        1,
        vec![0u8; 80],
    )
    .unwrap();
    let sync_out = r_pri.handle_incoming(InterfaceId(0), None, 5, unauth_sync, 109_000);
    assert!(sync_out.iter().any(|x| matches!(
        x,
        RouterAction::Dropped {
            reason: DropReason::UnauthenticatedControlFrame,
            ..
        }
    )));

    // B-08: Flood 150 Sybil announces into `a` -> VerifiedDirect route to `b` must NEVER be evicted!
    for s in 50..200u8 {
        let mut sybil = node(s, 0);
        let s_ann = first_tx(sybil.originate_announce(300));
        a.handle_incoming(InterfaceId(0), None, 9, s_ann, 300_000);
    }
    assert!(
        a.lookup_route(&b.local_id(), 305).is_some(),
        "VerifiedDirect route was evicted by unverified Sybil announces!"
    );
}

/// A-01 (KS-4): Hedged Dual-X25519 AEAD never reuses keystream/nonce even if caller passes identical `[1u8; 32]` entropy.
#[test]
fn redteam_a01_hedged_aead_prevents_keystream_reuse_under_repeated_caller_entropy() {
    let sender = IdentityKeypair::from_seed([0x11; 32]);
    let recipient = IdentityKeypair::from_seed([0x22; 32]);

    let hdr1 = FrameHeader {
        version: PROTOCOL_VERSION,
        qos: QoSClass::P1Verified,
        frame_type: FrameType::UnicastData,
        hop_limit: 6,
        hop_count: 1,
        flags: FrameFlags::NONE,
        payload_len: 0,
        packet_id: 1,
        next_hop_hint: 0,
        prev_hop_hint: 0,
        destination: recipient.destination_id(),
        source: sender.destination_id(),
    };
    let mut hdr2 = hdr1;
    hdr2.packet_id = 257;

    let ct1 = seal_message(
        &sender,
        &recipient.x25519_public_bytes(),
        [1u8; 32],
        &hdr1.aead_aad(),
        b"Secret message number one",
    );
    let ct2 = seal_message(
        &sender,
        &recipient.x25519_public_bytes(),
        [1u8; 32],
        &hdr2.aead_aad(),
        b"Secret message number two",
    );
    // Ephemeral public keys (first 32 bytes) MUST differ despite identical `[1u8; 32]` caller entropy!
    assert_ne!(&ct1[..32], &ct2[..32]);
    assert_eq!(
        open_message(&recipient, &sender.x25519_public_bytes(), &hdr1.aead_aad(), &ct1).unwrap(),
        b"Secret message number one"
    );
    assert_eq!(
        open_message(&recipient, &sender.x25519_public_bytes(), &hdr2.aead_aad(), &ct2).unwrap(),
        b"Secret message number two"
    );
}

/// F-09: SOS note truncation must never produce invalid UTF-8 on multi-byte characters.
#[test]
fn redteam_f09_triage_note_truncation_keeps_utf8_valid() {
    for sample in [
        format!("Nguyễn (SE 82nd): {}", "ữ".repeat(40)),
        format!("Español emergencia médica: {}", "ñ".repeat(60)),
        format!("中文紧急求救信号: {}", "救".repeat(40)),
    ] {
        let t = TriageCheckIn {
            code: TriageCode::NeedMedical,
            lat_e6: 0,
            lon_e6: 0,
            timestamp_s: 0,
            battery_pct: 50,
            note: sample,
        };
        let enc = t.encode();
        let dec = TriageCheckIn::decode(&enc).expect("SOS became undecodable after 96-byte truncation");
        assert!(!dec.note.is_empty());
    }
}
