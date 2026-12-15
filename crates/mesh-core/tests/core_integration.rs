use mesh_core::airtime::{AirtimeController, AirtimeDecision, LoRaModulation};
use mesh_core::crypto::{
    open_message, open_signed_message, seal_message, seal_signed_message, AnnouncePayload,
    CryptoError, IdentityKeypair, PhoneAttestationCert, EMERGENCY_WORDLIST,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    fragment_payload, DestinationId, FragmentAssembler, FrameFlags, FrameHeader, FrameType,
    QoSClass, TriageCheckIn, TriageCode, WireError, WireFrame, HEADER_LEN, LORA_MAX_FRAME_LEN,
    PROTOCOL_VERSION,
};
use mesh_core::TransportClass;

#[test]
fn emergency_wordlist_is_256_unique_lowercase_words_and_12_word_transfer_phrase_works() {
    assert_eq!(EMERGENCY_WORDLIST.len(), 256);
    for (i, &w) in EMERGENCY_WORDLIST.iter().enumerate() {
        assert!(!w.is_empty());
        assert_eq!(w, w.to_ascii_lowercase(), "word {w} must be lowercase");
        for &other in &EMERGENCY_WORDLIST[i + 1..] {
            assert_ne!(w, other, "duplicate emergency word: {w}");
        }
    }

    let entropy = [0, 14, 43, 89, 140, 255, 7, 19, 64, 102, 201, 250];
    let phrase = IdentityKeypair::encode_transfer_phrase(&entropy);
    let id1 = IdentityKeypair::from_transfer_phrase(&phrase).expect("valid 12-word transfer phrase");
    let id2 = IdentityKeypair::from_transfer_phrase(&phrase.replace('-', " "))
        .expect("whitespace separator accepted");
    assert_eq!(id1.destination_id(), id2.destination_id());

    // Legacy 6-word low-entropy phrases are rejected cleanly (A-03).
    assert_eq!(
        IdentityKeypair::from_transfer_phrase("acorn-agate-alder-alpha-amber-anchor").err(),
        Some(CryptoError::InvalidSeedPhrase)
    );
}

#[test]
fn wire_v2_header_roundtrip_and_large_high_bw_frame() {
    assert_eq!(PROTOCOL_VERSION, 2);
    assert_eq!(HEADER_LEN, 48);

    let src = DestinationId([0x11; 16]);
    let dst = DestinationId([0x22; 16]);
    let payload = vec![0xAB; 950];
    let frame = WireFrame::new(
        QoSClass::P3Bulk,
        FrameType::UnicastData,
        9,
        FrameFlags(FrameFlags::REQ_ACK | FrameFlags::CODEC2_VOICE),
        dst.next_hop_hint(),
        dst,
        src,
        42,
        payload,
    )
    .unwrap();

    let encoded = frame.encode().unwrap();
    assert_eq!(encoded.len(), HEADER_LEN + 950);
    let decoded = WireFrame::decode(&encoded).unwrap();
    assert_eq!(decoded, frame);

    let triage = TriageCheckIn::new_unsigned(
        TriageCode::NeedMedical,
        45_523_064,
        -122_676_483,
        1_796_970_000,
        64,
        "2 injured at Lincoln High gym".into(),
    );
    let t_enc = triage.encode();
    assert!(t_enc.len() <= 120);
    assert_eq!(TriageCheckIn::decode(&t_enc).unwrap(), triage);
}

#[test]
fn fragment_codec2_voice_clip_and_enforce_lora_4_shard_cap() {
    let src = DestinationId([0x01; 16]);
    let dst = DestinationId([0x02; 16]);
    // 620-byte Codec2 700C voice clip (~5.5 seconds of intelligible speech) -> 4 v2 LoRa fragments (4 * 166 = 664B cap).
    let voice_clip: Vec<u8> = (0..620).map(|i| (i % 251) as u8).collect();
    let frags = fragment_payload(
        QoSClass::P3Bulk,
        6,
        FrameFlags(FrameFlags::CODEC2_VOICE),
        0x12345678,
        dst,
        src,
        9001,
        &voice_clip,
        LORA_MAX_FRAME_LEN,
    )
    .expect("620B fits within 4 Wire v2 LoRa fragments");
    assert_eq!(frags.len(), 4);

    let mut assembler = FragmentAssembler::new(8);
    assert_eq!(assembler.push_fragment(src, &frags[2].payload, 100).unwrap(), None);
    assert_eq!(assembler.push_fragment(src, &frags[0].payload, 100).unwrap(), None);
    assert_eq!(assembler.push_fragment(src, &frags[3].payload, 101).unwrap(), None);
    let done = assembler
        .push_fragment(src, &frags[1].payload, 101)
        .unwrap()
        .expect("all 4 fragments received");
    assert_eq!(done, voice_clip);

    let oversized = vec![0u8; 900];
    assert!(matches!(
        fragment_payload(
            QoSClass::P3Bulk,
            6,
            FrameFlags::NONE,
            0,
            dst,
            src,
            9002,
            &oversized,
            LORA_MAX_FRAME_LEN
        ),
        Err(WireError::PayloadTooLarge(900))
    ));
}

#[test]
fn hedged_dual_x25519_and_kci_signed_aead_survive_transit_hops_and_reject_tamper() {
    let alice = IdentityKeypair::from_seed([1u8; 32]);
    let bob = IdentityKeypair::from_seed([2u8; 32]);
    let mallory = IdentityKeypair::from_seed([9u8; 32]);

    let mut hdr = FrameHeader {
        version: PROTOCOL_VERSION,
        qos: QoSClass::P1Verified,
        frame_type: FrameType::UnicastData,
        hop_limit: 7,
        hop_count: 0,
        flags: FrameFlags(FrameFlags::REQ_ACK),
        payload_len: 0,
        packet_id: 0xCAFE_BABE,
        next_hop_hint: 0x1122_3344,
        prev_hop_hint: alice.destination_id().next_hop_hint(),
        destination: bob.destination_id(),
        source: alice.destination_id(),
    };

    let msg = b"Mom, power is out in SE Portland. Meet at Laurelhurst Park oak tree at 16:00.";
    let ct = seal_message(
        &alice,
        &bob.x25519_public_bytes(),
        [77u8; 32],
        &hdr.aead_aad(),
        msg,
    )
    .unwrap();
    assert!(ct.len() <= 172, "must fit single unfragmented v2 LoRa payload");

    // Simulate 3 repeater hops mutating hop_limit, hop_count, next_hop_hint, prev_hop_hint, and FALLBACK_ROUTE.
    hdr.hop_limit = 4;
    hdr.hop_count = 3;
    hdr.next_hop_hint = bob.destination_id().next_hop_hint();
    hdr.prev_hop_hint = 0x9988_7766;
    hdr.flags = hdr.flags.with(FrameFlags::FALLBACK_ROUTE);

    let pt = open_message(&bob, &alice.x25519_public_bytes(), &hdr.aead_aad(), &ct)
        .expect("legitimate transit mutations preserve AAD");
    assert_eq!(pt, msg);

    assert_eq!(
        open_message(&bob, &mallory.x25519_public_bytes(), &hdr.aead_aad(), &ct),
        Err(CryptoError::AeadDecryptionFailed)
    );

    let mut tampered = hdr;
    tampered.qos = QoSClass::P0Sos;
    assert_eq!(
        open_message(&bob, &alice.x25519_public_bytes(), &tampered.aead_aad(), &ct),
        Err(CryptoError::AeadDecryptionFailed)
    );

    // KCI-resistant inner-encrypted signed AEAD mode
    let signed_ct = seal_signed_message(
        &alice,
        &bob.x25519_public_bytes(),
        [88u8; 32],
        &hdr.aead_aad(),
        1_797_200_000,
        b"Verified KCI-immune payload",
    )
    .unwrap();
    let opened_signed = open_signed_message(
        &bob,
        &alice.ed25519_public_bytes(),
        &alice.x25519_public_bytes(),
        &hdr.aead_aad(),
        Some(1_797_200_120),
        &signed_ct,
    )
    .unwrap();
    assert_eq!(opened_signed, b"Verified KCI-immune payload");
}

#[test]
fn salted_offline_phone_attestation_certificate_prevents_impersonation_and_enforces_not_before() {
    let trust_root = IdentityKeypair::from_seed([0xAA; 32]);
    let mom = IdentityKeypair::from_seed([0xBB; 32]);
    let imposter = IdentityKeypair::from_seed([0xCC; 32]);

    let cert = PhoneAttestationCert::issue_with_salt(
        &trust_root,
        [0x5C; 16],
        "(503) 555-0142",
        mom.ed25519_public_bytes(),
        mom.x25519_public_bytes(),
        100,
        465,
    )
    .unwrap();

    // A second cert for the exact same phone number with a different salt produces a completely different commitment (A-04)!
    let cert_diff_salt = PhoneAttestationCert::issue_with_salt(
        &trust_root,
        [0x9E; 16],
        "(503) 555-0142",
        mom.ed25519_public_bytes(),
        mom.x25519_public_bytes(),
        100,
        465,
    )
    .unwrap();
    assert_ne!(cert.phone_commit, cert_diff_salt.phone_commit);

    let raw = cert.encode();
    assert_eq!(raw.len(), 164);
    assert!(raw.len() <= 172, "fits single Wire v2 LoRa payload");
    let decoded = PhoneAttestationCert::decode(&raw).unwrap();

    let verified_id = decoded
        .verify_offline(
            &trust_root.ed25519_public_bytes(),
            Some("+1-503-555-0142"),
            200,
        )
        .expect("offline phone cert valid");
    assert_eq!(verified_id, mom.destination_id());

    // Not-before (`current_day < issued_day`) and Not-after (`current_day > expires_day`) both reject (A-07)!
    assert_eq!(
        decoded.verify_offline(&trust_root.ed25519_public_bytes(), Some("5035550142"), 99),
        Err(CryptoError::CertificateExpired)
    );
    assert_eq!(
        decoded.verify_offline(&trust_root.ed25519_public_bytes(), Some("5035550142"), 500),
        Err(CryptoError::CertificateExpired)
    );

    assert_eq!(
        decoded.verify_offline(&trust_root.ed25519_public_bytes(), Some("503-555-9999"), 200),
        Err(CryptoError::PhoneMismatch)
    );

    let forged = PhoneAttestationCert::issue_with_salt(
        &imposter,
        [0x5C; 16],
        "503-555-0142",
        imposter.ed25519_public_bytes(),
        imposter.x25519_public_bytes(),
        100,
        465,
    )
    .unwrap();
    assert_eq!(
        forged.verify_offline(&trust_root.ed25519_public_bytes(), Some("5035550142"), 200),
        Err(CryptoError::SignatureVerificationFailed)
    );
}

#[test]
fn airtime_qos_shedding_and_2_percent_announce_cap() {
    let mut ctrl = AirtimeController::new(LoRaModulation::URBAN_SF9_250K);
    let toa = LoRaModulation::URBAN_SF9_250K.time_on_air_us(180);
    assert_eq!(toa, 461_312);

    let mut admitted_announces = 0;
    for _ in 0..10 {
        if matches!(
            ctrl.try_admit_announce(180, 10),
            AirtimeDecision::Admitted { .. }
        ) {
            admitted_announces += 1;
        }
    }
    assert_eq!(admitted_announces, 3);
    assert_eq!(
        ctrl.try_admit_announce(180, 10),
        AirtimeDecision::DroppedDiscoveryCapExceeded
    );

    for sec in 20..42 {
        ctrl.record_rx_bytes(180, sec);
    }
    let util = ctrl.channel_utilization_pct(55);
    assert!((18..25).contains(&util), "expected ~20% util, got {util}%");

    let sender = DestinationId([0x44; 16]);
    assert!(matches!(
        ctrl.try_admit_tx(TransportClass::SubGhzNarrow, QoSClass::P3Bulk, sender, 120, 55),
        AirtimeDecision::DroppedQoSCongestion { .. }
    ));
    assert!(matches!(
        ctrl.try_admit_tx(TransportClass::SubGhzNarrow, QoSClass::P2Public, sender, 120, 55),
        AirtimeDecision::DroppedQoSCongestion { .. }
    ));
    assert!(matches!(
        ctrl.try_admit_tx(TransportClass::SubGhzNarrow, QoSClass::P1Verified, sender, 120, 55),
        AirtimeDecision::Admitted { .. }
    ));
    assert!(matches!(
        ctrl.try_admit_tx(TransportClass::SubGhzNarrow, QoSClass::P0Sos, sender, 120, 55),
        AirtimeDecision::Admitted { .. }
    ));
}

#[test]
fn oracle_free_directed_routing_implicit_ack_signed_delivery_ack_and_dtn_mailbox() {
    use mesh_core::wire::Millis;
    let iface = InterfaceId(0);
    let caps_rep = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;

    let mut alice = MeshRouter::new(IdentityKeypair::from_seed([10; 32]), "alice", 0, 16_384, 64);
    let mut rep_primary =
        MeshRouter::new(IdentityKeypair::from_seed([20; 32]), "rep-1", caps_rep, 65_536, 128);
    let mut rep_backup =
        MeshRouter::new(IdentityKeypair::from_seed([21; 32]), "rep-2", caps_rep, 65_536, 128);
    let mut bob = MeshRouter::new(IdentityKeypair::from_seed([30; 32]), "bob", 0, 16_384, 64);

    for r in [&mut alice, &mut rep_primary, &mut rep_backup, &mut bob] {
        r.pow_difficulty_bits = 8;
        r.add_interface(iface, TransportClass::SubGhzNarrow);
    }

    let deliver_1hop_announce = |origin: &mut MeshRouter,
                                 neighbor: &mut MeshRouter,
                                 snr_db: i8,
                                 ann: WireFrame,
                                 t_ms: u64|
     -> Vec<RouterAction> {
        let step1 = neighbor.handle_incoming(iface, None, snr_db, ann, Millis(t_ms));
        let chal = step1
            .into_iter()
            .find_map(|a| match a {
                RouterAction::Transmit { frame, .. }
                    if frame.header.frame_type == FrameType::NeighborChallenge =>
                {
                    Some(frame)
                }
                _ => None,
            })
            .expect("1-hop neighbor must issue NeighborChallenge before trusting Announce (C-1)");
        assert!(
            neighbor.lookup_route(&origin.local_id(), t_ms / 1000).is_none(),
            "C-1: 1-hop route must remain Tentative until signed NeighborResponse verifies"
        );
        let step2 = origin.handle_incoming(iface, None, snr_db, chal, Millis(t_ms + 20));
        let resp = step2
            .into_iter()
            .find_map(|a| match a {
                RouterAction::Transmit { frame, .. }
                    if frame.header.frame_type == FrameType::NeighborResponse =>
                {
                    Some(frame)
                }
                _ => None,
            })
            .expect("origin must answer 1-hop NeighborChallenge with signed NeighborResponse");
        neighbor.handle_incoming(iface, None, snr_db, resp, Millis(t_ms + 45))
    };

    // Bob announces -> every handle_incoming call passes `None` (zero oracle previous-hop knowledge, B-01 & C-1!).
    let bob_ann = match &bob.originate_announce(100)[0] {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected announce tx"),
    };
    let rep1_reb = deliver_1hop_announce(&mut bob, &mut rep_primary, 8, bob_ann.clone(), 100_000);
    let rep2_reb = deliver_1hop_announce(&mut bob, &mut rep_backup, -5, bob_ann, 100_010);

    let rep1_ann = rep1_reb
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("rep_primary rebroadcasts Bob announce after C-1 verification");
    let rep2_ann = rep2_reb
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("rep_backup rebroadcasts Bob announce after C-1 verification");

    // Alice hears both repeaters with `prev_hop = None`; selects rep_primary via `prev_hop_hint`!
    alice.handle_incoming(iface, None, -4, rep2_ann, Millis(100_200));
    alice.handle_incoming(iface, None, 6, rep1_ann, Millis(100_250));
    assert_eq!(
        alice.lookup_route(&bob.local_id(), 101).unwrap().next_hop_hint,
        rep_primary.local_id().next_hop_hint()
    );

    // Case 1: Primary repeater forwards -> Backup repeater overhears forward (C-2 single deferral)
    // and then permanently cancels once Bob's signed DeliveryAckReceipt is heard!
    let tx_frame = match &alice
        .originate_frame(
            QoSClass::P2Public,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            bob.local_id(),
            b"Checking in via neighborhood mesh".to_vec(),
            105,
        )
        .unwrap()[0]
    {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected unicast tx"),
    };

    let r1_act = rep_primary.handle_incoming(iface, None, 6, tx_frame.clone(), Millis(105_000));
    let r2_act = rep_backup.handle_incoming(iface, None, -4, tx_frame, Millis(105_000));
    assert_eq!(r1_act.len(), 1);
    assert!(r2_act.is_empty(), "non-designated backup waits quietly");
    assert_eq!(rep_primary.dtn.len(), 1, "last-mile repeater holds DTN custody");

    let forwarded = match &r1_act[0] {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected forward"),
    };

    rep_backup.handle_incoming(iface, None, 5, forwarded.clone(), Millis(105_050));
    // Poll past the initial [106_432..108_300] ms fallback deadline: single deferral holds backup quiet while awaiting ACK (C-2)!
    assert!(
        rep_backup.poll_timers(Millis(110_000)).is_empty(),
        "implicit overhearing matching expected_primary_prev_hint defers backup once during ACK flight"
    );

    // Bob receives message cleanly and emits a signed 152B DeliveryAckReceipt!
    let bob_acts = bob.handle_incoming(iface, None, 8, forwarded, Millis(105_100));
    assert!(bob_acts.iter().any(|a| matches!(
        a,
        RouterAction::DeliverLocal { payload, .. } if payload == b"Checking in via neighborhood mesh"
    )));
    let signed_ack = bob_acts
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } if frame.header.frame_type == FrameType::DeliveryAck => Some(frame),
            _ => None,
        })
        .expect("Bob emits signed DeliveryAckReceipt");
    assert!(signed_ack.wire_len() <= LORA_MAX_FRAME_LEN);

    // rep_primary and rep_backup verify Bob's Ed25519 DeliveryAckReceipt, releasing DTN custody and permanently cancelling backup!
    rep_primary.handle_incoming(iface, None, 8, signed_ack.clone(), Millis(105_150));
    rep_backup.handle_incoming(iface, None, 5, signed_ack, Millis(105_150));
    assert_eq!(rep_primary.dtn.len(), 0, "signed DeliveryAckReceipt released custody");
    assert!(
        rep_backup.poll_timers(Millis(120_000)).is_empty(),
        "verified DeliveryAckReceipt permanently cancels deferred backup"
    );

    // Case 2: Primary repeater loses power! Backup repeater steps in after fallback timeout!
    let tx2 = match &alice
        .originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags::NONE,
            bob.local_id(),
            b"Second message after primary repeater died".to_vec(),
            115,
        )
        .unwrap()[0]
    {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected tx2"),
    };
    assert!(rep_backup.handle_incoming(iface, None, -4, tx2, Millis(115_000)).is_empty());
    let fallback_acts = rep_backup.poll_timers(Millis(119_000));
    assert_eq!(fallback_acts.len(), 1, "backup repeater promoted after silence");

    // Case 3: DTN Mailbox priority eviction protects P0Sos when flash fills up.
    let mut small_dtn = DtnMailbox::new(2048, 16);
    for i in 0..8u32 {
        let low = WireFrame::new(
            QoSClass::P2Public,
            FrameType::UnicastData,
            4,
            FrameFlags::NONE,
            0,
            bob.local_id(),
            alice.local_id(),
            1000 + i,
            vec![0x33; 160],
        )
        .unwrap();
        small_dtn.store(low, 200 + i as u64, 3600);
    }
    let sos = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        bob.local_id(),
        alice.local_id(),
        9999,
        b"SOS medical emergency".to_vec(),
    )
    .unwrap();
    let sos_id = sos.header.packet_id;
    assert!(small_dtn.store(sos.clone(), 210, 3600));
    let sync_req = CustodySyncRequest::sign_pull(bob.identity(), 215, &[], 4);
    let pulled = small_dtn.query_sync(&sync_req, 215, 10);
    assert_eq!(pulled[0].header.packet_id, sos_id, "P0Sos delivered first");

    let valid_receipt = DeliveryAckReceipt::sign_for_frame(bob.identity(), &sos);
    assert!(small_dtn.acknowledge_verified(&valid_receipt));
}
