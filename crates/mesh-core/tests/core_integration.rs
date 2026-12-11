use mesh_core::airtime::{recommend_lora_profile, AirtimeController, AirtimeDecision, LoRaModulation};
use mesh_core::crypto::{
    open_message, seal_message, AnnouncePayload, CryptoError, IdentityKeypair,
    PhoneAttestationCert, EMERGENCY_WORDLIST,
};
use mesh_core::dtn::{CustodySyncRequest, DtnMailbox};
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    fragment_payload, DestinationId, FragmentAssembler, FrameFlags, FrameHeader, FrameType,
    QoSClass, TriageCheckIn, TriageCode, WireError, WireFrame, HEADER_LEN, LORA_MAX_FRAME_LEN,
};
use mesh_core::TransportClass;

#[test]
fn emergency_wordlist_is_256_unique_lowercase_words() {
    assert_eq!(EMERGENCY_WORDLIST.len(), 256);
    for (i, &w) in EMERGENCY_WORDLIST.iter().enumerate() {
        assert!(!w.is_empty());
        assert_eq!(w, w.to_ascii_lowercase(), "word {w} must be lowercase");
        for &other in &EMERGENCY_WORDLIST[i + 1..] {
            assert_ne!(w, other, "duplicate emergency word: {w}");
        }
    }

    let phrase = IdentityKeypair::encode_quick_phrase(&[0, 14, 43, 89, 140, 255]);
    let id1 = IdentityKeypair::from_quick_phrase(&phrase).expect("valid 6-word quick phrase");
    let id2 = IdentityKeypair::from_quick_phrase(&phrase.replace('-', " "))
        .expect("whitespace separator accepted");
    assert_eq!(id1.destination_id(), id2.destination_id());
}

#[test]
fn wire_header_roundtrip_and_large_high_bw_frame() {
    let src = DestinationId([0x11; 16]);
    let dst = DestinationId([0x22; 16]);
    // 950-byte payload (exceeds u8, exercises 11-bit payload_len field on HighBandwidthMesh).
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
        payload.clone(),
    )
    .unwrap();

    let encoded = frame.encode().unwrap();
    assert_eq!(encoded.len(), HEADER_LEN + 950);
    let decoded = WireFrame::decode(&encoded).unwrap();
    assert_eq!(decoded, frame);

    let triage = TriageCheckIn {
        code: TriageCode::NeedMedical,
        lat_e6: 45_523_064,
        lon_e6: -122_676_483,
        timestamp_s: 1_796_970_000,
        battery_pct: 64,
        note: "2 injured at Lincoln High gym".into(),
    };
    let t_enc = triage.encode();
    assert!(t_enc.len() <= 120);
    assert_eq!(TriageCheckIn::decode(&t_enc).unwrap(), triage);
}

#[test]
fn fragment_codec2_voice_clip_and_enforce_lora_4_shard_cap() {
    let src = DestinationId([0x01; 16]);
    let dst = DestinationId([0x02; 16]);
    // 620-byte Codec2 700C voice clip (~5.5 seconds of intelligible speech) -> 4 LoRa fragments.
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
    .expect("620B fits within 4 LoRa fragments");
    assert_eq!(frags.len(), 4);

    let mut assembler = FragmentAssembler::new(8);
    // Deliver out of order: 2, 0, 3, 1
    assert_eq!(assembler.push_fragment(src, &frags[2].payload, 100).unwrap(), None);
    assert_eq!(assembler.push_fragment(src, &frags[0].payload, 100).unwrap(), None);
    assert_eq!(assembler.push_fragment(src, &frags[3].payload, 101).unwrap(), None);
    let done = assembler
        .push_fragment(src, &frags[1].payload, 101)
        .unwrap()
        .expect("all 4 fragments received");
    assert_eq!(done, voice_clip);

    // 900B exceeds 4-fragment LoRa cap -> must reject!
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
fn dual_x25519_aead_survives_transit_hops_but_rejects_spoofing_and_header_tamper() {
    let alice = IdentityKeypair::from_seed([1u8; 32]);
    let bob = IdentityKeypair::from_seed([2u8; 32]);
    let mallory = IdentityKeypair::from_seed([9u8; 32]);

    let mut hdr = FrameHeader {
        version: 1,
        qos: QoSClass::P1Verified,
        frame_type: FrameType::UnicastData,
        hop_limit: 7,
        hop_count: 0,
        flags: FrameFlags(FrameFlags::REQ_ACK),
        payload_len: 0,
        packet_id: 0xCAFE_BABE,
        next_hop_hint: 0x1122_3344,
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
    );
    assert!(ct.len() <= 176, "must fit single unfragmented LoRa payload");

    // Simulate 3 repeater hops mutating hop_limit, hop_count, next_hop_hint, and FALLBACK_ROUTE.
    hdr.hop_limit = 4;
    hdr.hop_count = 3;
    hdr.next_hop_hint = bob.destination_id().next_hop_hint();
    hdr.flags = hdr.flags.with(FrameFlags::FALLBACK_ROUTE);

    let pt = open_message(&bob, &alice.x25519_public_bytes(), &hdr.aead_aad(), &ct)
        .expect("legitimate transit mutations preserve AAD");
    assert_eq!(pt, msg);

    // Impersonation attempt: Mallory claims ciphertext came from Mallory's pubkey -> AEAD fails!
    assert_eq!(
        open_message(&bob, &mallory.x25519_public_bytes(), &hdr.aead_aad(), &ct),
        Err(CryptoError::AeadDecryptionFailed)
    );

    // Header QoS upgrade tamper by rogue repeater (P1 -> P0) -> AEAD fails!
    let mut tampered = hdr;
    tampered.qos = QoSClass::P0Sos;
    assert_eq!(
        open_message(&bob, &alice.x25519_public_bytes(), &tampered.aead_aad(), &ct),
        Err(CryptoError::AeadDecryptionFailed)
    );
}

#[test]
fn offline_phone_attestation_certificate_prevents_impersonation() {
    let trust_root = IdentityKeypair::from_seed([0xAA; 32]);
    let mom = IdentityKeypair::from_seed([0xBB; 32]);
    let imposter = IdentityKeypair::from_seed([0xCC; 32]);

    let cert = PhoneAttestationCert::issue(
        &trust_root,
        "(503) 555-0142",
        mom.ed25519_public_bytes(),
        mom.x25519_public_bytes(),
        100,
        465,
    )
    .unwrap();

    let raw = cert.encode();
    assert_eq!(raw.len(), 148);
    let decoded = PhoneAttestationCert::decode(&raw).unwrap();

    // Verify 100% offline using differently formatted E.164 input "+1-503-555-0142".
    let verified_id = decoded
        .verify_offline(
            &trust_root.ed25519_public_bytes(),
            Some("+1-503-555-0142"),
            200,
        )
        .expect("offline phone cert valid");
    assert_eq!(verified_id, mom.destination_id());

    // Wrong phone number fails offline check.
    assert_eq!(
        decoded.verify_offline(&trust_root.ed25519_public_bytes(), Some("503-555-9999"), 200),
        Err(CryptoError::PhoneMismatch)
    );

    // Expired cert fails offline check.
    assert_eq!(
        decoded.verify_offline(&trust_root.ed25519_public_bytes(), Some("5035550142"), 500),
        Err(CryptoError::CertificateExpired)
    );

    // Forged cert signed by imposter fails signature verification.
    let forged = PhoneAttestationCert::issue(
        &imposter,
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
    // At SF9 / 250 kHz / CR 4/5 (~3.52 kbps), 180B frame takes exact Semtech ToA = 461,312 us.
    assert_eq!(toa, 461_312);

    // Exhaust initial 1.6s announce burst within second t=10 (~3 frames * 461ms = 1.38s).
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

    // Add ~10.8s more RX busy time across t=20..42 (total ~12.2s / 60s = ~20% channel utilization).
    for sec in 20..42 {
        ctrl.record_rx_bytes(180, sec);
    }
    let util = ctrl.channel_utilization_pct(55);
    assert!((18..25).contains(&util), "expected ~20% util, got {util}%");

    let sender = DestinationId([0x44; 16]);
    // At ~20% util: P3Bulk (<10%) and P2Public (<18%) shed, while P1Verified (<25%) and P0Sos (<35%) pass!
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

    // Profile advisor switches between SF9 urban and SF11 sparse cleanly.
    assert_eq!(
        recommend_lora_profile(LoRaModulation::LONGRANGE_SF11_250K, 8, -4),
        LoRaModulation::URBAN_SF9_250K
    );
    assert_eq!(
        recommend_lora_profile(LoRaModulation::URBAN_SF9_250K, 1, -14),
        LoRaModulation::LONGRANGE_SF11_250K
    );
}

#[test]
fn directed_routing_passive_implicit_ack_backup_fallback_and_dtn_mailbox() {
    let iface = InterfaceId(0);
    let caps_rep = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;

    let mut alice = MeshRouter::new(IdentityKeypair::from_seed([10; 32]), "alice", 0, 16_384, 64);
    let mut rep_primary =
        MeshRouter::new(IdentityKeypair::from_seed([20; 32]), "rep-1", caps_rep, 65_536, 128);
    let mut rep_backup =
        MeshRouter::new(IdentityKeypair::from_seed([21; 32]), "rep-2", caps_rep, 65_536, 128);
    let mut bob = MeshRouter::new(IdentityKeypair::from_seed([30; 32]), "bob", 0, 16_384, 64);

    // Lower PoW to 8 bits in fast unit test while still exercising full PoW verification path.
    for r in [&mut alice, &mut rep_primary, &mut rep_backup, &mut bob] {
        r.pow_difficulty_bits = 8;
        r.add_interface(iface, TransportClass::SubGhzNarrow);
    }

    // Bob announces -> heard by rep_primary (strong SNR +8 dB) and rep_backup (weaker SNR -5 dB).
    let bob_ann = match &bob.originate_announce(100)[0] {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected announce tx"),
    };
    let rep1_reb = rep_primary.handle_incoming(iface, Some(bob.local_id()), 8, bob_ann.clone(), 100_000);
    let rep2_reb = rep_backup.handle_incoming(iface, Some(bob.local_id()), -5, bob_ann, 100_000);

    let rep1_ann = rep1_reb
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("rep_primary rebroadcasts Bob announce");
    let rep2_ann = rep2_reb
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. } => Some(frame),
            _ => None,
        })
        .expect("rep_backup rebroadcasts Bob announce");

    // Alice hears both repeaters; selects rep_primary due to better SNR (+6 vs -4).
    alice.handle_incoming(iface, Some(rep_backup.local_id()), -4, rep2_ann, 100_200);
    alice.handle_incoming(iface, Some(rep_primary.local_id()), 6, rep1_ann, 100_250);
    assert_eq!(
        alice.lookup_route(&bob.local_id(), 101).unwrap().next_hop,
        rep_primary.local_id()
    );

    // Case 1: Primary repeater forwards -> Backup repeater overhears forward (Implicit ACK) and stays silent!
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

    // Both repeaters hear Alice's transmission; only rep_primary transmits immediately!
    let r1_act = rep_primary.handle_incoming(iface, Some(alice.local_id()), 6, tx_frame.clone(), 105_000);
    let r2_act = rep_backup.handle_incoming(iface, Some(alice.local_id()), -4, tx_frame, 105_000);
    assert_eq!(r1_act.len(), 1);
    assert!(r2_act.is_empty(), "non-designated backup waits quietly");

    let forwarded = match &r1_act[0] {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected forward"),
    };

    // rep_backup overhears rep_primary's forwarded frame -> cancels fallback!
    rep_backup.handle_incoming(iface, Some(rep_primary.local_id()), 5, forwarded.clone(), 105_050);
    assert!(
        rep_backup.poll_timers(106_000).is_empty(),
        "implicit overhearing ACK cancelled redundant backup retransmission"
    );

    // Bob receives message cleanly (with trailing 4-byte PoW stripped automatically!).
    let bob_acts = bob.handle_incoming(iface, Some(rep_primary.local_id()), 8, forwarded, 105_100);
    assert!(bob_acts.iter().any(|a| matches!(
        a,
        RouterAction::DeliverLocal { payload, .. } if payload == b"Checking in via neighborhood mesh"
    )));

    // Case 2: Primary repeater loses power! Backup repeater steps in after fallback timeout!
    let tx2 = match &alice
        .originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags::NONE,
            bob.local_id(),
            b"Second message after primary repeater died".to_vec(),
            110,
        )
        .unwrap()[0]
    {
        RouterAction::Transmit { frame, .. } => frame.clone(),
        _ => panic!("expected tx2"),
    };
    assert!(rep_backup
        .handle_incoming(iface, Some(alice.local_id()), -4, tx2, 110_000)
        .is_empty());
    let fallback_acts = rep_backup.poll_timers(113_000);
    assert_eq!(fallback_acts.len(), 1, "backup repeater promoted after silence");

    // Case 3: Unauthenticated P2Public spam without PoW is dropped immediately by repeaters!
    let spam = WireFrame::new(
        QoSClass::P2Public,
        FrameType::UnicastData,
        5,
        FrameFlags::NONE,
        rep_primary.local_id().next_hop_hint(),
        bob.local_id(),
        alice.local_id(),
        777,
        b"unauthenticated flood".to_vec(),
    )
    .unwrap();
    let drop_act = rep_primary.handle_incoming(iface, Some(alice.local_id()), 5, spam, 112_000);
    assert_eq!(
        drop_act,
        vec![RouterAction::Dropped {
            packet_id: drop_act.iter().map(|a| match a {
                RouterAction::Dropped { packet_id, .. } => *packet_id,
                _ => 0,
            }).next().unwrap(),
            reason: DropReason::MissingOrInvalidPow,
        }]
    );

    // Case 4: DTN Mailbox priority eviction protects P0Sos when flash fills up.
    let mut small_dtn = DtnMailbox::new(1024, 16);
    for i in 0..5u32 {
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
    assert!(small_dtn.store(sos, 210, 3600));
    let pulled = small_dtn.query_sync(
        &CustodySyncRequest {
            target_destination: bob.local_id(),
            already_have: Default::default(),
        },
        215,
        10,
    );
    assert_eq!(pulled[0].header.packet_id, sos_id, "P0Sos delivered first");
}
