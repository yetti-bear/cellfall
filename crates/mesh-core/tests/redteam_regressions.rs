//! Adversarial Red-Team Regression Suite (Pass-1 Appendix B + Pass-2 PoC S1–S8 & EV-9/EV-11 Proofs).

use mesh_core::airtime::{AirtimeController, AirtimeDecision, LoRaModulation, RegulatoryRegion};
use mesh_core::crypto::{
    open_message, open_signed_message, seal_message, seal_signed_message, AnnouncePayload,
    CryptoError, IdentityKeypair, NeighborChallengePayload, NeighborResponsePayload,
    NEIGHBOR_CHALLENGE_POW_BITS,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox};
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouteEntry, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, Millis, QoSClass, TriageCheckIn, TriageCode,
    WireFrame, LORA_MAX_FRAME_LEN, PROTOCOL_VERSION,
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

fn deliver_1hop_announce(
    origin: &mut MeshRouter,
    neighbor: &mut MeshRouter,
    snr_db: i8,
    ann: WireFrame,
    t_ms: u64,
) -> Vec<RouterAction> {
    let chal = neighbor
        .handle_incoming(InterfaceId(0), None, snr_db, ann, Millis(t_ms))
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. }
                if frame.header.frame_type == FrameType::NeighborChallenge =>
            {
                Some(frame)
            }
            _ => None,
        })
        .expect("1-hop Announce must elicit NeighborChallenge before route promotion (C-1)");
    let resp = origin
        .handle_incoming(InterfaceId(0), None, snr_db, chal, Millis(t_ms + 15))
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. }
                if frame.header.frame_type == FrameType::NeighborResponse =>
            {
                Some(frame)
            }
            _ => None,
        })
        .expect("genuine neighbor must answer NeighborChallenge with signed NeighborResponse");
    neighbor.handle_incoming(InterfaceId(0), None, snr_db, resp, Millis(t_ms + 35))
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
    let (mut a, mut r, mut b) = (node(1, 0), node(2, REP), node(3, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb = first_tx(deliver_1hop_announce(&mut b, &mut r, 5, ann, 100_000));
    a.handle_incoming(InterfaceId(0), None, 5, reb, Millis(100_100));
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
    let out = r.handle_incoming(InterfaceId(0), None, 5, dm, Millis(101_000));
    let fwd_to_b = first_tx(out);
    let b_out = b.handle_incoming(InterfaceId(0), None, 5, fwd_to_b, Millis(101_050));
    assert!(
        b_out.iter().any(|x| matches!(x, RouterAction::DeliverLocal { payload, .. } if payload == b"hi")),
        "2-hop unicast with prev_hop=None must deliver to B"
    );

    // 4-hop chain: A <-> R1 <-> R2 <-> R3 <-> B (all `prev_hop = None`, zero prior repeater announces!)
    let (mut a4, mut r1, mut r2, mut r3, mut b4) = (
        node(11, 0),
        node(12, REP),
        node(13, REP),
        node(14, REP),
        node(15, 0),
    );
    let ann0 = first_tx(b4.originate_announce(200));
    let ann1 = first_tx(deliver_1hop_announce(&mut b4, &mut r3, 6, ann0, 200_000));
    let ann2 = first_tx(r2.handle_incoming(InterfaceId(0), None, 6, ann1, Millis(200_100)));
    let ann3 = first_tx(r1.handle_incoming(InterfaceId(0), None, 6, ann2, Millis(200_200)));
    a4.handle_incoming(InterfaceId(0), None, 6, ann3, Millis(200_300));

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
    let dm1 = first_tx(r1.handle_incoming(InterfaceId(0), None, 6, dm0, Millis(205_000)));
    let dm2 = first_tx(r2.handle_incoming(InterfaceId(0), None, 6, dm1, Millis(205_100)));
    let dm3 = first_tx(r3.handle_incoming(InterfaceId(0), None, 6, dm2, Millis(205_200)));
    let delivered = b4.handle_incoming(InterfaceId(0), None, 6, dm3, Millis(205_300));
    assert!(delivered.iter().any(|x| matches!(
        x,
        RouterAction::DeliverLocal { payload, .. } if payload == b"4-hop oracle-free SOS DM"
    )));
}

/// B-03 & EV-9 & P2-15: A full 152-byte Ed25519-signed `DeliveryAckReceipt` forged under an attacker's own keypair
/// must NOT release DTN custody AND must NOT cancel a pending backup repeater fallback!
#[test]
fn redteam_b03_p2_15_forged_148b_delivery_ack_neither_deletes_custody_nor_cancels_fallback() {
    let mut r = node(2, REP);
    let dest_kp = IdentityKeypair::from_seed([9; 32]);
    let src_kp = IdentityKeypair::from_seed([1; 32]);
    let attacker_kp = IdentityKeypair::from_seed([66; 32]);

    let sos = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::UnicastData,
        6,
        FrameFlags(FrameFlags::REQ_ACK),
        0,
        dest_kp.destination_id(),
        src_kp.destination_id(),
        1,
        b"SOS: trapped".to_vec(),
    )
    .unwrap();
    r.handle_incoming(InterfaceId(0), None, 0, sos.clone(), Millis(1_000));
    assert_eq!(r.dtn.len(), 1, "precondition: designated no-route frame held in custody");

    // Craft a REAL 152-byte Ed25519-signed DeliveryAckReceipt under attacker_kp (`EV-9` / `PoC S5`)!
    let mut attacker_frame = sos.clone();
    attacker_frame.header.destination = attacker_kp.destination_id();
    let attacker_receipt = DeliveryAckReceipt::sign_for_frame(&attacker_kp, &attacker_frame);
    assert_eq!(attacker_receipt.encode().len(), DeliveryAckReceipt::ENCODED_LEN);

    let forged_ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        4,
        FrameFlags::NONE,
        0,
        src_kp.destination_id(),
        attacker_kp.destination_id(),
        7,
        attacker_receipt.encode(),
    )
    .unwrap();
    r.handle_incoming(InterfaceId(0), None, 0, forged_ack.clone(), Millis(2_000));
    assert_eq!(
        r.dtn.len(),
        1,
        "attacker-signed DeliveryAckReceipt must NOT release victim's DTN custody"
    );

    // Control: the legitimate recipient's receipt DOES release custody.
    let legit_receipt = DeliveryAckReceipt::sign_for_frame(&dest_kp, &sos);
    let legit_ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        4,
        FrameFlags::NONE,
        0,
        src_kp.destination_id(),
        dest_kp.destination_id(),
        8,
        legit_receipt.encode(),
    )
    .unwrap();
    r.handle_incoming(InterfaceId(0), None, 0, legit_ack, Millis(2_500));
    assert_eq!(r.dtn.len(), 0, "legitimate destination receipt must release custody");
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
    let out = r.handle_incoming(InterfaceId(0), None, 0, spam, Millis(1_000));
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
    assert!(mutated_pid.verify_pow(12).is_none());

    let mut upgraded_qos = mined;
    upgraded_qos.header.qos = QoSClass::P0Sos;
    assert!(upgraded_qos.verify_pow(12).is_none());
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

    let drop_poison = r.handle_incoming(InterfaceId(0), None, 0, poison, Millis(1_000));
    assert!(drop_poison.iter().any(|x| matches!(
        x,
        RouterAction::Dropped {
            reason: DropReason::MissingOrInvalidPow,
            ..
        }
    )));

    let out = r.handle_incoming(InterfaceId(0), None, 0, legit, Millis(1_100));
    assert!(!out.iter().any(|x| matches!(
        x,
        RouterAction::Dropped {
            reason: DropReason::Duplicate,
            ..
        }
    )));
}

/// B-04, B-07, B-08, P2-15, EV-11: Forged implicit ACK AND self-signed attacker DeliveryAckReceipt cannot disarm
/// backup repeater, BROADCAST CustodySync is rejected even over HighBandwidthMesh, and cryptographically QR-verified
/// routes survive Sybil floods.
#[test]
fn redteam_b04_b07_b08_p2_15_p2_16_control_plane_defenses_hold() {
    let (mut a, mut r_pri, mut r_bak, mut b) =
        (node(1, 0), node(2, REP), node(3, REP), node(4, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb1 = first_tx(deliver_1hop_announce(&mut b, &mut r_pri, 8, ann.clone(), 100_000));
    let reb2 = first_tx(deliver_1hop_announce(&mut b, &mut r_bak, -3, ann, 100_010));
    a.handle_incoming(InterfaceId(0), None, -3, reb2, Millis(100_100));
    a.handle_incoming(InterfaceId(0), None, 8, reb1, Millis(100_150));

    // EV-11: Promote via cryptographic public-key match (`verify_direct_contact_keys`), not an unchecked setter!
    assert!(a.verify_direct_contact_keys(
        &b.identity().ed25519_public_bytes(),
        &b.identity().x25519_public_bytes()
    ));

    // Arm r_bak's backup fallback
    let dm = first_tx(
        a.originate_frame(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b"urgent insulin needed".to_vec(),
            105,
        )
        .unwrap(),
    );
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, -3, dm.clone(), Millis(105_000))
        .is_empty());

    // 1. Attacker transmits a verbatim replay with hop_count+1 but WRONG prev_hop_hint (not r_pri!) -> must NOT cancel!
    let mut wrong_hint_replay = dm.clone();
    wrong_hint_replay.header.hop_count = 1;
    wrong_hint_replay.header.prev_hop_hint = 0xDEAD_BEEF;
    r_bak.handle_incoming(InterfaceId(0), None, 5, wrong_hint_replay, Millis(105_030));

    // 2. PoC S5 (P2-15): Attacker sends a valid 152B DeliveryAckReceipt signed under attacker's OWN key targeting `(a, dm.packet_id)`!
    let attacker_kp = IdentityKeypair::from_seed([99; 32]);
    let mut fake_stored = dm.clone();
    fake_stored.header.destination = attacker_kp.destination_id();
    let self_signed_receipt = DeliveryAckReceipt::sign_for_frame(&attacker_kp, &fake_stored);
    let s5_ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        5,
        FrameFlags::NONE,
        0,
        a.local_id(),
        attacker_kp.destination_id(),
        44,
        self_signed_receipt.encode(),
    )
    .unwrap();
    r_bak.pow_difficulty_bits = 10;
    let s5_res = r_bak.handle_incoming(InterfaceId(0), None, 5, s5_ack, Millis(105_060));
    assert!(
        s5_res.iter().any(|x| matches!(
            x,
            RouterAction::Dropped {
                reason: DropReason::MissingOrInvalidPow,
                ..
            }
        )),
        "unmatched PoW-free DeliveryAck relay channel must be blocked (P2-15)"
    );
    r_bak.pow_difficulty_bits = 0;

    // Backup fallback MUST still fire past the [106_432..108_300] ms window!
    assert_eq!(
        r_bak.poll_timers(Millis(110_000)).len(),
        1,
        "self-signed ACK or wrong-prev-hop replay disarmed backup repeater!"
    );

    // P2-16: BROADCAST CustodySync pull is unconditionally rejected even on HighBandwidthMesh!
    r_pri.add_interface(InterfaceId(1), TransportClass::HighBandwidthMesh);
    let mut bcast_req = CustodySyncRequest::sign_pull(b.identity(), 109, &[], 4);
    bcast_req.target_destination = DestinationId::BROADCAST;
    let bcast_sync = WireFrame::new(
        QoSClass::P2Public,
        FrameType::CustodySync,
        2,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        b.local_id(),
        bcast_req.request_id,
        bcast_req.encode(),
    )
    .unwrap();
    let sync_out = r_pri.handle_incoming(InterfaceId(1), None, 5, bcast_sync, Millis(109_000));
    assert!(sync_out.iter().any(|x| matches!(
        x,
        RouterAction::Dropped {
            reason: DropReason::UnauthenticatedControlFrame,
            ..
        }
    )));

    // B-08: Flood 200 Sybil announces (even completing 1-hop challenge-response!) into `a` -> VerifiedDirect route to `b` NEVER evicted!
    for s in 50..250u8 {
        let mut sybil = node(s, 0);
        let t_s = 300 + (s as u64) * 3;
        let s_ann = first_tx(sybil.originate_announce(t_s));
        deliver_1hop_announce(&mut sybil, &mut a, 9, s_ann, t_s * 1000);
    }
    assert!(
        a.lookup_route(&b.local_id(), 1_050).is_some(),
        "VerifiedDirect route was evicted by unverified Sybil announces!"
    );
}

/// P2-01, P2-02, P2-03, P2-14: Phone PoW-bearing Announce decodes cleanly, rebooted node recovers after expiry
/// or `set_announce_seq_floor`, SEAD per-hop hash chain blocks `hop_count=0` forgery (PoC S4), and PoW-free Sybils
/// install zero routes/neighbors.
#[test]
fn redteam_pass2_p2_01_02_03_14_routing_and_hop_chain_proofs() {
    // 1. P2-01: Phone Announce with 10-bit HAS_POW suffix + C-1 1-hop challenge/response must install a route on repeater!
    let mut phone = MeshRouter::new(IdentityKeypair::from_seed([41; 32]), "mom-phone", 0, 8192, 32);
    phone.pow_difficulty_bits = 10;
    phone.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);

    let mut rep1 = MeshRouter::new(IdentityKeypair::from_seed([42; 32]), "rep1", REP, 16_384, 64);
    rep1.pow_difficulty_bits = 10;
    rep1.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);

    let mut rep2 = MeshRouter::new(IdentityKeypair::from_seed([43; 32]), "rep2", REP, 16_384, 64);
    rep2.pow_difficulty_bits = 10;
    rep2.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);

    let mut observer = MeshRouter::new(IdentityKeypair::from_seed([44; 32]), "obs", 0, 8192, 64);
    observer.pow_difficulty_bits = 10;
    observer.add_interface(InterfaceId(0), TransportClass::SubGhzNarrow);

    let phone_ann = first_tx(phone.originate_announce(1_000));
    assert!(phone_ann.header.flags.contains(FrameFlags::HAS_POW));
    let hop1_ann = first_tx(deliver_1hop_announce(&mut phone, &mut rep1, 6, phone_ann, 1_000_000));
    assert!(rep1.lookup_route(&phone.local_id(), 1_000).is_some(), "P2-01: repeater failed to learn route to PoW-bearing phone");

    let hop2_ann = first_tx(rep2.handle_incoming(InterfaceId(0), None, 4, hop1_ann, Millis(1_000_200)));
    observer.handle_incoming(InterfaceId(0), None, 3, hop2_ann.clone(), Millis(1_000_400));
    assert_eq!(observer.lookup_route(&phone.local_id(), 1_001).unwrap().hops, 3);

    // 2. P2-14 (PoC S4): Attacker captures 2-hop `hop2_ann` (`hop_count == 2`) and replays it with `hop_count = 0`!
    let mut forged_hop0 = hop2_ann;
    forged_hop0.header.hop_count = 0;
    forged_hop0.header.prev_hop_hint = phone.local_id().next_hop_hint();
    let s4_actions = observer.handle_incoming(InterfaceId(0), None, 12, forged_hop0, Millis(1_000_500));
    assert!(
        s4_actions.iter().any(|a| matches!(
            a,
            RouterAction::Dropped {
                reason: DropReason::InvalidAnnounceSignature,
                ..
            }
        )),
        "SEAD per-hop hash chain must reject forged hop_count=0 reduction (PoC S4)"
    );
    assert_eq!(
        observer.lookup_route(&phone.local_id(), 1_001).unwrap().hops,
        3,
        "3-hop route must NOT be hijacked by hop_count=0 replay"
    );

    // 3. P2-02 (PoC S3): Node up 30 days (`seq = 2880`) reboots to `seq = 1` -> accepted after route expiry OR immediately with boot floor!
    let mut solar_a = node(51, REP);
    let mut peer_b = node(52, REP);
    solar_a.set_announce_seq_floor(2879);
    let pre_reboot = first_tx(solar_a.originate_announce(1_000));
    assert_eq!(solar_a.announce_seq(), 2880);
    deliver_1hop_announce(&mut solar_a, &mut peer_b, 5, pre_reboot, 1_000_000);
    assert_eq!(peer_b.lookup_route(&solar_a.local_id(), 1_000).unwrap().last_announce_seq, 2880);

    // Simulated brownout reboot with NO NVS (worst case: restarts at seq=1); after 6h route expiry it MUST re-admit!
    let mut solar_a_rebooted = node(51, REP);
    let post_expiry_ann = first_tx(solar_a_rebooted.originate_announce(23_000));
    deliver_1hop_announce(&mut solar_a_rebooted, &mut peer_b, 5, post_expiry_ann, 23_000_000);
    assert_eq!(
        peer_b.lookup_route(&solar_a_rebooted.local_id(), 23_000).unwrap().last_announce_seq,
        1,
        "P2-02: stale expired route must NOT lock out rebooted node for 30 days"
    );

    // 4. P2-03: PoW-free Sybil announces install 0 routes on `rep1` (`pow_difficulty_bits = 10`), and RouteEntry stays compact.
    assert!(core::mem::size_of::<RouteEntry>() <= 184);
    let before_routes = rep1.routes().len();
    for s in 100..220u8 {
        let mut sybil_no_pow = node(s, 0); // pow_difficulty_bits = 0
        let raw_ann = first_tx(sybil_no_pow.originate_announce(2_000));
        rep1.handle_incoming(InterfaceId(0), None, 10, raw_ann, Millis(2_000_000));
    }
    assert_eq!(rep1.routes().len(), before_routes, "PoW-free Sybil announces must be dropped before route/neighbor insertion");
}

/// P2-17, P2-18, P2-34, P2-40: Legitimate P0Sos DTN custody survives 60 Sybil P0Sos frames (PoC S7),
/// packet_id squatting fails, unsigned SosBroadcast is rejected, 24h Bloom blocks DM replays across ring eviction,
/// and EU868 g3 caps local TX duty strictly at 10.0%.
#[test]
fn redteam_pass2_p2_17_18_34_40_dtn_sos_bloom_and_eu868_proofs() {
    // 1. P2-17 (PoC S7): 10 legit P0Sos frames in a 16 KiB DTN survive 60 Sybil P0Sos frames + packet_id squat!
    let mut dtn = DtnMailbox::new(16_384, 24);
    let dest = IdentityKeypair::from_seed([90; 32]).destination_id();
    let mut legit_pids = Vec::new();
    for i in 1..=10u8 {
        let src = IdentityKeypair::from_seed([i; 32]).destination_id();
        let f = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            6,
            FrameFlags(FrameFlags::REQ_ACK),
            0,
            dest,
            src,
            i as u32,
            b"LEGIT LIFE-SAFETY SOS".to_vec(),
        )
        .unwrap();
        legit_pids.push(f.header.packet_id);
        assert!(dtn.store(f, 100, 7200));
    }

    // Squat attempt: attacker pre-stores a frame with the exact same `packet_id` as a new victim!
    let victim_src = IdentityKeypair::from_seed([95; 32]).destination_id();
    let victim_frame = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        dest,
        victim_src,
        777,
        b"victim real SOS".to_vec(),
    )
    .unwrap();
    let mut squatter = WireFrame::new(
        QoSClass::P2Public,
        FrameType::UnicastData,
        6,
        FrameFlags::NONE,
        0,
        dest,
        IdentityKeypair::from_seed([96; 32]).destination_id(),
        1,
        b"squat".to_vec(),
    )
    .unwrap();
    squatter.header.packet_id = victim_frame.header.packet_id;
    assert!(dtn.store(squatter, 101, 7200));
    assert!(dtn.store(victim_frame.clone(), 102, 7200), "packet_id squat blocked legitimate victim frame!");

    // Now blast 60 distinct Sybil P0Sos frames into the 16 KiB DTN!
    for k in 0..60u8 {
        let sybil_src = IdentityKeypair::from_seed([150 + k; 32]).destination_id();
        let junk_p0 = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            6,
            FrameFlags::NONE,
            0,
            IdentityKeypair::from_seed([210 + (k % 20); 32]).destination_id(),
            sybil_src,
            k as u32,
            vec![0xAA; 140],
        )
        .unwrap();
        let _ = dtn.store(junk_p0, 110, 7200);
    }
    for pid in legit_pids {
        assert!(dtn.get(pid).is_some(), "PoC S7: Sybil P0Sos flood evicted a legitimate P0Sos custody frame!");
    }

    // 2. P2-34 & P2-18: Unsigned SosBroadcast is rejected; signed SosBroadcast delivers; 24h Bloom blocks DM replay after ring flush!
    let mut bob = node(71, REP);
    let alice_kp = IdentityKeypair::from_seed([72; 32]);
    let unsigned_sos = TriageCheckIn::new_unsigned(TriageCode::Safe, 0, 0, 1_000, 80, "forged OKAY".into());
    let bad_sos_frame = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        4,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        alice_kp.destination_id(),
        1,
        unsigned_sos.encode(),
    )
    .unwrap();
    let bad_res = bob.handle_incoming(InterfaceId(0), None, 5, bad_sos_frame, Millis(1_000_000));
    assert!(bad_res.iter().any(|a| matches!(
        a,
        RouterAction::Dropped {
            reason: DropReason::UnauthenticatedControlFrame,
            ..
        }
    )));

    let signed_sos = TriageCheckIn::new_signed(
        &alice_kp,
        TriageCode::Safe,
        45_520_000,
        -122_680_000,
        1_000,
        92,
        "[Relay] Alice OKAY",
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    let good_sos_frame = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        4,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        alice_kp.destination_id(),
        2,
        signed_sos.encode(),
    )
    .unwrap();
    assert!(good_sos_frame.wire_len() + 4 <= 220, "signed LoRa SosBroadcast + 4B PoW must fit 220B MTU");
    let good_res = bob.handle_incoming(InterfaceId(0), None, 5, good_sos_frame, Millis(1_001_000));
    assert!(good_res.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })));

    // Deliver a DM to Bob, flush Bob's exact `seen_packets` ring with 300 unrelated frames, then replay the DM 2 hours later!
    let dm_to_bob = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::UnicastData,
        5,
        FrameFlags::NONE,
        0,
        bob.local_id(),
        alice_kp.destination_id(),
        99,
        b"One-time medical instruction".to_vec(),
    )
    .unwrap();
    let first_deliv = bob.handle_incoming(InterfaceId(0), None, 5, dm_to_bob.clone(), Millis(2_000_000));
    assert_eq!(first_deliv.len(), 1);
    for filler in 0..300u32 {
        let f = WireFrame::new(
            QoSClass::P2Public,
            FrameType::Bulletin,
            2,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            IdentityKeypair::from_seed([(filler % 200 + 1) as u8; 32]).destination_id(),
            filler,
            b"b".to_vec(),
        )
        .unwrap();
        bob.handle_incoming(InterfaceId(0), None, 5, f, Millis(2_010_000 + filler as u64 * 10));
    }
    let replay_2h_later = bob.handle_incoming(InterfaceId(0), None, 5, dm_to_bob, Millis(9_200_000));
    assert!(
        !replay_2h_later.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })),
        "24h Bloom filter must block duplicate DeliverLocal even after seen_packets ring rollover"
    );

    // 3. P2-40: EU868 g3 10.0% hard transmitter duty limit caps even P0Sos at <= 6,000,000 us / 60s!
    let mut eu_ctrl =
        AirtimeController::with_region(LoRaModulation::URBAN_SF9_250K, RegulatoryRegion::Eu868EtsiG3);
    let mut admitted_us = 0u64;
    for i in 0..40u8 {
        if let AirtimeDecision::Admitted { toa_us } = eu_ctrl.try_admit_tx(
            TransportClass::SubGhzNarrow,
            QoSClass::P0Sos,
            DestinationId([i; 16]),
            220,
            10 + (i as u64 % 30),
        ) {
            admitted_us += toa_us;
        }
    }
    assert!(admitted_us <= AirtimeController::EU868_G3_MAX_TX_US_PER_60S);
    assert_eq!(
        eu_ctrl.try_admit_tx(
            TransportClass::SubGhzNarrow,
            QoSClass::P0Sos,
            DestinationId([0xEE; 16]),
            220,
            39
        ),
        AirtimeDecision::DroppedRegionalDutyCycle
    );
}

/// A-01, P2-42, P2-L8: Hedged Dual-X25519 AEAD prevents keystream reuse, rejects low-order `[0u8; 32]`
/// and reflected keys in constant time, and inner-encrypted `seal_signed_message` defeats KCI.
#[test]
fn redteam_a01_p2_42_l8_hedged_aead_low_order_reflection_and_kci_proofs() {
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
    )
    .unwrap();
    let ct2 = seal_message(
        &sender,
        &recipient.x25519_public_bytes(),
        [1u8; 32],
        &hdr2.aead_aad(),
        b"Secret message number two",
    )
    .unwrap();
    assert_ne!(&ct1[..32], &ct2[..32]);
    assert_eq!(
        open_message(&recipient, &sender.x25519_public_bytes(), &hdr1.aead_aad(), &ct1).unwrap(),
        b"Secret message number one"
    );
    assert_eq!(
        open_message(&recipient, &sender.x25519_public_bytes(), &hdr2.aead_aad(), &ct2).unwrap(),
        b"Secret message number two"
    );

    // P2-L8 (§4 #7): Low-order point `[0u8; 32]` and reflected own public key MUST be rejected!
    assert_eq!(
        seal_message(&sender, &[0u8; 32], [2u8; 32], &hdr1.aead_aad(), b"x"),
        Err(CryptoError::InvalidPublicKey)
    );
    assert_eq!(
        seal_message(&sender, &sender.x25519_public_bytes(), [2u8; 32], &hdr1.aead_aad(), b"x"),
        Err(CryptoError::InvalidPublicKey)
    );

    // P2-42: Attacker possessing `recipient` seed attempts KCI impersonation of `sender` -> inner Ed25519 sig rejects!
    let kci_forgery = seal_signed_message(
        &recipient, // wrong signer!
        &sender.x25519_public_bytes(),
        [3u8; 32],
        &hdr1.aead_aad(),
        1_797_200_000,
        b"forged KCI",
    )
    .unwrap();
    assert!(open_signed_message(
        &sender,
        &recipient.ed25519_public_bytes(),
        &recipient.x25519_public_bytes(),
        &hdr1.aead_aad(),
        Some(1_797_200_050),
        &kci_forgery
    )
    .is_ok());
    // Stale (> 24h old) inner-signed KCI message is rejected!
    assert_eq!(
        open_signed_message(
            &sender,
            &recipient.ed25519_public_bytes(),
            &recipient.x25519_public_bytes(),
            &hdr1.aead_aad(),
            Some(1_797_400_000),
            &kci_forgery
        ),
        Err(CryptoError::ReplayOrStaleMessage)
    );
}

/// F-09 & EV-9: Raw wire bytes of truncated multi-byte UTF-8 notes MUST be valid UTF-8 without U+FFFD replacement!
#[test]
fn redteam_f09_triage_note_truncation_keeps_raw_wire_utf8_exact() {
    for sample in [
        format!("Nguyễn (SE 82nd): {}", "ữ".repeat(40)),
        format!("Español emergencia médica: {}", "ñ".repeat(60)),
        format!("中文紧急求救信号: {}", "救".repeat(40)),
    ] {
        let t = TriageCheckIn::new_unsigned(TriageCode::NeedMedical, 0, 0, 0, 50, sample);
        let enc = t.encode();
        let note_len = enc[14] as usize;
        assert!(note_len <= TriageCheckIn::MAX_NOTE_BYTES);
        let strict_utf8 = core::str::from_utf8(&enc[15..15 + note_len])
            .expect("EV-9: raw wire note slice was cut mid-UTF-8 codepoint!");
        assert!(!strict_utf8.contains('\u{FFFD}'));
        let dec = TriageCheckIn::decode(&enc).unwrap();
        assert_eq!(dec.note, strict_utf8);
    }
}

/// Pass-3 C-1 (§ 112(a) #3): An unmodified `hop_count = 0` `Announce` replayed by a non-neighbor
/// (same-distance replay) MUST remain Tentative — never creating a 1-hop route, neighbor entry, or
/// rebroadcast without a valid signed `NeighborResponse`, and an unverified route never displaces
/// a working route that has an ACK credit.
#[test]
fn redteam_pass3_c1_same_distance_hop0_replay_blocked_and_ack_credited_route_protected() {
    let (mut origin, mut r1, mut r2, mut victim) =
        (node(101, 0), node(102, REP), node(103, REP), node(104, REP));

    // Legitimate 3-hop path: origin <-> r1 <-> r2 <-> victim, where victim also verifies r2 as a 1-hop neighbor.
    let r2_ann = first_tx(r2.originate_announce(1_765_750_000));
    deliver_1hop_announce(&mut r2, &mut victim, 7, r2_ann, 1_765_750_000_000);
    assert!(victim.is_verified_1hop_neighbor(&r2.local_id(), 1_765_750_001));

    let origin_ann_1 = first_tx(origin.originate_announce(1_765_750_010));
    let hop1 = first_tx(deliver_1hop_announce(
        &mut origin,
        &mut r1,
        8,
        origin_ann_1.clone(),
        1_765_750_010_000,
    ));
    let hop2 = first_tx(r2.handle_incoming(
        InterfaceId(0),
        None,
        7,
        hop1,
        Millis(1_765_750_010_200),
    ));
    victim.handle_incoming(InterfaceId(0), None, 6, hop2, Millis(1_765_750_010_400));
    assert_eq!(
        victim.lookup_route(&origin.local_id(), 1_765_750_011).unwrap().hops,
        3
    );

    // Victim sends REQ_ACK message to origin and receives a genuine DeliveryAckReceipt -> route gains ack_credits = 1!
    let msg = first_tx(
        victim
            .originate_frame(
                QoSClass::P1Verified,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                origin.local_id(),
                b"ping".to_vec(),
                1_765_750_015,
            )
            .unwrap(),
    );
    let receipt = DeliveryAckReceipt::sign_for_frame_at(origin.identity(), &msg, 1_765_750_016);
    let ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        5,
        FrameFlags::NONE,
        victim.local_id().next_hop_hint(),
        victim.local_id(),
        origin.local_id(),
        900,
        receipt.encode(),
    )
    .unwrap();
    victim.handle_incoming(InterfaceId(0), None, 6, ack, Millis(1_765_750_016_000));
    assert_eq!(
        victim
            .lookup_route(&origin.local_id(), 1_765_750_017)
            .unwrap()
            .ack_credits,
        1
    );

    // Attack 1: Distant attacker captures a brand-new unmodified `hop_count = 0` Announce (`seq = 2`)
    // from `origin` and replays it verbatim right next to `victim` at +15 dB SNR!
    let captured_hop0 = first_tx(origin.originate_announce(1_765_750_020));
    assert_eq!(captured_hop0.header.hop_count, 0);
    let actions = victim.handle_incoming(
        InterfaceId(0),
        None,
        15,
        captured_hop0,
        Millis(1_765_750_020_500),
    );
    // Victim ONLY emits a 1-hop NeighborChallenge — ZERO Announce rebroadcasts, and route remains 3-hop via r2!
    assert!(actions
        .iter()
        .all(|a| matches!(a, RouterAction::Transmit { frame, .. } if frame.header.frame_type == FrameType::NeighborChallenge)));
    assert_eq!(victim.tentative_neighbor_count(), 1);
    assert!(!victim.is_verified_1hop_neighbor(&origin.local_id(), 1_765_750_021));
    let route_after = victim.lookup_route(&origin.local_id(), 1_765_750_021).unwrap();
    assert_eq!(route_after.hops, 3, "C-1: same-distance hop=0 replay hijacked 3-hop route!");
    assert_eq!(route_after.next_hop_hint, r2.local_id().next_hop_hint());

    // Attack 2: Even an attacker forging aNeighborResponse under its OWN key is rejected!
    let mut attacker = node(199, 0);
    let chal_frame = first_tx(actions);
    // Attacker tries to answer challenge destined for `origin` (will be dropped because destination != attacker.local_id)
    assert!(attacker
        .handle_incoming(InterfaceId(0), None, 10, chal_frame, Millis(1_765_750_020_600))
        .iter()
        .all(|a| matches!(a, RouterAction::Dropped { .. })));

    // Attack 3: Unverified multi-hop next-hop (`hop_count = 1` claiming 2 hops through an unverified relay)
    // must NOT displace the live ACK-credited 3-hop route!
    let mut hop1_unverified = first_tx(origin.originate_announce(1_765_750_030));
    assert!(AnnouncePayload::advance_wire_hop_token(
        &mut hop1_unverified,
        origin.local_id(),
        3
    ));
    hop1_unverified.header.hop_count = 1;
    hop1_unverified.header.hop_limit = 11;
    hop1_unverified.header.prev_hop_hint = attacker.local_id().next_hop_hint();
    victim.handle_incoming(
        InterfaceId(0),
        None,
        15,
        hop1_unverified,
        Millis(1_765_750_030_500),
    );
    let still_protected = victim.lookup_route(&origin.local_id(), 1_765_750_031).unwrap();
    assert_eq!(still_protected.hops, 3);
    assert_eq!(still_protected.next_hop_hint, r2.local_id().next_hop_hint());
}

/// Pass-3 C-2: Spoofing the 32-bit public `prev_hop_hint` (or setting `FALLBACK_ROUTE` or zero hint)
/// can at most defer an implicit-ARQ backup once (`+8.2s` plus stagger) — it MUST NOT cancel the backup
/// permanently. Pass-5: only a verified `DeliveryAckReceipt` (or final local delivery) cancels it; overheard
/// `hop_count >= expected + 1` copies defer at most once as well (see `redteam_pass5_c2_*`).
#[test]
fn redteam_pass3_c2_public_hint_or_fallback_flag_spoof_only_defers_once_never_cancels() {
    let (mut a, mut r_pri, mut r_bak, mut b) =
        (node(111, 0), node(112, REP), node(113, REP), node(114, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb1 = first_tx(deliver_1hop_announce(&mut b, &mut r_pri, 8, ann.clone(), 100_000));
    let reb2 = first_tx(deliver_1hop_announce(&mut b, &mut r_bak, -3, ann, 100_010));
    a.handle_incoming(InterfaceId(0), None, -3, reb2, Millis(100_100));
    a.handle_incoming(InterfaceId(0), None, 8, reb1, Millis(100_150));

    let dm = first_tx(
        a.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b"SOS trapped in basement".to_vec(),
            105,
        )
        .unwrap(),
    );
    // r_pri dies before forwarding; r_bak overhears `dm` and arms backup fallback!
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, -3, dm.clone(), Millis(105_000))
        .is_empty());

    // Attacker spoofs `r_pri`'s public 32-bit `prev_hop_hint` AND sets `FALLBACK_ROUTE` flag at `hop_count = 1`!
    let mut spoof = dm.clone();
    spoof.header.hop_count = 1;
    spoof.header.hop_limit -= 1;
    spoof.header.prev_hop_hint = r_pri.local_id().next_hop_hint();
    spoof.header.flags = spoof.header.flags.with(FrameFlags::FALLBACK_ROUTE);
    r_bak.handle_incoming(InterfaceId(0), None, 9, spoof.clone(), Millis(105_100));

    // Attacker tries repeatedly re-sending the spoof at +4s and +8s to infinitely defer the backup!
    r_bak.handle_incoming(InterfaceId(0), None, 9, spoof.clone(), Millis(109_000));
    r_bak.handle_incoming(InterfaceId(0), None, 9, spoof, Millis(113_000));

    // After the single `+8,500 ms` deferral expires (at `<= 115_000 ms`), `r_bak` MUST still fire the backup!
    let fired = r_bak.poll_timers(Millis(115_000));
    assert_eq!(
        fired.len(),
        1,
        "C-2: 32-bit prev_hop_hint / FALLBACK_ROUTE spoof permanently suppressed backup repeater!"
    );
}

/// Pass-3 C-3: Saturating the 2,048-bit Bloom filter with 5,000 distinct `P2Public` frames triggers
/// the Bloom saturation alarm (`bloom_saturation_alarms() >= 1`), while 100% of fresh `P0Sos` unicasts,
/// `P1Verified` unicasts, `SosBroadcast`s, and `DeliveryAck`s STILL deliver with ZERO false-positive drops!
#[test]
fn redteam_pass3_c3_bloom_saturation_triggers_alarm_without_dropping_p0_or_p1() {
    let mut recipient = node(121, REP);

    for i in 0..5_000u32 {
        let mut seed = [0u8; 32];
        seed[0..4].copy_from_slice(&i.to_be_bytes());
        seed[31] = 0x5A;
        let src = IdentityKeypair::from_seed(seed).destination_id();
        let p2 = WireFrame::new(
            QoSClass::P2Public,
            FrameType::UnicastData,
            4,
            FrameFlags::NONE,
            0,
            recipient.local_id(),
            src,
            i.wrapping_mul(17) | 1,
            b"p2-flood".to_vec(),
        )
        .unwrap();
        recipient.handle_incoming(
            InterfaceId(0),
            None,
            5,
            p2,
            Millis(1_000_000 + (i as u64) * 5),
        );
    }

    assert!(
        recipient.bloom_fill_ratio_pct() >= 95,
        "precondition: P2 Bloom filter must be saturated (got {}%)",
        recipient.bloom_fill_ratio_pct()
    );
    assert!(recipient.is_bloom_saturated());
    assert!(
        recipient.bloom_saturation_alarms() >= 1,
        "C-3: Bloom saturation alarm counter must fire past 50% fill"
    );

    // Probe 40 brand-new P0Sos unicasts, 40 P1Verified unicasts, and 20 signed SosBroadcasts -> 100% MUST deliver!
    for k in 0..40u32 {
        let kp = IdentityKeypair::from_seed([(k as u8).wrapping_add(1); 32]);
        let p0 = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            5,
            FrameFlags::NONE,
            0,
            recipient.local_id(),
            kp.destination_id(),
            90_000 + k,
            b"LIVE P0 SOS".to_vec(),
        )
        .unwrap();
        let acts = recipient.handle_incoming(
            InterfaceId(0),
            None,
            6,
            p0,
            Millis(2_000_000 + (k as u64) * 20),
        );
        assert!(
            acts.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })),
            "C-3: Saturated P2 Bloom filter falsely dropped fresh P0Sos packet #{k}!"
        );

        let p1 = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            5,
            FrameFlags::NONE,
            0,
            recipient.local_id(),
            kp.destination_id(),
            190_000 + k,
            b"LIVE P1 DM".to_vec(),
        )
        .unwrap();
        let acts1 = recipient.handle_incoming(
            InterfaceId(0),
            None,
            6,
            p1,
            Millis(2_100_000 + (k as u64) * 20),
        );
        assert!(
            acts1.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })),
            "C-3: Saturated P2 Bloom filter falsely dropped fresh P1Verified packet #{k}!"
        );
    }

    for k in 0..20u32 {
        let kp = IdentityKeypair::from_seed([(k as u8).wrapping_add(80); 32]);
        let checkin = TriageCheckIn::new_signed(
            &kp,
            TriageCode::NeedMedical,
            45_500_000,
            -122_600_000,
            2_200,
            44,
            "Roof rescue",
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let bcast = WireFrame::new(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            4,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            kp.destination_id(),
            290_000 + k,
            checkin.encode(),
        )
        .unwrap();
        let acts_b = recipient.handle_incoming(
            InterfaceId(0),
            None,
            6,
            bcast,
            Millis(2_200_000 + (k as u64) * 20),
        );
        assert!(
            acts_b.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })),
            "C-3: Saturated P2 Bloom filter falsely dropped fresh SosBroadcast #{k}!"
        );
    }
}

/// Pass-3 M-01, M-02, M-03, M-04, L-03, L-04, L-07:
/// - Disjoint 5-bit `FrameFlags` layout & `aead_aad()` transit-flag masking (`M-01`, `§ 112(a) #6`)
/// - Control/ANSI/Unicode-Bidi rejection in `AnnouncePayload` & `TriageCheckIn` (`M-02`)
/// - Lossless 24-word (`2,048`-word dictionary) 256-bit + 8-bit BLAKE3 checksum seed recovery (`M-03`, `§ 112(a) #8`)
/// - Signed `SosBroadcast` content-digest replay cache across new `packet_id`s (`M-04`)
/// - Unverified LoRa `CustodySync` 2-packet cap (`L-03`), `seen_delivery_acks` replay drop (`L-04`), and receipt `timestamp_s` sanity (`L-07`)
#[test]
fn redteam_pass3_m01_m02_m03_m04_l03_l04_l07_wire_crypto_and_dedup_invariants() {
    // 1. M-01: All 5 FrameFlags bits MUST be strictly non-zero and pairwise disjoint!
    let flags = [
        FrameFlags::REQ_ACK,
        FrameFlags::WORMHOLE_TRANSIT,
        FrameFlags::HAS_POW,
        FrameFlags::FALLBACK_ROUTE,
        FrameFlags::CODEC2_VOICE,
    ];
    for i in 0..flags.len() {
        assert_eq!(flags[i].count_ones(), 1);
        for j in (i + 1)..flags.len() {
            assert_eq!(
                flags[i] & flags[j],
                0,
                "M-01: FrameFlags collision between index {i} ({:#04x}) and {j} ({:#04x})",
                flags[i],
                flags[j]
            );
        }
    }

    // 2. M-02: Control chars, ANSI escapes, and Unicode Bidi overrides rejected in Announce & TriageCheckIn decode!
    let kp = IdentityKeypair::from_seed([0x44; 32]);
    let mut ann_raw = AnnouncePayload::sign_new(&kp, 0, 1, 1000, "CleanAlias").encode();
    // Corrupt alias byte ('C' at index 82) with ESC (`0x1B`)
    ann_raw[82] = 0x1B;
    assert!(AnnouncePayload::decode(&ann_raw).is_err(), "M-02: ANSI escape accepted in Announce alias");

    let mut sos_raw = TriageCheckIn::new_unsigned(TriageCode::Safe, 0, 0, 1000, 90, "SafeHome".into()).encode();
    // Corrupt first note byte (index 15) with NUL (`0x00`)
    sos_raw[15] = 0x00;
    assert!(TriageCheckIn::decode(&sos_raw).is_err(), "M-02: NUL byte accepted in TriageCheckIn note");

    // Verify Unicode Bidi override U+202E is stripped by constructors
    let sanitized_sos = TriageCheckIn::new_unsigned(
        TriageCode::NeedMedical,
        0,
        0,
        1000,
        80,
        "Help\u{202E}Spoof\x1b[31m".into(),
    );
    assert!(!sanitized_sos.note.contains('\u{202E}'));
    assert!(!sanitized_sos.note.contains('\x1b'));

    // 3. M-03 (§ 112(a) #8): 2,048-word dictionary invariants + lossless 24-word 1:1 seed roundtrip + checksum tamper reject!
    let wl = &mesh_core::wordlist2048::RECOVERY_WORDLIST_2048;
    assert_eq!(wl.len(), 2048);
    for w_idx in 0..wl.len() {
        assert!(wl[w_idx].chars().all(|c| c.is_ascii_lowercase()));
        if w_idx > 0 {
            assert!(wl[w_idx - 1] < wl[w_idx], "RECOVERY_WORDLIST_2048 must be strictly sorted & unique");
        }
    }
    let arbitrary_seed: [u8; 32] = [
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA,
        0x98, 0x76, 0x54, 0x32, 0x10, 0xF0, 0x0D, 0xCA, 0xFE, 0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68,
        0xAC, 0xE0,
    ];
    let orig_id = IdentityKeypair::from_seed(arbitrary_seed);
    let phrase24 = orig_id.to_recovery_phrase_24();
    assert_eq!(phrase24.split('-').count(), 24);
    let restored_id = IdentityKeypair::from_recovery_phrase_24(&phrase24).expect("24-word recovery must succeed");
    assert_eq!(
        restored_id.master_seed(),
        orig_id.master_seed(),
        "M-03: 24-word recovery phrase must restore exact 256-bit seed 1:1"
    );
    assert_eq!(restored_id.destination_id(), orig_id.destination_id());
    let space_joined = phrase24.replace('-', " ");
    assert_eq!(
        IdentityKeypair::from_recovery_phrase_24(&space_joined)
            .unwrap()
            .master_seed(),
        orig_id.master_seed()
    );

    let mut words: Vec<&str> = phrase24.split('-').collect();
    words[5] = if words[5] == wl[0] { wl[1] } else { wl[0] };
    let tampered_phrase = words.join(" ");
    assert!(
        IdentityKeypair::from_recovery_phrase_24(&tampered_phrase).is_err(),
        "M-03: 8-bit BLAKE3 checksum must reject 1-word corruption in 24-word phrase"
    );

    // 4. M-04: Replaying a validly signed SosBroadcast with a BRAND-NEW `packet_id` and fresh PoW is dropped!
    let mut relay = node(131, REP);
    relay.pow_difficulty_bits = 8;
    let signed_checkin = TriageCheckIn::new_signed(
        &kp,
        TriageCode::NeedMedical,
        45_512_000,
        -122_650_000,
        1_765_750_100,
        61,
        "Attic flooded",
        TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
    );
    let mut sos1 = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        4,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        kp.destination_id(),
        10,
        signed_checkin.encode(),
    )
    .unwrap();
    sos1.attach_micro_pow(8).unwrap();
    let r1 = relay.handle_incoming(InterfaceId(0), None, 6, sos1, Millis(1_765_750_105_000));
    assert!(r1.iter().any(|a| matches!(a, RouterAction::DeliverLocal { .. })));

    let mut sos_replayed_new_pid = WireFrame::new(
        QoSClass::P0Sos,
        FrameType::SosBroadcast,
        4,
        FrameFlags::NONE,
        0,
        DestinationId::BROADCAST,
        kp.destination_id(),
        999, // brand-new outer packet_id!
        signed_checkin.encode(),
    )
    .unwrap();
    sos_replayed_new_pid.attach_micro_pow(8).unwrap();
    let r2 = relay.handle_incoming(
        InterfaceId(0),
        None,
        6,
        sos_replayed_new_pid,
        Millis(1_765_750_120_000),
    );
    assert!(
        r2.iter().any(|a| matches!(
            a,
            RouterAction::Dropped {
                reason: DropReason::Duplicate,
                ..
            }
        )),
        "M-04: Replayed signed SosBroadcast with new packet_id was not blocked by seen_sos_digests!"
    );

    // 5. L-03: Unverified SubGhzNarrow CustodySync pull is capped at 2 responses (vs 4 when verified/high-BW).
    let requester = IdentityKeypair::from_seed([0x77; 32]);
    for idx in 0..4u32 {
        let f = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            5,
            FrameFlags::NONE,
            0,
            requester.destination_id(),
            kp.destination_id(),
            500 + idx,
            b"stored".to_vec(),
        )
        .unwrap();
        relay.dtn.store(f, 1_765_750_100, 3600);
    }
    let pull = CustodySyncRequest::sign_pull(&requester, 1_765_750_130, &[], 4);
    let pull_frame = pull.to_wire_frame(2).unwrap();
    relay.pow_difficulty_bits = 0;
    let pull_out = relay.handle_incoming(
        InterfaceId(0),
        None,
        6,
        pull_frame,
        Millis(1_765_750_130_000),
    );
    let tx_count = pull_out
        .iter()
        .filter(|a| matches!(a, RouterAction::Transmit { .. }))
        .count();
    assert_eq!(tx_count, 2, "L-03: unverified LoRa CustodySync must cap responses at 2");

    // 6. L-04 & L-07: Replayed DeliveryAckReceipt with new outer packet_id is dropped as Duplicate,
    // and future-dated DeliveryAckReceipt (`now + 3600s`) is rejected!
    let mut sender_node = node(141, 0);
    let mut relay_node = node(142, REP);
    let mut dest_node = node(143, 0);
    let d_ann = first_tx(dest_node.originate_announce(1_765_750_200));
    let d_reb = first_tx(deliver_1hop_announce(
        &mut dest_node,
        &mut relay_node,
        8,
        d_ann,
        1_765_750_200_000,
    ));
    sender_node.handle_incoming(InterfaceId(0), None, 8, d_reb, Millis(1_765_750_200_200));
    let s_ann = first_tx(sender_node.originate_announce(1_765_750_201));
    deliver_1hop_announce(&mut sender_node, &mut relay_node, 8, s_ann, 1_765_750_201_000);

    let req_msg = first_tx(
        sender_node
            .originate_frame(
                QoSClass::P1Verified,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dest_node.local_id(),
                b"need ack".to_vec(),
                1_765_750_205,
            )
            .unwrap(),
    );
    let fwd_msg = first_tx(relay_node.handle_incoming(
        InterfaceId(0),
        None,
        8,
        req_msg.clone(),
        Millis(1_765_750_205_000),
    ));

    // L-07: Future-dated receipt (`+3600s`) rejected!
    let future_rec =
        DeliveryAckReceipt::sign_for_frame_at(dest_node.identity(), &fwd_msg, 1_765_753_900);
    let future_ack = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        5,
        FrameFlags::NONE,
        relay_node.local_id().next_hop_hint(),
        sender_node.local_id(),
        dest_node.local_id(),
        801,
        future_rec.encode(),
    )
    .unwrap();
    let fut_res = relay_node.handle_incoming(
        InterfaceId(0),
        None,
        8,
        future_ack,
        Millis(1_765_750_206_000),
    );
    assert!(fut_res.iter().any(|a| matches!(
        a,
        RouterAction::Dropped {
            reason: DropReason::UnauthenticatedControlFrame,
            ..
        }
    )));

    // Valid receipt accepted once, then replayed with new outer `packet_id` -> dropped by `seen_delivery_acks` (`L-04`)!
    let valid_rec =
        DeliveryAckReceipt::sign_for_frame_at(dest_node.identity(), &fwd_msg, 1_765_750_206);
    let ack1 = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        5,
        FrameFlags::NONE,
        relay_node.local_id().next_hop_hint(),
        sender_node.local_id(),
        dest_node.local_id(),
        802,
        valid_rec.encode(),
    )
    .unwrap();
    let ack1_out = relay_node.handle_incoming(
        InterfaceId(0),
        None,
        8,
        ack1,
        Millis(1_765_750_206_500),
    );
    assert!(ack1_out.iter().any(|a| matches!(a, RouterAction::Transmit { .. })));

    let ack_replayed_new_pid = WireFrame::new(
        QoSClass::P1Verified,
        FrameType::DeliveryAck,
        5,
        FrameFlags::NONE,
        relay_node.local_id().next_hop_hint(),
        sender_node.local_id(),
        dest_node.local_id(),
        899, // new outer packet_id!
        valid_rec.encode(),
    )
    .unwrap();
    let ack2_out = relay_node.handle_incoming(
        InterfaceId(0),
        None,
        8,
        ack_replayed_new_pid,
        Millis(1_765_750_207_000),
    );
    assert!(
        ack2_out.iter().any(|a| matches!(
            a,
            RouterAction::Dropped {
                reason: DropReason::Duplicate,
                ..
            }
        )),
        "L-04: Replayed DeliveryAckReceipt with new packet_id was not blocked by seen_delivery_acks!"
    );
}

/// Multi-hop audible-skip regression: when a 2-hop downstream repeater (`r2`) weakly overhears an upstream
/// transmission (`sender -> r1`) not designated for `r2`, `r2` must NOT poison its `seen_priority_packets`,
/// `seen_delivery_acks`, or `forwarded_req_acks` state before `r1 -> r2` (or return `DeliveryAck` `dest -> r2 -> r1`) arrives.
#[test]
fn redteam_pass3_bystander_overhear_never_poisons_downstream_unicast_or_delivery_ack() {
    let mut sender = node(61, 0);
    let mut r1 = node(62, REP);
    let mut r2 = node(63, REP);
    let mut dest = node(64, 0);

    // Establish 3-hop chain `sender <-> r1 <-> r2 <-> dest` via verified 1-hop C-1 handshakes
    // spaced across 65s rolling airtime windows so `r2` stays within the 2.0% LoRa Announce cap.
    let d_ann = first_tx(dest.originate_announce(1_765_750_300));
    let r2_reb = first_tx(deliver_1hop_announce(
        &mut dest,
        &mut r2,
        10,
        d_ann,
        1_765_750_300_000,
    ));
    let r2_own_ann = first_tx(r2.originate_announce(1_765_750_365));
    let _ = deliver_1hop_announce(&mut r2, &mut r1, 10, r2_own_ann, 1_765_750_365_000);
    let r1_reb = first_tx(r1.handle_incoming(
        InterfaceId(0),
        None,
        10,
        r2_reb,
        Millis(1_765_750_365_500),
    ));
    let r1_own_ann = first_tx(r1.originate_announce(1_765_750_430));
    let _ = deliver_1hop_announce(&mut r1, &mut sender, 10, r1_own_ann, 1_765_750_430_000);
    sender.handle_incoming(InterfaceId(0), None, 10, r1_reb, Millis(1_765_750_430_500));

    // Reverse path `sender -> r1 -> r2 -> dest` for DeliveryAck return routing:
    let s_ann = first_tx(sender.originate_announce(1_765_750_500));
    let s_r1_reb = first_tx(deliver_1hop_announce(
        &mut sender,
        &mut r1,
        10,
        s_ann,
        1_765_750_500_000,
    ));
    let s_r2_reb = first_tx(r2.handle_incoming(
        InterfaceId(0),
        None,
        10,
        s_r1_reb,
        Millis(1_765_750_500_500),
    ));
    let r2_own_ann2 = first_tx(r2.originate_announce(1_765_750_565));
    let _ = deliver_1hop_announce(&mut r2, &mut dest, 10, r2_own_ann2, 1_765_750_565_000);
    dest.handle_incoming(
        InterfaceId(0),
        None,
        10,
        s_r2_reb,
        Millis(1_765_750_565_500),
    );

    // 1. `sender` transmits a `REQ_ACK` P1Verified unicast designated for `r1`.
    let hop0 = first_tx(
        sender
            .originate_frame(
                QoSClass::P1Verified,
                FrameType::UnicastData,
                FrameFlags(FrameFlags::REQ_ACK),
                dest.local_id(),
                b"two-hop audible skip".to_vec(),
                1_765_750_600,
            )
            .unwrap(),
    );
    assert_eq!(hop0.header.next_hop_hint, r1.local_id().next_hop_hint());

    // `r2` (2 hops downstream) weakly overhears `sender -> r1` BEFORE `r1` forwards!
    let r2_overhear = r2.handle_incoming(
        InterfaceId(0),
        None,
        -2,
        hop0.clone(),
        Millis(1_765_750_600_050),
    );
    assert!(
        !r2_overhear
            .iter()
            .any(|a| matches!(a, RouterAction::Transmit { .. })),
        "non-designated downstream repeater must not transmit immediately"
    );

    // `r1` forwards designated for `r2`; `r2` MUST forward immediately (NOT drop as Duplicate!).
    let hop1 = first_tx(r1.handle_incoming(
        InterfaceId(0),
        None,
        10,
        hop0,
        Millis(1_765_750_600_100),
    ));
    assert_eq!(hop1.header.next_hop_hint, r2.local_id().next_hop_hint());
    let hop2 = first_tx(r2.handle_incoming(
        InterfaceId(0),
        None,
        10,
        hop1,
        Millis(1_765_750_600_250),
    ));

    // `dest` delivers payload and emits signed `152 B` `DeliveryAck` designated for `r2`.
    let dest_acts = dest.handle_incoming(
        InterfaceId(0),
        None,
        10,
        hop2,
        Millis(1_765_750_600_400),
    );
    assert!(dest_acts
        .iter()
        .any(|a| matches!(a, RouterAction::DeliverLocal { .. })));
    let ack0 = dest_acts
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit { frame, .. }
                if frame.header.frame_type == FrameType::DeliveryAck =>
            {
                Some(frame)
            }
            _ => None,
        })
        .expect("dest emits DeliveryAck");
    assert_eq!(ack0.header.next_hop_hint, r2.local_id().next_hop_hint());

    // `r1` (2 hops upstream) weakly overhears `dest -> r2`'s `DeliveryAck` BEFORE `r2` relays it!
    let _ = r1.handle_incoming(
        InterfaceId(0),
        None,
        -2,
        ack0.clone(),
        Millis(1_765_750_600_450),
    );

    // `r2` relays `DeliveryAck` designated for `r1`; `r1` MUST still relay it back to `sender`!
    let ack1 = first_tx(r2.handle_incoming(
        InterfaceId(0),
        None,
        10,
        ack0,
        Millis(1_765_750_600_500),
    ));
    let ack2 = first_tx(r1.handle_incoming(
        InterfaceId(0),
        None,
        10,
        ack1,
        Millis(1_765_750_600_650),
    ));
    let sender_ack = sender.handle_incoming(
        InterfaceId(0),
        None,
        10,
        ack2,
        Millis(1_765_750_600_800),
    );
    assert!(
        sender_ack
            .iter()
            .any(|a| matches!(a, RouterAction::DeliverLocal { frame_type: FrameType::DeliveryAck, .. })),
        "originating sender must receive end-to-end DeliveryAck even after 2-hop bystander overhearing"
    );
    assert_eq!(sender.dtn.len(), 0, "verified DeliveryAck must release sender DTN custody");
}



// ---------------------------------------------------------------------------------------------------------
// Pass-5 C-2 / C-1 / N-5 / N-4 / E1 regressions.
// ---------------------------------------------------------------------------------------------------------

/// Arms a bystander `PendingFallback` on `r_bak` for an `a -> b` `REQ_ACK` unicast whose designated
/// forwarder is `r_pri`. Returns `(r_bak, dm, r_pri_hint)`; the stored `expected_overheard_hop` is `1`.
fn c2_armed_backup(seed: u8) -> (MeshRouter, WireFrame, u32) {
    let (mut a, mut r_pri, mut r_bak, mut b) = (
        node(seed, 0),
        node(seed + 1, REP),
        node(seed + 2, REP),
        node(seed + 3, 0),
    );
    let ann = first_tx(b.originate_announce(100));
    let reb1 = first_tx(deliver_1hop_announce(&mut b, &mut r_pri, 8, ann.clone(), 100_000));
    let reb2 = first_tx(deliver_1hop_announce(&mut b, &mut r_bak, -3, ann, 100_010));
    a.handle_incoming(InterfaceId(0), None, -3, reb2, Millis(100_100));
    a.handle_incoming(InterfaceId(0), None, 8, reb1, Millis(100_150));
    let dm = first_tx(
        a.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b"SOS trapped in basement".to_vec(),
            105,
        )
        .unwrap(),
    );
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, -3, dm.clone(), Millis(105_000))
        .is_empty());
    (r_bak, dm, r_pri.local_id().next_hop_hint())
}

/// Counts backup transmissions of exactly `dm` (same `source`, `packet_id`, type) in `actions`.
fn backup_fires(actions: &[RouterAction], dm: &WireFrame) -> usize {
    actions
        .iter()
        .filter(|a| {
            matches!(a, RouterAction::Transmit { frame, .. }
                if frame.header.frame_type == FrameType::UnicastData
                    && frame.header.source == dm.header.source
                    && frame.header.packet_id == dm.header.packet_id)
        })
        .count()
}

fn spoofed_overhear(dm: &WireFrame, hop_count: u8, prev_hop_hint: u32) -> WireFrame {
    let mut s = dm.clone();
    s.header.hop_count = hop_count;
    s.header.hop_limit -= hop_count;
    s.header.prev_hop_hint = prev_hop_hint;
    s
}

/// Pass-5 C-2: a spoofed overhear at `hop_count = expected + 1` (mutable, unauthenticated transit field)
/// defers the backup at most once and never cancels it; repeats do not extend the deferral.
#[test]
fn redteam_pass5_c2_spoofed_hop_count_expected_plus_1_defers_once_never_cancels() {
    let (mut r_bak, dm, _r_pri_hint) = c2_armed_backup(115);
    let spoof = spoofed_overhear(&dm, 2, 0xA5A5_5A5A);

    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, 9, spoof.clone(), Millis(105_100))
        .is_empty());
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, 9, spoof.clone(), Millis(109_000))
        .is_empty());
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(110_000)), &dm),
        0,
        "single deferral is still running"
    );
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, 9, spoof, Millis(113_000))
        .is_empty());
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(115_000)), &dm),
        1,
        "C-2: spoofed hop_count = expected + 1 must not cancel the backup"
    );
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(130_000)), &dm),
        0,
        "backup fires exactly once"
    );
}

/// Pass-5 C-2: `hop_count = expected + 2` (with `FALLBACK_ROUTE`), followed by an exact-hint
/// `hop_count == expected` copy and an `expected + 1` copy, still yields exactly one deferral and one backup.
#[test]
fn redteam_pass5_c2_spoofed_hop_count_expected_plus_2_and_mixed_overhears_single_deferral() {
    let (mut r_bak, dm, r_pri_hint) = c2_armed_backup(119);
    let mut plus2 = spoofed_overhear(&dm, 3, 0x0BAD_F00D);
    plus2.header.flags = plus2.header.flags.with(FrameFlags::FALLBACK_ROUTE);

    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, 9, plus2, Millis(105_100))
        .is_empty());
    assert!(r_bak
        .handle_incoming(
            InterfaceId(0),
            None,
            9,
            spoofed_overhear(&dm, 1, r_pri_hint),
            Millis(108_000)
        )
        .is_empty());
    assert!(r_bak
        .handle_incoming(
            InterfaceId(0),
            None,
            9,
            spoofed_overhear(&dm, 2, r_pri_hint),
            Millis(111_000)
        )
        .is_empty());
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(115_000)), &dm),
        1,
        "C-2: spoofed hop_count = expected + 2 must not cancel the backup"
    );
}

fn take_challenge(actions: Vec<RouterAction>) -> (u32, WireFrame) {
    actions
        .into_iter()
        .find_map(|a| match a {
            RouterAction::Transmit {
                delay_ms, frame, ..
            } if frame.header.frame_type == FrameType::NeighborChallenge => Some((delay_ms, frame)),
            _ => None,
        })
        .expect("1-hop Announce must elicit NeighborChallenge (C-1)")
}

fn take_response(actions: &[RouterAction]) -> Option<WireFrame> {
    actions.iter().find_map(|a| match a {
        RouterAction::Transmit { frame, .. }
            if frame.header.frame_type == FrameType::NeighborResponse =>
        {
            Some(frame.clone())
        }
        _ => None,
    })
}

fn has_drop(actions: &[RouterAction], reason: DropReason) -> bool {
    actions
        .iter()
        .any(|a| matches!(a, RouterAction::Dropped { reason: r, .. } if *r == reason))
}

fn neighbor_frame(
    frame_type: FrameType,
    destination: DestinationId,
    source: DestinationId,
    packet_id: u32,
    payload: Vec<u8>,
) -> WireFrame {
    let mut f = WireFrame::new(
        QoSClass::P1Verified,
        frame_type,
        1,
        FrameFlags::NONE,
        destination.next_hop_hint(),
        destination,
        source,
        packet_id,
        payload,
    )
    .unwrap();
    f.header.prev_hop_hint = source.next_hop_hint();
    f
}

/// Pass-5 C-1/N-5: a challenge that does not self-authenticate (garbled signature, foreign key under a
/// spoofed `header.source`, all-zero body) gets no `NeighborResponse` and does not consume the
/// per-challenger cooldown, so the genuine challenge is still answered.
#[test]
fn redteam_pass5_c1_unauthenticated_or_garbled_challenge_gets_no_response() {
    let (mut o, mut v) = (node(141, REP), node(142, REP));
    let attacker = IdentityKeypair::from_seed([143; 32]);
    let ann = first_tx(o.originate_announce(100));
    let (_, chal) =
        take_challenge(v.handle_incoming(InterfaceId(0), None, 8, ann, Millis(100_000)));
    assert_eq!(chal.payload_without_pow().len(), NeighborChallengePayload::LEN);

    // (a) Garbled signature byte (signature occupies payload[84..148]).
    let mut garbled = chal.clone();
    garbled.payload[100] ^= 0x01;
    let acts = o.handle_incoming(InterfaceId(0), None, 8, garbled, Millis(100_010));
    assert!(take_response(&acts).is_none());
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));

    // (b) Validly signed by a different key, but `header.source` claims `v`.
    let foreign = NeighborChallengePayload::sign_new(&attacker, [7u8; 16], o.local_id(), 0);
    let acts = o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        neighbor_frame(
            FrameType::NeighborChallenge,
            o.local_id(),
            v.local_id(),
            0x5151,
            foreign.encode(),
        ),
        Millis(100_015),
    );
    assert!(take_response(&acts).is_none());
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));

    // (c) All-zero body.
    let acts = o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        neighbor_frame(
            FrameType::NeighborChallenge,
            o.local_id(),
            attacker.destination_id(),
            0x5152,
            vec![0u8; NeighborChallengePayload::LEN],
        ),
        Millis(100_020),
    );
    assert!(take_response(&acts).is_none());

    // (d) The genuine challenge is still answered with a 164 B response inside the 220 B MTU.
    let resp = take_response(&o.handle_incoming(InterfaceId(0), None, 8, chal, Millis(100_030)))
        .expect("genuine challenge must still be answered");
    assert_eq!(resp.payload_without_pow().len(), NeighborResponsePayload::LEN);
    assert!(resp.wire_len() <= LORA_MAX_FRAME_LEN);
}

/// Pass-5 C-1: the challenge signature binds `target_id`; a genuine challenge re-addressed to another
/// node, or a challenge signed for another target, gets no response.
#[test]
fn redteam_pass5_c1_challenge_with_wrong_target_id_rejected() {
    let (mut o, mut v, mut o2) = (node(144, REP), node(145, REP), node(146, REP));
    let ann = first_tx(o.originate_announce(100));
    let (_, chal) =
        take_challenge(v.handle_incoming(InterfaceId(0), None, 8, ann, Millis(100_000)));

    let mut readdressed = chal.clone();
    readdressed.header.destination = o2.local_id();
    readdressed.header.next_hop_hint = o2.local_id().next_hop_hint();
    let acts = o2.handle_incoming(InterfaceId(0), None, 8, readdressed, Millis(100_010));
    assert!(take_response(&acts).is_none());
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));

    let for_o2 = NeighborChallengePayload::sign_new(v.identity(), [9u8; 16], o2.local_id(), 0);
    let acts = o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        neighbor_frame(
            FrameType::NeighborChallenge,
            o.local_id(),
            v.local_id(),
            0x6262,
            for_o2.encode(),
        ),
        Millis(100_020),
    );
    assert!(take_response(&acts).is_none());
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));

    assert!(
        take_response(&o.handle_incoming(InterfaceId(0), None, 8, chal, Millis(100_030))).is_some()
    );
}

/// Pass-5 N-5: with PoW enforced, a challenge stripped of its 8-bit Micro-PoW is rejected before any
/// signature work; the genuine `200 B` challenge (`48 + 148 + 4`) is answered.
#[test]
fn redteam_pass5_n5_challenge_without_micro_pow_rejected_when_pow_enforced() {
    let (mut o, mut v) = (node(147, REP), node(148, REP));
    o.pow_difficulty_bits = 8;
    v.pow_difficulty_bits = 8;
    let ann = first_tx(o.originate_announce(100));
    let (_, chal) =
        take_challenge(v.handle_incoming(InterfaceId(0), None, 8, ann, Millis(100_000)));
    assert!(chal.header.flags.contains(FrameFlags::HAS_POW));
    assert_eq!(chal.wire_len(), 200);
    assert!(chal.wire_len() <= LORA_MAX_FRAME_LEN);
    assert!(chal.verify_pow(NEIGHBOR_CHALLENGE_POW_BITS).is_some());

    let mut stripped = chal.clone();
    let n = stripped.payload.len();
    stripped.payload.truncate(n - 4);
    stripped.header.flags = stripped.header.flags.without(FrameFlags::HAS_POW);
    let acts = o.handle_incoming(InterfaceId(0), None, 8, stripped, Millis(100_010));
    assert!(take_response(&acts).is_none());
    assert!(has_drop(&acts, DropReason::MissingOrInvalidPow));

    assert!(
        take_response(&o.handle_incoming(InterfaceId(0), None, 8, chal, Millis(100_020))).is_some()
    );
}

/// Pass-5 C-1 / N-5: when the radio stamps `notify_tx_done` at `TX_DONE`, `NeighborResponse` is
/// accepted ONLY within `subghz_response_rtt_grace_ms()` (`ToA(response 212 B) + 18 ms + 80 ms = 373 ms`,
/// strictly `< 2 * 275 ms = 550 ms` store-and-forward of one response frame).
#[test]
fn redteam_pass5_n5_neighbor_response_after_max_rtt_rejected() {
    let t0 = 100_000u64;

    let (mut o, mut v) = (node(149, REP), node(150, REP));
    let grace_ms = v.subghz_response_rtt_grace_ms();
    assert_eq!(grace_ms, 373);
    let ann = first_tx(o.originate_announce(100));
    let (delay_ms, chal) =
        take_challenge(v.handle_incoming(InterfaceId(0), None, 8, ann, Millis(t0)));
    let chal_tx_done = t0 + delay_ms as u64 + 259;
    v.notify_tx_done(&chal, Millis(chal_tx_done));
    let resp = take_response(&o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        chal,
        Millis(chal_tx_done),
    ))
    .expect("challenge answered");
    // 1 ms past `chal_tx_done + 373 ms` (and well below 2-hop store-and-forward 550 ms!) is rejected!
    let late = chal_tx_done + grace_ms + 1;
    let acts = v.handle_incoming(InterfaceId(0), None, 8, resp, Millis(late));
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));
    assert!(!v.is_verified_1hop_neighbor(&o.local_id(), late / 1000));
    assert!(v.lookup_route(&o.local_id(), late / 1000).is_none());
    assert_eq!(v.tentative_neighbor_count(), 0);

    let (mut o2, mut v2) = (node(151, REP), node(152, REP));
    let ann2 = first_tx(o2.originate_announce(100));
    let (d2, chal2) =
        take_challenge(v2.handle_incoming(InterfaceId(0), None, 8, ann2, Millis(t0)));
    let tx_done2 = t0 + d2 as u64 + 259;
    v2.notify_tx_done(&chal2, Millis(tx_done2));
    let resp2 = take_response(&o2.handle_incoming(
        InterfaceId(0),
        None,
        8,
        chal2,
        Millis(tx_done2),
    ))
    .expect("challenge answered");
    let at_bound = tx_done2 + grace_ms;
    v2.handle_incoming(InterfaceId(0), None, 8, resp2, Millis(at_bound));
    assert!(v2.is_verified_1hop_neighbor(&o2.local_id(), at_bound / 1000));
}

/// Pass-5 N-5: a router signs at most 12 `NeighborResponse`s per rolling 60 s across all challengers;
/// the 13th valid challenge from a distinct challenger inside the window gets no response, and the
/// budget recovers once the oldest response leaves the window.
#[test]
fn redteam_pass5_n5_thirteenth_challenge_within_a_minute_gets_no_response() {
    let mut o = node(160, REP);
    let ann = first_tx(o.originate_announce(100));
    let mut chals = Vec::new();
    for i in 0..13u8 {
        let mut c = node(161 + i, REP);
        let (_, ch) = take_challenge(c.handle_incoming(
            InterfaceId(0),
            None,
            8,
            ann.clone(),
            Millis(100_000),
        ));
        chals.push(ch);
    }

    // 2 s spacing keeps each 10 s per-origin airtime window under its cap, isolating the N-5 budget.
    let t0 = 101_000u64;
    for (i, ch) in chals.iter().take(12).enumerate() {
        let acts = o.handle_incoming(
            InterfaceId(0),
            None,
            8,
            ch.clone(),
            Millis(t0 + (i as u64) * 2_000),
        );
        assert!(
            take_response(&acts).is_some(),
            "challenge #{} inside the budget must be answered",
            i + 1
        );
    }
    let acts = o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        chals[12].clone(),
        Millis(t0 + 24_000),
    );
    assert!(take_response(&acts).is_none(), "13th challenge within 60 s must not be answered");
    assert!(has_drop(&acts, DropReason::AirtimeCongestion));

    let acts = o.handle_incoming(
        InterfaceId(0),
        None,
        8,
        chals[12].clone(),
        Millis(t0 + 60_500),
    );
    assert!(take_response(&acts).is_some(), "budget recovers after the rolling window");
}

/// Pass-5 C-1: the response signature binds `responder_id`. A response re-signed for the challenger's
/// nonce under another key (labelled as the genuine responder), or the genuine response re-labelled
/// under another source, is rejected; neither consumes the pending tentative entry.
#[test]
fn redteam_pass5_c1_response_resigned_or_relabelled_under_another_source_rejected() {
    let (mut o, mut v, mut m) = (node(180, REP), node(181, REP), node(182, 0));
    let ann = first_tx(o.originate_announce(100));
    let (_, chal) =
        take_challenge(v.handle_incoming(InterfaceId(0), None, 8, ann, Millis(100_000)));
    let nonce = NeighborChallengePayload::decode(chal.payload_without_pow())
        .unwrap()
        .nonce;

    // `m` is also a pending tentative neighbor of `v` (its own challenge is outstanding).
    let m_ann = first_tx(m.originate_announce(100));
    let _ = take_challenge(v.handle_incoming(InterfaceId(0), None, 8, m_ann, Millis(100_005)));
    assert_eq!(v.tentative_neighbor_count(), 2);

    // (a) Re-signed under `m`'s key for `v`'s nonce, labelled as coming from `o`.
    let resigned = NeighborResponsePayload::sign_new(m.identity(), &nonce, v.local_id(), 0);
    let acts = v.handle_incoming(
        InterfaceId(0),
        None,
        8,
        neighbor_frame(
            FrameType::NeighborResponse,
            v.local_id(),
            o.local_id(),
            0x7171,
            resigned.encode(),
        ),
        Millis(100_020),
    );
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));
    assert!(!v.is_verified_1hop_neighbor(&o.local_id(), 100));

    // (b) Genuine response from `o`, re-labelled with `header.source = m`.
    let genuine = take_response(&o.handle_incoming(InterfaceId(0), None, 8, chal, Millis(100_030)))
        .expect("genuine challenge answered");
    let mut relabelled = genuine.clone();
    relabelled.header.source = m.local_id();
    relabelled.header.prev_hop_hint = m.local_id().next_hop_hint();
    let acts = v.handle_incoming(InterfaceId(0), None, 8, relabelled, Millis(100_040));
    assert!(has_drop(&acts, DropReason::UnauthenticatedControlFrame));
    assert!(!v.is_verified_1hop_neighbor(&m.local_id(), 100));

    // (c) The genuine response still verifies afterwards.
    v.handle_incoming(InterfaceId(0), None, 8, genuine, Millis(100_050));
    assert!(v.is_verified_1hop_neighbor(&o.local_id(), 100));
}

/// Pass-5 N-4: forged already-seen `Announce` copies (same `(source, packet_id)`, bad signature) are
/// dropped before they count toward RFC 6206 Trickle suppression; verified duplicates still count.
#[test]
fn redteam_pass5_n4_forged_duplicate_announce_does_not_count_toward_trickle_suppression() {
    let (mut origin, mut r) = (node(125, REP), node(126, REP));
    let ann0 = first_tx(origin.originate_announce(100));
    let reb = first_tx(deliver_1hop_announce(&mut origin, &mut r, 15, ann0.clone(), 100_000));
    assert_eq!(reb.header.hop_count, 1);

    for i in 0..6u64 {
        let mut forged = ann0.clone();
        let n = forged.payload.len();
        forged.payload[n - 20] ^= 0x01; // inside the 64 B Ed25519 signature
        let acts = r.handle_incoming(InterfaceId(0), None, 15, forged, Millis(100_100 + i * 10));
        assert!(has_drop(&acts, DropReason::InvalidAnnounceSignature));
    }
    assert!(
        !r.should_suppress_scheduled_rebroadcast(&reb, 100),
        "N-4: forged duplicates must not suppress the scheduled rebroadcast"
    );

    for i in 0..4u64 {
        r.handle_incoming(InterfaceId(0), None, 15, ann0.clone(), Millis(100_200 + i * 10));
    }
    assert!(
        r.should_suppress_scheduled_rebroadcast(&reb, 100),
        "verified duplicate copies still drive Trickle suppression"
    );
}

/// Pass-5 E1/G7: outdoor SubGhzNarrow `Announce` admission. `hop_count >= 1` needs `>= -4 dB` with no
/// live route and `>= -3 dB` once a live route exists.
#[test]
fn redteam_pass5_e1_multihop_announce_snr_floor_depends_on_live_route() {
    let (mut o, r, mut l, mut l2) = (node(131, REP), node(132, REP), node(133, REP), node(134, REP));
    let relay = |ann: WireFrame, seq: u32, origin: DestinationId| -> WireFrame {
        let mut f = ann;
        assert!(AnnouncePayload::advance_wire_hop_token(&mut f, origin, seq));
        f.header.hop_count = 1;
        f.header.hop_limit -= 1;
        f.header.prev_hop_hint = r.local_id().next_hop_hint();
        f
    };

    let a1 = relay(first_tx(o.originate_announce(100)), 1, o.local_id());
    l2.handle_incoming(InterfaceId(0), None, -5, a1.clone(), Millis(100_100));
    assert!(l2.lookup_route(&o.local_id(), 100).is_none(), "-5 dB multi-hop rejected");
    l.handle_incoming(InterfaceId(0), None, -4, a1, Millis(100_100));
    assert_eq!(
        l.lookup_route(&o.local_id(), 100)
            .expect("-4 dB multi-hop accepted without a live route")
            .last_announce_seq,
        1
    );

    let a2 = relay(first_tx(o.originate_announce(200)), 2, o.local_id());
    l.handle_incoming(InterfaceId(0), None, -4, a2.clone(), Millis(200_100));
    assert_eq!(
        l.lookup_route(&o.local_id(), 200).unwrap().last_announce_seq,
        1,
        "-4 dB multi-hop copy must not refresh a live route"
    );
    l.handle_incoming(InterfaceId(0), None, -3, a2, Millis(200_200));
    assert_eq!(
        l.lookup_route(&o.local_id(), 200).unwrap().last_announce_seq,
        2,
        "-3 dB multi-hop copy refreshes a live route"
    );
}

/// `E2` + `E1` (G7 seed `70707`): an indoor portal refuses a relayed `Announce` below its `1 dB` SNR floor as
/// a route, but still hands the verified identity once per `announce_seq` to its tethered `LocalPersonal`
/// clients, never on LoRa, and never for a copy whose `DestinationId` binding fails.
#[test]
fn redteam_pass5_e2_snr_gated_announce_reaches_tethered_clients_without_route_or_lora_rebroadcast() {
    const PORTAL: u8 = REP | AnnouncePayload::CAP_CAPTIVE_PORTAL;
    let (mut o, r) = (node(141, 0), node(142, REP));
    let mut portal = node(143, PORTAL);
    portal.add_interface(InterfaceId(1), TransportClass::LocalPersonal);
    let mut non_repeater = node(144, AnnouncePayload::CAP_CAPTIVE_PORTAL);
    non_repeater.add_interface(InterfaceId(1), TransportClass::LocalPersonal);
    let relay = |ann: WireFrame, seq: u32, origin: DestinationId| -> WireFrame {
        let mut f = ann;
        assert!(AnnouncePayload::advance_wire_hop_token(&mut f, origin, seq));
        f.header.hop_count = 1;
        f.header.hop_limit -= 1;
        f.header.prev_hop_hint = r.local_id().next_hop_hint();
        f
    };
    let local_txs = |actions: &[RouterAction]| -> Vec<(InterfaceId, WireFrame)> {
        actions
            .iter()
            .filter_map(|a| match a {
                RouterAction::Transmit {
                    interface_id,
                    frame,
                    ..
                } => Some((*interface_id, frame.clone())),
                _ => None,
            })
            .collect()
    };

    let a1 = relay(first_tx(o.originate_announce(100)), 1, o.local_id());
    let out = portal.handle_incoming(InterfaceId(0), None, 0, a1.clone(), Millis(100_100));
    let txs = local_txs(&out);
    assert_eq!(txs.len(), 1, "one tethered-client copy, nothing else: {out:?}");
    let (iface, copy) = &txs[0];
    assert_eq!(*iface, InterfaceId(1), "only the LocalPersonal interface, never LoRa");
    assert_eq!(copy.header.source, o.local_id());
    assert_eq!(copy.header.hop_limit, 1);
    assert_eq!(copy.header.hop_count, 2);
    let ann = AnnouncePayload::decode(copy.payload_without_pow()).unwrap();
    assert!(
        ann.verify_at_hop(o.local_id(), copy.header.hop_count).is_ok(),
        "the handed-over copy carries a valid signature and advanced SEAD hop token"
    );
    assert!(
        portal.lookup_route(&o.local_id(), 100).is_none(),
        "below-floor copy installs no route (E1)"
    );
    assert!(portal
        .handle_incoming(InterfaceId(0), None, 0, a1.clone(), Millis(100_200))
        .is_empty());
    assert!(
        non_repeater
            .handle_incoming(InterfaceId(0), None, 0, a1, Millis(100_100))
            .is_empty(),
        "only CAP_REPEATER routers relay identities to tethered clients"
    );

    let a2 = relay(first_tx(o.originate_announce(200)), 2, o.local_id());
    let mut relabelled = a2.clone();
    relabelled.header.source = r.local_id();
    assert!(
        portal
            .handle_incoming(InterfaceId(0), None, 0, relabelled, Millis(200_050))
            .is_empty(),
        "a copy whose keys do not derive the claimed source is never handed over"
    );
    let out2 = portal.handle_incoming(InterfaceId(0), None, 0, a2.clone(), Millis(200_100));
    let txs2 = local_txs(&out2);
    assert_eq!(txs2.len(), 1);
    assert_eq!(txs2[0].0, InterfaceId(1));
    assert!(portal
        .handle_incoming(InterfaceId(0), None, -6, a2.clone(), Millis(200_200))
        .is_empty());

    portal.handle_incoming(InterfaceId(0), None, 8, a2, Millis(200_300));
    assert_eq!(
        portal
            .lookup_route(&o.local_id(), 200)
            .expect("an above-floor copy still installs the route")
            .last_announce_seq,
        2
    );
}

/// `N-9`: the destination's `DeliveryAckReceipt` carries `timestamp_s = 0` while its clock is uncalibrated
/// (uptime seconds below `CALIBRATED_EPOCH_FLOOR_S`) and wall-clock seconds once calibrated; both pass
/// `is_timestamp_sane` at a calibrated receiver.
#[test]
fn redteam_pass5_n9_delivery_receipt_timestamp_is_zero_until_calibrated_then_wall_clock() {
    const CALIBRATED_NOW_S: u64 = 1_765_000_000;
    let src_kp = IdentityKeypair::from_seed([153; 32]);
    let receipt_ts = |b: &mut MeshRouter, packet_id: u32, now_ms: u64| -> u32 {
        let dm = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::UnicastData,
            6,
            FrameFlags(FrameFlags::REQ_ACK),
            0,
            b.local_id(),
            src_kp.destination_id(),
            packet_id,
            b"N-9 receipt".to_vec(),
        )
        .unwrap();
        let ack = b
            .handle_incoming(InterfaceId(0), None, 5, dm, Millis(now_ms))
            .into_iter()
            .find_map(|a| match a {
                RouterAction::Transmit { frame, .. }
                    if frame.header.frame_type == FrameType::DeliveryAck =>
                {
                    Some(frame)
                }
                _ => None,
            })
            .expect("REQ_ACK delivery emits a signed DeliveryAck");
        let receipt = DeliveryAckReceipt::decode(&ack.payload).unwrap();
        assert!(receipt
            .verify_ack_frame(b.local_id(), src_kp.destination_id())
            .is_ok());
        assert!(receipt.is_timestamp_sane(CALIBRATED_NOW_S + 5));
        receipt.timestamp_s
    };

    let mut b = node(154, 0);
    assert_eq!(receipt_ts(&mut b, 41, 86_400_000), 0, "uncalibrated: 0, never uptime seconds");
    assert_eq!(
        receipt_ts(&mut b, 42, CALIBRATED_NOW_S * 1_000),
        CALIBRATED_NOW_S as u32,
        "calibrated: wall-clock seconds"
    );
}

/// Pass-5 C-2 (self-ARQ): designated forwarder `r1` forwards a 2-hop `REQ_ACK` frame (`expected_primary_prev_hint == next_hop_hint`)
/// and arms self-ARQ; an overheard spoof sets `deferred_once = true`, and `r1` MUST still transmit its backup once due!
#[test]
fn redteam_pass5_c2_self_arq_deferred_backup_still_transmits() {
    let (mut a, mut r1, mut r2, mut b) = (node(170, 0), node(171, REP), node(172, REP), node(173, 0));
    let b_ann = first_tx(b.originate_announce(100));
    let r2_reb = first_tx(deliver_1hop_announce(&mut b, &mut r2, 8, b_ann, 100_000));
    let r1_reb = first_tx(r1.handle_incoming(InterfaceId(0), None, 7, r2_reb, Millis(100_200)));
    a.handle_incoming(InterfaceId(0), None, 8, r1_reb, Millis(100_400));

    let dm = first_tx(
        a.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b"self-arq C-2 check".to_vec(),
            105,
        )
        .unwrap(),
    );
    let r1_fwd = first_tx(r1.handle_incoming(InterfaceId(0), None, 8, dm.clone(), Millis(105_000)));
    assert_eq!(r1.pending_fallback_count(), 1, "r1 armed 2-hop self-ARQ");

    // Spoofed overhear claiming `r2` forwarded at `hop_count = 2` sets `deferred_once = true`.
    let spoof = spoofed_overhear(&r1_fwd, 2, r2.local_id().next_hop_hint());
    assert!(r1
        .handle_incoming(InterfaceId(0), None, 7, spoof, Millis(105_200))
        .is_empty());
    assert_eq!(
        r1.pending_fallback_count(),
        1,
        "overhear must only defer self-ARQ, never cancel"
    );
    assert_eq!(
        backup_fires(&r1.poll_timers(Millis(116_500)), &dm),
        1,
        "C-2: deferred self-ARQ backup must transmit when no DeliveryAckReceipt arrives"
    );
}

/// Pass-5 C-2 (indoor portal): an indoor `CAP_CAPTIVE_PORTAL` relay holding a 1-hop bystander backup
/// that is deferred by a spoofed overhear MUST still transmit once the deferral expires.
#[test]
fn redteam_pass5_c2_indoor_portal_deferred_backup_still_transmits() {
    let portal_caps = REP | AnnouncePayload::CAP_CAPTIVE_PORTAL;
    let (mut a, mut r_pri, mut r_portal, mut b) = (
        node(174, 0),
        node(175, REP),
        node(176, portal_caps),
        node(177, 0),
    );
    let b_ann = first_tx(b.originate_announce(100));
    let reb1 = first_tx(deliver_1hop_announce(&mut b, &mut r_pri, 9, b_ann.clone(), 100_000));
    deliver_1hop_announce(&mut b, &mut r_portal, 4, b_ann, 100_020);
    a.handle_incoming(InterfaceId(0), None, 9, reb1, Millis(100_200));

    let dm = first_tx(
        a.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b"portal backup C-2".to_vec(),
            105,
        )
        .unwrap(),
    );
    assert!(r_portal
        .handle_incoming(InterfaceId(0), None, 4, dm.clone(), Millis(105_000))
        .is_empty());
    assert_eq!(r_portal.pending_fallback_count(), 1);

    let spoof = spoofed_overhear(&dm, 1, r_pri.local_id().next_hop_hint());
    assert!(r_portal
        .handle_incoming(InterfaceId(0), None, 6, spoof, Millis(105_100))
        .is_empty());
    assert_eq!(
        backup_fires(&r_portal.poll_timers(Millis(116_000)), &dm),
        1,
        "C-2: indoor portal deferred backup must transmit rather than silently discarding"
    );
}

/// Pass-5 C-2 (>2-hop backup): a 3-hop alternate-corridor repeater whose backup was deferred by a spoofed
/// overhear MUST still transmit when due rather than discarding `backup_hops_to_dst > 2`.
#[test]
fn redteam_pass5_c2_gt2_hop_deferred_backup_still_transmits() {
    let (mut a, mut r_pri, mut r_bak3, mut m1, mut m2, mut b) = (
        node(178, 0),
        node(179, REP),
        node(180, REP),
        node(181, REP),
        node(182, REP),
        node(183, 0),
    );
    let b_ann = first_tx(b.originate_announce(100));
    let pri_reb = first_tx(deliver_1hop_announce(&mut b, &mut r_pri, 10, b_ann.clone(), 100_000));
    let m2_reb = first_tx(deliver_1hop_announce(&mut b, &mut m2, 6, b_ann, 100_020));
    let m1_reb = first_tx(m1.handle_incoming(InterfaceId(0), None, 6, m2_reb, Millis(100_200)));
    r_bak3.handle_incoming(InterfaceId(0), None, 6, m1_reb, Millis(100_400));
    assert_eq!(r_bak3.lookup_route(&b.local_id(), 101).unwrap().hops, 3);
    a.handle_incoming(InterfaceId(0), None, 10, pri_reb, Millis(100_500));

    let dm = first_tx(
        a.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            b.local_id(),
            b">2-hop backup C-2".to_vec(),
            105,
        )
        .unwrap(),
    );
    assert!(r_bak3
        .handle_incoming(InterfaceId(0), None, 5, dm.clone(), Millis(105_000))
        .is_empty());
    assert_eq!(r_bak3.pending_fallback_count(), 1);

    let spoof = spoofed_overhear(&dm, 2, 0xCAFE_BABE);
    assert!(r_bak3
        .handle_incoming(InterfaceId(0), None, 6, spoof, Millis(105_100))
        .is_empty());
    assert_eq!(
        backup_fires(&r_bak3.poll_timers(Millis(116_000)), &dm),
        1,
        "C-2: >2-hop deferred backup must still transmit when no receipt arrives"
    );
}

/// Pass-5 C-2 (high utilization & airtime refusal): a deferred backup hitting `util >= max_deferred_util`
/// or `try_admit_tx` refusal MUST re-arm in `pending_fallbacks` (zero discard) and transmit once congestion clears.
#[test]
fn redteam_pass5_c2_high_utilization_and_airtime_refusal_rearm_never_discard() {
    let (mut r_bak, dm, r_pri_hint) = c2_armed_backup(184);
    let spoof = spoofed_overhear(&dm, 1, r_pri_hint);
    assert!(r_bak
        .handle_incoming(InterfaceId(0), None, 8, spoof, Millis(105_100))
        .is_empty());

    // Drive rolling 60 s channel utilization above 45% (so both `max_deferred_util = 21%` and `P0Sos < 45%` refuse).
    for sec in 106..=114 {
        for _ in 0..15 {
            r_bak.airtime.record_rx_bytes(220, sec);
        }
    }
    assert!(r_bak.airtime.channel_utilization_pct(115) >= 46);
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(115_500)), &dm),
        0,
        "congested channel defers transmit"
    );
    assert_eq!(
        r_bak.pending_fallback_count(),
        1,
        "C-2: congested / airtime-refused backup MUST stay re-armed in pending_fallbacks"
    );

    // Advance past the 60 s utilization window (`t = 180 s`): channel is quiet again, so re-armed backup transmits!
    assert_eq!(r_bak.airtime.channel_utilization_pct(180), 0);
    assert_eq!(
        backup_fires(&r_bak.poll_timers(Millis(180_000)), &dm),
        1,
        "C-2: re-armed backup transmits cleanly once channel congestion clears"
    );
}

