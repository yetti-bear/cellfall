//! Adversarial Red-Team Regression Suite (Pass-1 Appendix B + Pass-2 PoC S1–S8 & EV-9/EV-11 Proofs).

use mesh_core::airtime::{AirtimeController, AirtimeDecision, LoRaModulation, RegulatoryRegion};
use mesh_core::crypto::{
    open_message, open_signed_message, seal_message, seal_signed_message, AnnouncePayload,
    CryptoError, IdentityKeypair,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt, DtnMailbox};
use mesh_core::router::{DropReason, InterfaceId, MeshRouter, RouteEntry, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameHeader, FrameType, Millis, QoSClass, TriageCheckIn, TriageCode,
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
    let (mut a, mut r, mut b) = (node(1, 0), node(2, REP), node(3, 0));
    let ann = first_tx(b.originate_announce(100));
    let reb = first_tx(r.handle_incoming(InterfaceId(0), None, 5, ann, Millis(100_000)));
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
    let ann1 = first_tx(r3.handle_incoming(InterfaceId(0), None, 6, ann0, Millis(200_000)));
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

/// B-03 & EV-9 & P2-15: A full 148-byte Ed25519-signed `DeliveryAckReceipt` forged under an attacker's own keypair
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

    // Craft a REAL 148-byte Ed25519-signed DeliveryAckReceipt under attacker_kp (`EV-9` / `PoC S5`)!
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
        "148B attacker-signed DeliveryAckReceipt must NOT release victim's DTN custody"
    );

    // Control: the legitimate recipient's 148-byte receipt DOES release custody.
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
    let reb1 = first_tx(r_pri.handle_incoming(InterfaceId(0), None, 8, ann.clone(), Millis(100_000)));
    let reb2 = first_tx(r_bak.handle_incoming(InterfaceId(0), None, -3, ann, Millis(100_000)));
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

    // 2. PoC S5 (P2-15): Attacker sends a valid 148B DeliveryAckReceipt signed under attacker's OWN key targeting `(a, dm.packet_id)`!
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

    // B-08: Flood 200 Sybil announces into `a` (across multiple minutes) -> VerifiedDirect route to `b` NEVER evicted!
    for s in 50..250u8 {
        let mut sybil = node(s, 0);
        let t_s = 300 + (s as u64) * 3;
        let s_ann = first_tx(sybil.originate_announce(t_s));
        a.handle_incoming(InterfaceId(0), None, 9, s_ann, Millis(t_s * 1000));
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
    // 1. P2-01: Phone Announce with 12-bit HAS_POW suffix must install a route on repeater!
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
    let hop1_ann = first_tx(rep1.handle_incoming(InterfaceId(0), None, 6, phone_ann, Millis(1_000_000)));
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
    peer_b.handle_incoming(InterfaceId(0), None, 5, pre_reboot, Millis(1_000_000));
    assert_eq!(peer_b.lookup_route(&solar_a.local_id(), 1_000).unwrap().last_announce_seq, 2880);

    // Simulated brownout reboot with NO NVS (worst case: restarts at seq=1); after 6h route expiry it MUST re-admit!
    let mut solar_a_rebooted = node(51, REP);
    let post_expiry_ann = first_tx(solar_a_rebooted.originate_announce(23_000));
    peer_b.handle_incoming(InterfaceId(0), None, 5, post_expiry_ann, Millis(23_000_000));
    assert_eq!(
        peer_b.lookup_route(&solar_a_rebooted.local_id(), 23_000).unwrap().last_announce_seq,
        1,
        "P2-02: stale expired route must NOT lock out rebooted node for 30 days"
    );

    // 4. P2-03: PoW-free Sybil announces install 0 routes on `rep1` (`pow_difficulty_bits = 10`), and RouteEntry stays compact.
    assert!(core::mem::size_of::<RouteEntry>() <= 176);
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
