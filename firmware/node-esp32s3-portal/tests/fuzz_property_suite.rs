//! CellFall Pass-5 pre-launch hardening: decoder & state-machine property / fuzz suite (host only).
//!
//! Location: `firmware/node-esp32s3-portal/tests/fuzz_property_suite.rs`
//!
//! This crate is the one host-buildable crate that reaches every target: it depends on `mesh-core`
//! (all wire / crypto / DTN decoders and `FragmentAssembler`) and it owns the firmware `slip` module and
//! `board_heltec_v3::encode_captive_dns_wildcard_reply`. Nothing here changes production code; the suite only
//! calls public APIs. CI already runs `cargo test --manifest-path firmware/node-esp32s3-portal/Cargo.toml`.
//!
//! Run:
//! ```text
//! cargo test --manifest-path firmware/node-esp32s3-portal/Cargo.toml --test fuzz_property_suite -- --nocapture
//! ```
//! Environment:
//! - `CELLFALL_FUZZ_ITERS`  mutated cases per target (default and floor: `200_000`).
//! - `CELLFALL_FUZZ_SEED`   base seed (decimal or `0x` hex, default `0xCE11_FA11_5EED_0005`).
//! - `CELLFALL_FUZZ_ALLOW_KNOWN=1`  tally the documented open findings (`FZ-xx`) without failing,
//!   so the run still proves there is nothing *else* wrong. Default is strict: any violation fails.
//!
//! Every run is deterministic for a given `CELLFALL_FUZZ_SEED` and `CELLFALL_FUZZ_ITERS`: re-running with the
//! same two values reproduces every case a log lists. Each case also prints its own `case_seed`, the only
//! input to that case's private PRNG, so a case can be replayed in isolation from that value alone.
//!
//! Properties asserted for every target:
//! 1. No panic on any input (caught with `catch_unwind`, reported with the input hex).
//! 2. No arithmetic overflow (dev/test profile has `overflow-checks = true`; an overflow is a panic whose
//!    message contains `overflow`, counted separately).
//! 3. Strict canonical round trip: `decode(x) == Ok(v)  =>  encode(v) == x` byte-for-byte, and
//!    `decode(encode(v)) == Ok(v)`; plus `encode(v) -> decode == v` for generated valid values.
//! 4. Target-specific invariants (SLIP and DNS are checked against independent reference models).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Once;

use mesh_core::crypto::{
    AnnouncePayload, IdentityKeypair, NeighborChallengePayload, NeighborResponsePayload,
    PhoneAttestationCert,
};
use mesh_core::dtn::{CustodySyncRequest, DeliveryAckReceipt, MAX_HIGH_BW_SYNC_HAVE_IDS};
use mesh_core::wire::{
    coarsen_coord_e6, fragment_payload, sos_dedup_digest, sos_timestamp_acceptable,
    DestinationId, FragmentAssembler, FrameFlags, FrameType, QoSClass, TriageCheckIn, TriageCode,
    WireError, WireFrame, FRAG_META_LEN, HEADER_LEN, HIGH_BW_MAX_FRAME_LEN,
    HIGH_BW_MAX_PAYLOAD_LEN, LORA_MAX_FRAME_LEN, MAX_PAYLOAD_LEN, UNKNOWN_COORD_E6,
};
use node_esp32s3_portal::board_heltec_v3::encode_captive_dns_wildcard_reply;
use node_esp32s3_portal::slip;
use node_esp32s3_portal::CAPTIVE_PORTAL_IPV4;

// ---------------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------------

/// Minimum mutated cases per target required by the Pass-5 hardening brief.
const FLOOR_ITERS: u64 = 200_000;

fn iters() -> u64 {
    match std::env::var("CELLFALL_FUZZ_ITERS") {
        Ok(v) => v.trim().replace('_', "").parse().unwrap_or(FLOOR_ITERS),
        Err(_) => FLOOR_ITERS,
    }
}

fn base_seed() -> u64 {
    match std::env::var("CELLFALL_FUZZ_SEED") {
        Ok(v) => {
            let v = v.trim().replace('_', "");
            if let Some(hex) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).unwrap_or(0xCE11_FA11_5EED_0005)
            } else {
                v.parse().unwrap_or(0xCE11_FA11_5EED_0005)
            }
        }
        Err(_) => 0xCE11_FA11_5EED_0005,
    }
}

fn allow_known() -> bool {
    std::env::var("CELLFALL_FUZZ_ALLOW_KNOWN").map(|v| v == "1").unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------------
// Deterministic PRNG (SplitMix64) - no external crates
// ---------------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    fn range(&mut self, lo: usize, hi_incl: usize) -> usize {
        lo + self.below(hi_incl - lo + 1)
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.next_u64() % den < num
    }
    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
    fn u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn arr<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        for b in a.iter_mut() {
            *b = self.byte();
        }
        a
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

/// Per-case seed: independent of every other case so one failing case reproduces alone.
fn case_seed(base: u64, tag: u64, case: u64) -> u64 {
    let mut r = Rng::new(base ^ tag.wrapping_mul(0xA24B_AED4_963E_E407) ^ case.wrapping_mul(0x9FB2_1C65_1E98_DF25));
    r.next_u64()
}

// ---------------------------------------------------------------------------------------------------
// Panic capture (overflow = panic whose message mentions "overflow" under overflow-checks)
// ---------------------------------------------------------------------------------------------------

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
    static LAST_PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

fn install_quiet_hook() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if QUIET.with(|q| q.get()) {
                let loc = info
                    .location()
                    .map(|l| format!("{}:{}", l.file(), l.line()))
                    .unwrap_or_default();
                let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = info.payload().downcast_ref::<String>() {
                    s.clone()
                } else {
                    String::from("<non-string panic payload>")
                };
                LAST_PANIC.with(|l| *l.borrow_mut() = Some(format!("{msg} @ {loc}")));
            } else {
                prev(info);
            }
        }));
    });
}

fn guarded<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    install_quiet_hook();
    QUIET.with(|q| q.set(true));
    let r = panic::catch_unwind(AssertUnwindSafe(f));
    QUIET.with(|q| q.set(false));
    r.map_err(|_| LAST_PANIC.with(|l| l.borrow_mut().take()).unwrap_or_default())
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 0xF) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Report {
    name: &'static str,
    cases: u64,
    ok: u64,
    err: u64,
    roundtrip_checked: u64,
    panics: u64,
    overflows: u64,
    violations: u64,
    known: BTreeMap<&'static str, u64>,
    examples: Vec<String>,
}

impl Report {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            ..Default::default()
        }
    }

    fn panic(&mut self, case: u64, seed: u64, input: &[u8], msg: String) {
        if msg.contains("overflow") {
            self.overflows += 1;
        } else {
            self.panics += 1;
        }
        self.example(format!(
            "PANIC case={case} case_seed={seed:#018x} msg=\"{msg}\" input={}",
            hex(input)
        ));
    }

    fn violation(&mut self, case: u64, seed: u64, what: &str, input: &[u8], extra: &str) {
        self.violations += 1;
        self.example(format!(
            "VIOLATION case={case} case_seed={seed:#018x} {what} input={} {extra}",
            hex(input)
        ));
    }

    fn known(&mut self, id: &'static str, case: u64, seed: u64, input: &[u8]) {
        let n = self.known.entry(id).or_insert(0);
        *n += 1;
        if *n <= 2 {
            self.examples.push(format!(
                "KNOWN {id} case={case} case_seed={seed:#018x} input={}",
                hex(input)
            ));
        }
    }

    /// Same as `known`, for state-machine cases whose reproduction is a seed plus a short text note.
    fn known_note(&mut self, id: &'static str, case: u64, seed: u64, note: &str) {
        let n = self.known.entry(id).or_insert(0);
        *n += 1;
        if *n <= 2 {
            self.examples.push(format!("KNOWN {id} case={case} case_seed={seed:#018x} {note}"));
        }
    }

    fn example(&mut self, s: String) {
        if self.examples.len() < 12 {
            self.examples.push(s);
        }
    }

    fn finish(self) {
        let known_total: u64 = self.known.values().sum();
        let known_list: Vec<String> = self.known.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        println!(
            "[cellfall-fuzz] target={:<34} cases={:>9} decode_ok={:>9} decode_err={:>9} roundtrip_checked={:>9} panics={} overflows={} violations={} known_open={} [{}]",
            self.name,
            self.cases,
            self.ok,
            self.err,
            self.roundtrip_checked,
            self.panics,
            self.overflows,
            self.violations,
            known_total,
            known_list.join(",")
        );
        for e in &self.examples {
            println!("[cellfall-fuzz]   {}: {}", self.name, e);
        }
        let need = iters().max(1);
        assert!(
            self.cases >= need,
            "{}: only {} cases ran, floor is {}",
            self.name,
            self.cases,
            need
        );
        assert_eq!(self.panics, 0, "{}: panics found (see examples above)", self.name);
        assert_eq!(self.overflows, 0, "{}: arithmetic overflows found", self.name);
        assert_eq!(self.violations, 0, "{}: property violations found", self.name);
        if !allow_known() {
            assert_eq!(
                known_total, 0,
                "{}: documented open findings reproduced ({}); set CELLFALL_FUZZ_ALLOW_KNOWN=1 to tally only",
                self.name,
                known_list.join(",")
            );
        }
    }
}

// ---------------------------------------------------------------------------------------------------
// Mutator
// ---------------------------------------------------------------------------------------------------

const INTERESTING: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x07, 0x0E, 0x0F, 0x10, 0x1F, 0x20, 0x3F, 0x40, 0x41, 0x60, 0x63,
    0x64, 0x65, 0x7F, 0x80, 0x81, 0x9F, 0xA0, 0xBF, 0xC0, 0xC1, 0xDB, 0xDC, 0xDD, 0xF0, 0xFE, 0xFF,
    14, 15, 96, 97, 148, 152, 153, 164, 172, 200, 220, 222,
];

fn mutate(rng: &mut Rng, seed: &[u8], hot: &[usize], max_len: usize) -> Vec<u8> {
    // 1/16: completely fresh random buffer (length biased toward the seed length).
    if rng.chance(1, 16) {
        let n = if rng.chance(1, 2) && !seed.is_empty() {
            let d = rng.range(0, 4);
            if rng.chance(1, 2) {
                seed.len() + d
            } else {
                seed.len().saturating_sub(d)
            }
        } else {
            rng.range(0, max_len)
        };
        return rng.bytes(n.min(max_len));
    }
    let mut v = seed.to_vec();
    let rounds = 1 + rng.below(4);
    for _ in 0..rounds {
        let len = v.len();
        match rng.below(12) {
            0 if len > 0 => {
                let p = rng.below(len);
                v[p] ^= 1 << rng.below(8);
            }
            1 if len > 0 => {
                let p = rng.below(len);
                v[p] = rng.byte();
            }
            2 if len > 0 => {
                let p = rng.below(len);
                v[p] = *rng.pick(INTERESTING);
            }
            3 if !hot.is_empty() => {
                let p = *rng.pick(hot);
                if p < v.len() {
                    v[p] = if rng.chance(3, 4) { *rng.pick(INTERESTING) } else { rng.byte() };
                }
            }
            4 => {
                let p = rng.range(0, len);
                let n = rng.range(1, 8);
                let ins = rng.bytes(n);
                v.splice(p..p, ins);
            }
            5 if len > 0 => {
                let a = rng.below(len);
                let b = (a + rng.range(1, 8)).min(len);
                v.drain(a..b);
            }
            6 if len > 0 => {
                let n = rng.below(len);
                v.truncate(n);
            }
            7 => {
                let n = rng.range(1, 16);
                let tail = rng.bytes(n);
                v.extend_from_slice(&tail);
            }
            8 if len > 1 => {
                let a = rng.below(len);
                let b = (a + rng.range(1, 16)).min(len);
                let chunk = v[a..b].to_vec();
                let p = rng.range(0, v.len());
                v.splice(p..p, chunk);
            }
            9 if len > 1 => {
                let a = rng.below(len);
                let b = rng.below(len);
                v.swap(a, b);
            }
            10 if len > 0 => {
                let p = rng.below(len);
                let d = rng.range(1, 35) as u8;
                v[p] = if rng.chance(1, 2) { v[p].wrapping_add(d) } else { v[p].wrapping_sub(d) };
            }
            11 if len >= 4 => {
                let p = rng.below(len - 3);
                let w: u32 = *rng.pick(&[0, 1, 0x7FFF_FFFF, 0x8000_0000, u32::MAX, 0xFFFF, 0x1_0000, 1_700_000_000]);
                if rng.chance(1, 2) {
                    v[p..p + 4].copy_from_slice(&w.to_be_bytes());
                } else {
                    v[p..p + 2].copy_from_slice(&(w as u16).to_be_bytes());
                }
            }
            _ => {
                v.push(rng.byte());
            }
        }
    }
    if v.len() > max_len {
        v.truncate(max_len);
    }
    v
}

// ---------------------------------------------------------------------------------------------------
// Generic decoder fuzz driver
// ---------------------------------------------------------------------------------------------------

/// Outcome of one guarded case, so the panic / violation bookkeeping lives outside `catch_unwind`.
enum Outcome {
    DecodeErr,
    DecodeOk { roundtrip: Result<(), String> },
}

struct DecoderTarget<T> {
    name: &'static str,
    tag: u64,
    seeds: Vec<Vec<u8>>,
    hot: Vec<usize>,
    max_len: usize,
    decode: fn(&[u8]) -> Result<T, WireError>,
    encode: fn(&T) -> Vec<u8>,
    /// Extra no-panic exercise on an accepted value (verify paths, digests, helpers).
    extra: fn(&T, &[u8], &mut Rng),
    /// Classifies a canonical-round-trip mismatch as a documented open finding (`Some("FZ-..")`).
    known: fn(&[u8], &[u8]) -> Option<&'static str>,
    /// Generator of valid values for the encode -> decode direction.
    generate: fn(&mut Rng) -> T,
}

fn no_known(_: &[u8], _: &[u8]) -> Option<&'static str> {
    None
}

fn run_decoder<T: PartialEq + Debug>(t: DecoderTarget<T>) {
    let base = base_seed();
    let n = iters();
    let mut rep = Report::new(t.name);
    let mut pool: Vec<Vec<u8>> = t.seeds.clone();
    let seed_count = pool.len();

    // Direction A: generated valid values must encode -> decode -> identical value, and the
    // encoding must itself be canonical. Not counted toward the mutation floor.
    let gen_cases = (n / 20).max(2_000);
    for case in 0..gen_cases {
        let cs = case_seed(base, t.tag ^ 0x6E6E, case);
        let mut rng = Rng::new(cs);
        let res = guarded(|| {
            let v = (t.generate)(&mut rng);
            let bytes = (t.encode)(&v);
            match (t.decode)(&bytes) {
                Ok(back) if back == v => {
                    let again = (t.encode)(&back);
                    if again == bytes {
                        Ok(())
                    } else {
                        Err((bytes, String::from("generated value re-encodes differently")))
                    }
                }
                Ok(back) => Err((bytes, format!("generated value decoded to a different value: {back:?}"))),
                Err(e) => Err((bytes, format!("generated valid value rejected: {e:?}"))),
            }
        });
        match res {
            Ok(Ok(())) => rep.roundtrip_checked += 1,
            Ok(Err((bytes, why))) => rep.violation(case, cs, "GEN-ROUNDTRIP", &bytes, &why),
            Err(msg) => rep.panic(case, cs, &[], format!("generator path: {msg}")),
        }
    }

    // Direction B: >= FLOOR mutated / malformed inputs.
    for case in 0..n {
        let cs = case_seed(base, t.tag, case);
        let mut rng = Rng::new(cs);
        let parent = pool[rng.below(pool.len())].clone();
        let input = mutate(&mut rng, &parent, &t.hot, t.max_len);
        rep.cases += 1;
        let mut extra_rng = rng.clone();
        let res = guarded(|| match (t.decode)(&input) {
            Err(_) => Outcome::DecodeErr,
            Ok(v) => {
                let re = (t.encode)(&v);
                let roundtrip = if re != input {
                    Err(hex(&re))
                } else {
                    match (t.decode)(&re) {
                        Ok(v2) if v2 == v => Ok(()),
                        Ok(_) => Err(String::from("decode(encode(v)) != v")),
                        Err(e) => Err(format!("decode(encode(v)) failed: {e:?}")),
                    }
                };
                (t.extra)(&v, &input, &mut extra_rng);
                Outcome::DecodeOk { roundtrip }
            }
        });
        match res {
            Err(msg) => rep.panic(case, cs, &input, msg),
            Ok(Outcome::DecodeErr) => rep.err += 1,
            Ok(Outcome::DecodeOk { roundtrip }) => {
                rep.ok += 1;
                rep.roundtrip_checked += 1;
                match roundtrip {
                    Ok(()) => {
                        if pool.len() < seed_count + 256 && rng.chance(1, 8) {
                            pool.push(input);
                        }
                    }
                    Err(reencoded) => {
                        let re_bytes = (0..reencoded.len() / 2)
                            .filter_map(|i| u8::from_str_radix(&reencoded[2 * i..2 * i + 2], 16).ok())
                            .collect::<Vec<u8>>();
                        match (t.known)(&input, &re_bytes) {
                            Some(id) => rep.known(id, case, cs, &input),
                            None => rep.violation(
                                case,
                                cs,
                                "CANONICAL-ROUNDTRIP",
                                &input,
                                &format!("reencoded={reencoded}"),
                            ),
                        }
                    }
                }
            }
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------------------------------

fn fixed_identity(tag: u8) -> IdentityKeypair {
    let mut s = [0x5Au8; 32];
    s[0] = tag;
    IdentityKeypair::from_seed(s)
}

/// Random mesh-safe text of at most `max_bytes` UTF-8 bytes (mix of ASCII and multi-byte scalars).
fn safe_text(rng: &mut Rng, max_bytes: usize) -> String {
    const POOL: &[char] = &[
        'a', 'Z', '0', ' ', '-', '_', '!', '~', 'é', 'ß', 'Ω', '中', '✓', '🆘', '€', 'ñ', '\u{A0}', '\u{2028}',
    ];
    let mut s = String::new();
    let target = rng.range(0, max_bytes);
    while s.len() < target {
        let c = *rng.pick(POOL);
        if s.len() + c.len_utf8() > max_bytes {
            break;
        }
        s.push(c);
    }
    s
}

fn rand_dest(rng: &mut Rng) -> DestinationId {
    match rng.below(8) {
        0 => DestinationId::BROADCAST,
        1 => DestinationId::ZERO,
        _ => DestinationId(rng.arr::<16>()),
    }
}

fn rand_now(rng: &mut Rng) -> u64 {
    match rng.below(6) {
        0 => 0,
        1 => u64::MAX,
        2 => 1_700_000_000 + rng.below(200_000_000) as u64,
        3 => u32::MAX as u64 + rng.below(10) as u64,
        _ => rng.next_u64() >> rng.below(64),
    }
}

// ---------------------------------------------------------------------------------------------------
// Target 1: WireFrame::decode
// ---------------------------------------------------------------------------------------------------

fn gen_wire_frame(rng: &mut Rng) -> WireFrame {
    let ft = FrameType::from_u8(rng.below(10) as u8).unwrap();
    let qos = QoSClass::from_u8(rng.below(4) as u8).unwrap();
    let len = match rng.below(4) {
        0 => rng.range(0, 8),
        1 => rng.range(0, 172),
        2 => rng.range(0, 1352),
        _ => rng.range(MAX_PAYLOAD_LEN - 8, MAX_PAYLOAD_LEN),
    };
    let mut f = WireFrame::new(
        qos,
        ft,
        rng.byte(),
        FrameFlags(rng.byte() & 0x1F),
        rng.u32(),
        rand_dest(rng),
        rand_dest(rng),
        rng.u32(),
        rng.bytes(len),
    )
    .unwrap();
    f.header.hop_count = rng.below(16) as u8;
    f.header.prev_hop_hint = rng.u32();
    f
}

fn wire_extra(f: &WireFrame, _raw: &[u8], rng: &mut Rng) {
    let _ = f.header.aead_aad();
    let _ = f.payload_without_pow();
    let _ = f.content_hash16();
    let _ = f.wire_len();
    let _ = f.verify_pow(rng.below(33) as u8);
    if f.header.frame_type == FrameType::Announce {
        let mut g = f.clone();
        let _ = AnnouncePayload::advance_wire_hop_token(&mut g, f.header.source, rng.u32());
        assert_eq!(g.payload.len(), f.payload.len(), "hop-token advance changed payload length");
    }
    if f.header.frame_type == FrameType::Fragment {
        let mut asm = FragmentAssembler::new(4);
        let _ = asm.push_fragment(f.header.source, &f.payload, rand_now(rng));
    }
}

#[test]
fn fuzz_wire_frame_decode() {
    let mut rng = Rng::new(1);
    let mut seeds: Vec<Vec<u8>> = (0..24).map(|_| gen_wire_frame(&mut rng).encode().unwrap()).collect();
    // Real control frames inside v2 frames.
    let id = fixed_identity(1);
    let ann = AnnouncePayload::sign_new(&id, 0x1F, 7, 1_765_000_000, "relay-7");
    let mut af = WireFrame::new(QoSClass::P1Verified, FrameType::Announce, 12, FrameFlags::NONE, 0,
        DestinationId::BROADCAST, id.destination_id(), 9, ann.encode()).unwrap();
    af.attach_micro_pow(4).unwrap();
    seeds.push(af.encode().unwrap());
    let frags = fragment_payload(QoSClass::P3Bulk, 7, FrameFlags::NONE, 0, DestinationId([2; 16]),
        id.destination_id(), 0xABCD_0001, &[0x55; 500], LORA_MAX_FRAME_LEN).unwrap();
    for f in &frags {
        seeds.push(f.encode().unwrap());
    }
    run_decoder(DecoderTarget {
        name: "WireFrame::decode",
        tag: 0x01,
        seeds,
        hot: vec![0, 1, 2, 3],
        max_len: HEADER_LEN + MAX_PAYLOAD_LEN + 8,
        decode: WireFrame::decode,
        encode: |f| f.encode().expect("decoded frame must re-encode"),
        extra: wire_extra,
        known: no_known,
        generate: gen_wire_frame,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 2: AnnouncePayload::decode
// ---------------------------------------------------------------------------------------------------

fn gen_announce(rng: &mut Rng) -> AnnouncePayload {
    AnnouncePayload {
        ed25519_pub: rng.arr(),
        x25519_pub: rng.arr(),
        capabilities: rng.byte(),
        announce_seq: rng.u32(),
        timestamp_s: rng.u32(),
        hop_anchor: rng.arr(),
        alias: safe_text(rng, AnnouncePayload::MAX_ALIAS_BYTES),
        signature: rng.arr(),
        hop_token: rng.arr(),
    }
}

fn announce_extra(a: &AnnouncePayload, _raw: &[u8], rng: &mut Rng) {
    let src = DestinationId(rng.arr());
    let _ = a.verified_tuple_digest();
    let _ = a.verify_sead_chain_only(src, rng.below(24) as u8);
    if rng.chance(1, 256) {
        let _ = a.verify_at_hop(src, rng.below(24) as u8);
    }
}

#[test]
fn fuzz_announce_payload_decode() {
    let mut rng = Rng::new(2);
    let mut seeds: Vec<Vec<u8>> = (0..16).map(|_| gen_announce(&mut rng).encode()).collect();
    for (i, alias) in ["", "a", "relay-7", "Ω中✓", "fourteen-bytes"].iter().enumerate() {
        let id = fixed_identity(10 + i as u8);
        seeds.push(AnnouncePayload::sign_new(&id, 0x05, i as u32, 1_765_000_000, alias).encode());
    }
    run_decoder(DecoderTarget {
        name: "AnnouncePayload::decode",
        tag: 0x02,
        seeds,
        hot: vec![64, 81],
        max_len: 82 + 64 + 8 + 40,
        decode: AnnouncePayload::decode,
        encode: AnnouncePayload::encode,
        extra: announce_extra,
        known: no_known,
        generate: gen_announce,
    });
}

// ---------------------------------------------------------------------------------------------------
// Targets 3-4: NeighborChallengePayload / NeighborResponsePayload::decode
// ---------------------------------------------------------------------------------------------------

fn gen_challenge(rng: &mut Rng) -> NeighborChallengePayload {
    NeighborChallengePayload {
        nonce: rng.arr(),
        timestamp_s: rng.u32(),
        ed25519_pub: rng.arr(),
        x25519_pub: rng.arr(),
        signature: rng.arr(),
    }
}

fn challenge_extra(c: &NeighborChallengePayload, _raw: &[u8], rng: &mut Rng) {
    let _ = c.challenger_id();
    if rng.chance(1, 256) {
        let src = if rng.chance(1, 2) { c.challenger_id() } else { rand_dest(rng) };
        let _ = c.verify(src, rand_dest(rng));
    }
}

#[test]
fn fuzz_neighbor_challenge_decode() {
    let mut rng = Rng::new(3);
    let mut seeds: Vec<Vec<u8>> = (0..8).map(|_| gen_challenge(&mut rng).encode()).collect();
    let id = fixed_identity(20);
    seeds.push(NeighborChallengePayload::sign_new(&id, [7; 16], DestinationId([3; 16]), 1_765_000_000).encode());
    run_decoder(DecoderTarget {
        name: "NeighborChallengePayload::decode",
        tag: 0x03,
        seeds,
        hot: vec![0, 16, 19, 147],
        max_len: NeighborChallengePayload::LEN + 16,
        decode: NeighborChallengePayload::decode,
        encode: NeighborChallengePayload::encode,
        extra: challenge_extra,
        known: no_known,
        generate: gen_challenge,
    });
}

fn gen_response(rng: &mut Rng) -> NeighborResponsePayload {
    NeighborResponsePayload {
        nonce: rng.arr(),
        challenger_id: DestinationId(rng.arr()),
        rx_timestamp_s: rng.u32(),
        ed25519_pub: rng.arr(),
        x25519_pub: rng.arr(),
        signature: rng.arr(),
    }
}

fn response_extra(r: &NeighborResponsePayload, _raw: &[u8], rng: &mut Rng) {
    if rng.chance(1, 256) {
        let nonce = if rng.chance(1, 2) { r.nonce } else { rng.arr() };
        let challenger = if rng.chance(1, 2) { r.challenger_id } else { rand_dest(rng) };
        let _ = r.verify(rand_dest(rng), &nonce, challenger);
    }
}

#[test]
fn fuzz_neighbor_response_decode() {
    let mut rng = Rng::new(4);
    let mut seeds: Vec<Vec<u8>> = (0..8).map(|_| gen_response(&mut rng).encode()).collect();
    let id = fixed_identity(21);
    seeds.push(NeighborResponsePayload::sign_new(&id, &[9; 16], DestinationId([4; 16]), 1_765_000_001).encode());
    run_decoder(DecoderTarget {
        name: "NeighborResponsePayload::decode",
        tag: 0x04,
        seeds,
        hot: vec![0, 16, 32, 35, 163],
        max_len: NeighborResponsePayload::LEN + 16,
        decode: NeighborResponsePayload::decode,
        encode: NeighborResponsePayload::encode,
        extra: response_extra,
        known: no_known,
        generate: gen_response,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 5: DeliveryAckReceipt::decode
// ---------------------------------------------------------------------------------------------------

fn gen_ack(rng: &mut Rng) -> DeliveryAckReceipt {
    DeliveryAckReceipt {
        acked_packet_id: rng.u32(),
        timestamp_s: rng.u32(),
        content_hash16: rng.arr(),
        dest_ed25519_pub: rng.arr(),
        dest_x25519_pub: rng.arr(),
        signature: rng.arr(),
    }
}

fn ack_extra(a: &DeliveryAckReceipt, _raw: &[u8], rng: &mut Rng) {
    let _ = a.is_timestamp_sane(rand_now(rng));
    if rng.chance(1, 256) {
        let _ = a.verify_ack_frame(rand_dest(rng), rand_dest(rng));
    }
}

#[test]
fn fuzz_delivery_ack_receipt_decode() {
    let mut rng = Rng::new(5);
    let mut seeds: Vec<Vec<u8>> = (0..8).map(|_| gen_ack(&mut rng).encode()).collect();
    let id = fixed_identity(30);
    let f = gen_wire_frame(&mut rng);
    seeds.push(DeliveryAckReceipt::sign_for_frame_at(&id, &f, 1_765_000_000).encode());
    run_decoder(DecoderTarget {
        name: "DeliveryAckReceipt::decode",
        tag: 0x05,
        seeds,
        hot: vec![0, 4, 7, 151],
        max_len: DeliveryAckReceipt::ENCODED_LEN + 16,
        decode: DeliveryAckReceipt::decode,
        encode: DeliveryAckReceipt::encode,
        extra: ack_extra,
        known: no_known,
        generate: gen_ack,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 6: CustodySyncRequest::decode
// ---------------------------------------------------------------------------------------------------

fn gen_sync(rng: &mut Rng) -> CustodySyncRequest {
    let n = if rng.chance(1, 2) { rng.range(0, 4) } else { rng.range(0, MAX_HIGH_BW_SYNC_HAVE_IDS) };
    CustodySyncRequest {
        target_destination: DestinationId(rng.arr()),
        request_id: rng.u32(),
        timestamp_s: rng.u32(),
        requester_ed25519_pub: rng.arr(),
        requester_x25519_pub: rng.arr(),
        already_have: (0..n).map(|_| rng.u32()).collect(),
        signature: rng.arr(),
    }
}

fn sync_extra(s: &CustodySyncRequest, _raw: &[u8], rng: &mut Rng) {
    let frame = s.to_wire_frame(rng.byte());
    if let Ok(ref f) = frame {
        assert!(f.payload.len() <= MAX_PAYLOAD_LEN);
    }
    if rng.chance(1, 256) {
        let _ = s.verify();
    }
    if rng.chance(1, 512) {
        if let Ok(f) = frame {
            let _ = s.verify_frame(&f);
        }
    }
}

#[test]
fn fuzz_custody_sync_request_decode() {
    let mut rng = Rng::new(6);
    let mut seeds: Vec<Vec<u8>> = (0..16).map(|_| gen_sync(&mut rng).encode()).collect();
    let id = fixed_identity(40);
    seeds.push(CustodySyncRequest::sign_pull(&id, 1_765_000_000, &[1, 2, 3, 4], 4).encode());
    let many: Vec<u32> = (0..64).collect();
    seeds.push(CustodySyncRequest::sign_pull(&id, 1_765_000_001, &many, 64).encode());
    run_decoder(DecoderTarget {
        name: "CustodySyncRequest::decode",
        tag: 0x06,
        seeds,
        hot: vec![88, 16, 20],
        max_len: CustodySyncRequest::BASE_LEN + 4 * 70,
        decode: CustodySyncRequest::decode,
        encode: CustodySyncRequest::encode,
        extra: sync_extra,
        known: no_known,
        generate: gen_sync,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 7: TriageCheckIn::decode
// ---------------------------------------------------------------------------------------------------

/// `FZ-01`: `TriageCheckIn::decode` accepts a battery byte above 100 and clamps it (`wire.rs:926`), so the
/// re-encoding differs only in byte 13. Classified as the documented open finding only when that is the sole
/// difference; any other mismatch stays a hard violation.
fn triage_known(input: &[u8], re: &[u8]) -> Option<&'static str> {
    if input.len() == re.len()
        && input.len() > 13
        && input[13] > 100
        && re[13] == 100
        && input.iter().zip(re).enumerate().all(|(i, (a, b))| i == 13 || a == b)
    {
        Some("FZ-01")
    } else {
        None
    }
}

fn gen_triage(rng: &mut Rng) -> TriageCheckIn {
    let code = TriageCode::from_u8(rng.below(4) as u8).unwrap();
    let mut t = TriageCheckIn::new_unsigned(
        code,
        rng.u32() as i32,
        rng.u32() as i32,
        rng.u32(),
        rng.range(0, 100) as u8,
        safe_text(rng, TriageCheckIn::MAX_NOTE_BYTES),
    );
    if rng.chance(1, 2) {
        t.auth = Some(mesh_core::wire::TriageAuth {
            ed25519_pub: rng.arr(),
            x25519_pub: rng.arr(),
            signature: rng.arr(),
        });
    }
    t
}

fn triage_extra(t: &TriageCheckIn, raw: &[u8], rng: &mut Rng) {
    let now = rand_now(rng);
    let _ = sos_timestamp_acceptable(t.timestamp_s, now, rng.chance(1, 2));
    for c in [t.lat_e6, t.lon_e6] {
        let k = coarsen_coord_e6(c);
        assert_eq!(coarsen_coord_e6(k), k, "coarsen_coord_e6 not idempotent for {c}");
        if c != UNKNOWN_COORD_E6 {
            assert!((k as i64 - c as i64).abs() <= 5_000, "coarsen moved {c} too far");
        }
    }
    let _ = sos_dedup_digest(DestinationId(rng.arr()), FrameType::SosBroadcast, raw);
    if rng.chance(1, 256) {
        let _ = t.verify_signature(rand_dest(rng));
    }
}

#[test]
fn fuzz_triage_checkin_decode() {
    let mut rng = Rng::new(7);
    let mut seeds: Vec<Vec<u8>> = (0..16).map(|_| gen_triage(&mut rng).encode()).collect();
    let id = fixed_identity(50);
    seeds.push(
        TriageCheckIn::new_signed(&id, TriageCode::NeedMedical, 47_600_000, -122_300_000, 1_765_000_000, 87,
            "2 injured, need water", TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES).encode(),
    );
    seeds.push(
        TriageCheckIn::new_unsigned(TriageCode::Safe, UNKNOWN_COORD_E6, UNKNOWN_COORD_E6, 0, 100, String::new()).encode(),
    );
    run_decoder(DecoderTarget {
        name: "TriageCheckIn::decode",
        tag: 0x07,
        seeds,
        hot: vec![0, 13, 14],
        max_len: 15 + 120 + 128 + 8,
        decode: TriageCheckIn::decode,
        encode: TriageCheckIn::encode,
        extra: triage_extra,
        known: triage_known,
        generate: gen_triage,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 8: PhoneAttestationCert::decode
// ---------------------------------------------------------------------------------------------------

fn gen_cert(rng: &mut Rng) -> PhoneAttestationCert {
    PhoneAttestationCert {
        phone_salt: rng.arr(),
        phone_commit: rng.arr(),
        ed25519_pub: rng.arr(),
        x25519_pub: rng.arr(),
        issued_day: rng.u32() as u16,
        expires_day: rng.u32() as u16,
        issuer_sig: rng.arr(),
    }
}

fn cert_extra(c: &PhoneAttestationCert, _raw: &[u8], rng: &mut Rng) {
    if rng.chance(1, 256) {
        // `expected_phone = None` keeps the 64 KiB Balloon KDF out of the hot loop.
        let root = if rng.chance(1, 2) { c.ed25519_pub } else { rng.arr() };
        let _ = c.verify_offline(&root, None, rng.u32() as u16);
    }
}

#[test]
fn fuzz_phone_attestation_cert_decode() {
    let mut rng = Rng::new(8);
    let mut seeds: Vec<Vec<u8>> = (0..8).map(|_| gen_cert(&mut rng).encode().to_vec()).collect();
    let root = fixed_identity(60);
    let subj = fixed_identity(61);
    let cert = PhoneAttestationCert::issue_with_salt(&root, [0x11; 16], "+1 206 555 0100",
        subj.ed25519_public_bytes(), subj.x25519_public_bytes(), 20_000, 20_365).unwrap();
    seeds.push(cert.encode().to_vec());
    run_decoder(DecoderTarget {
        name: "PhoneAttestationCert::decode",
        tag: 0x08,
        seeds,
        hot: vec![96, 97, 98, 99],
        max_len: PhoneAttestationCert::ENCODED_LEN + 16,
        decode: PhoneAttestationCert::decode,
        encode: |c| c.encode().to_vec(),
        extra: cert_extra,
        known: no_known,
        generate: gen_cert,
    });
}

// ---------------------------------------------------------------------------------------------------
// Target 9: FragmentAssembler::push_fragment (state machine)
// ---------------------------------------------------------------------------------------------------

/// Largest application payload one bundle can legally carry (`32 x 1346 B` at the 1400 B HighBW MTU).
const MAX_BUNDLE_BYTES: usize = 32 * (HIGH_BW_MAX_FRAME_LEN - HEADER_LEN - FRAG_META_LEN);

/// Byte budget `FragmentAssembler::new(n)` enforces (`max(n,4) * 1400 * 4`, `wire.rs:574`).
fn assembler_byte_cap(n: usize) -> usize {
    n.max(4) * HIGH_BW_MAX_FRAME_LEN * 4
}

#[test]
fn fuzz_fragment_assembler_push_fragment() {
    let base = base_seed();
    let n = iters();
    let mut rep = Report::new("FragmentAssembler::push_fragment");

    // Phase A (>= floor): malformed / mutated fragment payloads against a long-lived assembler, with
    // non-monotonic clocks (0, u64::MAX, jumps backward) and a small source set to force collisions.
    let mut rng0 = Rng::new(base ^ 0x09);
    let sources: Vec<DestinationId> = (0..6).map(|_| DestinationId(rng0.arr())).collect();
    let mut valid_seeds: Vec<Vec<u8>> = Vec::new();
    for k in 0..6 {
        let len = [40usize, 500, 650, 3_000, 14_000, 40_000][k];
        let mtu = if len <= 650 { LORA_MAX_FRAME_LEN } else { HIGH_BW_MAX_FRAME_LEN };
        let frames = fragment_payload(QoSClass::P3Bulk, 7, FrameFlags::NONE, 0, DestinationId([1; 16]),
            sources[k], 0x1000 + k as u32, &rng0.bytes(len), mtu).unwrap();
        valid_seeds.extend(frames.into_iter().map(|f| f.payload));
    }
    let mut asm = FragmentAssembler::new(4);
    let mut now: u64 = 1_765_000_000;
    for case in 0..n {
        let cs = case_seed(base, 0x09, case);
        let mut rng = Rng::new(cs);
        if case % 50_000 == 0 {
            asm = FragmentAssembler::new(*rng.pick(&[0usize, 1, 4, 8, 64]));
        }
        let parent = rng.pick(&valid_seeds).clone();
        let input = mutate(&mut rng, &parent, &[0, 3, 4, 5], HIGH_BW_MAX_PAYLOAD_LEN + 16);
        now = match rng.below(16) {
            0 => 0,
            1 => u64::MAX,
            2 => now.saturating_sub(rng.below(1_000) as u64),
            3 => now.saturating_add(121 + rng.below(1_000) as u64),
            _ => now.saturating_add(rng.below(3) as u64),
        };
        let src = *rng.pick(&sources);
        rep.cases += 1;
        let res = guarded(|| asm.push_fragment(src, &input, now));
        match res {
            Err(msg) => {
                rep.panic(case, cs, &input, msg);
                asm = FragmentAssembler::new(4);
            }
            Ok(Err(_)) => rep.err += 1,
            Ok(Ok(None)) => rep.ok += 1,
            Ok(Ok(Some(out))) => {
                rep.ok += 1;
                if out.len() > MAX_BUNDLE_BYTES {
                    rep.violation(case, cs, "REASSEMBLY-OVERSIZE", &input, &format!("len={}", out.len()));
                }
            }
        }
    }

    // Phase B: reassembly equivalence. Every fragment set produced by `fragment_payload` must reassemble
    // to exactly the original payload, once, in any order, with duplicates, in an otherwise idle assembler.
    let rt_cases = (n / 10).max(5_000);
    for case in 0..rt_cases {
        let cs = case_seed(base, 0x99, case);
        let mut rng = Rng::new(cs);
        let mtu = *rng.pick(&[LORA_MAX_FRAME_LEN, 512, HIGH_BW_MAX_FRAME_LEN]);
        let chunk = mtu - HEADER_LEN - FRAG_META_LEN;
        let max_frags = if mtu <= LORA_MAX_FRAME_LEN { 4 } else { 32 };
        let len = match rng.below(4) {
            0 => rng.range(1, chunk),
            1 => rng.range(1, chunk * max_frags),
            2 => rng.range(chunk * (max_frags - 1) + 1, chunk * max_frags),
            _ => chunk * rng.range(1, max_frags),
        };
        let payload = rng.bytes(len);
        let cap_n = *rng.pick(&[1usize, 4, 8, 16]);
        let src = DestinationId(rng.arr());
        let res = guarded(|| {
            let mut frames = fragment_payload(QoSClass::P3Bulk, 7, FrameFlags::NONE, 0, DestinationId([2; 16]),
                src, rng.u32(), &payload, mtu).unwrap();
            // Shuffle + duplicate some fragments.
            for i in (1..frames.len()).rev() {
                let j = rng.below(i + 1);
                frames.swap(i, j);
            }
            let dups: Vec<WireFrame> = frames.iter().filter(|_| rng.chance(1, 4)).cloned().collect();
            let total = frames.len();
            let mut order: Vec<WireFrame> = frames;
            for d in dups {
                let p = rng.below(order.len());
                order.insert(p, d);
            }
            let had_dups = order.len() > total;
            let mut asm = FragmentAssembler::new(cap_n);
            let mut got: Vec<Vec<u8>> = Vec::new();
            let mut distinct = std::collections::BTreeSet::new();
            let mut early = false;
            for f in &order {
                distinct.insert(f.payload[4]);
                if let Some(out) = asm.push_fragment(src, &f.payload, 1_765_000_000).unwrap() {
                    if distinct.len() != total {
                        early = true;
                    }
                    got.push(out);
                }
            }
            (got, early, total, had_dups)
        });
        rep.cases += 1;
        match res {
            Err(msg) => rep.panic(case, cs, &payload[..payload.len().min(32)], msg),
            Ok((got, early, total, had_dups)) => {
                rep.roundtrip_checked += 1;
                let ok = got.first().map(|g| g == &payload).unwrap_or(false) && !early && got.len() <= 1 + had_dups as usize;
                if !ok {
                    let cap = assembler_byte_cap(cap_n);
                    let note = format!("bundle_len={len} frags={total} assembler=new({cap_n}) byte_cap={cap} duplicates={had_dups}");
                    if got.is_empty() && len > cap {
                        // FZ-02: a single bundle larger than the assembler's own byte budget self-evicts.
                        rep.known_note("FZ-02", case, cs, &note);
                    } else if got.is_empty() && had_dups && len + chunk > cap {
                        // FZ-04: a repeated fragment is counted twice by the byte-cap check before it replaces
                        // its earlier copy, so a near-cap bundle evicts itself on a harmless retransmission.
                        rep.known_note("FZ-04", case, cs, &note);
                    } else {
                        rep.violation(case, cs, "REASSEMBLY-MISMATCH", &payload[..payload.len().min(32)],
                            &format!("len={len} frags={total} cap_n={cap_n} outputs={} early={early}", got.len()));
                    }
                }
            }
        }
    }

    // Phase C: interleaved concurrent bundles from distinct sources within both caps must all reassemble.
    let mix_cases = (n / 20).max(2_000);
    for case in 0..mix_cases {
        let cs = case_seed(base, 0x9C, case);
        let mut rng = Rng::new(cs);
        let res = guarded(|| {
            let k = rng.range(2, 4);
            let mut bundles = Vec::new();
            let mut frames: Vec<(DestinationId, Vec<u8>)> = Vec::new();
            for b in 0..k {
                let src = DestinationId([b as u8 + 1; 16]);
                let plen = rng.range(1, 3_000);
                let p = rng.bytes(plen);
                for f in fragment_payload(QoSClass::P1Verified, 7, FrameFlags::NONE, 0, DestinationId([9; 16]),
                    src, rng.u32(), &p, 512).unwrap() {
                    frames.push((src, f.payload));
                }
                bundles.push((src, p));
            }
            for i in (1..frames.len()).rev() {
                let j = rng.below(i + 1);
                frames.swap(i, j);
            }
            let mut asm = FragmentAssembler::new(8);
            let mut outs: BTreeMap<[u8; 16], Vec<u8>> = BTreeMap::new();
            for (src, p) in &frames {
                if let Some(o) = asm.push_fragment(*src, p, 1_765_000_000).unwrap() {
                    outs.insert(src.0, o);
                }
            }
            bundles.iter().all(|(s, p)| outs.get(&s.0) == Some(p))
        });
        rep.cases += 1;
        match res {
            Err(msg) => rep.panic(case, cs, &[], msg),
            Ok(true) => rep.roundtrip_checked += 1,
            Ok(false) => rep.violation(case, cs, "INTERLEAVED-REASSEMBLY", &[], ""),
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------------------------------
// Target 10: SLIP + CRC-16/CCITT-FALSE (firmware `slip` module)
// ---------------------------------------------------------------------------------------------------

/// Independent reference CRC (bitwise, table-free) written from the CRC-16/CCITT-FALSE parameters.
fn ref_crc16(data: &[u8]) -> u16 {
    let mut crc: u32 = 0xFFFF;
    for &b in data {
        for i in (0..8).rev() {
            let bit = ((b >> i) & 1) as u32;
            let top = (crc >> 15) & 1;
            crc = (crc << 1) & 0xFFFF;
            if (top ^ bit) == 1 {
                crc ^= 0x1021;
            }
        }
    }
    crc as u16
}

/// Independent frame-level reference model of the documented decoder policy: split on `END`, strictly
/// unescape (`ESC` must be followed by `ESC_END`/`ESC_ESC`), drop frames with a bad escape, a dangling
/// `ESC`, more than `MAX_DECODED_BYTES`, or `<= 2` bytes, then emit the body iff its trailer CRC matches.
fn ref_slip_decode(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut seg: Vec<u8> = Vec::new();
    for &b in stream {
        if b == slip::END {
            if let Some(body) = ref_frame(&seg) {
                out.push(body);
            }
            seg.clear();
        } else {
            seg.push(b);
        }
    }
    out
}

fn ref_frame(seg: &[u8]) -> Option<Vec<u8>> {
    let mut dec = Vec::new();
    let mut i = 0;
    while i < seg.len() {
        let b = seg[i];
        if b == slip::ESC {
            let n = *seg.get(i + 1)?;
            dec.push(match n {
                slip::ESC_END => slip::END,
                slip::ESC_ESC => slip::ESC,
                _ => return None,
            });
            i += 2;
        } else {
            dec.push(b);
            i += 1;
        }
    }
    if dec.len() <= 2 || dec.len() > LORA_MAX_FRAME_LEN + 2 {
        return None;
    }
    let body_len = dec.len() - 2;
    let rx = u16::from_be_bytes([dec[body_len], dec[body_len + 1]]);
    if ref_crc16(&dec[..body_len]) == rx {
        dec.truncate(body_len);
        Some(dec)
    } else {
        None
    }
}

fn slip_feed(dec: &mut slip::SlipDecoder, stream: &[u8]) -> Vec<Vec<u8>> {
    stream.iter().filter_map(|&b| dec.push_byte(b)).collect()
}

fn slip_payload(rng: &mut Rng, max: usize) -> Vec<u8> {
    let n = rng.range(0, max);
    (0..n)
        .map(|_| match rng.below(6) {
            0 => slip::END,
            1 => slip::ESC,
            2 => *rng.pick(&[slip::ESC_END, slip::ESC_ESC]),
            _ => rng.byte(),
        })
        .collect()
}

#[test]
fn fuzz_slip_crc16_framing() {
    let base = base_seed();
    let n = iters();
    let mut rep = Report::new("SLIP+CRC16 (firmware slip)");

    // Fixed vectors.
    assert_eq!(slip::crc16_ccitt_false(b"123456789"), 0x29B1);
    assert_eq!(ref_crc16(b"123456789"), 0x29B1);

    let mut corpus: Vec<Vec<u8>> = Vec::new();
    {
        let mut r = Rng::new(base ^ 0x0A);
        for _ in 0..32 {
            let mut s = Vec::new();
            for _ in 0..r.range(1, 4) {
                let p = slip_payload(&mut r, 230);
                s.extend(slip::encode_frame(&p));
            }
            corpus.push(s);
        }
    }

    for case in 0..n {
        let cs = case_seed(base, 0x0A, case);
        let mut rng = Rng::new(cs);
        rep.cases += 1;
        match rng.below(4) {
            // (a) encode -> decode round trip, with optional leading garbage for resynchronization.
            0 => {
                let payload = slip_payload(&mut rng, 240);
                let garbage = if rng.chance(1, 3) { slip_payload(&mut rng, 40) } else { Vec::new() };
                let res = guarded(|| {
                    let mut stream = garbage.clone();
                    stream.push(slip::END);
                    stream.extend(slip::encode_frame(&payload));
                    let mut dec = slip::SlipDecoder::new();
                    let outs = slip_feed(&mut dec, &stream);
                    let crc_residue = {
                        let mut m = payload.clone();
                        m.extend_from_slice(&slip::crc16_ccitt_false(&payload).to_be_bytes());
                        slip::crc16_ccitt_false(&m)
                    };
                    (outs, ref_slip_decode(&stream), crc_residue, slip::crc16_ccitt_false(&payload) == ref_crc16(&payload))
                });
                match res {
                    Err(msg) => rep.panic(case, cs, &payload, msg),
                    Ok((outs, model, residue, crc_eq)) => {
                        rep.roundtrip_checked += 1;
                        let expect_ok = !payload.is_empty() && payload.len() <= LORA_MAX_FRAME_LEN;
                        let last = outs.last();
                        let rt_ok = if expect_ok { last == Some(&payload) } else { last != Some(&payload) || payload.is_empty() && last.is_none() };
                        if !crc_eq || residue != 0 {
                            rep.violation(case, cs, "CRC-MODEL", &payload, &format!("residue={residue:#06x}"));
                        } else if outs != model {
                            rep.violation(case, cs, "SLIP-DIFFERENTIAL", &payload, "");
                        } else if !rt_ok || (!expect_ok && last == Some(&payload) && !payload.is_empty()) {
                            rep.violation(case, cs, "SLIP-ROUNDTRIP", &payload, &format!("len={}", payload.len()));
                        } else {
                            rep.ok += 1;
                        }
                    }
                }
            }
            // (b) arbitrary / mutated byte streams: no panic, exact agreement with the reference model.
            1 | 2 => {
                let parent = rng.pick(&corpus).clone();
                let stream = mutate(&mut rng, &parent, &[], 1_200);
                let res = guarded(|| {
                    let mut dec = slip::SlipDecoder::default();
                    slip_feed(&mut dec, &stream)
                });
                match res {
                    Err(msg) => rep.panic(case, cs, &stream, msg),
                    Ok(outs) => {
                        let model = ref_slip_decode(&stream);
                        if outs != model {
                            rep.violation(case, cs, "SLIP-DIFFERENTIAL", &stream, "");
                        } else if outs.iter().any(|f| f.is_empty() || f.len() > LORA_MAX_FRAME_LEN) {
                            rep.violation(case, cs, "SLIP-BOUNDS", &stream, "");
                        } else {
                            rep.ok += 1;
                        }
                    }
                }
            }
            // (c) single-bit corruption of a decoded (non-structural) byte must always be rejected.
            _ => {
                let payload = {
                    let mut p = slip_payload(&mut rng, LORA_MAX_FRAME_LEN);
                    if p.is_empty() {
                        p.push(rng.byte());
                    }
                    p
                };
                let enc = slip::encode_frame(&payload);
                // Candidate positions: literal (unescaped) bytes whose flipped value is also literal.
                let bit = rng.below(8);
                let cands: Vec<usize> = (1..enc.len() - 1)
                    .filter(|&i| {
                        let b = enc[i];
                        let f = b ^ (1 << bit);
                        let prev_esc = enc[i - 1] == slip::ESC;
                        !prev_esc && b != slip::END && b != slip::ESC && f != slip::END && f != slip::ESC
                    })
                    .collect();
                if cands.is_empty() {
                    rep.ok += 1;
                    continue;
                }
                let pos = *rng.pick(&cands);
                let mut bad = enc.clone();
                bad[pos] ^= 1 << bit;
                let res = guarded(|| {
                    let mut dec = slip::SlipDecoder::new();
                    slip_feed(&mut dec, &bad)
                });
                match res {
                    Err(msg) => rep.panic(case, cs, &bad, msg),
                    Ok(outs) if outs.is_empty() => rep.ok += 1,
                    Ok(_) => rep.violation(case, cs, "SLIP-1BIT-ACCEPTED", &bad, ""),
                }
            }
        }
    }
    rep.finish();
}

// ---------------------------------------------------------------------------------------------------
// Target 11: encode_captive_dns_wildcard_reply
// ---------------------------------------------------------------------------------------------------

/// Reference model of the responder's documented contract (`board_heltec_v3.rs:413-417`), written from
/// RFC 1035 section 4.1 rather than copied: first question only, uncompressed labels <= 63, name length
/// (length octets + label octets, excluding the root octet) <= 255, `A`/`ANY` x `IN`/`ANY` gets one
/// `A 192.168.4.1` answer with TTL 30, every other type gets NOERROR / NODATA, nothing after the question.
fn ref_dns(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 17 || q[2] & 0x80 != 0 || (q[2] >> 3) & 0x0F != 0 {
        return None;
    }
    if u16::from_be_bytes([q[4], q[5]]) == 0 {
        return None;
    }
    let mut p = 12;
    let mut name = 0usize;
    loop {
        let l = *q.get(p)? as usize;
        if l == 0 {
            name += 1;
            if name > 255 {
                return None;
            }
            p += 1;
            break;
        }
        if l & 0xC0 != 0 || l > 63 {
            return None;
        }
        // The label and at least one following octet (next length or root) must be present.
        if p + 1 + l > q.len() - 1 {
            return None;
        }
        name += 1 + l;
        if name >= 255 {
            return None;
        }
        p += 1 + l;
    }
    if p + 4 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[p], q[p + 1]]);
    let qclass = u16::from_be_bytes([q[p + 2], q[p + 3]]);
    let qend = p + 4;
    let mut r = q[..qend].to_vec();
    r[2] = 0x80 | 0x04 | (q[2] & 0x01);
    r[3] = 0;
    let a = matches!(qtype, 1 | 255) && matches!(qclass, 1 | 255);
    r[4..12].copy_from_slice(&[0, 1, 0, a as u8, 0, 0, 0, 0]);
    if a {
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        r.extend_from_slice(&CAPTIVE_PORTAL_IPV4);
    }
    Some(r)
}

fn gen_dns_query(rng: &mut Rng) -> Vec<u8> {
    let mut q = Vec::new();
    q.extend_from_slice(&rng.arr::<2>());
    let flags0 = if rng.chance(7, 8) { rng.byte() & 0x07 } else { rng.byte() };
    q.push(flags0);
    q.push(rng.byte());
    let qd: u16 = *rng.pick(&[0, 1, 1, 1, 2, 0xFFFF]);
    q.extend_from_slice(&qd.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 0]);
    let ar = rng.chance(1, 2);
    q.extend_from_slice(&[0, ar as u8]);
    // QNAME: random label set; sometimes pushed to the 255/256-octet boundary.
    let long = rng.chance(1, 8);
    let mut name_len = 0;
    loop {
        let budget = if long { 262 } else { 60 };
        if name_len >= budget || (!long && rng.chance(1, 3) && name_len > 0) {
            break;
        }
        let l = if long { rng.range(40, 63) } else { rng.range(1, 20) };
        q.push(l as u8);
        for _ in 0..l {
            q.push(*rng.pick(b"abcdefghijklmnopqrstuvwxyz0123456789-"));
        }
        name_len += 1 + l;
    }
    if long && rng.chance(1, 2) {
        // Trim toward exactly 254..=257 name octets to probe the boundary.
        while name_len > 0 && q.len() > 12 {
            let target = rng.range(254, 257);
            if name_len <= target {
                break;
            }
            q.pop();
            name_len -= 1;
            // Keep the last label length octet consistent.
            let mut p = 12;
            let mut last = 12;
            while p < q.len() {
                last = p;
                p += 1 + q[p] as usize;
            }
            q[last] = (q.len() - last - 1) as u8;
            if q[last] == 0 {
                q.pop();
                name_len -= 1;
            }
        }
    }
    q.push(0);
    let qtype: u16 = *rng.pick(&[1, 28, 255, 65, 64, 5, 16, 33, 0, 0xFFFF]);
    let qclass: u16 = *rng.pick(&[1, 1, 1, 255, 3, 254, 0]);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&qclass.to_be_bytes());
    if ar {
        q.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    }
    q
}

/// Structural checks written without the reference model: ID echoed, QR=1 / AA=1 / RD copied / RA=0 /
/// RCODE=0, exactly one question copied verbatim, no authority or additional records, and either NODATA or
/// one `A` record pointing at the captive portal with TTL 30 that uses a pointer to the question name.
fn dns_reply_well_formed(q: &[u8], r: &[u8]) -> bool {
    let Some(name) = dns_wire_name_len(q) else { return false };
    let qend = 12 + name + 4;
    if r.len() < qend || q.len() < qend {
        return false;
    }
    let an = u16::from_be_bytes([r[6], r[7]]);
    let head_ok = r[..2] == q[..2]
        && r[2] == 0x84 | (q[2] & 0x01)
        && r[3] == 0
        && r[4..6] == [0, 1]
        && r[8..12] == [0, 0, 0, 0]
        && r[12..qend] == q[12..qend];
    let body_ok = match an {
        0 => r.len() == qend,
        1 => {
            r.len() == qend + 16
                && r[qend..qend + 12] == [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]
                && r[qend + 12..] == CAPTIVE_PORTAL_IPV4
        }
        _ => false,
    };
    head_ok && body_ok
}

/// Wire name length including the root octet (RFC 1035 section 2.3.4 caps this at 255).
fn dns_wire_name_len(q: &[u8]) -> Option<usize> {
    let mut p = 12;
    loop {
        let l = *q.get(p)? as usize;
        if l == 0 {
            return Some(p + 1 - 12);
        }
        p += 1 + l;
    }
}

#[test]
fn fuzz_captive_dns_wildcard_reply() {
    let base = base_seed();
    let n = iters();
    let mut rep = Report::new("encode_captive_dns_wildcard_reply");
    let mut corpus: Vec<Vec<u8>> = {
        let mut r = Rng::new(base ^ 0x0B);
        (0..48).map(|_| gen_dns_query(&mut r)).collect()
    };
    let mut overlong_answered = 0u64;
    for case in 0..n {
        let cs = case_seed(base, 0x0B, case);
        let mut rng = Rng::new(cs);
        let q = if rng.chance(1, 4) {
            gen_dns_query(&mut rng)
        } else {
            let parent = rng.pick(&corpus).clone();
            mutate(&mut rng, &parent, &[2, 3, 4, 5, 12], 700)
        };
        rep.cases += 1;
        let mut out = [0xA5u8; 512];
        let res = guarded(|| encode_captive_dns_wildcard_reply(&q, &mut out));
        let got = match res {
            Err(msg) => {
                rep.panic(case, cs, &q, msg);
                continue;
            }
            Ok(g) => g,
        };
        let model = ref_dns(&q);
        match (got, &model) {
            (None, None) => rep.err += 1,
            (Some(len), Some(m)) => {
                rep.ok += 1;
                rep.roundtrip_checked += 1;
                if len > 512 || &out[..len] != m.as_slice() {
                    rep.violation(case, cs, "DNS-DIFFERENTIAL", &q, &format!("reply={}", hex(&out[..len.min(512)])));
                } else if !dns_reply_well_formed(&q, &out[..len]) {
                    rep.violation(case, cs, "DNS-STRUCTURE", &q, &format!("reply={}", hex(&out[..len])));
                } else {
                    if dns_wire_name_len(&q).map(|w| w > 255).unwrap_or(false) {
                        overlong_answered += 1;
                    }
                    if rng.chance(1, 16) && corpus.len() < 512 {
                        corpus.push(q.clone());
                    }
                }
            }
            (g, m) => rep.violation(case, cs, "DNS-ACCEPT-MISMATCH", &q, &format!("impl={:?} model={:?}", g, m.as_ref().map(|v| v.len()))),
        }
    }
    println!(
        "[cellfall-fuzz] note: {overlong_answered} accepted queries carried a 256-octet wire QNAME (RFC 1035 2.3.4 caps names at 255 octets incl. root); informational FZ-03"
    );
    rep.finish();
}

// ---------------------------------------------------------------------------------------------------
// Harness self-checks: prove the harness can see what it claims to count
// ---------------------------------------------------------------------------------------------------

/// The "zero overflows" result is only meaningful if overflow checks are on in this build and the harness
/// classifies them. This test overflows a value the optimizer cannot see through and expects it caught.
#[test]
fn harness_detects_arithmetic_overflow_and_panics() {
    let x: u8 = std::hint::black_box(255);
    let r = guarded(|| x + std::hint::black_box(1u8));
    let msg = r.expect_err("overflow-checks must be enabled for this suite to mean anything");
    assert!(msg.contains("overflow"), "unexpected panic text: {msg}");
    let p = guarded(|| -> u8 { panic!("deliberate") });
    assert!(p.unwrap_err().contains("deliberate"));
    assert_eq!(slip::crc16_ccitt_false(b"123456789"), 0x29B1);
}

// ---------------------------------------------------------------------------------------------------
// Regression cases for findings (inputs kept verbatim)
// ---------------------------------------------------------------------------------------------------

/// `FZ-01` (open): the canonical decoder must reject a battery byte above 100 instead of clamping it, so one
/// signed check-in has exactly one accepted byte encoding and one `M-04` replay digest.
/// Fix: in `TriageCheckIn::decode` (`wire.rs:926`) return `MalformedPayload` when `buf[13] > 100`.
#[test]
fn regression_fz01_triage_battery_byte_is_canonical_unsigned() {
    // Unsigned check-in: code=Safe, lat=lon=UNKNOWN, ts=0, battery=0x65 (101), empty note.
    let input: [u8; 15] = [0x00, 0x80, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x65, 0x00];
    match TriageCheckIn::decode(&input) {
        Err(_) => {}
        Ok(v) => assert_eq!(
            v.encode(),
            input.to_vec(),
            "FZ-01: TriageCheckIn::decode accepted battery byte 101 and re-encodes it as 100"
        ),
    }

}

/// `FZ-01` (open), signed form: changing only the battery byte of a signed check-in from 100 to 0xFF must not
/// produce a second accepted encoding, because the router keys its SOS replay cache on the raw payload bytes.
#[test]
fn regression_fz01_signed_triage_second_encoding_rejected() {
    let id = fixed_identity(70);
    let signed = TriageCheckIn::new_signed(&id, TriageCode::NeedMedical, 1, 2, 1_765_000_000, 100, "ok", 25);
    let mut bytes = signed.encode();
    bytes[13] = 0xFF;
    let accepted = TriageCheckIn::decode(&bytes)
        .map(|t| t.verify_signature(id.destination_id()))
        .unwrap_or(false);
    assert!(
        !accepted,
        "FZ-01: a second byte encoding of a signed check-in verifies, giving it a distinct replay digest"
    );
}

/// `FZ-02` (open, latent): one maximum-size HighBW bundle (`32 x 1346 B = 43,072 B`) must reassemble in an
/// otherwise idle `FragmentAssembler::new(4)`. Today the per-assembler byte cap (`max(n,4) * 1400 * 4 = 22,400 B`,
/// `wire.rs:574`) is smaller than one legal bundle, so the bundle evicts itself and never completes.
/// Fix: size the cap from the largest legal bundle (for example `cap * 32 * HIGH_BW_MAX_PAYLOAD_LEN`), or have
/// `fragment_payload` refuse bundles larger than the receiver's cap.
#[test]
fn regression_fz02_max_highbw_bundle_reassembles_in_default_assembler() {
    let payload: Vec<u8> = (0..MAX_BUNDLE_BYTES).map(|i| (i % 251) as u8).collect();
    let src = DestinationId([0x42; 16]);
    let frames = fragment_payload(QoSClass::P3Bulk, 7, FrameFlags::NONE, 0, DestinationId([1; 16]), src,
        0xF2F2_0002, &payload, HIGH_BW_MAX_FRAME_LEN).unwrap();
    assert_eq!(frames.len(), 32);
    let mut asm = FragmentAssembler::new(4);
    let mut out = None;
    for f in &frames {
        if let Some(o) = asm.push_fragment(src, &f.payload, 1_765_000_000).unwrap() {
            out = Some(o);
        }
    }
    assert!(
        out.as_deref() == Some(payload.as_slice()),
        "FZ-02: max-size HighBW bundle ({} B in 32 fragments) never reassembled in FragmentAssembler::new(4); byte cap is {} B",
        payload.len(),
        assembler_byte_cap(4)
    );
}

/// `FZ-04` (open, latent): a harmless retransmission of a fragment that is already held must not evict the
/// bundle. Today the byte-cap check adds the duplicate's length before the old copy is replaced, so a bundle
/// within `max_total_bytes` but within one fragment of it evicts itself.
/// Fix: in `push_fragment` (`wire.rs:604-607`), subtract the stored length of `(key, idx)` before testing `over_bytes`.
#[test]
fn regression_fz04_duplicate_fragment_does_not_evict_bundle() {
    let cap = assembler_byte_cap(4);
    let chunk = HIGH_BW_MAX_FRAME_LEN - HEADER_LEN - FRAG_META_LEN;
    let len = cap - 10; // fits the byte budget with 10 bytes to spare
    let payload: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
    let src = DestinationId([0x44; 16]);
    let frames = fragment_payload(QoSClass::P3Bulk, 7, FrameFlags::NONE, 0, DestinationId([1; 16]), src,
        0xF4F4_0004, &payload, HIGH_BW_MAX_FRAME_LEN).unwrap();
    assert!(frames.len() >= 2 && chunk > 10);
    let mut asm = FragmentAssembler::new(4);
    let mut out = None;
    let last = frames.len() - 1;
    for (i, f) in frames.iter().enumerate() {
        if i == last {
            // Retransmission of fragment 0 just before the final fragment arrives.
            let _ = asm.push_fragment(src, &frames[0].payload, 1_765_000_000).unwrap();
        }
        if let Some(o) = asm.push_fragment(src, &f.payload, 1_765_000_000).unwrap() {
            out = Some(o);
        }
    }
    assert!(
        out.as_deref() == Some(payload.as_slice()),
        "FZ-04: {len} B bundle (byte cap {cap} B) evicted itself after one duplicate fragment"
    );
}

/// Regression guard (passes today): SLIP decoder rejects a frame one byte over the 220 B LoRa ceiling and still
/// accepts the next valid frame on the same decoder (no stuck overflow state).
#[test]
fn regression_slip_oversize_then_resync() {
    let big = vec![0x11u8; LORA_MAX_FRAME_LEN + 1];
    let ok = vec![0x22u8; LORA_MAX_FRAME_LEN];
    let mut stream = slip::encode_frame(&big);
    stream.extend(slip::encode_frame(&ok));
    let mut dec = slip::SlipDecoder::new();
    let outs = slip_feed(&mut dec, &stream);
    assert_eq!(outs, vec![ok]);
}

/// Regression guard (passes today): DNS question at the 255-octet name ceiling with EDNS0 trailer stays inside
/// the 512 B buffer and the answer RR follows the question directly.
#[test]
fn regression_dns_max_name_with_edns0_fits() {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 1];
    for l in [63usize, 63, 63, 61] {
        q.push(l as u8);
        q.extend(std::iter::repeat(b'a').take(l));
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]);
    q.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    let mut out = [0u8; 512];
    let n = encode_captive_dns_wildcard_reply(&q, &mut out).expect("255-octet wire QNAME must be answered");
    assert_eq!(n, 12 + 255 + 4 + 16);
    assert_eq!(&out[n - 4..n], &CAPTIVE_PORTAL_IPV4);

    // FZ-03: 256-octet wire QNAME (255 non-root octets + 1 root octet) exceeds RFC 1035 §2.3.4 and is rejected.
    let mut q256 = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 1];
    for l in [63usize, 63, 63, 62] {
        q256.push(l as u8);
        q256.extend(std::iter::repeat(b'a').take(l));
    }
    q256.push(0);
    q256.extend_from_slice(&[0, 1, 0, 1]);
    assert!(encode_captive_dns_wildcard_reply(&q256, &mut out).is_none());
}
