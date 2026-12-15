import fs from "node:fs";
import assert from "node:assert/strict";

// Gate G4 interop check against the RELEASE `dist/mesh_wasm.wasm` (built by `build_portal.sh`).
// Prints one PASS/FAIL line per check and exits non-zero if any check fails. Uses only exports that ship in
// the release cdylib (no `cfg(test)` exports, `N-11`).

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`PASS: ${name}`);
  } catch (err) {
    failures += 1;
    console.log(`FAIL: ${name}: ${err && err.message ? err.message : String(err)}`);
  }
}

let wasm;
try {
  const wasmBytes = fs.readFileSync(new URL("./dist/mesh_wasm.wasm", import.meta.url));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  wasm = instance.exports;
} catch (err) {
  console.log(`FAIL: load dist/mesh_wasm.wasm: ${err && err.message ? err.message : String(err)}`);
  process.exit(1);
}
const mem = wasm.memory;

function allocWrite(bytes) {
  const ptr = wasm.wasm_alloc(Math.max(bytes.length, 1));
  if (bytes.length > 0) {
    new Uint8Array(mem.buffer, ptr, bytes.length).set(bytes);
  }
  return ptr;
}
function readSlice(ptr, len) {
  return new Uint8Array(mem.buffer.slice(ptr, ptr + len));
}
function u32le(b) {
  return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
}
function hexOf(bytes) {
  return Array.from(bytes, (v) => v.toString(16).padStart(2, "0")).join("");
}

// Shared fixtures (identities, frames) filled in by the checks below.
const aliceSeed = wasm.wasm_alloc(32);
const aliceDest = wasm.wasm_alloc(16);
const aliceEd = wasm.wasm_alloc(32);
const aliceX = wasm.wasm_alloc(32);
const bobSeed = allocWrite(new Uint8Array(32).fill(42));
const bobDest = wasm.wasm_alloc(16);
const bobEd = wasm.wasm_alloc(32);
const bobX = wasm.wasm_alloc(32);
const mallorySeed = allocWrite(new Uint8Array(32).fill(0x99));
const malloryDest = wasm.wasm_alloc(16);
const malloryEd = wasm.wasm_alloc(32);
const malloryX = wasm.wasm_alloc(32);
const ephemPtr = allocWrite(new Uint8Array(32).fill(7));
const pktIdOut = wasm.wasm_alloc(4);
const ptOut = wasm.wasm_alloc(512);
const msgBytes = new TextEncoder().encode("WASM Wire v2 KCI-Signed Captive-Portal E2EE Checked!");
const msgPtr = allocWrite(msgBytes);
const frameOut = wasm.wasm_alloc(512);
let frameLen = -1;
let pktId = 0;
let sos1Len = -1;

// 0. Wire v2 constants (`L-07`, `H-3`) and release export surface (`N-11`, `L-26`)
check("L-07/H-3 Wire v2 constants (16-bit frame PoW, 18-bit SMS PoW, 48B hdr, 164B cert, 152B ACK)", () => {
  assert.equal(wasm.wasm_default_pow_bits(), 16, "Expected 16-bit DEFAULT_PUBLIC_POW_BITS");
  assert.equal(wasm.wasm_default_sms_pow_bits(), 18, "Expected 18-bit DEFAULT_SMS_POW_BITS (H-3)");
  assert.equal(wasm.wasm_wire_header_len(), 48, "Expected 48-byte Wire v2 header");
  assert.equal(wasm.wasm_phone_cert_len(), 164, "Expected 164-byte salted PhoneAttestationCert v2");
  assert.equal(wasm.wasm_delivery_ack_len(), 152, "Expected 152-byte timestamped DeliveryAckReceipt");
});
check("N-11/L-26 release cdylib ships no unsigned DM seal/open and no legacy 0-on-error SMS miner", () => {
  for (const name of ["wasm_seal_unicast_frame", "wasm_open_unicast_frame", "wasm_mine_sms_pow"]) {
    assert.equal(typeof wasm[name], "undefined", `${name} must not be exported from the release .wasm`);
  }
  for (const name of [
    "wasm_seal_signed_unicast_frame",
    "wasm_open_signed_unicast_frame",
    "wasm_mine_sms_pow_checked",
    "wasm_sign_ws_registration",
    "wasm_verify_ws_registration",
  ]) {
    assert.equal(typeof wasm[name], "function", `${name} must be exported from the release .wasm`);
  }
});

// 1. M-03 & §112(a) #8: lossless 24-word recovery phrase round-trip + tamper rejection; A-03 12-word transfer phrase
check("M-03 24-word recovery phrase round-trip + checksum tamper rejection; A-03 12-word transfer phrase", () => {
  const rawSeed24 = new Uint8Array(32);
  for (let i = 0; i < 32; i++) rawSeed24[i] = (i * 17 + 93) & 0xff;
  const seed24Ptr = allocWrite(rawSeed24);
  const phrase24Out = wasm.wasm_alloc(256);
  const p24Len = wasm.wasm_encode_recovery_phrase_24(seed24Ptr, phrase24Out, 256);
  assert(p24Len > 80, `Expected >80B 24-word phrase, got ${p24Len}B`);
  const phrase24 = new TextDecoder().decode(readSlice(phrase24Out, p24Len));
  const words24 = phrase24.split("-");
  assert.equal(words24.length, 24, `Expected 24 words, got ${words24.length}`);
  assert.equal(
    wasm.wasm_identity_from_recovery_phrase_24(phrase24Out, p24Len, aliceSeed, aliceDest, aliceEd, aliceX),
    0
  );
  assert.deepEqual(readSlice(aliceSeed, 32), rawSeed24, "24-word recovery phrase must restore exact 256-bit seed 1:1");

  const tamperedWords = [...words24];
  tamperedWords[23] = tamperedWords[23] === "able" ? "zone" : "able";
  const tamperedBytes = new TextEncoder().encode(tamperedWords.join("-"));
  assert(
    wasm.wasm_identity_from_recovery_phrase_24(
      allocWrite(tamperedBytes),
      tamperedBytes.length,
      wasm.wasm_alloc(32),
      wasm.wasm_alloc(16),
      wasm.wasm_alloc(32),
      wasm.wasm_alloc(32)
    ) < 0,
    "Tampered 24-word phrase must fail BLAKE3 checksum"
  );

  const ent12 = new Uint8Array([3, 19, 51, 108, 200, 249, 77, 142, 9, 64, 211, 18]);
  const phrase12Out = wasm.wasm_alloc(160);
  const p12Len = wasm.wasm_encode_transfer_phrase(allocWrite(ent12), phrase12Out, 160);
  assert(p12Len > 30);
  assert.equal(
    wasm.wasm_identity_from_transfer_phrase(
      phrase12Out,
      p12Len,
      wasm.wasm_alloc(32),
      wasm.wasm_alloc(16),
      wasm.wasm_alloc(32),
      wasm.wasm_alloc(32)
    ),
    0
  );
});

// 2. C-4 (`P2-10`, `P2-28`): first-contact DestinationId key binding & substitution rejection
check("C-4 DestinationId key binding accepts genuine peer, rejects substituted keys", () => {
  assert.equal(wasm.wasm_identity_from_seed(bobSeed, bobDest, bobEd, bobX), 0);
  assert.equal(wasm.wasm_identity_from_seed(mallorySeed, malloryDest, malloryEd, malloryX), 0);
  assert.equal(wasm.wasm_verify_peer_binding(bobDest, bobEd, bobX), 0, "Genuine peer must pass");
  assert(wasm.wasm_verify_peer_binding(bobDest, bobEd, malloryX) < 0, "Substituted X25519 key must fail");
  assert(wasm.wasm_verify_peer_binding(bobDest, malloryEd, malloryX) < 0, "Substituted key pair must fail");
});

// 3. H-10 (`P2-42`): KCI-signed unicast round-trip + N-15 client hop limit
check("H-10 KCI-signed DM round-trip (220B LoRa MTU) + N-15 DEFAULT_CLIENT_HOP_LIMIT = 12", () => {
  const powBits = wasm.wasm_default_pow_bits();
  assert.equal(
    wasm.wasm_seal_signed_unicast_frame(
      aliceSeed, bobDest, bobX, ephemPtr, 1, powBits, 0x91ab23cd, 1765750000, 0, 0, frameOut, 512, pktIdOut
    ),
    -1,
    "L-26: len == 0 plaintext must return -1"
  );
  assert.equal(msgBytes.length, 52, "Max single-frame KCI-signed LoRa plaintext is 52 bytes");
  frameLen = wasm.wasm_seal_signed_unicast_frame(
    aliceSeed, bobDest, bobX, ephemPtr, 1, powBits, 0x91ab23cd, 1765750000, msgPtr, msgBytes.length, frameOut, 512,
    pktIdOut
  );
  assert.equal(frameLen, 220, `Expected exact 220B Wire v2 LoRa MTU frame, got ${frameLen}B`);
  pktId = u32le(readSlice(pktIdOut, 4));
  assert.notEqual(pktId, 0);
  assert.equal(readSlice(frameOut, 2)[1] >> 4, 12, "N-15: unicast hop_limit must be DEFAULT_CLIENT_HOP_LIMIT (12)");

  const ptLen = wasm.wasm_open_signed_unicast_frame(bobSeed, aliceEd, aliceX, 1765750010, frameOut, frameLen, ptOut, 512);
  assert.equal(ptLen, msgBytes.length);
  assert.deepEqual(readSlice(ptOut, ptLen), msgBytes);
});

// 4. E9(b) wrong-signer / header-source forgery negatives reachable with release exports. Return codes of
// `wasm_open_signed_unicast_frame`: -3 = DestinationId binding (header.source vs claimed keys), -4 = AEAD or
// inner Ed25519 signature. The KCI variant whose AEAD layer is valid under Alice's static X25519 key but whose
// inner signature is Mallory's is covered by the Rust unit test
// `e9_h10_wrong_signer_kci_forgeries_fail_signed_open`, because building it needs a test-only frame builder that
// the release cdylib does not export (`N-11`).
check("E9(b)/H-10 Mallory-signed frames never open as Alice (header-source spoof, mixed keys, tamper)", () => {
  const powBits = wasm.wasm_default_pow_bits();
  const open = (ptr, len, edPtr, xPtr) =>
    wasm.wasm_open_signed_unicast_frame(bobSeed, edPtr, xPtr, 1765750010, ptr, len, ptOut, 512);

  const malloryFrame = wasm.wasm_alloc(512);
  const mLen = wasm.wasm_seal_signed_unicast_frame(
    mallorySeed, bobDest, bobX, ephemPtr, 1, powBits, 0x55667788, 1765750000, msgPtr, msgBytes.length, malloryFrame,
    512, pktIdOut
  );
  assert(mLen > 48);
  // Sanity: Mallory's own frame opens under Mallory's keys, so the rejections below are not a broken frame.
  assert.equal(open(malloryFrame, mLen, malloryEd, malloryX), msgBytes.length);

  // (i) Mallory's frame (header.source = Mallory) checked against Alice's pinned keys.
  assert.equal(open(malloryFrame, mLen, aliceEd, aliceX), -3, "Mallory frame vs Alice's pinned keys");

  // (ii) Mallory signs/seals, then places Alice's DestinationId in header.source (bytes 32..48).
  const spoofed = readSlice(malloryFrame, mLen);
  spoofed.set(readSlice(aliceDest, 16), 32);
  const spoofedPtr = allocWrite(spoofed);
  assert.equal(open(spoofedPtr, mLen, aliceEd, aliceX), -4, "header.source=Alice, Mallory-sealed, Alice's keys");
  assert.equal(open(spoofedPtr, mLen, malloryEd, malloryX), -3, "header.source=Alice, Mallory's own keys");
  assert.equal(open(spoofedPtr, mLen, malloryEd, aliceX), -3, "header.source=Alice, Mallory ed25519 + Alice x25519");

  // (iii) Mixed key claims on Mallory's frame: Mallory's ed25519 with Alice's x25519, and the reverse.
  assert.equal(open(malloryFrame, mLen, malloryEd, aliceX), -3, "Mallory ed25519 + Alice x25519");
  assert.equal(open(malloryFrame, mLen, aliceEd, malloryX), -3, "Alice ed25519 + Mallory x25519");

  // (iv) Alice's genuine frame: wrong sender keys, and a 1-bit flip inside the sealed inner signature region.
  assert.equal(open(frameOut, frameLen, malloryEd, malloryX), -3, "Alice frame vs Mallory's keys");
  const flipped = readSlice(frameOut, frameLen);
  flipped[48 + 32 + 10] ^= 0x01;
  assert.equal(open(allocWrite(flipped), frameLen, aliceEd, aliceX), -4, "1-bit flip in sealed signature region");
});

// 5. EV-9 & L-07: genuine 152-byte DeliveryAckReceipt + tamper and wrong-signer rejection
check("EV-9/L-07 152B DeliveryAckReceipt verifies; signature/content-hash tamper and wrong signer rejected", () => {
  const genuineReceipt = wasm.wasm_alloc(152);
  assert.equal(wasm.wasm_sign_delivery_ack(bobSeed, frameOut, frameLen, 1765750020, genuineReceipt, 152), 152);
  assert.equal(wasm.wasm_verify_delivery_ack(genuineReceipt, 152, bobDest, pktId, frameOut, frameLen), 0);
  const sigTampered = readSlice(genuineReceipt, 152);
  sigTampered[120] ^= 0x01;
  assert(wasm.wasm_verify_delivery_ack(allocWrite(sigTampered), 152, bobDest, pktId, frameOut, frameLen) < 0);
  const hashTampered = readSlice(genuineReceipt, 152);
  hashTampered[10] ^= 0x01;
  assert(wasm.wasm_verify_delivery_ack(allocWrite(hashTampered), 152, bobDest, pktId, frameOut, frameLen) < 0);
  assert(
    wasm.wasm_sign_delivery_ack(mallorySeed, frameOut, frameLen, 1765750020, wasm.wasm_alloc(152), 152) < 0,
    "Mallory must not be able to sign a DeliveryAckReceipt for Bob's frame"
  );
});

// 6. M-10 SOS packet_ids, N-15 SOS hop limit, N-10 unknown-coordinate sentinel
const UNKNOWN_COORD_E6 = -2147483648; // i32::MIN
check("M-10 distinct non-zero SOS packet_ids + N-15 DEFAULT_SOS_HOP_LIMIT = 7", () => {
  const sos1Out = wasm.wasm_alloc(300);
  const sos2Out = wasm.wasm_alloc(300);
  sos1Len = wasm.wasm_build_sos_triage_frame(
    aliceSeed, 1, 45523064, -122676483, 1765750000, 0x12345678, 88, msgPtr, 18, sos1Out, 300
  );
  const sos2Len = wasm.wasm_build_sos_triage_frame(
    aliceSeed, 2, 45523064, -122676483, 1765750005, 0x87654321, 88, msgPtr, 18, sos2Out, 300
  );
  assert(sos1Len > 140 && sos1Len <= 220 && sos2Len > 140 && sos2Len <= 220);
  const s1 = readSlice(sos1Out, sos1Len);
  const s2 = readSlice(sos2Out, sos2Len);
  const sosPid1 = ((s1[4] << 24) | (s1[5] << 16) | (s1[6] << 8) | s1[7]) >>> 0;
  const sosPid2 = ((s2[4] << 24) | (s2[5] << 16) | (s2[6] << 8) | s2[7]) >>> 0;
  assert.notEqual(sosPid1, 0, "M-10: SOS packet_id (bytes 4..8 BE) must never be 0");
  assert.notEqual(sosPid2, 0, "M-10: SOS packet_id (bytes 4..8 BE) must never be 0");
  assert.notEqual(sosPid1, sosPid2, "M-10: distinct SOS frames must have distinct packet_ids");
  assert.equal(s1[1] >> 4, 7, "N-15: SOS hop_limit must be DEFAULT_SOS_HOP_LIMIT (7)");
  assert.equal(s2[1] >> 4, 7, "N-15: SOS hop_limit must be DEFAULT_SOS_HOP_LIMIT (7)");
});
check("N-10 SOS without GPS fix carries i32::MIN on both axes; out-of-range coordinates refused", () => {
  const out = wasm.wasm_alloc(300);
  const len = wasm.wasm_build_sos_triage_frame(
    aliceSeed, 1, UNKNOWN_COORD_E6, UNKNOWN_COORD_E6, 1765750000, 0x0a0b0c0d, 88, msgPtr, 18, out, 300
  );
  assert(len > 140 && len <= 220, `Expected SOS frame, got rc=${len}`);
  const dv = new DataView(readSlice(out, len).buffer);
  // TriageCheckIn payload at offset 48: code(1) | lat_e6 i32 BE | lon_e6 i32 BE | ...
  assert.equal(dv.getInt32(49, false), UNKNOWN_COORD_E6, "lat_e6 must be the unknown sentinel, never 0");
  assert.equal(dv.getInt32(53, false), UNKNOWN_COORD_E6, "lon_e6 must be the unknown sentinel, never 0");
  assert.equal(
    wasm.wasm_build_sos_triage_frame(aliceSeed, 1, UNKNOWN_COORD_E6 + 1, 0, 1765750000, 1, 88, msgPtr, 18, out, 300),
    -2,
    "Out-of-range latitude must be refused"
  );
});

// 7. E9(a) & H-3: SMS PoW at the exact production difficulty (18 bits)
check("E9(a)/H-3 SMS PoW: 18-bit positive, deterministic 17-bit near-miss refused at 18, transcript binding", () => {
  const smsBits = wasm.wasm_default_sms_pow_bits();
  assert.equal(smsBits, 18);
  const enc = new TextEncoder();
  const phone = "+15035550142";
  const body = "Household: are you safe";
  const destHex = hexOf(readSlice(aliceDest, 16));
  const transcript = enc.encode(
    `cellfall.sms.v3:${destHex}:1765750000:${enc.encode(phone).length}:${phone}:${enc.encode(body).length}:${body}`
  );
  const trPtr = allocWrite(transcript);
  const nonceOut = wasm.wasm_alloc(4);

  assert.equal(wasm.wasm_mine_sms_pow_checked(trPtr, 0, smsBits, nonceOut), -1, "L-26: len=0 must return -1");
  assert.equal(
    wasm.wasm_mine_sms_pow_checked(trPtr, transcript.length, smsBits - 1, nonceOut),
    -1,
    "H-3: mining below the 18-bit floor must return -1"
  );

  // Positive: mined at 18 bits, verified at 18 bits.
  assert.equal(wasm.wasm_mine_sms_pow_checked(trPtr, transcript.length, smsBits, nonceOut), 0);
  const mined = u32le(readSlice(nonceOut, 4));
  assert.equal(wasm.wasm_verify_sms_pow(trPtr, transcript.length, smsBits, mined), 0, "Mined nonce must pass at 18");

  // Negative at the exact difficulty: deterministic search for a nonce with exactly 17 leading zero bits
  // (passes at 17, so the 18th bit alone decides), which the checker must refuse at 18.
  let nearMiss = -1;
  for (let n = 0; n < 1 << 24; n++) {
    if (
      wasm.wasm_verify_sms_pow(trPtr, transcript.length, smsBits - 1, n) === 0 &&
      wasm.wasm_verify_sms_pow(trPtr, transcript.length, smsBits, n) !== 0
    ) {
      nearMiss = n;
      break;
    }
  }
  assert(nearMiss >= 0, "No 17-bit near-miss nonce found in 2^24 candidates");
  assert.equal(
    wasm.wasm_verify_sms_pow(trPtr, transcript.length, smsBits, nearMiss),
    -2,
    `17-bit near-miss nonce ${nearMiss} must fail at 18 bits`
  );

  // Transcript binding at the same difficulty: the mined nonce does not carry over to a 1-byte-changed
  // transcript (deterministic for these fixed inputs).
  const badTranscript = new Uint8Array(transcript);
  badTranscript[0] ^= 0xff;
  assert.notEqual(
    wasm.wasm_verify_sms_pow(allocWrite(badTranscript), badTranscript.length, smsBits, mined),
    0,
    "Corrupted transcript must fail 18-bit PoW verification"
  );
});

// 8. E9(c) & H-8: WebSocket registration signature over "cellfall.ws.reg.v1" || nonce_16b || dest_16b
check("E9(c)/H-8 wasm_sign_ws_registration verifies; flipped nonce, wrong signer, zero nonce rejected", () => {
  const nonce = new Uint8Array(16);
  for (let i = 0; i < 16; i++) nonce[i] = (i * 29 + 7) & 0xff;
  const noncePtr = allocWrite(nonce);
  const sig = wasm.wasm_alloc(64);
  assert.equal(wasm.wasm_sign_ws_registration(aliceSeed, noncePtr, sig), 0);
  assert.equal(wasm.wasm_verify_ws_registration(aliceDest, aliceEd, aliceX, noncePtr, sig), 0, "Genuine proof");

  const flipped = new Uint8Array(nonce);
  flipped[5] ^= 0x01;
  assert.equal(
    wasm.wasm_verify_ws_registration(aliceDest, aliceEd, aliceX, allocWrite(flipped), sig),
    -2,
    "Signature over another connection's nonce must fail"
  );

  const mallorySig = wasm.wasm_alloc(64);
  assert.equal(wasm.wasm_sign_ws_registration(mallorySeed, noncePtr, mallorySig), 0);
  assert.equal(
    wasm.wasm_verify_ws_registration(aliceDest, aliceEd, aliceX, noncePtr, mallorySig),
    -2,
    "Mallory's signature under Alice's DestinationId must fail"
  );
  assert.equal(
    wasm.wasm_verify_ws_registration(malloryDest, malloryEd, malloryX, noncePtr, sig),
    -2,
    "Alice's signature presented under Mallory's DestinationId must fail"
  );
  assert.equal(
    wasm.wasm_sign_ws_registration(aliceSeed, allocWrite(new Uint8Array(16)), wasm.wasm_alloc(64)),
    -2,
    "All-zero (unset) nonce must be refused"
  );
});

if (failures > 0) {
  console.log(`FAIL: ${failures} WASM check(s) failed`);
  process.exit(1);
}
console.log(
  `PASS: all WASM checks (C-4, H-10/E9 wrong-signer, EV-9/L-07, M-03, M-10, N-10, N-11, N-15, H-3/E9 18-bit SMS PoW, H-8/E9 WS registration; ${frameLen}B DM, ${sos1Len}B SOS).`
);
