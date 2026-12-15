import fs from "node:fs";
import assert from "node:assert/strict";

const wasmBytes = fs.readFileSync(new URL("./dist/mesh_wasm.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const wasm = instance.exports;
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

// 0. Verify Wire v2 constants & lengths (`L-07`)
assert.equal(wasm.wasm_default_pow_bits(), 16, "Expected 16-bit DEFAULT_PUBLIC_POW_BITS");
assert.equal(wasm.wasm_wire_header_len(), 48, "Expected 48-byte Wire v2 header");
assert.equal(wasm.wasm_phone_cert_len(), 164, "Expected 164-byte salted PhoneAttestationCert v2");
assert.equal(wasm.wasm_delivery_ack_len(), 152, "Expected 152-byte timestamped DeliveryAckReceipt");

// 1. M-03 & §112(a) #8: Lossless 1:1 24-word (256-bit seed + 8-bit BLAKE3 checksum) recovery phrase roundtrip + tamper rejection
const rawSeed24 = new Uint8Array(32);
for (let i = 0; i < 32; i++) rawSeed24[i] = (i * 17 + 93) & 0xff;
const seed24Ptr = allocWrite(rawSeed24);
const phrase24Out = wasm.wasm_alloc(256);
const p24Len = wasm.wasm_encode_recovery_phrase_24(seed24Ptr, phrase24Out, 256);
assert(p24Len > 80, `Expected >80B 24-word phrase, got ${p24Len}B`);
const phrase24 = new TextDecoder().decode(readSlice(phrase24Out, p24Len));
const words24 = phrase24.split("-");
assert.equal(words24.length, 24, `Expected 24 words, got ${words24.length}: ${phrase24}`);

const aliceSeed = wasm.wasm_alloc(32);
const aliceDest = wasm.wasm_alloc(16);
const aliceEd = wasm.wasm_alloc(32);
const aliceX = wasm.wasm_alloc(32);
assert.equal(
  wasm.wasm_identity_from_recovery_phrase_24(
    phrase24Out,
    p24Len,
    aliceSeed,
    aliceDest,
    aliceEd,
    aliceX
  ),
  0
);
assert.deepEqual(readSlice(aliceSeed, 32), rawSeed24, "24-word recovery phrase must restore exact 256-bit seed 1:1");

// Tamper 1 word -> 8-bit BLAKE3 checksum MUST reject (`rc < 0`)
const tamperedWords = [...words24];
tamperedWords[23] = tamperedWords[23] === "able" ? "zone" : "able";
const tamperedBytes = new TextEncoder().encode(tamperedWords.join("-"));
const tamperedPtr = allocWrite(tamperedBytes);
assert(
  wasm.wasm_identity_from_recovery_phrase_24(
    tamperedPtr,
    tamperedBytes.length,
    wasm.wasm_alloc(32),
    wasm.wasm_alloc(16),
    wasm.wasm_alloc(32),
    wasm.wasm_alloc(32)
  ) < 0,
  "Tampered 24-word phrase must fail BLAKE3 checksum"
);

// Also verify legacy 12-word (96-bit) Balloon-32KiB transfer phrase compatibility
const ent12 = new Uint8Array([3, 19, 51, 108, 200, 249, 77, 142, 9, 64, 211, 18]);
const entPtr = allocWrite(ent12);
const phrase12Out = wasm.wasm_alloc(160);
const p12Len = wasm.wasm_encode_transfer_phrase(entPtr, phrase12Out, 160);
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

// 2. C-4 (`P2-10`, `P2-28`): First-contact DestinationId cryptographic key-binding check & MITM substitution rejection
const bobSeed = allocWrite(new Uint8Array(32).fill(42));
const bobDest = wasm.wasm_alloc(16);
const bobEd = wasm.wasm_alloc(32);
const bobX = wasm.wasm_alloc(32);
assert.equal(wasm.wasm_identity_from_seed(bobSeed, bobDest, bobEd, bobX), 0);

const mallorySeed = allocWrite(new Uint8Array(32).fill(0x99));
const malloryDest = wasm.wasm_alloc(16);
const malloryEd = wasm.wasm_alloc(32);
const malloryX = wasm.wasm_alloc(32);
assert.equal(wasm.wasm_identity_from_seed(mallorySeed, malloryDest, malloryEd, malloryX), 0);

assert.equal(
  wasm.wasm_verify_peer_binding(bobDest, bobEd, bobX),
  0,
  "Genuine peer (dest, ed, x) must pass wasm_verify_peer_binding"
);
assert(
  wasm.wasm_verify_peer_binding(bobDest, bobEd, malloryX) < 0,
  "C-4: Relay substituting Mallory X25519 key for Bob's DestinationId on first contact MUST fail!"
);
assert(
  wasm.wasm_verify_peer_binding(bobDest, malloryEd, malloryX) < 0,
  "C-4: Relay substituting Mallory keypair for Bob's DestinationId on first contact MUST fail!"
);

// 3. H-10 (`P2-42`): KCI-resistant inner-signed unicast roundtrip + KCI forgery & header-source spoof rejection
const frameOut = wasm.wasm_alloc(512);
const pktIdOut = wasm.wasm_alloc(4);
const ephemPtr = allocWrite(new Uint8Array(32).fill(7));
const powBits = wasm.wasm_default_pow_bits();

// Null / len-0 guard (`L-26`)
assert.equal(
  wasm.wasm_seal_signed_unicast_frame(
    aliceSeed,
    bobDest,
    bobX,
    ephemPtr,
    1,
    powBits,
    0x91ab23cd,
    1765750000,
    0,
    0,
    frameOut,
    512,
    pktIdOut
  ),
  -1,
  "L-26: len == 0 plaintext must return -1"
);

const msgBytes = new TextEncoder().encode("WASM Wire v2 KCI-Signed Captive-Portal E2EE Checked!");
assert.equal(msgBytes.length, 52, "Max single-frame KCI-signed LoRa plaintext is 52 bytes");
const msgPtr = allocWrite(msgBytes);
const frameLen = wasm.wasm_seal_signed_unicast_frame(
  aliceSeed,
  bobDest,
  bobX,
  ephemPtr,
  1,
  powBits,
  0x91ab23cd,
  1765750000,
  msgPtr,
  msgBytes.length,
  frameOut,
  512,
  pktIdOut
);
assert.equal(frameLen, 220, `Expected exact 220B Wire v2 LoRa MTU frame, got ${frameLen}B`);
const pidBytes = readSlice(pktIdOut, 4);
const pktId = (pidBytes[0] | (pidBytes[1] << 8) | (pidBytes[2] << 16) | (pidBytes[3] << 24)) >>> 0;
assert.notEqual(pktId, 0);

const ptOut = wasm.wasm_alloc(512);
const ptLen = wasm.wasm_open_signed_unicast_frame(
  bobSeed,
  aliceEd,
  aliceX,
  1765750010,
  frameOut,
  frameLen,
  ptOut,
  512
);
assert.equal(ptLen, msgBytes.length);
assert.equal(
  new TextDecoder().decode(readSlice(ptOut, ptLen)),
  "WASM Wire v2 KCI-Signed Captive-Portal E2EE Checked!"
);

// H-10 negative test A: Unsigned `wasm_seal_unicast_frame` (or KCI forgery without Alice's Ed25519 signature) MUST fail `wasm_open_signed_unicast_frame`!
const unsignedBuf = wasm.wasm_alloc(512);
const unsignedLen = wasm.wasm_seal_unicast_frame(
  aliceSeed,
  bobDest,
  bobX,
  ephemPtr,
  1,
  powBits,
  0x11223344,
  msgPtr,
  msgBytes.length,
  unsignedBuf,
  512,
  pktIdOut
);
assert(unsignedLen > 48);
assert(
  wasm.wasm_open_signed_unicast_frame(
    bobSeed,
    aliceEd,
    aliceX,
    1765750010,
    unsignedBuf,
    unsignedLen,
    ptOut,
    512
  ) < 0,
  "H-10: Unsigned frame must NEVER pass KCI-signed wasm_open_signed_unicast_frame!"
);

// H-10 negative test B: Mallory seals a signed frame and claims Alice's public keys -> MUST fail header-source binding & signature!
const malloryFrame = wasm.wasm_alloc(512);
const mLen = wasm.wasm_seal_signed_unicast_frame(
  mallorySeed,
  bobDest,
  bobX,
  ephemPtr,
  1,
  powBits,
  0x55667788,
  1765750000,
  msgPtr,
  msgBytes.length,
  malloryFrame,
  512,
  pktIdOut
);
assert(mLen > 48);
assert(
  wasm.wasm_open_signed_unicast_frame(
    bobSeed,
    aliceEd,
    aliceX,
    1765750010,
    malloryFrame,
    mLen,
    ptOut,
    512
  ) < 0,
  "H-10: Frame sealed by Mallory must be rejected when opened against Alice's pinned keys!"
);

// 4. EV-9 & L-07: Genuine 152-byte signed DeliveryAckReceipt positive verification + 1-bit tamper rejection!
const genuineReceipt = wasm.wasm_alloc(152);
const signedAckLen = wasm.wasm_sign_delivery_ack(
  bobSeed,
  frameOut,
  frameLen,
  1765750020,
  genuineReceipt,
  152
);
assert.equal(signedAckLen, 152, "Expected 152-byte signed DeliveryAckReceipt");
assert.equal(
  wasm.wasm_verify_delivery_ack(genuineReceipt, 152, bobDest, pktId, frameOut, frameLen),
  0,
  "EV-9: Genuine Bob-signed 152B DeliveryAckReceipt MUST verify (0)"
);

// 1-bit signature tamper MUST fail
const sigTampered = readSlice(genuineReceipt, 152);
sigTampered[120] ^= 0x01;
const sigTamperedPtr = allocWrite(sigTampered);
assert(
  wasm.wasm_verify_delivery_ack(sigTamperedPtr, 152, bobDest, pktId, frameOut, frameLen) < 0,
  "EV-9: 1-bit tampered DeliveryAckReceipt signature MUST fail verification"
);

// 1-bit content_hash16 tamper MUST fail
const hashTampered = readSlice(genuineReceipt, 152);
hashTampered[10] ^= 0x01;
const hashTamperedPtr = allocWrite(hashTampered);
assert(
  wasm.wasm_verify_delivery_ack(hashTamperedPtr, 152, bobDest, pktId, frameOut, frameLen) < 0,
  "EV-9: 1-bit tampered DeliveryAckReceipt content_hash16 MUST fail verification"
);

// Wrong signer (Mallory signing ACK for frame addressed to Bob) MUST fail
assert(
  wasm.wasm_sign_delivery_ack(mallorySeed, frameOut, frameLen, 1765750020, genuineReceipt, 152) < 0,
  "Mallory must not be able to sign DeliveryAckReceipt for Bob's frame"
);

// 5. M-10, EV-9, L-26: Two distinct SOS broadcasts yield distinct non-zero Wire v2 big-endian packet_ids (bytes 4..8),
// and SMS 16-bit Micro-PoW genuinely satisfies 16 leading zero bits!
const sos1Out = wasm.wasm_alloc(300);
const sos2Out = wasm.wasm_alloc(300);
const sos1Len = wasm.wasm_build_sos_triage_frame(
  aliceSeed,
  1,
  45523064,
  -122676483,
  1765750000,
  0x12345678,
  88,
  msgPtr,
  18,
  sos1Out,
  300
);
const sos2Len = wasm.wasm_build_sos_triage_frame(
  aliceSeed,
  2,
  45523064,
  -122676483,
  1765750005,
  0x87654321,
  88,
  msgPtr,
  18,
  sos2Out,
  300
);
assert(sos1Len > 140 && sos1Len <= 220 && sos2Len > 140 && sos2Len <= 220);
const s1 = readSlice(sos1Out, sos1Len);
const s2 = readSlice(sos2Out, sos2Len);
const sosPid1 = (((s1[4] << 24) | (s1[5] << 16) | (s1[6] << 8) | s1[7]) >>> 0);
const sosPid2 = (((s2[4] << 24) | (s2[5] << 16) | (s2[6] << 8) | s2[7]) >>> 0);
assert.notEqual(sosPid1, 0, "M-10: SOS packet_id (bytes 4..8 BE) must never be 0");
assert.notEqual(sosPid2, 0, "M-10: SOS packet_id (bytes 4..8 BE) must never be 0");
assert.notEqual(sosPid1, sosPid2, "M-10: Distinct SOS frames must have distinct outbox packet_ids");

const nonceOut = wasm.wasm_alloc(4);
assert.equal(wasm.wasm_mine_sms_pow_checked(msgPtr, 0, 16, nonceOut), -1, "L-26: len=0 SMS PoW must return -1");
assert.equal(wasm.wasm_mine_sms_pow_checked(msgPtr, msgBytes.length, 16, nonceOut), 0);
const nb = readSlice(nonceOut, 4);
const smsNonce = (nb[0] | (nb[1] << 8) | (nb[2] << 16) | (nb[3] << 24)) >>> 0;
assert.equal(
  wasm.wasm_verify_sms_pow(msgPtr, msgBytes.length, 16, smsNonce),
  0,
  "EV-9: Mined SMS PoW nonce MUST satisfy >= 16 leading zero bits"
);
// Corrupting transcript by 1 byte MUST invalidate the 16-bit PoW (probability of accidental collision = 1/65536)
const badTranscript = new Uint8Array(msgBytes);
badTranscript[0] ^= 0xff;
const badTrPtr = allocWrite(badTranscript);
assert.notEqual(
  wasm.wasm_verify_sms_pow(badTrPtr, badTranscript.length, 24, smsNonce),
  0,
  "EV-9: Corrupted transcript must fail PoW verification"
);

console.log(
  `PASS: WASM Wire v2 C-4 binding + H-10 KCI-Signed DM + EV-9 genuine 152B DeliveryAck + M-03 24-word recovery + M-10 SOS pid + L-26 SMS PoW verified (${frameLen}B DM, ${sos1Len}B SOS).`
);
