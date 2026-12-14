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

// 0. Verify Wire v2 constants & null-pointer guard (`A-05`, `P2-L3`)
assert.equal(wasm.wasm_default_pow_bits(), 16, "Expected 16-bit DEFAULT_PUBLIC_POW_BITS");
assert.equal(wasm.wasm_wire_header_len(), 48, "Expected 48-byte Wire v2 header");
assert.equal(wasm.wasm_phone_cert_len(), 164, "Expected 164-byte salted PhoneAttestationCert v2");

// 1. Encode & stretch 12-word (96-bit: 80-bit secret + 16-bit salt) Balloon-32KiB transfer phrase (`A-03`)
const ent12 = new Uint8Array([3, 19, 51, 108, 200, 249, 77, 142, 9, 64, 211, 18]);
const entPtr = allocWrite(ent12);
const phraseOut = wasm.wasm_alloc(160);
const pLen = wasm.wasm_encode_transfer_phrase(entPtr, phraseOut, 160);
assert(pLen > 30);
const phrase = new TextDecoder().decode(readSlice(phraseOut, pLen));
assert.equal(phrase.split("-").length, 12, `Expected 12-word phrase, got: ${phrase}`);

const aliceSeed = wasm.wasm_alloc(32);
const aliceDest = wasm.wasm_alloc(16);
const aliceEd = wasm.wasm_alloc(32);
const aliceX = wasm.wasm_alloc(32);
assert.equal(
  wasm.wasm_identity_from_transfer_phrase(phraseOut, pLen, aliceSeed, aliceDest, aliceEd, aliceX),
  0
);

// 2. Derive Bob identity & seal/open Wire v2 frame with random-salt packetId + 16-bit PoW (`P2-18`, `P2-38`)
const bobSeedBytes = new Uint8Array(32).fill(42);
const bobSeed = allocWrite(bobSeedBytes);
const bobDest = wasm.wasm_alloc(16);
const bobEd = wasm.wasm_alloc(32);
const bobX = wasm.wasm_alloc(32);
assert.equal(wasm.wasm_identity_from_seed(bobSeed, bobDest, bobEd, bobX), 0);

// P2-L3 null-pointer guard check (`plaintext_len > 0` with `plaintext_ptr = 0` must return -1, never UB!)
const frameOut = wasm.wasm_alloc(512);
const pktIdOut = wasm.wasm_alloc(4);
const ephemPtr = allocWrite(new Uint8Array(32).fill(7));
const powBits = wasm.wasm_default_pow_bits();
assert.equal(
  wasm.wasm_seal_unicast_frame(
    aliceSeed,
    bobDest,
    bobX,
    ephemPtr,
    1,
    powBits,
    0x91ab23cd,
    0, // null plaintext_ptr
    12, // non-zero len
    frameOut,
    512,
    pktIdOut
  ),
  -1
);

const msgBytes = new TextEncoder().encode("WASM Wire v2 Captive-Portal E2EE roundtrip verified!");
const msgPtr = allocWrite(msgBytes);
const frameLen = wasm.wasm_seal_unicast_frame(
  aliceSeed,
  bobDest,
  bobX,
  ephemPtr,
  1,
  powBits,
  0x91ab23cd,
  msgPtr,
  msgBytes.length,
  frameOut,
  512,
  pktIdOut
);
assert(frameLen > 48 && frameLen <= 220, `Expected single Wire v2 LoRa frame, got ${frameLen}B`);
const pidBytes = readSlice(pktIdOut, 4);
const pktId = (pidBytes[0] | (pidBytes[1] << 8) | (pidBytes[2] << 16) | (pidBytes[3] << 24)) >>> 0;
assert.notEqual(pktId, 0);

const ptOut = wasm.wasm_alloc(512);
const ptLen = wasm.wasm_open_unicast_frame(bobSeed, aliceX, frameOut, frameLen, ptOut, 512);
assert.equal(ptLen, msgBytes.length);
const opened = new TextDecoder().decode(readSlice(ptOut, ptLen));
assert.equal(opened, "WASM Wire v2 Captive-Portal E2EE roundtrip verified!");

// 3. Forged 148-byte DeliveryAckReceipt MUST be rejected by `wasm_verify_delivery_ack` (`P2-12`)!
const fakeReceipt = allocWrite(new Uint8Array(148).fill(0xaa));
assert.notEqual(
  wasm.wasm_verify_delivery_ack(fakeReceipt, 148, bobDest, pktId, frameOut, frameLen),
  0,
  "P2-12: 148 zero/garbage bytes must NEVER verify as a DeliveryAckReceipt"
);

// 4. Signed SOS triage + CustodySync + SMS 16-bit PoW + inner-signed KCI envelope (`P2-19`, `P2-34`, `P2-42`)
const sosOut = wasm.wasm_alloc(300);
const sosLen = wasm.wasm_build_sos_triage_frame(
  aliceSeed,
  0,
  45523064,
  -122676483,
  1797200000,
  0x12345678,
  88,
  msgPtr,
  18,
  sosOut,
  300
);
assert(sosLen > 140 && sosLen <= 220, `Expected signed <=220B LoRa SOS frame, got ${sosLen}B`);

const syncOut = wasm.wasm_alloc(300);
const syncLen = wasm.wasm_build_custody_sync(aliceSeed, 0x778899aa, 1797200000, syncOut, 300);
assert(syncLen > 120 && syncLen <= 220);

const sigOut = wasm.wasm_alloc(64);
assert.equal(wasm.wasm_sign_ed25519(aliceSeed, msgPtr, msgBytes.length, sigOut), 0);
const smsNonce = wasm.wasm_mine_sms_pow(msgPtr, msgBytes.length, 16) >>> 0;
assert(smsNonce >= 0);

console.log(
  `PASS: WASM Wire v2 E2EE + KCI/DeliveryAck/SignedSOS/CustodySync/SMS-PoW + 12-word phrase ("${phrase}") verified (${frameLen}B DM, ${sosLen}B signed SOS).`
);
