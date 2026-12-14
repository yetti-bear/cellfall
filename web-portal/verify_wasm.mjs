import fs from "node:fs";
import assert from "node:assert/strict";

const wasmBytes = fs.readFileSync(new URL("./dist/mesh_wasm.wasm", import.meta.url));
const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const wasm = instance.exports;
const mem = wasm.memory;

function allocWrite(bytes) {
  const ptr = wasm.wasm_alloc(Math.max(bytes.length, 1));
  new Uint8Array(mem.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}
function readSlice(ptr, len) {
  return new Uint8Array(mem.buffer.slice(ptr, ptr + len));
}

// 0. Verify Wire v2 constants exported from mesh-wasm (`A-05`)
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

// 2. Derive Bob identity & seal/open P2Public Wire v2 frame with 16-bit header-bound Micro-PoW + Hedged Dual-X25519 AEAD
const bobSeedBytes = new Uint8Array(32).fill(42);
const bobSeed = allocWrite(bobSeedBytes);
const bobDest = wasm.wasm_alloc(16);
const bobEd = wasm.wasm_alloc(32);
const bobX = wasm.wasm_alloc(32);
assert.equal(wasm.wasm_identity_from_seed(bobSeed, bobDest, bobEd, bobX), 0);

const msgBytes = new TextEncoder().encode("WASM Wire v2 Captive-Portal E2EE roundtrip verified!");
const msgPtr = allocWrite(msgBytes);
const ephemPtr = allocWrite(new Uint8Array(32).fill(7));
const frameOut = wasm.wasm_alloc(512);
const powBits = wasm.wasm_default_pow_bits();

const frameLen = wasm.wasm_seal_unicast_frame(
  aliceSeed,
  bobDest,
  bobX,
  ephemPtr,
  2, // QoS P2Public
  powBits, // Full 16-bit header-bound PoW
  701,
  msgPtr,
  msgBytes.length,
  frameOut,
  512
);
assert(frameLen > 48 && frameLen <= 220, `Expected single Wire v2 LoRa frame, got ${frameLen}B`);

const ptOut = wasm.wasm_alloc(512);
const ptLen = wasm.wasm_open_unicast_frame(bobSeed, aliceX, frameOut, frameLen, ptOut, 512);
assert.equal(ptLen, msgBytes.length);
const opened = new TextDecoder().decode(readSlice(ptOut, ptLen));
assert.equal(opened, "WASM Wire v2 Captive-Portal E2EE roundtrip verified!");

// 3. Verify Ed25519 signing export (`C-01`)
const sigOut = wasm.wasm_alloc(64);
assert.equal(wasm.wasm_sign_ed25519(aliceSeed, msgPtr, msgBytes.length, sigOut), 0);

console.log(
  `PASS: WASM Wire v2 E2EE + 12-word Balloon-32KiB phrase ("${phrase}") + ${powBits}-bit header-bound Micro-PoW verified (${frameLen}B LoRa wire frame).`
);
