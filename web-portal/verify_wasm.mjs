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

// 1. Encode & stretch 6-word emergency quick phrase in WASM
const entPtr = allocWrite(new Uint8Array([3, 19, 51, 108, 200, 249]));
const phraseOut = wasm.wasm_alloc(96);
const pLen = wasm.wasm_encode_quick_phrase(entPtr, phraseOut, 96);
assert(pLen > 15);
const phrase = new TextDecoder().decode(readSlice(phraseOut, pLen));

const aliceSeed = wasm.wasm_alloc(32);
const aliceDest = wasm.wasm_alloc(16);
const aliceEd = wasm.wasm_alloc(32);
const aliceX = wasm.wasm_alloc(32);
assert.equal(
  wasm.wasm_identity_from_quick_phrase(phraseOut, pLen, aliceSeed, aliceDest, aliceEd, aliceX),
  0
);

// 2. Derive Bob identity & seal/open P2Public frame with 12-bit BLAKE3 Micro-PoW + Dual-X25519 AEAD
const bobSeedBytes = new Uint8Array(32).fill(42);
const bobSeed = allocWrite(bobSeedBytes);
const bobDest = wasm.wasm_alloc(16);
const bobEd = wasm.wasm_alloc(32);
const bobX = wasm.wasm_alloc(32);
assert.equal(wasm.wasm_identity_from_seed(bobSeed, bobDest, bobEd, bobX), 0);

const msgBytes = new TextEncoder().encode("WASM HTTP Captive-Portal E2EE roundtrip verified!");
const msgPtr = allocWrite(msgBytes);
const ephemPtr = allocWrite(new Uint8Array(32).fill(7));
const frameOut = wasm.wasm_alloc(512);

const frameLen = wasm.wasm_seal_unicast_frame(
  aliceSeed,
  bobDest,
  bobX,
  ephemPtr,
  2, // QoS P2Public
  12, // 12-bit PoW
  701,
  msgPtr,
  msgBytes.length,
  frameOut,
  512
);
assert(frameLen > 44 && frameLen <= 220, `Expected single LoRa frame, got ${frameLen}B`);

const ptOut = wasm.wasm_alloc(512);
const ptLen = wasm.wasm_open_unicast_frame(bobSeed, aliceX, frameOut, frameLen, ptOut, 512);
assert.equal(ptLen, msgBytes.length);
const opened = new TextDecoder().decode(readSlice(ptOut, ptLen));
assert.equal(opened, "WASM HTTP Captive-Portal E2EE roundtrip verified!");

console.log(`PASS: WASM E2EE + 6-word phrase ("${phrase}") + Micro-PoW verified (${frameLen}B LoRa wire frame).`);
