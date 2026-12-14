# CellFall™ — Independent Adversarial Red-Team & Security Audit Charter

**Target Repository**: `/home/antigravity/yetti-bear/cellfall` (Private Repository `yetti-bear/cellfall`, `main` branch)  
**Classification**: **CONFIDENTIAL — PRE-FILING PATENT CANDIDATE (`35 U.S.C. § 102` / PCT Absolute Novelty Gate Active)**

> **Environment & Execution Rules for Claude (Antigravity Cloud VM or Local Claude Code)**:
> 1. **Zero Sycophancy / Hostile Auditor Posture**: Treat every cryptographic, RF airtime, bare-metal hardware, BLE/Wi-Fi Direct, and life-safety UX claim in this repository as **guilty until proven sound**. Do not praise architecture or pad with generic style advice.
> 2. **Prove Bugs Empirically With Runnable Tests**: This environment has `cargo` (including `wasm32-unknown-unknown` and `thumbv7em-none-eabihf`), `node`, `python3`, `flutter`, `java` / `K2JVMCompiler`, and `/opt/android-sdk` preinstalled. Whenever you suspect a cryptographic flaw, parser crash, integer overflow, Bloom-filter saturation, or state-machine bug, **write or run a quick verification command/test** to confirm whether the exploit is real before reporting it. Do **not** commit destructive changes to `main`; either leave the working tree clean after running your repros or save repro scripts under `/tmp/redteam-repros/` (or a dedicated `redteam/claude-audit` branch if requested).
> 3. **Cloud VM Web-Tool Caveat (If Running in Antigravity Cloud)**: Sandboxed `research` subagents do not have network access, and search engines/Reddit block datacenter `curl` scraping. Focus 95%+ of your effort on **deep source-code, cryptographic, protocol, RF math, and Android/firmware bug hunting** directly inside `/home/antigravity/yetti-bear/cellfall`.
> 4. **Evidence Tagging**: Tag every finding with:
>    - **Severity**: `CRITICAL` (life-safety message loss, RCE/panic on open radio/Wi-Fi, crypto break, FCC violation, battery thermal/cold-charge damage), `HIGH` (remote DoS, Sybil quota drain, routing blackhole, silent BLE/Android background death), `MEDIUM` (degraded reliability, UX misdirection under disaster stress), or `LOW`.
>    - **Status**: `[Confirmed via PoC/Test]` or `[Static Code Finding]`.
>    - **Exact Location**: `path/to/file:start_line-end_line`.

---

## 1. System Map (Read Every File — The Codebase Is Compact Enough for Full Inspection)

| Subsystem | Exact Files to Audit | Critical Invariants Claimed |
| :--- | :--- | :--- |
| **1. `#![no_std]` Wire, Crypto, Airtime, Directed Routing & DTN (`mesh-core`)** | `crates/mesh-core/src/lib.rs`<br>`crates/mesh-core/src/wire.rs`<br>`crates/mesh-core/src/crypto.rs`<br>`crates/mesh-core/src/airtime.rs`<br>`crates/mesh-core/src/router.rs`<br>`crates/mesh-core/src/dtn.rs`<br>`crates/mesh-core/tests/core_integration.rs` | 44-byte `FrameHeader` (`220 B` LoRa / `512 B` BLE / `1400 B` Wi-Fi P2P MTUs); 38-byte AAD masking mutable transit `FALLBACK_ROUTE` + hop fields; Dual-X25519 (`static-static` + `ephemeral-static`) + ChaCha20-Poly1305 E2EE; 148-byte `PhoneAttestationCert`; 6-word BLAKE3-stretched recovery phrase; 16-bit BLAKE3 Micro-PoW; 4-tier Emergency QoS (`P0..P3`); `NextHopHint` directed routing with passive implicit ACK; 512-bit Bloom-filter `DtnMailbox`. |
| **2. 1,000-Node RF Simulator (`mesh-sim`)** | `crates/mesh-sim/src/rf_channel.rs`<br>`crates/mesh-sim/src/scenarios.rs`<br>`crates/mesh-sim/src/main.rs` | Okumura-Hata 915 MHz propagation, SX1262 CAD backoff, 6 dB co-SF LoRa capture effect. Audit whether the simulator **cheats** (e.g., hidden global knowledge, idealized clock sync, optimistic collision math, or unrealistic traffic distributions that mask real-world urban collapse). |
| **3. Zero-Install `<200 KB` WASM Captive Portal (`mesh-wasm` + `web-portal`)** | `crates/mesh-wasm/src/lib.rs`<br>`web-portal/index.html`<br>`web-portal/app.js`<br>`web-portal/styles.css`<br>`web-portal/verify_wasm.mjs` | Raw `unsafe extern "C"` WASM linear-memory allocator/exports; browser CSPRNG seeding; iOS/Android Captive Network Assistant (`CNA`) survival; General-Public default UI + Settings-enabled `Senior-First Mode`. |
| **4. Starlink / 2-Way GSM-7 SMS / Meshtastic Gateway (`mesh-gateway`)** | `crates/mesh-gateway/src/main.rs`<br>`crates/mesh-gateway/src/sms_relay.rs`<br>`crates/mesh-gateway/src/meshtastic_bridge.rs`<br>`crates/mesh-gateway/src/hazard_feeds.rs`<br>`crates/mesh-gateway/src/wormhole.rs` | `3/hr` rate-limited 2-way GSM-7 SMS check-in relay (`CellFall(TM)` ASCII invariant), inbound `#xxxx` reply routing, signed `<176 B` hazard bulletins, `0x94 0xC3` Meshtastic serial SOS bridge loop prevention, WAN wormhole filter. |
| **5. Bare-Metal SX1262 HAL & `Heltec V3` / `RAK4631` BSPs (`firmware/`)** | `firmware/hal-sx1262/src/lib.rs`<br>`firmware/node-esp32s3-portal/src/lib.rs`<br>`firmware/node-esp32s3-portal/src/board_heltec_v3.rs`<br>`firmware/node-nrf52-solar/src/lib.rs`<br>`firmware/node-nrf52-solar/src/board_rak4631.rs`<br>`scripts/flash_heltec_v3.sh`<br>`scripts/flash_rak4631.sh` | US915 FCC Part 15.247 compliance; SX1262 SPI opcode/errata accuracy (e.g., Semtech SX1262 `500 kHz` BW sensitivity/modulation-quality errata register `0x0889` & PA clamp `0x08D8`!); `Heltec V3` `SSD1306` OLED + `GPIO36` active-LOW `Vext` + untrusted open-Wi-Fi DNS/HTTP parsers + actual ESP-IDF binary entrypoint gap; `RAK4631` `P1.05` SKY13373 RF switch + `< +1°C` `LiFePO4` charge cutoff hysteresis + QSPI NOR-flash wear/corruption + UF2 (`0xADA52840`) bootability (`#![no_std]` library vs. actual Cortex-M reset vector / SoftDevice linker layout!). |
| **6. Native Android BLE GATT, Wi-Fi Direct & Flutter FFI App (`mesh-ffi` + `mobile-app`)** | `crates/mesh-ffi/src/lib.rs`<br>`mobile-app/lib/mesh_ffi_bridge.dart`<br>`mobile-app/lib/mesh_transport.dart`<br>`mobile-app/lib/main.dart`<br>`mobile-app/android/app/src/main/AndroidManifest.xml`<br>`mobile-app/android/app/src/main/kotlin/com/yettibear/cellfall/CellFallTransportPlugin.kt`<br>`mobile-app/android/app/src/main/kotlin/com/yettibear/cellfall/MainActivity.kt` | Memory safety across C ABI (`crates/mesh-ffi`); Dual-Role BLE GATT (`0xCF` chunking/reassembly, GATT write queueing, Android 12–16 Doze/background scanning); `WifiP2pManager` Wi-Fi Direct socket routing; Android 10+ zero-internet `"Emergency-Text-Network"` (`192.168.4.1`) `bindProcessToNetwork`; UDP `19150` + WebSocket sync. |

---

## 2. Seven Mandatory Adversarial Attack Tracks

Probe **all seven** tracks below plus anything else you uncover:

### Track A — Cryptographic Protocol, Replay, Key-Compromise & Memory-Safety Audit
1. **Dual-X25519 + ChaCha20-Poly1305 Construction (`crypto.rs`)**:
   - Inspect `seal_message` / `open_message`: How is the AEAD key & nonce derived? What happens if an `ephemeral_secret` is accidentally reused (note `mesh-gateway/src/main.rs` `[seq as u8; 32]`!), or if `Alice` messages `Alice` (reflection), or under Key-Compromise Impersonation (KCI)?
   - Inspect **replay protection**: `packet_id` starts at `1` on reboot in `FfiNodeHandle` and `MeshRouter`. Can an attacker record an encrypted `"I am safe at home"` or `"Come unlock the back door"` frame on Day 1 and replay it over 915 MHz LoRa on Day 2 after the recipient's 256-entry dedup ring wraps or reboots?
   - Inspect **6-word Quick Phrase entropy (`48 bits` + `65,536` BLAKE3 rounds)**: Quantify offline GPU brute-force cost (`RTX 5090` / multi-GPU rig) against a captured `AnnouncePayload` (`ed25519_pub` + `x25519_pub` are broadcast in cleartext on the air!). Can anyone with a \$28 LoRa dongle passively collect all local `Announce` packets and crack every 6-word Captive-Portal identity key in minutes?! **(Calculate exact hashes/sec and verify!)**
   - Inspect `PhoneAttestationCert`: Can phone hashes (`16 bytes` truncated keyed BLAKE3 over `~10^10` US E.164 numbers!) be rainbow-table reversed in seconds to de-anonymize every verified citizen's phone number over the air because `PHONE_ATTESTATION_DOMAIN_KEY` is a hardcoded public constant in source code?!
2. **`unsafe` FFI & WASM Linear-Memory Audit (`mesh-wasm/src/lib.rs`, `mesh-ffi/src/lib.rs`)**:
   - Check `mesh-wasm` bump allocator / static scratch buffers, pointer aliasing, out-of-bounds lengths, panic-across-FFI UB, and Micro-PoW binding (is the 4-byte PoW nonce bound inside AEAD AAD or stripped before AEAD, and can a transit repeater strip/swap flags or re-mine PoW?).

### Track B — RF Routing, Sybil Flooding, Bloom-Filter Poisoning & Simulator Honesty
1. **Unauthenticated Routing Poisoning & Blackhole Attacks (`router.rs`)**:
   - Can a single rogue radio broadcast forged `Announce` frames or spoofed `next_hop_hint` / `hop_count = 0` relays to hijack an entire neighborhood's `NextHopHint` table into a blackhole?
2. **`DtnMailbox` 512-Bit Bloom Filter & Custody Exhaustion (`dtn.rs`)**:
   - How many entries saturate a 512-bit Bloom filter to >50% false-positive rate? Can an attacker send crafted custody syncs or `P2Public` frames (16-bit PoW = only 65,536 BLAKE3 hashes = `< 0.2 ms` on one CPU core!) to evict legitimate family emergency messages or trick repeaters into believing peers already hold custody?
3. **`mesh-sim` Honesty Audit (`crates/mesh-sim/`)**:
   - Does `mesh-sim` actually run `MeshRouter`'s full decentralized `Announce` table convergence, hidden-terminal collisions, clock drift, and half-duplex TX-blinds-RX deafness, or does any shortcut inflate the reported `100% P0 SOS / 95% P1 DM` numbers?

### Track C — Bare-Metal Hardware Reality Gap & FCC Part 15.247 Audit (`firmware/`)
1. **Library Stub vs. Bootable MCU ELF Audit**:
   - Inspect `firmware/node-esp32s3-portal` and `firmware/node-nrf52-solar` `Cargo.toml` and `src/`: Are these currently `#![no_std]` state-machine/driver **libraries** (`[lib]`) rather than linkable `[[bin]]` firmware images with `#[entry]`, interrupt vectors, `memory.x` linker scripts, ESP-IDF Wi-Fi/BLE bindings, and Nordic `SoftDevice` / `embassy-nrf` HAL glue? Does `flash_rak4631.sh` currently wrap a `.rlib` archive into UF2 blocks instead of a raw `arm-none-eabi-objcopy -O binary` Cortex-M4F machine-code image?! **Verify this directly on `target/uf2/cellfall_rak4631_solar.uf2`!**
2. **Semtech SX1262 Silicon Errata & FCC Part 15.247 Compliance (`hal-sx1262/src/lib.rs`)**:
   - Check Semtech DS.SX1261-2.W.APP Section 15.1 (`500 kHz` LoRa BW Modulation Quality errata `0x0889` bit 2), Section 15.2 (PA clamping `0x08D8`), `DIO2` RF switch vs. `RAK4631` `DIO2` + `P1.05`, TCXO `DIO3` voltage/delay (`SetDio3AsTcxoCtrl` — required on both `Heltec V3` and `RAK4631`, otherwise `SX1262` crystal never oscillates!), and FCC `15.247` power spectral density (`+8 dBm / 3 kHz` PSD limit on `500 kHz` DTS!).
3. **`LiFePO4` Cold-Charge Hysteresis & Open Captive-Portal Parser Fuzzing**:
   - Check `Rak4631PowerRails` around `+1.0°C` (`0°C / +1°C` boundary oscillation without Schmitt hysteresis).
   - Fuzz/audit `build_captive_dns_reply` and `route_captive_http_request` in `board_heltec_v3.rs` against malformed DNS compression pointers, 0-byte / 1500-byte UDP packets, and path traversal.

### Track D — Gateway Sybil SMS Drain, Reply Hijacking & Crash Vectors (`mesh-gateway/`)
- Can a single attacker mint fresh `IdentityKeypair`s in a loop to bypass the `3/hr` per-`DestinationId` Starlink SMS quota (`sms_relay.rs`)?
- Can `#4100`..`#9999` 4-digit SMS reply codes be guessed/hijacked or collide across active emergencies?
- Check `.unwrap()` panic vectors, unbounded `outbox_log` memory growth, and lack of real outbound SMS provider / serial port driver vs. simulated mock state in `mesh-gateway/src/main.rs`.

### Track E — Android BLE GATT, Wi-Fi Direct & Multi-Transport Mobile Audit (`mobile-app/`)
- Audit `CellFallTransportPlugin.kt`:
  1. `reassembly` map memory-exhaustion DoS via incomplete multi-fragment `0xCF` BLE packets (no TTL eviction or max-entries cap!).
  2. `gattWriteBusy` / `gattWriteQueues` race conditions or permanent stall if `onCharacteristicWrite` fails or drops.
  3. Half-open `clientGatts` slot exhaustion (`clientGatts.size >= 7` with `autoConnect = false` never timing out or cleaning up dead MAC addresses).
  4. `bindProcessToNetwork` side effects (what happens if the user DOES have working Starlink/cellular on another interface, or when switching networks?).
  5. Android 14/15/16 background execution limits: `AndroidManifest.xml` declares `FOREGROUND_SERVICE_CONNECTED_DEVICE`, but is any actual Android `Service` (`startForeground`) implemented yet to keep BLE mesh alive when the screen turns off during a blackout?
- Audit `mesh_transport.dart` & `main.dart`:
  - Identity persistence across app restarts (`cellfall_node_new_random()` generates a *brand-new* random identity on every cold app launch instead of persisting the seed in Android Keystore / encrypted storage!).
  - Unauthenticated `mesh_state` peer injection over WebSocket vs. verified `PhoneAttestationCert`.

### Track F — Disaster UX & Senior-First Life-Safety Failure Modes
- Audit false-confidence UI copy (`"✓✓ Broadcast Sent — Nearby nodes & contacts notified"` shown optimistically even when `0` radio links or `0` repeaters actually acknowledged receipt!).
- Audit iOS/Android Captive Network Assistant (`CNA`) sandboxed WebView behavior (auto-closing when DNS returns `200`, wiping `localStorage` keys on close, lack of Web Speech `speechSynthesis` inside CNA WebViews).

### Track G — Prior-Art & Patent Claim Hardening (`35 U.S.C. § 103` Obviousness Stress-Test)
- Wearing a hostile USPTO Art Unit `2460` / `2410` Patent Examiner hat, critique which technical mechanisms in `yetti-bear/cellfall` are genuinely novel vs. obvious combinations of **Reticulum (`RNS`)**, **Meshtastic**, **RFC 5050 / BPv7 DTN**, **Apple/Google Find My**, and **ESP32 Captive Portals**—and specify **concrete protocol upgrades** that would simultaneously make the system safer in a real M9.0 Cascadia blackout AND materially stronger as a patent claim set.

---

## 3. Required Deliverable Format

Produce a single comprehensive Markdown report (`CELLFALL_CLAUDE_REDTEAM_REPORT.md` or artifact) structured as:
1. **Executive Kill-Shot Summary** (Top 5 `CRITICAL` / `HIGH` showstoppers that MUST be fixed before hardware field deployment, Google Play beta testing, or Provisional Patent filing).
2. **Detailed Findings Table & Technical Write-Ups** (grouped by Tracks A–G, with severity, `[Confirmed via PoC/Test]` vs. `[Static Code Finding]`, exact `file:line` references, exploit scenario, and concrete Rust/Kotlin/Dart fix).
3. **Prioritized Remediation Roadmap (`P0 Must-Fix Before PPA & Hardware Flash` -> `P1 Pre-Beta` -> `P2 Post-Beta Hardening`)** so the engineering team can execute fixes systematically in dependency order.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.

