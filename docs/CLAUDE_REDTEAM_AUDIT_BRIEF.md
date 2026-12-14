# CellFall™ — Pass-2 Adversarial Red-Team Delta Verification & Regression Charter (`Wire v2`)

**Target Repository**: `yetti-bear/cellfall` (`main` branch — `PROTOCOL_VERSION = 2` Hardened Baseline)  
**Prior Audit Baseline**: Pass-1 Report (`CELLFALL_CLAUDE_REDTEAM_REPORT.md` on commit `c50ee9a`, 49 findings `A-01`..`F-13`)  
**Classification**: **CONFIDENTIAL — FINAL PRE-PPA (`35 U.S.C. § 102` / `§ 119(e)`) & PRE-BENCH-FLASH GATE**

> **Auditor Posture & Execution Rules (Zero Sycophancy)**:
> 1. **Never Trust Commit Messages or Comments**: Assume every Pass-1 remediation was either bypassed, half-fixed, or introduced a brand-new regression until you prove otherwise from the executable Rust, Dart, Kotlin, JS, and linker-script source code.
> 2. **Empirical Verification First**: Wherever local tools (`python`, `node`, `java`/`javac`, and if present `cargo`/`flutter`) are available, verify subtle byte layouts, allocator edge cases, cryptographic transcripts, and state-machine races with scratch PoCs in a temporary directory **outside** git tracking. Leave the git working tree clean except for writing **`CELLFALL_CLAUDE_REDTEAM_PASS2_REPORT.md`** at the workspace root.
> 3. **Severity Calibration & Exit Gate**:
>    - `CRITICAL`: Crypto break, multi-hop blackhole, unauthenticated remote state destruction/OOM/panic, non-bootable firmware image, battery cold-charge/overvoltage hazard, or false life-safety delivery claim.
>    - `HIGH`: Remote DoS/amplification, quota/auth bypass, routing loop/hijack, or Android background radio death.
>    - `MEDIUM` / `LOW`: Defense-in-depth hardening, bench-verification items, or minor UX edge cases.
>    - **Hard Exit Gate**: Conclude with an explicit **`GO` vs. `NO-GO`** verdict for (a) filing the `\$65` Micro-Entity Provisional Patent Application and (b) flashing physical `RAK4631` + `Heltec V3` bench hardware (`GO` requires **`0 CRITICAL` and `0 HIGH`** code vulnerabilities).

---

## 1. Part I — Mandatory Pass-1 Closure Verification Matrix (`A-01` through `F-13`)

Verify every Pass-1 finding below directly in source code (if `CELLFALL_CLAUDE_REDTEAM_REPORT.md` is also present in the workspace root, cross-reference your original PoCs directly against the new code) and mark each **`[CLOSED]`**, **`[PARTIAL — STILL EXPLOITABLE]`**, or **`[REGRESSED]`**:

| Pass-1 IDs | Pass-1 Vulnerability Summary | Claimed `Wire v2` Remediation to Scrutinize Hostilely |
| :--- | :--- | :--- |
| **`A-01`, `A-06`** | Gateway `[seq as u8; 32]` AEAD keystream reuse; Dual-X25519 KCI / reflection / missing sender binding | `crates/mesh-core/src/crypto.rs`, `crates/mesh-gateway/src/main.rs`: Hedged ephemeral secret derivation (`cellfall.ephem.hedge.v2` mixing `master_seed`, caller CSPRNG, `AAD`, and `BLAKE3(plaintext)`), sender pubkey bound into `cellfall.aead.dual-x25519.v2` XOF, constant-time low-order X25519 rejection, reflection guard, optional KCI-resistant inner `Ed25519` `seal_message_signed`, and real `rand::random()` in gateway demo mode. |
| **`A-02`, `F-13`** | Hardcoded `[0xA5;32]` trust root, `[0x5A;32]` bulletin key, & fake "Verified" peers in production | `crates/mesh-gateway/src/main.rs`, `mobile-app/lib/mesh_transport.dart`, `web-portal/app.js`: Production startup generates/persists CSPRNG keys (`0600` perms) with **zero** synthetic peers; synthetic `[DEMO]` peers exist strictly behind explicit `--demo-mode` / `demoMode: true`. |
| **`A-03`, `A-08`** | Unsalted 48-bit 6-word quick phrase; `#seed=` URL fragment exposure & link fixation | `crates/mesh-core/src/crypto.rs`, `crates/mesh-wasm/src/lib.rs`, `web-portal/{index.html,app.js}`: Upgraded to 12-word (`96-bit`: 32-bit per-phrase salt + 64-bit secret) transfer phrase stretched via `32 KiB` (`1024 x 32B`, 8-pass data-dependent) `balloon_kdf_32k`; removed `#seed=` URL parsing/generation in favor of manual clipboard transfer. |
| **`A-04`, `A-07`, `F-03`** | Rainbow-table-reversible E.164 phone hash; caller-supplied trust root; frozen day; missing `not-before`; alias contact overwrite | `crates/mesh-core/src/crypto.rs`, `web-portal/app.js`, `mobile-app/lib/mesh_transport.dart`: `164-byte` `PhoneAttestationCert v2` with 16-byte random `phone_salt` + `balloon_kdf_32k` commitment, enforced `issued_day <= current_day <= expires_day`, client-pinned TOFU/explicit TrustRoot in WASM, and strict `destHex`-only contact keying in Dart (no `existingByAlias` overwrite or unverified WS auto-elevation). |
| **`A-05`, `B-05`, `B-06`** | 14-vs-16-bit PoW drift; unbound PoW context; `P0`/`P1` PoW bypass; pre-validation dedup poisoning; 256-slot FFI dedup flush | `crates/mesh-core/src/{wire.rs,router.rs}`, `crates/mesh-wasm/src/lib.rs`, `crates/mesh-ffi/src/lib.rs`: `wasm_default_pow_bits() -> 16`; `compute_pow_context` (`cf.pow2:`) binds `(source, destination, packet_id, qos, frame_type, body)`; unverified sources require 16-bit PoW across **all** QoS tiers (including `P0Sos`); `mark_seen` / `record_validated_packet` executes **strictly after** PoW/sig/AEAD verification with 24h time-windowed 2,048-entry dedup. |
| **`A-09`, `B-10`** | Unbound hazard bulletin signature; unverified bulletin ingestion | `crates/mesh-core/src/crypto.rs`, `crates/mesh-gateway/src/hazard_feeds.rs`, `crates/mesh-wasm/src/lib.rs`, `web-portal/app.js`: Domain-separated `SignedBulletin v2` (`cellfall.bulletin.v2`, `issued_unix_s` + `expires_unix_s`) verified via `wasm_verify_bulletin`. |
| **`B-01`, `E-01`–`E-04`** | Multi-hop unicast blackhole when `prev_hop = None` (KS-1); oracle-seeded `install_route` simulator & survivorship bias | `crates/mesh-core/src/{wire.rs,router.rs}`, `crates/mesh-sim/src/{rf_channel.rs,scenarios.rs}`: `PROTOCOL_VERSION = 2` **48-byte `FrameHeader`** adds mutable `prev_hop_hint: u32` updated at every hop; `handle_announce` learns upstream neighbor from `prev_hop_hint` when `rx_from = None`; transitive `FrameFlags::WORMHOLE_TRANSIT` (`Cost = 1,200`) + `BackhaulWormhole` split-horizon; 100% oracle-free `mesh-sim` (`0` `install_route` calls, all-attempted denominators, 6 adaptive rogue nodes). |
| **`B-02`, `D-02`** | Firmware never originates `Announce` or polls timers; unbounded RX hang; Heltec `now_ms / 1000` double-division | `firmware/hal-sx1262/src/lib.rs`, `firmware/node-nrf52-solar/src/lib.rs`, `firmware/node-esp32s3-portal/src/{lib.rs,board_heltec_v3.rs}`: Hardware-timed `receive_bounded`, periodic `poll_timers` + `originate_announce`, and strongly-typed `Millis(u64)` -> `.as_secs()`. |
| **`B-03`, `B-04`, `B-07`, `B-08`, `B-09`** | Forged `DeliveryAck` custody wipe; forged implicit ACK; `CustodySync` 13.5x amplification & 512b Bloom saturation; `Announce` hop forgery | `crates/mesh-core/src/{dtn.rs,router.rs}`: Stateless `148-byte` destination-signed `DeliveryAckReceipt` (`BLAKE3(Ed25519_Pub\|\|X25519_Pub) == DestId` + `content_hash16` + `Ed25519` sig) + single bounded `32s` sender ARQ retry; `prev_hop_hint == expected_next_hop` implicit-ACK check; Ed25519-signed timestamped exact-set `CustodySyncRequest` gated by airtime admission; monotonic `announce_seq` + verified-route protection. |
| **`C-01`–`C-06`** | SMS Sybil bypass & frozen clock; `"#12€"` UTF-8 slice panic & poisoned `Mutex`; open webhook & 4-digit codes; fake `delivery_ack`; GSM-7 extension septets; unchecked wormhole | `crates/mesh-gateway/src/{main.rs,sms_relay.rs,wormhole.rs}`: Real `SystemTime` + Ed25519-signed `tx_sms_relay` (`cellfall.sms.v2`) + global/per-phone/per-node caps; ASCII-digit boundary parser + `unwrap_or_else(\|e\| e.into_inner())`; constant-time `X-CellFall-Webhook-Token` + 6-digit 24h phone-bound codes; honest `rf_tx_queued` vs signed `delivery_ack`; exact GSM 03.38 septet counter (`<= 160`); PoW/signature wormhole filter. |
| **`D-01`, `D-03`–`D-11`** | `.rlib` packaged as UF2 (KS-2); DTN > MCU RAM; 250 kHz non-DTS & Heltec/RAK deafness; SX1262 errata/reset/duty-cycle; `RAK19007` Li-Ion vs `LiFePO4`; EDNS0 DNS corruption; cleartext exact GPS & premature OLED success | `firmware/node-nrf52-solar/{memory.x,src/bin/rak4631_solar.rs,src/lib.rs}`, `scripts/{flash_rak4631.sh,flash_heltec_v3.sh}`, `firmware/hal-sx1262/src/lib.rs`, `firmware/node-esp32s3-portal/src/{lib.rs,board_heltec_v3.rs}`, `docs/HARDWARE_BOM_AND_SOLAR.md`: Linkable bare-metal Cortex-M4F `rak4631_solar` (`--nmagic` at `0x26000`, CI-verified MSP & Thumb-2 Reset vector, `96 KiB` `CoalescingHeap` free-list allocator, `FICR.IR\|\|ER` seed, real `TEMP` & `SAADC` peripheral reads); `16 KiB` SRAM + `QspiDtnRing<64>`; unified `16-symbol` `500 kHz SF9` DTS; SX1262 `200 us` NRESET, DC-DC `0x96`, post-TCXO `Calibrate(0x7F)`, Errata `0x0889`/`0x08D8`, `6ms/6ms` duty-cycle; external `3.6V` `LiFePO4` MPPT BOM + `< +1°C` / `>= +3°C` hysteresis; EDNS0-stripping + `AAAA` `NODATA` DNS; `~1.1 km` coarsened GPS + `QUEUED -> TX DONE -> ACKED` OLED. |
| **`F-01`, `F-02`, `F-04`–`F-12`** | Silent plaintext `'2c000100'` FFI fallback; fake GPS/readiness/confirmations; GATT write race; BLE reassembly OOM; missing ForegroundService; missing API<=32 location perm; non-persistent identity/DTN; UTF-8 SOS truncation; GATT 7-slot eclipse & unbounded UDP peers; debug-signed release/global cleartext/exported receiver; privacy policy gap | `crates/mesh-ffi/src/lib.rs`, `mobile-app/lib/{mesh_ffi_bridge.dart,mesh_transport.dart,main.dart}`, `mobile-app/android/app/{build.gradle.kts,src/main/AndroidManifest.xml,src/main/res/xml/network_security_config.xml}`, `mobile-app/android/app/src/main/kotlin/com/yettibear/cellfall/{CellFallTransportPlugin.kt,MeshForegroundService.kt}`, `docs/PRIVACY_POLICY.md`. |

---

## 2. Part II — High-Priority Hunt for NEW Regressions in `Wire v2` Code

Focus your deepest adversarial analysis on the **newly written `Wire v2` code** where subtle bugs are most likely to hide:

1. **Bare-Metal Cortex-M4F Startup, `CoalescingHeap` Allocator, & Hardware Register Audit (`firmware/node-nrf52-solar/src/bin/rak4631_solar.rs`, `memory.x`, `scripts/flash_rak4631.sh`)**:
   - Audit `freelist_alloc::CoalescingHeap` line-by-line for integer overflow, alignment > 8 (`front_pad` splitting), off-by-one block corruption, double-free / out-of-bounds `dealloc`, and SRAM layout (`96 KiB` `.bss` + stack vs `232 KiB` RAM in `memory.x`).
   - Audit `Reset()`, `sample_nrf52840_die_temp_c()` (`0x4000_C000`), `sample_rak4631_vbat_mv()` (`0x4000_7000` `SAADC` register offsets, `CH[0].PSELP`, `GAIN`, stack DMA buffer lifetime before `EVENTS_STOPPED`), `init_rtc0_32khz()` (`LFCLKSRC`), and `Rak4631Sx1262Spi` pin mappings against the **Nordic nRF52840 Product Specification** and **RAK4631 / RAK19007 schematics**.
   - Inspect `scripts/flash_rak4631.sh` ELF `PT_LOAD` -> `.bin` -> `.uf2` extraction: verify `_sidata` / `.data` LMA handling when `.data` is non-empty!
2. **`Wire v2` Dual-Hint Routing, Stateless `DeliveryAckReceipt`, 32s ARQ, & Wormhole Split-Horizon (`crates/mesh-core/src/{wire.rs,dtn.rs,router.rs}`)**:
   - Can a 1-hop RF adversary spoof `prev_hop_hint` (`32-bit` hint) to suppress `pending_fallbacks` (`B-04` residual risk), or collide 32-bit `next_hop_hint` prefixes in a 1,000-node mesh?
   - Can an attacker replay a captured valid `148-byte` `DeliveryAckReceipt` or exploit `DtnMailbox::take_due_local_retries` / `CustodySyncRequest` timestamp windows?
   - Check `FrameFlags` bit allocations (`5 bits` in `flags_and_len`: do `FALLBACK_ROUTE` and `WORMHOLE_TRANSIT` share or collide on any bit, or exceed the 5-bit `0x1F` header field?! **Check `wire.rs` bit positions explicitly!**).
3. **`unsafe` WASM & C-ABI FFI Boundaries (`crates/mesh-wasm/src/lib.rs`, `crates/mesh-ffi/src/lib.rs`, `web-portal/app.js`, `mobile-app/lib/mesh_ffi_bridge.dart`)**:
   - Check `wasm_alloc` / `wasm_free` (`Vec::from_raw_parts(ptr, 0, size)` alignment requirements vs `u8`), null/zero-length slice UB (`slice::from_raw_parts` when `len == 0` and pointer is `0` in JS!), and panic-across-`extern "C"` safety.
4. **Android BLE GATT Concurrency, Reassembly, & ForegroundService Survival (`CellFallTransportPlugin.kt`, `MeshForegroundService.kt`, `AndroidManifest.xml`)**:
   - Audit `gattWriteBusy` `AtomicBoolean` state transitions when `writeCharacteristic` fails or disconnects mid-burst, `reassemblyLock` contention/eviction bounds, and Android 14/15 `SecurityException` edge cases when starting `FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE`.
5. **Pre-Filing Patent Specification & Protocol Parity (`docs/PROTOCOL_SPEC.md`, `docs/HARDWARE_BOM_AND_SOLAR.md`)**:
   - Flag any remaining discrepancy between documented byte sizes, domain strings, ToA figures, or state transitions and the compiled `Wire v2` code before the inventor locks in the USPTO Provisional Patent priority date.

---

## 3. Required Output Format (`CELLFALL_CLAUDE_REDTEAM_PASS2_REPORT.md`)

Write **`CELLFALL_CLAUDE_REDTEAM_PASS2_REPORT.md`** at the repository root containing:
1. **Release & PPA Gate Verdict (`GO` or `NO-GO`)**: Exact count of remaining `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` issues.
2. **Pass-1 Closure Scorecard (`49/49` Table)**: Concise 1-line verification verdict (`CLOSED` / `PARTIAL` / `REGRESSED` + `file:line`) for every Pass-1 ID (`A-01`..`F-13`).
3. **New / Residual Findings (Pass-2 Delta)**: Line-anchored write-ups (`Severity`, `[Confirmed via PoC/Test]` vs `[Static Code Finding]`, `file:line`, exploit mechanics, and exact minimal patch) for any remaining flaw or regression uncovered.
4. **Physical Bench-Bringup Checklist**: The top silicon/RF items that only physical `RAK4631` + `Heltec V3` + Android bench testing can validate next.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
