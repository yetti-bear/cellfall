# CellFall™ — Hybrid Multi-Transport Off-Grid Emergency Mesh Network

**CellFall™** is an off-grid emergency communication stack engineered for regional cellular and internet blackouts. A single `#![no_std]` Rust core (`mesh-core`) compiles across **bare-metal ARM Cortex-M4F (`RAK4631`) & Xtensa ESP32-S3 (`Heltec V3`) microcontrollers**, **WebAssembly (`< 200 KB` gzipped zero-install HTTP Captive-Portal Web App)**, **Flutter Android/Desktop apps (`dart:ffi`)**, and **Linux Starlink/Meshtastic Gateways**.

## Key Architectural Capabilities

- **Multi-Transport Tiered Routing**: Unifies smartphone **Dual-Role BLE GATT (`247` ATT MTU) + Bidirectional Wi-Fi Direct / Post-Auth UDP `19150`**, multi-mile **915 MHz SX1262 LoRa (`500 kHz SF9 DTS`)**, optional **802.11ah Wi-Fi HaLow**, and **Starlink/WAN gateway-to-gateway `/ws/wormhole` WebSocket links authenticated by a keyed-`BLAKE3` PSK MAC** (`"cellfall.wormhole.v2"`, monotonic sequence + `+/- 60 s` timestamp + 128-entry replay window with sequence state persisted across restarts, transitive SEAD `Announce` forwarding, and `Cost = 1,200` `WORMHOLE_TRANSIT` bias; `P-10`, `M-13`).
- **1,000+ Node Airtime Stability**: Replaces broadcast flooding with **dual-hint (`NextHopHint` + `PrevHopHint`) directed next-hop routing**, implicit-ARQ backups that an overheard copy can only defer once, that re-arm rather than discard under transient airtime refusal, and that only a verified `152 B` `DeliveryAckReceipt`, final local delivery, or designated-forwarder supersession cancels (`C-2`, `P-04`), 1–2 hop alternate-corridor backup promotion, SEAD per-hop BLAKE3 hash-chained `Announce`s (`154..168 B` payload, `158..172 B` with `4 B` PoW, `206..220 B` frame) paired with **signed 1-hop `NeighborChallenge` (`148 B`, `>= 8`-bit PoW) / `NeighborResponse` (`164 B`) proximity verification anchored to hardware `TX_DONE` with a modulation-computed `373 ms` round-trip window on `500 kHz SF9` LoRa (`120 ms` on fast links; `C-1`, `N-5`)** under a **2% discovery airtime cap**, priority-isolated `P0Sos`/`P1Verified` dedup tables (`C-3`), and **4-tier Emergency QoS**.
- **Zero-Grid Onboarding ("The App Store Is Down")**: A self-contained WASM Web App under a `200 KB` gzip budget enforced by `web-portal/build_portal.sh`, served by `mesh-gateway` on every HTTP route (including `404`) with one shared `Content-Security-Policy` (`script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`, `L-01`, `NEW-WEB-1`; the standalone Heltec relay embeds the bundle and host-tested CSP helpers while operating as a `915 MHz LoRa + SLIP` repeater with `wifi_portal_stack_present = false`, `NEW-FW-2`), first-contact `DestinationId` public-key binding (`C-4`), mandatory KCI-resistant inner-`Ed25519`-signed Dual-X25519 + ChaCha20-Poly1305 E2EE (`H-10`), session-only default identity with optional `WebCrypto` `PBKDF2-SHA256` (`210,000` iter) + `AES-256-GCM` passphrase vault (`H-6`), lossless **24-word (`256-bit` + `8-bit` BLAKE3 checksum) 1:1 identity recovery phrases (`M-03`)**, and compact 12-word (`96-bit`) `32 KiB` memory-hard `CNA` transfer phrases.
- **3-Tier Offline Identity**: Local `Ed25519`/`X25519` keys (`verify_strict` across all verifiers, `NEW-CORE-3`) + pre-outage **164-byte Salted `64 KiB x 32-Pass` (`67,584` BLAKE3 hash invocations) Data-Dependent Memory-Hard Offline Phone Attestation Certificates** (locate family by phone number 100% offline with rainbow-table resistance) + canonical `128-byte`-authenticated `TriageCheckIn` broadcasts (`battery_pct <= 100`, `FZ-01`) with 24 h payload-digest replay protection (`M-04`) & 16-bit header-bound Micro-PoW on unverified data, SOS, bulletin and SMS-relay frames (per-frame-type rules in `docs/PROTOCOL_SPEC.md`).
- **Non-Volatile & Bounded SRAM DTN Mailboxes + Stateless `152-Byte` Custody Release**: Standalone `nRF52840` (`172 KiB` coalescing heap with `16 KiB` SRAM DTN, alternating A/B `CRC-32C` boot-epoch pages, plus a `32 KiB` `CRC-32C` circular log of `256 B` slots with release tombstones in internal `NVMC` flash, `M-16`, `N-6`, `NEW-FW-9`) and `ESP32-S3` (`48 KiB` SRAM DTN + `partitions.csv`-isolated A/B boot-epoch & write-once TRNG identity sectors + ISR-buffered `SLIP + CRC-16/CCITT-FALSE` USB/UART bridge, `L-02`, `NEW-FW-1..5`) repeaters buffer encrypted messages for sleeping phones over 72-hour blackouts, release custody via **stateless 152-byte timestamped destination-signed `DeliveryAckReceipt`s (`L-07`)**, and flush on wake via **outer-frame-bound Ed25519-signed `CustodySyncRequest`s**.

## Quick Start & Verification

Prerequisites: a Rust toolchain with the `wasm32-unknown-unknown` and `thumbv7em-none-eabihf` targets, Node.js (portal interop check), and `python3` (UF2 packager). The Heltec V3 image additionally needs the `+esp` Xtensa Rust toolchain and `espflash`; the mobile app needs Flutter.

Build outputs default to locations outside the source tree: the portal bundle goes to `$CARGO_TARGET_DIR/portal-dist` (override with `PORTAL_DIST_DIR`) and the RAK4631 UF2 to `$CARGO_TARGET_DIR/uf2`, each under `<repo>/target` when `CARGO_TARGET_DIR` is unset; the gateway's default `--portal-dir` follows the same rule (`Lx-5`).

```bash
# Keep all build output outside the source tree
export CARGO_TARGET_DIR=/tmp/cellfall-target

# 0. Verify automatic CellFall™ trademark & GSM-7 compliance rules
./scripts/check_trademark.sh

# 1. Run core Wire v2 crypto, red-team regressions, WASM, FFI, HAL, firmware, and 2.23M-case fuzz tests
cargo test --locked -p mesh-core -p mesh-gateway -p mesh-ffi -p mesh-wasm
cargo test --locked --manifest-path firmware/hal-sx1262/Cargo.toml
cargo test --locked --manifest-path firmware/node-nrf52-solar/Cargo.toml
cargo test --locked --manifest-path firmware/node-esp32s3-portal/Cargo.toml

# 2. Run oracle-free 1,000-node metro RF collision & 8-seed outage benchmarks
cargo run --locked --release -p mesh-sim -- --scenario all --assert-slos
cargo test --locked --release -p mesh-sim

# 3. Build the gzipped WASM Captive-Portal bundle (200 KB budget) & run the Node Wire v2 interop test
./web-portal/build_portal.sh            # -> $CARGO_TARGET_DIR/portal-dist

# 4. Build & verify bootable ARM Cortex-M4F RAK4631 UF2 + Xtensa ESP32-S3 Heltec V3 flash image
./scripts/flash_rak4631.sh --check-only # -> $CARGO_TARGET_DIR/uf2
./scripts/flash_heltec_v3.sh --check-only   # needs the +esp toolchain and espflash

# 5. Launch live Captive-Portal Gateway attached to a Heltec V3 USB-C SLIP LoRa modem
cargo run --locked --release -p mesh-gateway -- --port 8080 --portal-dir "$CARGO_TARGET_DIR/portal-dist" --lora-serial /dev/ttyUSB0
```

See [`docs/PROTOCOL_SPEC.md`](docs/PROTOCOL_SPEC.md) and [`docs/HARDWARE_BOM_AND_SOLAR.md`](docs/HARDWARE_BOM_AND_SOLAR.md) for wire specifications and COTS hardware build guides.

## License

Licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** — see [`LICENSE`](LICENSE).

## Patent & Trademark Notice

**Patent Pending** — U.S. Provisional Patent Application filed December 15, 2026.

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear. All other product and company names (such as Semtech, LoRa, Meshtastic, and Starlink) are trademarks or registered trademarks of their respective holders and are referenced strictly for interoperability identification.
