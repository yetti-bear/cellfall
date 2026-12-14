# CellFall™ — Hybrid Multi-Transport Off-Grid Emergency Mesh Network

**CellFall™** is an off-grid emergency communication stack engineered for regional cellular and internet blackouts. A single `#![no_std]` Rust core (`mesh-core`) compiles across **bare-metal ARM Cortex-M4F (`RAK4631`) & Xtensa ESP32-S3 (`Heltec V3`) microcontrollers**, **WebAssembly (`< 200 KB` gzipped zero-install HTTP Captive-Portal Web App)**, **Flutter Android/Desktop apps (`dart:ffi`)**, and **Linux Starlink/Meshtastic Gateways**.

## Key Architectural Capabilities

- **Multi-Transport Tiered Routing**: Unifies smartphone **Dual-Role BLE GATT + Wi-Fi Direct / UDP `19150`**, multi-mile **915 MHz SX1262 LoRa (`500 kHz SF9 DTS`)**, optional **802.11ah Wi-Fi HaLow**, and **Starlink/WAN Mesh-to-Mesh Wormholes** (with transitive SEAD `Announce` forwarding and `Cost = 1,200` `WORMHOLE_TRANSIT` bias).
- **1,000+ Node Airtime Stability**: Replaces broadcast flooding with **dual-hint (`NextHopHint` + `PrevHopHint`) directed next-hop routing**, link-layer passive implicit-ACK overhearing, opportunistic forward-cone backup promotion, SEAD per-hop BLAKE3 hash-chained `Announce`s under a **2% discovery airtime cap**, and **4-tier Emergency QoS**.
- **Zero-Grid Onboarding ("The App Store Is Down")**: Captive-portal relays (`http://192.168.4.1`, SSID `Emergency-Text-Network`) serve a self-contained `< 200 KB` (`~109 KB` gzipped) WASM Web App performing hedged client-side Dual-X25519 + ChaCha20-Poly1305 E2EE (plus KCI-resistant inner `Ed25519` signatures), optional WebCrypto `PBKDF2-SHA256` + `AES-256-GCM` passphrase vault sealing, lossless **24-word (`256-bit` + `8-bit` BLAKE3 checksum) 1:1 identity recovery phrases**, and optional 12-word (`96-bit`) `32 KiB` Balloon pairing phrases even where Safari/Chrome disable `window.crypto.subtle` on HTTP captive portals.
- **3-Tier Offline Identity**: Local `Ed25519`/`X25519` keys + pre-outage **164-byte Salted `64 KiB x 32-Pass` Balloon Offline Phone Attestation Certificates** (locate family by phone number 100% offline with rainbow-table resistance) + high-visibility `UNVERIFIED` badges & 16-bit header-bound Micro-PoW across all unverified frames.
- **Bounded SRAM DTN Mailboxes & Stateless Custody Release**: Standalone `nRF52840` (`16 KiB` SRAM DTN inside `160 KiB` coalescing heap) and `ESP32-S3` (`48 KiB` SRAM DTN) repeaters buffer encrypted messages for sleeping phones over 72-hour blackouts, release custody via **stateless 148-byte destination-signed `DeliveryAckReceipt`s**, and flush on wake via **`packet_id`-bound Ed25519-signed `CustodySyncRequest`s**.

## Quick Start & Verification

```bash
# 0. Verify automatic CellFall™ trademark & GSM-7 compliance rules
./scripts/check_trademark.sh

# 1. Run core Wire v2 crypto, red-team regressions, FFI, HAL, and gateway tests
cargo test -p mesh-core -p mesh-ffi -p mesh-gateway --manifest-path Cargo.toml
cargo test --manifest-path firmware/hal-sx1262/Cargo.toml

# 2. Run 100% oracle-free 1,000-node metro RF collision & multi-seed outage benchmarks
cargo run --release -p mesh-sim -- --scenario all --assert-slos
cargo test --release -p mesh-sim

# 3. Build <200KB gzipped WASM Captive-Portal bundle & run Node Wire v2 interop test
./web-portal/build_portal.sh

# 4. Build & verify bootable ARM Cortex-M4F RAK4631 UF2 + Xtensa ESP32-S3 Heltec V3 flash image
./scripts/flash_rak4631.sh --check-only
./scripts/flash_heltec_v3.sh --check-only

# 5. Launch live Captive-Portal Gateway attached to a Heltec V3 USB-C SLIP LoRa modem
cargo run --release -p mesh-gateway -- --port 8080 --portal-dir web-portal/dist --lora-serial /dev/ttyUSB0
```

See [`docs/PROTOCOL_SPEC.md`](docs/PROTOCOL_SPEC.md) and [`docs/HARDWARE_BOM_AND_SOLAR.md`](docs/HARDWARE_BOM_AND_SOLAR.md) for wire specifications and COTS hardware build guides.

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear. All other product and company names (such as Semtech, LoRa, Meshtastic, and Starlink) are trademarks or registered trademarks of their respective holders and are referenced strictly for interoperability identification.
