# CellFall™ — Hybrid Multi-Transport Off-Grid Emergency Mesh Network

**CellFall™** is an off-grid emergency communication stack engineered for regional cellular and internet blackouts. A single `#![no_std]` Rust core (`mesh-core`) compiles across **bare-metal ARM/ESP32 microcontrollers**, **WebAssembly (`< 200 KB` gzipped zero-install HTTP Captive-Portal Web App)**, **Flutter iOS/Android/Desktop apps (`dart:ffi`)**, and **Linux Starlink/Meshtastic Gateways**.

## Key Architectural Capabilities

- **Multi-Transport Tiered Routing**: Unifies smartphone **BLE + Wi-Fi P2P**, multi-mile **915 MHz SX1262 LoRa**, optional **802.11ah Wi-Fi HaLow**, and **Starlink/WAN Mesh-to-Mesh Wormholes**.
- **1,000+ Node Airtime Stability**: Replaces broadcast flooding with **dual-hint (`NextHopHint` + `PrevHopHint`) directed next-hop routing**, authenticated passive implicit-ACK overhearing, opportunistic forward-cone backup promotion, a **2% discovery airtime cap**, and **4-tier Emergency QoS**.
- **Zero-Grid Onboarding ("The App Store Is Down")**: `ESP32-S3 + SX1262` nodes serve a self-contained `< 200 KB` (`96.4 KB` gzipped) WASM Web App over open Wi-Fi (`http://192.168.4.1`), performing hedged client-side Dual-X25519 + ChaCha20-Poly1305 E2EE and 12-word `32 KiB` Balloon seed derivation even where Safari/Chrome disable `window.crypto.subtle` on HTTP captive portals.
- **3-Tier Offline Identity**: Local `Ed25519`/`X25519` keys + pre-outage **164-byte Salted Memory-Hard Offline Phone Attestation Certificates** (locate family by phone number 100% offline with rainbow-table resistance) + high-visibility `UNVERIFIED` badges & 16-bit header-bound Micro-PoW for mid-outage newcomers.
- **On-Chip SRAM/QSPI Flash DTN Mailboxes**: Standalone `nRF52840` solar repeaters buffer encrypted messages for sleeping phones over 72-hour blackouts, release custody via **stateless 148-byte destination-signed `DeliveryAckReceipt`s**, and flush on wake via **Ed25519-signed exact-set `CustodySyncRequest`s**.

## Quick Start & Verification

```bash
# 0. Verify automatic CellFall™ trademark & GSM-7 compliance rules
./scripts/check_trademark.sh

# 1. Run core Wire v2 crypto, red-team regressions, FFI, HAL, and gateway tests
cargo test -p mesh-core -p mesh-ffi -p mesh-gateway -p hal-sx1262

# 2. Run 100% oracle-free 1,000-node metro RF collision & disaster outage benchmarks
cargo run --release -p mesh-sim -- --scenario all --assert-slos

# 3. Build <200KB gzipped WASM Captive-Portal bundle & run Node Wire v2 interop test
./web-portal/build_portal.sh

# 4. Build & verify bootable ARM Cortex-M4F RAK4631 UF2 + Heltec V3 embedded ROM
./scripts/flash_rak4631.sh --check-only
./scripts/flash_heltec_v3.sh --check-only

# 5. Launch live Captive-Portal Gateway (omit --demo-mode in production deployments)
cargo run --release -p mesh-gateway -- --port 8080 --portal-dir web-portal/dist --demo-mode
```

See [`docs/PROTOCOL_SPEC.md`](docs/PROTOCOL_SPEC.md) and [`docs/HARDWARE_BOM_AND_SOLAR.md`](docs/HARDWARE_BOM_AND_SOLAR.md) for wire specifications and COTS hardware build guides.

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear. All other product and company names (such as Semtech, LoRa, Meshtastic, and Starlink) are trademarks or registered trademarks of their respective holders and are referenced strictly for interoperability identification.
