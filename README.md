# CellFall™ — Hybrid Multi-Transport Off-Grid Emergency Mesh Network

**CellFall™** is an off-grid emergency communication stack engineered for regional cellular and internet blackouts. A single `#![no_std]` Rust core (`mesh-core`) compiles across **bare-metal ARM/ESP32 microcontrollers**, **WebAssembly (`< 200 KB` gzipped zero-install HTTP Captive-Portal Web App)**, **Flutter iOS/Android/Desktop apps (`dart:ffi`)**, and **Linux Starlink/Meshtastic Gateways**.

## Key Architectural Capabilities

- **Multi-Transport Tiered Routing**: Unifies smartphone **BLE + Wi-Fi P2P**, multi-mile **915 MHz SX1262 LoRa**, optional **802.11ah Wi-Fi HaLow**, and **Starlink/WAN Mesh-to-Mesh Wormholes**.
- **1,000+ Node Airtime Stability**: Replaces broadcast flooding with **cryptographic directed next-hop routing**, passive implicit-ACK overhearing, opportunistic forward-cone backup promotion, a **2% discovery airtime cap**, and **4-tier Emergency QoS**.
- **Zero-Grid Onboarding ("The App Store Is Down")**: `ESP32-S3 + SX1262` nodes serve a self-contained `< 200 KB` WASM Web App over open Wi-Fi (`http://192.168.4.1`), performing real client-side Dual-X25519 + ChaCha20-Poly1305 E2EE even where Safari/Chrome disable `window.crypto.subtle` on HTTP captive portals.
- **3-Tier Offline Identity**: Local `Ed25519`/`X25519` keys + pre-outage **148-byte Offline Phone Attestation Certificates** (locate family by phone number 100% offline without spoofing) + high-visibility `UNVERIFIED` badges for mid-outage newcomers.
- **On-Chip Flash DTN Mailboxes**: Standalone `nRF52840` solar repeaters (~9.5 mA draw) buffer encrypted messages for sleeping phones over 72-hour blackouts and sync via 64-byte Bloom filters (`CUSTODY_SYNC`).

## Quick Start & Verification

```bash
# 0. Verify automatic CellFall™ trademark & GSM-7 compliance rules
./scripts/check_trademark.sh

# 1. Run core crypto, framing, QoS airtime, router, FFI, HAL, and gateway tests
cargo test -p mesh-core -p mesh-ffi -p mesh-gateway -p hal-sx1262

# 2. Run 1,000-node metro RF collision & disaster outage benchmarks
cargo run --release -p mesh-sim -- --scenario all --assert-slos

# 3. Build <200KB gzipped WASM Captive-Portal bundle & run Node E2EE interop test
./web-portal/build_portal.sh

# 4. Verify bare-metal ARM Cortex-M4F (nRF52840) no_std firmware cross-compilation
cargo check --manifest-path firmware/hal-sx1262/Cargo.toml --target thumbv7em-none-eabihf
cargo check --manifest-path firmware/node-nrf52-solar/Cargo.toml --target thumbv7em-none-eabihf

# 5. Launch live Captive-Portal & 20-repeater simulated neighborhood gateway
cargo run --release -p mesh-gateway -- --port 8080 --portal-dir web-portal/dist
```

See [`docs/PROTOCOL_SPEC.md`](docs/PROTOCOL_SPEC.md) and [`docs/HARDWARE_BOM_AND_SOLAR.md`](docs/HARDWARE_BOM_AND_SOLAR.md) for wire specifications and COTS hardware build guides.

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear. All other product and company names (such as Semtech, LoRa, Meshtastic, and Starlink) are trademarks or registered trademarks of their respective holders and are referenced strictly for interoperability identification.
