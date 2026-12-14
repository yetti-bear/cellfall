<!-- Managed by LaunchHub Track C (`launchhub privacy generate`). Update launchhub.yaml or vault/GOVERNANCE_DECISIONS.yaml instead of hand-forking. -->
# CellFall™ — Privacy Policy & Legal Notice

**Effective Date:** 2026-12-14  
**Application:** CellFall™ (`cellfall`)  
**Publisher:** YettiBear Studio (WA LLC Pending Formation) (Washington State, USA)  
**Privacy Architecture:** Tier 0 — Zero-Server / Local-First / Subpoena-Empty  
**License:** `AGPL-3.0-only`

## 1. Summary

CellFall™ is built as a **local-first, zero-server** application. YettiBear Studio (WA LLC Pending Formation) operates **no central user-data servers, no user accounts, no advertising SDKs, and no behavioral analytics or crash-tracking telemetry**. For Apple App Store and Google Play Data Safety disclosures: **Data Not Collected / No Data Shared**.

## 2. Data Stored Locally on Your Device

- Local cryptographic mesh identity seeds (Ed25519/X25519, sealed in AndroidKeyStore AES-256-GCM on Android with cloud backup disabled or non-extractable WebCrypto AES-GCM in modern captive browsers), 12-word offline transfer phrases, trusted contacts, and store-and-forward DTN outbox frames kept solely on your device and local relay hardware.
- Direct messages (UnicastData) are end-to-end encrypted via hedged Dual-X25519 + ChaCha20-Poly1305 (with optional inner Ed25519 sender signatures); local off-grid repeaters temporarily buffer encrypted frames (alongside pseudonymous 128-bit DestinationIds and 12-hex-char truncated BLE GATT service summaries) in bounded SRAM mailboxes for up to 72 hours until destination-signed DeliveryAckReceipt confirmation.
- Emergency SOS / Triage broadcasts (P0Sos) are signed with your pseudonymous Ed25519 mesh key and transmitted in cleartext over local 915 MHz LoRa, BLE, and Wi-Fi Direct radio waves so nearby neighbors and rescuers can receive life-safety alerts without pre-shared keys; any attached GPS coordinates are rounded to a ~1.1 km (0.01 deg) neighborhood grid before RF broadcast.
- Zero central developer servers, zero analytics, zero ads, and zero cloud tracking.

## 3. Third-Party Services & External Links

- Optional community-operated Starlink/SMS emergency gateways (explicitly user-configured only; verifies Ed25519 + 16-bit PoW cellfall.sms.v3 requests, enforces strict per-node and global hourly quotas, forwards user-entered recipient phone numbers and message text to the gateway operator's configured carrier SMS webhook/provider, and binds one-time 24-hour 6-digit sender-phone-verified reply codes).

## 4. Emergency Communications & Life-Safety Disclaimer

This software is a best-effort, off-grid supplemental communication aid designed for disaster resilience. Wireless range, battery reserves, terrain, and gateway availability cannot be guaranteed. It is **not** a certified replacement for 911, PSAP emergency dispatch, or statutory public-safety radio systems. Whenever conventional emergency services are reachable, call 911 or local emergency responders directly.

## 5. Children's Privacy

CellFall™ does not knowingly collect personal information from anyone, including children under 13.

## 6. Security & Contact

- **Privacy & Support:** https://github.com/yetti-bear/cellfall/issues | GitHub repository issues (upgrade to privacy@<llc-domain> once domain is active)
- **Security Disclosures:** https://github.com/yetti-bear/cellfall/security/advisories/new (GitHub Private Vulnerability Reporting (upgrade to security@<llc-domain> once domain is active))
- **Canonical Hosted Policy:** https://yetti-bear.github.io/legal/privacy/cellfall/

## Trademark Notice

CellFall™ is a common-law trademark of YettiBear Studio (WA LLC Pending Formation). All rights reserved.
