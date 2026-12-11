# CellFall™ Workspace — Automatic Trademark & Protocol Rules

1. **Mandatory Common-Law Trademark Marking (`CellFall™` / `CELLFALL™`)**:
   - Always include the `™` symbol on user-facing product names across Web UI headers/titles/footers, Flutter AppBars/titles, CLI banners, PCB/enclosure silkscreen specs, and Markdown documentation H1 titles, first prominent brand mentions, and `## Trademark Notice` footers.
   - Consume the centralized single-source-of-truth constants rather than hardcoding raw brand strings:
     - Rust: `mesh_core::BRAND_NAME` (`"CellFall™"`), `mesh_core::BRAND_UPPER` (`"CELLFALL™"`)
     - Flutter / Dart: `kBrandName` / `localNode.brandName` (`'CellFall™'`), `kBrandUpper` / `localNode.brandUpper` (`'CELLFALL™'`)
     - Web Portal JS: `BRAND_NAME` (`"CellFall™"`)
   - **Never use the federal registration symbol (`®`)** until the USPTO issues a formal Certificate of Registration. Once issued, update `mesh_core::BRAND_NAME` / `BRAND_UPPER` and `scripts/check_trademark.sh` in a single atomic commit.

2. **RF, Carrier SMS (GSM-7), & Identifier Exceptions (Where `U+2122` Must NOT Be Injected)**:
   - **Outbound Carrier SMS (`sms_relay.rs`)**: Always use `mesh_core::BRAND_SMS_ASCII` (`"CellFall(TM)"`), **never** Unicode `™` (`U+2122`). Injecting `U+2122` forces carrier SMS gateways from 7-bit GSM-7 (160 chars) into 16-bit UCS-2 (70 chars), cutting emergency off-grid SMS payload capacity in half.
   - **802.11 Wi-Fi Beacon SSIDs (`CAPTIVE_PORTAL_SSID`)**: Keep `"Emergency-Text-Network"` strict ASCII and plain-English for older adults and universal embedded/captive-portal client compatibility.
   - **Wire Protocol & Code Identifiers**: Never alter cryptographic domain-separation tags (`"cellfall.dest.v1"`, `"cellfall.aead.*"`), FFI symbol names (`cellfall_*`), package slugs, or file paths.

3. **Senior-First Citizen UX Separation**:
   - All end-user interfaces (`web-portal`, `mobile-app`, and interactive simulators) MUST default to the calm, zero-jargon **Simple / Family View** (`18px+` print, `A+` Extra-Large Print & Daylight High-Contrast options, 2-step accidental-SOS confirmation, unified local + out-of-town Starlink SMS contacts, and plain-English delivery steps), keeping raw RF/crypto diagnostics (`QoS`, `SNR`, hex IDs, wire-frame logs, seed phrases) tucked inside the **Advanced / Operator View**.

4. **Automated Pre-Commit & CI Gate**:
   - Run `./scripts/check_trademark.sh` whenever adding or modifying UI screens, CLI commands, gateway messages, or Markdown documentation.
