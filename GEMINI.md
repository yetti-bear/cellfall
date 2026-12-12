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

3. **3-Tier Citizen UX Architecture (General-Public Default + Settings `Senior-First Mode`)**:
   - All end-user interfaces (`web-portal`, `mobile-app`, and interactive simulators) MUST default to a clean, modern **General-Public Citizen UI** (`Senior-First Mode: OFF`) with 4-way emergency triage, unified local LoRa + out-of-area Starlink SMS contacts, and offline phone-cert verification, while exposing a dedicated **`Senior-First Mode`** toggle inside **`⚙ Settings`** (persisted across sessions and pre-activatable via `#senior=1` or node NVS config) that switches to extra-large Daylight High-Contrast typography, simplified 2-button check-in with a 2-step accidental-SOS guard, quick-reply phrase chips, and `🔊 Read Aloud` controls. Keep raw hex wire-frame logs, RF modulation metrics, and 6-word seed phrases inside **`Advanced / RF Diagnostics`**.

4. **Automated Pre-Commit & CI Gate**:
   - Run `./scripts/check_trademark.sh` whenever adding or modifying UI screens, CLI commands, gateway messages, or Markdown documentation.
