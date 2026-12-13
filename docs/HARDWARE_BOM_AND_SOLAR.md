# CellFall™ COTS Hardware BOM, Cold-Weather LiFePO4 Solar Sizing & Build Guide

All CellFall™ sub-GHz nodes operate in the unlicensed **US/Canada 902–928 MHz FCC Part 15.247** ISM band (no ham license required; legal for family, neighborhood, and civic emergency deployments).

---

## 1. Role A — \$38 Rooftop / Tree Eternal Solar Repeater + 256 KB DTN Mailbox

Designed for rooftops, chimneys, apartment balconies, and tall conifers. Uses `nRF52840 + SX1262` (`node-nrf52-solar`) instead of ESP32 to cut continuous idle LoRa RX power by **8x** (`~9.5 mA` vs `~80 mA`).

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + 915 MHz LoRa | **RAKwireless WisBlock RAK4631 + RAK19007 Base** *(or Seeed XIAO nRF52840 + Wio-SX1262)* | \$23 | `nRF52840` + `Semtech SX1262` (+22 dBm TX, BLE 5.0, QSPI flash) |
| Battery Chemistry | **3.2V 3200mAh 26650 / 18650 LiFePO4 Cell** *(with 3.65V BMS/MPPT)* | \$5 | **Critical**: Do NOT use pouch LiPo on outdoor roofs; LiFePO4 survives 2,000+ cycles and discharges safely down to -20°C |
| Solar Panel | **5V 3W Monocrystalline ETFE Mini Panel** | \$4 | Connects directly to solar input; `node-nrf52-solar` inhibits charge `< +1°C` |
| Antenna | **915 MHz 5.0 dBi Fiberglass Omni + IPEX-to-N-Female Pigtail** | \$4 | Tuned VSWR `< 1.5` at 902–928 MHz |
| Enclosure | **IP67 ABS Junction Box + Gore-Tex ePTFE Breather Vent** | \$2 | Prevents condensation pressure cycling |
| **Total** | | **~\$38** | |

### Pacific Northwest Winter Solar Link & Power Budget
- **Continuous Duty-Cycled LoRa RX + 10% TX Relay Load**: `9.5 mA @ 3.2V = 0.0304 W` -> **`0.73 Wh / day`**.
- **Battery Autonomy (Zero Sun / Heavy Ash or Snow)**: `3.2V * 3.2Ah = 10.24 Wh` -> **`14.0 days`** with zero solar harvest (plus automatic `< 3.05V` reserve shedding that preserves `P0Sos` medical relays for an extra 5 days).
- **Worst-Case December Overcast Harvest (0.55 Peak Sun-Hours/Day on 3W Panel @ 70% System Efficiency)**: `3.0W * 0.55h * 0.70 = 1.15 Wh / day` -> **`1.58x` net daily energy surplus** even during the darkest PNW winter storms.

---

## 2. Role B — \$28 Pocket & Home Captive-Portal Relay (`ESP32-S3 + SX1262`)

Broadcasts the plain-English **`Emergency-Text-Network`** Wi-Fi Captive Portal (`http://192.168.4.1`) serving the `< 200 KB` WASM Web App in the **General-Public Citizen UI** by default (with an optional **`Senior-First Mode`** toggle in `⚙ Settings` or NVS pre-config for older relatives).

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash) + `SX1262` + high-contrast OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + Pocket / Desktop Case** | \$6 | Carry in a backpack/car kit or leave plugged into a home wall outlet for automatic blackout failover |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Hardware UX, Battery Policy & Optional Senior Home-Box Setup (`node-esp32s3-portal`)
1. **Universal 2-Second Physical `"I'M OKAY"` Button**: Holding the physical button on the case for **2 seconds** broadcasts `[Relay Button] <Owner> is OKAY` (`QoS P0`) directly over 915 MHz LoRa and displays **`SENT: I AM OKAY!`** on the built-in OLED—ideal when phone batteries die, touchscreens are wet, or an older relative doesn't have their phone handy.
2. **Camera-Scan Wi-Fi QR Sticker**: Apply a top-case QR sticker encoding `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` so any unprepared bystander, neighbor, or family member can join the local mesh portal by pointing their smartphone camera at the box.
3. **Optional Caregiver `Senior-First Mode` Pre-Setup**: While public/household nodes boot into the standard General-Public UI (`default_senior_mode = false`), anyone can enable **`Senior-First Mode`** in **`⚙ Settings`** (or set `default_senior_mode = true` in NVS when gifting a dedicated home relay box to an older relative).
4. **Automatic Battery-Conservation Policy**:
   - **Wall-Outlet / USB Powered (`VBUS >= 4.6V`)**: Wi-Fi portal stays active **24/7**.
   - **Portable / Blackout Internal Battery**: Idles in low-power LoRa + BLE repeater mode (`~14 mA`); a quick tap on the button wakes the `Emergency-Text-Network` Wi-Fi portal for **15 minutes** (auto-extending while any browser is connected).

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub

- **Host**: Existing Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --port 8080`
- **Sub-GHz LoRa Interface**: USB-C `RAK4631` or `Heltec V3`
- **Optional High-Bandwidth Regional Radio**: `Morse Micro MM6108` 915 MHz **802.11ah Wi-Fi HaLow** bridge (`1–4 Mbps` at `~1 km` for voice memos, damage photos, and offline `.apk` / map distribution)
- **Backhaul**: Starlink Mini Ethernet/Wi-Fi WAN providing Mesh-to-Mesh QUIC/WebSocket wormholes, `3/hr` rate-limited 2-way family SMS check-in relay (transparently merged into the senior Family Contact list), signed NWS/USGS bulletins, and `0x94 0xC3` serial bridging to legacy neighborhood Meshtastic repeaters.

---

## 4. 1-Command USB-C Flashing & Hardware Pinout Verification

> **Antenna Safety Warning**: Always screw the 915 MHz SMA / IPEX antenna onto your `Heltec V3` or `RAK4631` **before** plugging in a USB-C cable or battery so the `SX1262` `+22 dBm` PA never transmits into an open load.

### A. Flashing Role B — `Heltec WiFi LoRa 32 (V3 / V3.2)` (`ESP32-S3 + SX1262 + SSD1306 OLED`)
- **Verified BSP (`firmware/node-esp32s3-portal/src/board_heltec_v3.rs`)**:
  - `SX1262 SPI2`: `NSS=GPIO8`, `SCK=GPIO9`, `MOSI=GPIO10`, `MISO=GPIO11`, `RST=GPIO12`, `BUSY=GPIO13`, `DIO1=GPIO14`
  - `SSD1306 128x64 OLED`: `Vext=GPIO36` (active-LOW), `SDA=GPIO17`, `SCL=GPIO18`, `RST=GPIO21` (`I2C 0x3C`)
  - `Physical Button & VBAT`: `USER=GPIO0` (`< 2s` wakes Wi-Fi `Emergency-Text-Network`; `>= 2s` sends `P0` `"I'M OKAY"` over 915 MHz LoRa), `VBAT=GPIO1` (`4.90x` divider)
- **Build & Flash Command**:
  ```bash
  # Dry-run verify (<200 KB WASM portal build + Flash ROM embed + BSP tests):
  ./scripts/flash_heltec_v3.sh --check-only

  # Flash attached Heltec V3 over USB-C:
  ./scripts/flash_heltec_v3.sh /dev/ttyACM0
  ```

### B. Flashing Role A — `RAKwireless WisBlock RAK4631` (`nRF52840 + SX1262` USB Drag-and-Drop UF2)
- **Verified BSP (`firmware/node-nrf52-solar/src/board_rak4631.rs`)**:
  - `SX1262 SPI`: `NSS=P1.10`, `SCK=P1.11`, `MOSI=P1.12`, `MISO=P1.13`, `NRST=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`, **`ANT_SW_PWR=P1.05` (active-HIGH SKY13373 RF switch)**
  - `LiFePO4 Solar Rails & QSPI DTN`: `VBAT=P0.05` (`1.73x` divider), `3V3_S_EN=P1.02` (`< +1°C` cold-charge cutoff), `MX25R1635F` `2 MB` QSPI NOR flash (`256 B` checksummed DTN slots)
- **Build & Zero-Probe UF2 Flash Command**:
  ```bash
  # Cross-compile Cortex-M4F release & emit target/uf2/cellfall_rak4631_solar.uf2 (Family 0xADA52840):
  ./scripts/flash_rak4631.sh --check-only

  # Double-tap RST on RAK19007 over USB-C and flash automatically onto mounted RAK4631 drive:
  ./scripts/flash_rak4631.sh
  ```

### C. Field-Testing Android BLE GATT, Wi-Fi Direct & `192.168.4.1` Relay Sync (`mobile-app`)
- **Physical Radio Transports (`CellFallTransportPlugin.kt` + `mesh_transport.dart`)**:
  - **Dual-Role BLE GATT (`cf110001-9150-4e58-8e2e-ce11fa110001`)**: Advertises + runs GATT server (`WRITE`/`NOTIFY`) and hardware-filtered Central scan simultaneously (`requestMtu(512)` with `0xCF` ATT chunking fallback).
  - **Wi-Fi Direct (`WifiP2pManager`) + UDP `19150` High-BW Mesh (`1400 B` MTU)**: Peer-to-peer phone linking without an access point.
  - **Zero-Internet Captive-Portal Wi-Fi Binding (`192.168.4.1`)**: Binds Android sockets directly to `"Emergency-Text-Network"` (`ws://192.168.4.1/ws`) even while dead cellular data remains enabled, flushing queued DTN frames automatically.
- **Build & Sideload Command**:
  ```bash
  ./mobile-app/scripts/build_android_jni.sh
  cd mobile-app && flutter build apk --release && adb install -r build/app/outputs/flutter-apk/app-release.apk
  ```

---

## 5. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
