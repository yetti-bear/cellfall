# CellFall™ COTS Hardware BOM, Cold-Weather LiFePO4 Solar Sizing & Build Guide

All CellFall™ sub-GHz nodes operate in the unlicensed **US/Canada 902–928 MHz FCC Part 15.247** ISM band using unified **`500 kHz` Digital Transmission System (`DTS_SF9_500K`, `ToA <= 285 ms < 400 ms`)** modulation across both solar repeaters and pocket/home captive-portal relays (no ham license required).

---

## 1. Role A — \$41 Rooftop / Tree Eternal Solar Repeater (`16 KiB` SRAM + `2 MB` QSPI DTN Mailbox)

Designed for rooftops, chimneys, apartment balconies, and tall conifers. Uses `nRF52840 + SX1262` (`node-nrf52-solar`) in Semtech DC-DC buck mode (`SetRegulatorMode(0x01)`) + `6 ms / 6 ms` preamble-matched RX duty-cycling (`~4.8 mA` idle listen vs `~80–120 mA` on ESP32 Wi-Fi).

> **CRITICAL CHARGER VOLTAGE SAFETY WARNING (`RAK19007` vs. `LiFePO4`)**:
> The onboard charger IC on the `RAKwireless RAK19007` WisBlock Base Board regulates to **`4.20 V` (standard `3.7 V` Li-Ion)**—**NEVER plug a bare `3.2 V` (`3.65 V` max) `LiFePO4` cell directly into `RAK19007`'s `VBAT` JST jack**, as `4.20 V` overcharges `LiFePO4`! Choose **Option A1** (sub-freezing rooftop `LiFePO4` with external `3.60 V` MPPT) or **Option A2** (direct `RAK19007` JST with protected `3.7 V` NTC Li-Ion):

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + 915 MHz LoRa | **RAKwireless WisBlock RAK4631 + RAK19007 Base** *(or Seeed XIAO nRF52840 + Wio-SX1262)* | \$23 | `nRF52840` + `Semtech SX1262` (+22 dBm DC-DC TX, BLE 5.0, `MX25R1635F` 2 MB QSPI flash) |
| **Option A1** Battery + MPPT *(Sub-Freezing Roofs)* | **3.2V 3200mAh 26650 LiFePO4 (`10.24 Wh`) + `CN3058E` / `BQ25185` 3.60V LiFePO4 Solar MPPT** | \$8 | `WB_IO2` (`P1.02` `3V3_S`) drives the external MPPT `CE` pin with Schmitt hysteresis (`enable >= +3°C`, `inhibit < +1°C`); discharges safely down to `-20°C` |
| *— OR Option A2* *(Mild Climates, Direct JST)* | *Protected 3.7V 3500mAh 18650 Li-Ion (`12.95 Wh`) with `10 kΩ` NTC Thermistor* | *( \$6 )* | *Plugs directly into `RAK19007` `4.20 V` Li-Ion `VBAT` & `5 V` Solar JST connectors (`0°C..+45°C` charge)* |
| Solar Panel | **5V 3W Monocrystalline ETFE Panel** *(or **5V 5W** for heavy 10%-TX hilltop sites)* | \$4–\$6 | Feeds external `3.60 V` `LiFePO4` MPPT (Option A1) or `RAK19007` Solar JST (Option A2) |
| Antenna | **915 MHz 5.0 dBi Fiberglass Omni + IPEX-to-N-Female Pigtail** | \$4 | Tuned VSWR `< 1.5` at 902–928 MHz |
| Enclosure | **IP67 ABS Junction Box + Gore-Tex ePTFE Breather Vent** | \$2 | Prevents condensation pressure cycling |
| **Total** | | **~\$41** | |

### Pacific Northwest Winter Solar Link & SX1262 DC-DC Power Budget
Measured against Semtech SX1262 Rev 2.1 DC-DC specifications (`4.6 mA` active LoRa RX, `0.6 mA` warm RC sleep -> `2.6 mA` SX1262 average in `6 ms / 6 ms` `SetRxDutyCycle`, **`118 mA` `+22 dBm` LoRa TX**, plus `~2.2 mA` `nRF52840` + `SKY13373` RF switch):
- **Typical Neighborhood Repeater Load (`2%` 915 MHz TX + `98%` Duty-Cycled RX)**:
  `0.98 * 4.8 mA + 0.02 * 122 mA = 7.14 mA @ 3.2 V = 0.0229 W` -> **`0.55 Wh / day`**.
  - **Zero-Sun Dark Autonomy (`10.24 Wh` `LiFePO4`)**: **`18.6 days`** with zero solar harvest (plus `< 3.05 V` `P0Sos`-only reserve shedding).
  - **Worst-Case December Overcast Harvest (`0.55` Peak Sun-Hours/Day on `3 W` Panel @ `70%` MPPT Efficiency)**: `3.0 W * 0.55 h * 0.70 = 1.15 Wh / day` -> **`2.09x` net daily winter surplus**.
- **Heavy Metro Backbone Surge (`10%` Sustained `+22 dBm` TX + `90%` Duty-Cycled RX)**:
  `0.90 * 4.8 mA + 0.10 * 122 mA = 16.5 mA @ 3.2 V = 0.0528 W` -> **`1.27 Wh / day`** (`8.1 days` zero-sun autonomy; pair hilltop backbone nodes with a **`5 V 5 W` panel** yielding `5.0 W * 0.55 h * 0.70 = 1.92 Wh / day` = **`1.51x` winter surplus**).

---

## 2. Role B — \$28 Pocket & Home Captive-Portal Relay (`ESP32-S3 + SX1262`)

Broadcasts the plain-English **`Emergency-Text-Network`** Wi-Fi Captive Portal (`http://192.168.4.1`) serving the `< 200 KB` WASM Web App in the **General-Public Citizen UI** by default (with an optional **`Senior-First Mode`** toggle in `⚙ Settings` or NVS pre-config for older relatives).

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash, `48 KiB` SRAM + LittleFS DTN) + `SX1262` + OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + Pocket / Desktop Case** | \$6 | Carry in a backpack/car kit or leave plugged into a home wall outlet for automatic blackout failover |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Hardware UX, Privacy Coarsening & Battery Policy (`node-esp32s3-portal`)
1. **Universal 2-Second Physical `"I'M OKAY"` Button (Honest OLED Lifecycle + Neighborhood GPS Coarsening)**: Holding `USER` (`GPIO0`) for **2 seconds** originates `[Relay Button] <Owner> is OKAY` (`QoS P0`) with coordinates coarsened to a `~1.1 km` (`0.01°`) neighborhood grid (preventing pinpoint home-address leakage on cleartext RF broadcasts), displaying **`QUEUED: I'M OKAY`** -> **`TX DONE: I'M OKAY`** upon SX1262 `IRQ_TX_DONE` -> **`ACKED: I AM OKAY!`** when a neighbor/recipient `DeliveryAck` is verified.
2. **Camera-Scan Wi-Fi QR Sticker & EDNS0-Clean Captive DNS**: Apply a top-case QR sticker encoding `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` so any smartphone camera joins `http://192.168.4.1` automatically (`encode_captive_dns_wildcard_reply` strips trailing `EDNS0` `OPT` records and returns clean `NOERROR` `NODATA` on `AAAA` queries).
3. **Optional Caregiver `Senior-First Mode` Pre-Setup**: Defaults to General-Public UI (`default_senior_mode = false`); anyone can enable **`Senior-First Mode`** in **`⚙ Settings`** (or set `default_senior_mode = true` in NVS).
4. **Automatic Battery-Conservation Policy**:
   - **Wall-Outlet / USB Powered (`VBUS >= 4.6V`)**: Wi-Fi portal stays active **24/7**.
   - **Portable / Blackout Internal Battery**: Idles in low-power LoRa + BLE repeater mode (`~14 mA`); a short `< 2s` tap wakes Wi-Fi for **15 minutes** (auto-extending while any browser is connected).

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub

- **Host**: Existing Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --port 8080` (sealed runtime keys by default; `--demo-mode` optional for offline classroom drills)
- **Sub-GHz LoRa Interface**: USB-C `RAK4631` or `Heltec V3` (`500 kHz` `DTS_SF9_500K`)
- **Optional High-Bandwidth Regional Radio**: `Morse Micro MM6108` 915 MHz **802.11ah Wi-Fi HaLow** bridge (`1–4 Mbps` at `~1 km` for voice memos, damage photos, and offline `.apk` / map distribution)
- **Backhaul**: Starlink Mini Ethernet/Wi-Fi WAN providing Mesh-to-Mesh QUIC/WebSocket wormholes (`Cost = 1,200` transitive `WORMHOLE_TRANSIT` cost bias), Ed25519-authenticated `3/hr` rate-limited 2-way family SMS check-in relay (`6-digit` 24h reply codes, single-segment GSM-7 `"CellFall(TM)"`), `SignedBulletin` NWS/USGS hazard feeds, and `0x94 0xC3` serial bridging to legacy neighborhood Meshtastic repeaters.

---

## 4. 1-Command USB-C Flashing & Hardware Pinout Verification

> **Antenna Safety Warning**: Always screw the 915 MHz SMA / IPEX antenna onto your `Heltec V3` or `RAK4631` **before** plugging in a USB-C cable or battery so the `SX1262` `+22 dBm` PA never transmits into an open load.

### A. Flashing Role B — `Heltec WiFi LoRa 32 (V3 / V3.2)` (`ESP32-S3 + SX1262 + SSD1306 OLED`)
- **Verified BSP (`firmware/node-esp32s3-portal/src/board_heltec_v3.rs`)**:
  - `SX1262 SPI2`: `NSS=GPIO8`, `SCK=GPIO9`, `MOSI=GPIO10`, `MISO=GPIO11`, `RST=GPIO12`, `BUSY=GPIO13`, `DIO1=GPIO14`
  - `SSD1306 128x64 OLED`: `Vext=GPIO36` (active-LOW), `SDA=GPIO17`, `SCL=GPIO18`, `RST=GPIO21` (`I2C 0x3C`)
  - `Physical Button & VBAT`: `USER=GPIO0` (`< 2s` wakes Wi-Fi `Emergency-Text-Network`; `>= 2s` sends coarsened `P0` `"I'M OKAY"` over 915 MHz LoRa), `VBAT=GPIO1` (`4.90x` divider)
- **Build & Flash Command**:
  ```bash
  # Dry-run verify (<200 KB WASM portal build + Flash ROM embed + EDNS0 DNS & BSP tests):
  ./scripts/flash_heltec_v3.sh --check-only

  # Build Xtensa ESP32-S3 ELF via cargo +esp and flash attached Heltec V3 over USB-C:
  ./scripts/flash_heltec_v3.sh /dev/ttyACM0
  ```

### B. Flashing Role A — `RAKwireless WisBlock RAK4631` (`nRF52840 + SX1262` USB Drag-and-Drop UF2)
- **Verified BSP (`firmware/node-nrf52-solar/src/board_rak4631.rs` + `src/bin/rak4631_solar.rs`)**:
  - `SX1262 SPI`: `NSS=P1.10`, `SCK=P1.11`, `MOSI=P1.12`, `MISO=P1.13`, `NRST=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`, **`ANT_SW_PWR=P1.05` (active-HIGH SKY13373 RF switch)**
  - `Solar Rails & QSPI DTN`: `VBAT=P0.05` (`1.73x` divider), `WB_IO2=P1.02` (`3V3_S` / Schmitt external `LiFePO4` MPPT `CE` gate), `MX25R1635F` `2 MB` QSPI NOR flash (`256 B` checksummed DTN overflow slots)
- **Build & Vector-Table-Verified UF2 Flash Command**:
  ```bash
  # Cross-compile Cortex-M4F ELF at 0x26000, assert valid MSP & Thumb-2 Reset vector, & emit UF2:
  ./scripts/flash_rak4631.sh --check-only

  # Double-tap RST on RAK19007 over USB-C and flash automatically onto mounted RAK4631 drive:
  ./scripts/flash_rak4631.sh
  ```

### C. Field-Testing Android BLE GATT, Wi-Fi Direct & `192.168.4.1` Relay Sync (`mobile-app`)
- **Physical Radio Transports (`CellFallTransportPlugin.kt` + `MeshForegroundService.kt` + `mesh_transport.dart`)**:
  - **Dual-Role BLE GATT (`cf110001-9150-4e58-8e2e-ce11fa110001`)**: Advertises + runs GATT server (`WRITE`/`NOTIFY`) and hardware-filtered Central scan inside `MeshForegroundService` (`connectedDevice`), serialized with `AtomicBoolean` GATT write queueing and bounded `5s`-TTL `256 KiB` chunk reassembly.
  - **Wi-Fi Direct (`WifiP2pManager`) + UDP `19150` High-BW Mesh (`1400 B` MTU)**: Peer-to-peer phone linking without an access point.
  - **Zero-Internet Captive-Portal Wi-Fi Binding (`192.168.4.1`)**: Scoped via `network_security_config.xml` strictly to local off-grid relay subnets (`192.168.4.1` / `192.168.49.1`).
- **Build & Sideload Command**:
  ```bash
  ./mobile-app/scripts/build_android_jni.sh
  cd mobile-app && flutter build apk --release && adb install -r build/app/outputs/flutter-apk/app-release.apk
  ```

---

## 5. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
