# CellFall™ COTS Hardware BOM, Cold-Weather LiFePO4 Solar Sizing & Build Guide

All CellFall™ sub-GHz nodes operate in the unlicensed **US/Canada 902–928 MHz FCC Part 15.247** ISM band using unified **`500 kHz` Digital Transmission System (`DTS_SF9_500K`, `48.8 kbps` raw / `16-symbol` preamble, `ToA = 284.9 ms < 400 ms`)** modulation across both solar repeaters and pocket/home relays (no ham license required; `EU868EtsiG3` regional profile enforces ETSI EN 300 220 `10.0%` rolling 60s transmitter duty ceiling).

---

## 1. Role A — \$41 Rooftop / Tree Solar Repeater (`160 KiB` Coalescing SRAM Heap / `16 KiB` SRAM DTN Mailbox)

Designed for rooftops, chimneys, apartment balconies, and tall conifers. Uses `nRF52840 + SX1262` (`node-nrf52-solar`) in Semtech DC-DC buck mode (`SetRegulatorMode(0x01)`). The `v2` bare-metal firmware (`rak4631_solar`) allocates a `160 KiB` coalescing SRAM heap supporting `192` active routes, a `128`-entry exact dedup ring + `512 B` 24-hour rotating Bloom filter, and a **`16 KiB` bounded SRAM DTN custody mailbox** (the `RAK4631` module also populates an onboard `MX25R1635F` `2 MB` QSPI NOR flash IC available for future non-volatile DTN overflow expansion; current `v2` firmware holds DTN custody in SRAM).

> **CRITICAL CHARGER VOLTAGE & TEMPERATURE SAFETY WARNING (`RAK19007` vs. `LiFePO4`)**:
> The onboard charger IC on the `RAKwireless RAK19007` WisBlock Base Board regulates to **`4.20 V` (standard `3.7 V` Li-Ion)**—**NEVER plug a bare `3.2 V` (`3.65 V` max) `LiFePO4` cell directly into `RAK19007`'s `VBAT` JST jack**, as `4.20 V` overcharges `LiFePO4`! Choose **Option A1** (sub-freezing rooftop `LiFePO4` with external `3.60 V` MPPT + cell-mounted NTC) or **Option A2** (direct `RAK19007` JST with protected `3.7 V` NTC Li-Ion):

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + 915 MHz LoRa | **RAKwireless WisBlock RAK4631 + RAK19007 Base** *(or Seeed XIAO nRF52840 + Wio-SX1262)* | \$23 | `nRF52840` (`160 KiB` `CoalescingHeap`, `16 KiB` SRAM DTN) + `Semtech SX1262` (+22 dBm DC-DC TX) |
| **Option A1** Battery + MPPT *(Sub-Freezing Roofs)* | **3.2V 3200mAh 26650 LiFePO4 (`10.24 Wh`) + `CN3058E` / `BQ25185` 3.60V LiFePO4 Solar MPPT + Cell-Mounted `10 kΩ` NTC** | \$8 | Firmware drives `WB_IO2` (`P1.02` `3V3_S`) fail-closed (`enable +3°C..+40°C`, `inhibit < +1°C` or `> +45°C`, or invalid `VBAT < 2.0V` / `>= 3.65V`). Bond the MPPT's external `10 kΩ` NTC directly to the `LiFePO4` cell because `nRF52840` die `TEMP` runs `~2–4°C` warmer than an exposed cell |
| *— OR Option A2* *(Mild Climates, Direct JST)* | *Protected 3.7V 3500mAh 18650 Li-Ion (`12.95 Wh`) with `10 kΩ` NTC Thermistor* | *( \$6 )* | *Plugs directly into `RAK19007` `4.20 V` Li-Ion `VBAT` & `5 V` Solar JST connectors (`+1°C..+45°C` charge)* |
| Solar Panel | **5V 3W–5W Monocrystalline ETFE Panel** *(use **5V 5W** for continuous-RX or winter PNW sites)* | \$4–\$6 | Feeds external `3.60 V` `LiFePO4` MPPT (Option A1) or `RAK19007` Solar JST (Option A2) |
| Antenna | **915 MHz 5.0 dBi Fiberglass Omni + IPEX-to-N-Female Pigtail** | \$4 | Tuned VSWR `< 1.5` at 902–928 MHz |
| Enclosure | **IP67 ABS Junction Box + Gore-Tex ePTFE Breather Vent** | \$2 | Prevents condensation pressure cycling |
| **Total** | | **~\$41** | |

### Pacific Northwest Winter Solar Link & SX1262 DC-DC Power Profiles
Semtech SX1262 Rev 2.1 DC-DC specifications (`4.6 mA` active LoRa RX, `0.6 mA` warm RC sleep, **`118 mA` `+22 dBm` LoRa TX**, plus `SKY13373` RF switch and `nRF52840` MCU):
- **Active Default `v2` Firmware Profile (`receive_bounded` Continuous RX + `WFE`-Paced Loop, `2%` TX)**:
  `0.98 * 11.8 mA + 0.02 * 124 mA = 14.0 mA @ 3.2 V = 0.0448 W` -> **`1.08 Wh / day`**.
  - **Zero-Sun Dark Autonomy (`10.24 Wh` `LiFePO4`)**: **`9.5 days`** with zero solar harvest (plus `< 3.05 V` `P0Sos`-only reserve shedding and `< 2.85 V` critical cutoff).
  - **Worst-Case December Overcast Harvest (`0.55` Peak Sun-Hours/Day on `5 V 5 W` Panel @ `70%` MPPT Efficiency)**: `5.0 W * 0.55 h * 0.70 = 1.92 Wh / day` -> **`1.78x` net daily winter surplus** (`3 W` panel yields `1.15 Wh / day` = `1.06x` break-even; `5 W` recommended for continuous-RX PNW rooftops).
- **Optional Duty-Cycled Low-Power Profile (`hal-sx1262` `start_rx_duty_cycle_6ms_6ms` `0x94` + `DIO1` Edge Sleep)**:
  When `DIO1` GPIOTE wakeup sleep is enabled (`16-symbol` preamble tuned for `1.8 V` TCXO startup margin), average idle draw drops to `~4.8 mA` (`7.14 mA` @ `2%` TX = **`0.55 Wh / day`**, **`18.6 days`** zero-sun autonomy, **`2.09x`** winter surplus on a `3 W` panel).

---

## 2. Role B — \$28 Pocket & Home Relay + USB SLIP LoRa Modem (`ESP32-S3 + SX1262`)

Compiles into a bootable bare-metal `xtensa-esp32s3-none-elf` ESP32-S3 flash image (`heltec_v3`, `353 KiB` merged `0xE9` image) driving the onboard `SX1262` 915 MHz LoRa radio (`48 KiB` SRAM DTN mailbox, `384` routes), `SSD1306` `128x64` OLED, `GPIO0` `"I'M OKAY"` button, `ADC1` `VBAT` divider, `TIMG0` 15s hardware watchdog, embedded `< 100 KB` gzipped WASM Captive-Portal ROM (`PORTAL_DIST_MANIFEST`), and dual `UART0` (`GPIO43/44` CP2102 USB-C) + `USB-Serial-JTAG` (`GPIO20/19`) RFC 1055 SLIP `0xC0` LoRa modem bridge.
- **Standalone Pocket / Home Repeater Mode**: Operates autonomously on USB-C or internal battery as a 915 MHz `Wire v2` directed repeater + dead-phone physical `"I'M OKAY"` beacon.
- **Captive-Portal Wi-Fi (`Emergency-Text-Network`, `http://192.168.4.1`)**: Served either by pairing the `Heltec V3` over USB-C SLIP (`--lora-serial /dev/ttyUSB0`) with `mesh-gateway` on a Raspberry Pi / mini-PC / laptop Wi-Fi AP, or by linking the `node-esp32s3-portal` embedded ROM + `encode_captive_dns_wildcard_reply` library into an ESP-IDF SoftAP socket task.

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash, `160 KiB` DRAM heap, `48 KiB` SRAM DTN) + `SX1262` + OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + Pocket / Desktop Case** | \$6 | Carry in a backpack/car kit or leave plugged into a home wall outlet / `mesh-gateway` USB-C port |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Hardware UX, Privacy Coarsening & Battery Policy (`node-esp32s3-portal`)
1. **Universal 2-Second Physical `"I'M OKAY"` Button (Honest Overheard-Repeat OLED Lifecycle + Euclidean GPS Coarsening)**: Holding `USER` (`GPIO0`) for **2 seconds** originates a signed `[Relay Button] <Owner> is OKAY` `SosBroadcast` (`QoS P0` + 16-bit PoW) with attached coordinates coarsened via signed-safe Euclidean rounding to a `~1.1 km` (`0.01°`) neighborhood grid, updating the OLED honestly across **`QUEUED: I'M OKAY`** -> **`TX DONE: I'M OKAY`** (upon SX1262 `IRQ_TX_DONE`) -> **`RELAYED: I'M OKAY`** (confirmed only when a neighboring repeater is overheard rebroadcasting the exact signed broadcast at `hop_count >= 1`).
2. **Camera-Scan Wi-Fi QR Sticker & EDNS0-Clean Captive DNS**: Apply a top-case QR sticker encoding `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` (`encode_captive_dns_wildcard_reply` validates RFC 1035 pointers, echoes 1 question, strips trailing `EDNS0` `OPT` records, and returns clean `NOERROR` `NODATA` on `AAAA`/`HTTPS` queries).
3. **Dual-Persona Citizen & `Senior-First Mode` UI**: Defaults to the General-Public Citizen UI (`default_senior_mode = false`) with a persisted **`Senior-First Mode`** toggle in **`⚙ Settings`**.
4. **Power & Radio Conservation Policy**: State machine (`PortalPowerState`) keeps Wi-Fi active `24/7` on wall power (`VBUS >= 4.6V`) and sleeps Wi-Fi after `15 minutes` idle on battery (`< 2s` button tap wakes Wi-Fi for `15 minutes`, auto-extending while clients remain connected).

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub (`mesh-gateway`)

- **Host**: Existing Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --port 8080 --lora-serial /dev/ttyUSB0` (`0600` sealed runtime keys outside `target/` by default; `--demo-mode` isolated with separate demo keys for classroom drills; honest `relay_unavailable` and `null` `batteryVolts` when no RF bridge is attached).
- **Sub-GHz LoRa Interface**: USB-C `Heltec V3` (`heltec_v3` SLIP `0xC0` @ `115200` baud) or UDP LoRa bridge (`--lora-udp`) running `500 kHz` `DTS_SF9_500K`.
- **Optional High-Bandwidth Regional Radio**: `Morse Micro MM6108` 915 MHz **802.11ah Wi-Fi HaLow** IP/UDP bridge (`1–4 Mbps` at `~1 km` carrying `<= 1,400 B` `Wire v2` frames).
- **Backhaul**: Starlink Mini Ethernet/Wi-Fi WAN providing outbound/inbound `--wormhole-peer` WebSocket wormholes (PoW + SEAD `advance_wire_hop_token` transitive `Announce` forwarding with `Cost = 1,200` `WORMHOLE_TRANSIT` bias), Ed25519 + 16-bit PoW `cellfall.sms.v3` `3/hr` rate-limited 2-way family SMS relay (one-time 6-digit 24h sender-phone-bound reply codes, `>= 32 B` webhook secret, single-segment GSM-7 `"CellFall(TM)"` / 70-unit UCS-2), `SignedBulletin v2` hazard feeds, and loop-tagged `0x94 0xC3` legacy Meshtastic SOS translation.

---

## 4. 1-Command USB-C Flashing & Hardware Pinout Verification

> **Antenna Safety Warning**: Always screw the 915 MHz SMA / IPEX antenna onto your `Heltec V3` or `RAK4631` **before** plugging in a USB-C cable or battery so the `SX1262` `+22 dBm` PA never transmits into an open load.

### A. Flashing Role B — `Heltec WiFi LoRa 32 (V3 / V3.2)` (`ESP32-S3 + SX1262 + SSD1306 OLED`)
- **Verified BSP (`firmware/node-esp32s3-portal/src/board_heltec_v3.rs` + `src/bin/heltec_v3.rs`)**:
  - `SX1262 SPI2`: `NSS=GPIO8`, `SCK=GPIO9`, `MOSI=GPIO10`, `MISO=GPIO11`, `RST=GPIO12`, `BUSY=GPIO13`, `DIO1=GPIO14`
  - `SSD1306 128x64 OLED`: `Vext=GPIO36` (active-LOW), `SDA=GPIO17`, `SCL=GPIO18`, `RST=GPIO21` (`I2C 0x3C`, `>= 15 ms` hardware reset hold)
  - `Physical Button, VBAT & SLIP`: `USER=GPIO0`, `VBAT=GPIO1` (`ADC_Ctrl=GPIO37`, `4.90x` divider), `UART0=GPIO43/44` + `USB-Serial-JTAG=GPIO20/19` (`0xC0` SLIP)
- **Build & Flash Command**:
  ```bash
  # Build <200 KB WASM portal + cross-compile xtensa-esp32s3-none-elf ELF + verify merged 0xE9 flash image:
  ./scripts/flash_heltec_v3.sh --check-only

  # Flash attached Heltec V3 over USB-C:
  ./scripts/flash_heltec_v3.sh /dev/ttyUSB0
  ```

### B. Flashing Role A — `RAKwireless WisBlock RAK4631` (`nRF52840 + SX1262` USB Drag-and-Drop UF2)
- **Verified BSP (`firmware/node-nrf52-solar/src/board_rak4631.rs` + `src/bin/rak4631_solar.rs`)**:
  - `SX1262 SPI`: `NSS=P1.10`, `SCK=P1.11`, `MOSI=P1.12`, `MISO=P1.13`, `NRST=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`, **`ANT_SW_PWR=P1.05` (active-HIGH SKY13373 RF switch)**
  - `Solar Rails & Fail-Closed Protection`: `VBAT=P0.05` (`AIN3`, `40 µs` `TACQ`, `1.73x` divider, fail-closed `0 mV` on timeout), `WB_IO2=P1.02` (`3V3_S` / `+1..+45°C` fail-closed `LiFePO4` MPPT `CE` gate), `WDT` 15s hardware watchdog
- **Build & Vector-Table-Verified UF2 Flash Command**:
  ```bash
  # Cross-compile Cortex-M4F ELF at 0x26000, assert valid MSP & Thumb-2 Reset vector, & emit UF2:
  ./scripts/flash_rak4631.sh --check-only

  # Double-tap RST on RAK19007 over USB-C and flash automatically onto mounted RAK4631 drive:
  ./scripts/flash_rak4631.sh
  ```

### C. Field-Testing Android BLE GATT, Wi-Fi Direct & `192.168.4.1` Relay Sync (`mobile-app`)
- **Physical Radio Transports (`CellFallTransportPlugin.kt` + `MeshForegroundService.kt` + `mesh_transport.dart`)**:
  - **Process-Scoped Dual-Role BLE GATT (`cf110001-9150-4e58-8e2e-ce11fa110001`)**: Survives `MainActivity` destruction inside `MeshForegroundService` (`connectedDevice`), non-destructive `peekFirst` GATT write queue + 2s callback watchdog, sequential `onNotificationSent` peripheral pacing (`<= 96` chunks/frame), `10s` `SERVICE_UUID`-discovery zombie eviction, fair per-peer `256 KiB` reassembly eviction, and `AndroidKeyStore` `AES-256-GCM` hardware-backed identity seed vault (`allowBackup="false"`).
  - **Wi-Fi Direct (`WifiP2pManager`) + Post-Auth UDP `19150` High-BW Mesh (`1,400 B` MTU)**: Cryptographic FFI validation before peer insertion + ACK-gated DTN outbox retention.
  - **SSID-Scoped Captive-Portal Wi-Fi Binding (`192.168.4.1`)**: Scoped via `WifiNetworkSpecifier("Emergency-Text-Network")` and `network_security_config.xml`.
- **Build & Sideload Command**:
  ```bash
  ./mobile-app/scripts/build_android_jni.sh
  cd mobile-app && flutter build apk --release && adb install -r build/app/outputs/flutter-apk/app-release.apk
  ```

---

## 5. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
