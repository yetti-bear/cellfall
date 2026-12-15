# CellFall™ COTS Hardware BOM, Cold-Weather LiFePO4 Solar Sizing & Build Guide

All CellFall™ sub-GHz nodes operate in the unlicensed **US/Canada 902–928 MHz FCC Part 15.247** ISM band using unified **`500 kHz` Digital Transmission System (`DTS_SF9_500K`, `48.8 kbps` raw / `16-symbol` preamble, `ToA = 269.6..284.9 ms < 400 ms`)** modulation across both solar repeaters and pocket/home relays (no ham license required; `EU868EtsiG3` regional profile enforces ETSI EN 300 220 `10.0%` rolling 60s transmitter duty ceiling).

---

## 1. Role A — \$41 Rooftop / Tree Solar Repeater (`160 KiB` Coalescing SRAM Heap + `32 KiB` Internal NVMC Flash DTN Ring)

Designed for rooftops, chimneys, apartment balconies, and tall conifers. Uses `nRF52840 + SX1262` (`node-nrf52-solar`) in Semtech DC-DC buck mode (`SetRegulatorMode(0x01)`) with `RxBoostedGain` (`0x08AC = 0x96`) and `GetDeviceErrors`/`ClearDeviceErrors` monitoring (`L-05`). The `v2` bare-metal firmware (`rak4631_solar`, with `build.rs` embedding `-Tmemory.x` and `--nmagic` so plain `cargo build --release --target thumbv7em-none-eabihf` emits a bootable `0x00026000` ELF `C-7`/`M-17`) allocates a `160 KiB` coalescing SRAM heap (`256` active routes, priority-isolated `P0Sos`/`P1Verified` exact dedup tables + `512 B` `P2/P3` 24h Bloom filter, `0xDEADBEEF` stack canary `L-14`), persists a unique first-boot hardware `TRNG` + `FICR` + `TEMP`/`RTC` identity seed in internal `NVMC` flash (`0x000EC000`, `H-11`, stack-zeroized via `zeroize` `L-09`, independent `CSPRNG` domain for runtime nonces `L-15`), and mirrors priority `P0Sos`/`P1Verified` DTN custody into a **`32 KiB` (`2 x 16 KiB` A/B ping-pong) internal `nRF52840` `NVMC` flash `QspiDtnRing` (`0x000E4000..0x000EC000`, `CRC-32C` + monotonic generation)** so life-safety custody survives brownouts and watchdog resets on bare `RAK4631` boards (`M-16`). *(Note `L-12`: bare `RAK4631` modules do **not** populate an onboard QSPI flash IC; external `2 MB` QSPI NOR expansion requires mounting the optional `RAK15001` `GD25Q16C` WisBlock Flash module wired to `SCK=P0.03, CSN=P0.26, IO0=P0.30, IO1=P0.29, IO2=P0.28, IO3=P0.02`.)*

> **CRITICAL CHARGER VOLTAGE, NTC, & PULL-DOWN SAFETY RULES (`RAK19007` vs. `LiFePO4`)**:
> 1. The onboard charger IC on the `RAKwireless RAK19007` WisBlock Base Board regulates to **`4.20 V` (standard `3.7 V` Li-Ion)**—**NEVER allow `RAK19007`'s `5 V` Solar JST or USB-C `4.20 V` charger to charge a `3.2 V` (`3.65 V` max) `LiFePO4` cell**!
> 2. **Option A1 (`LiFePO4` External `3.60 V` MPPT Wiring)**: Connect the `5 V` solar panel and `LiFePO4` cell **exclusively** to the external `3.60 V` `LiFePO4` solar MPPT (`CN3058E` / `BQ25185`), bond the MPPT's **`10 kΩ` NTC thermistor directly to the `LiFePO4` cell casing** (primary `< 0°C` sub-freezing charge protection, because the `nRF52840` on-die `TEMP` sensor runs `~2–4°C` warmer than an exposed cell!), fit an **external `10 kΩ` pull-down resistor from `WB_IO2` (`P1.02` charge-enable gate) to `GND`** so the gate remains inhibited during the `~0.3 s` power-on reset window (firmware also drives `P1.02` LOW as its very first GPIO instruction in `Reset`), and feed the cell output into `RAK19007` `VBAT` (`P0.05`/`AIN3` sense) **with `RAK19007`'s `5 V` Solar JST left disconnected** (and disconnect the `LiFePO4` harness or use an ideal-diode block whenever USB-C is plugged in on the bench).
> 3. **Option A2 (`3.7 V` Protected Li-Ion Direct JST)**: Plugs directly into `RAK19007`'s `4.20 V` `VBAT` & `5 V` Solar JST connectors using a protected `3.7 V` Li-Ion cell with `10 kΩ` NTC.

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + 915 MHz LoRa | **RAKwireless WisBlock RAK4631 + RAK19007 Base** *(or Seeed XIAO nRF52840 + Wio-SX1262)* | \$23 | `nRF52840` (`160 KiB` `CoalescingHeap`, `16 KiB` SRAM + `32 KiB` NVMC flash `QspiDtnRing`) + `Semtech SX1262` (+22 dBm DC-DC TX) |
| **Option A1** Battery + MPPT *(Sub-Freezing Roofs)* | **3.2V 3200mAh 26650 LiFePO4 (`10.24 Wh`) + `CN3058E` / `BQ25185` 3.60V LiFePO4 Solar MPPT + Cell-Bonded `10 kΩ` NTC + `10 kΩ` `P1.02` Pull-Down** | \$8 | Primary `< 0°C` cutoff via MPPT's cell-bonded NTC; secondary firmware gate on `WB_IO2` (`P1.02`, external `10 kΩ` pull-down to `GND` + immediate LOW in `Reset`, enable `+3°C..+40°C`, inhibit `< +1°C` or `> +45°C`, or invalid `VBAT < 2.5V` / `>= 3.60V`) |
| *— OR Option A2* *(Mild Climates, Direct JST)* | *Protected 3.7V 3500mAh 18650 Li-Ion (`12.95 Wh`) with `10 kΩ` NTC Thermistor* | *( \$6 )* | *Plugs directly into `RAK19007` `4.20 V` Li-Ion `VBAT` & `5 V` Solar JST connectors (`+1°C..+45°C` charge)* |
| Solar Panel | **5V 3W–5W Monocrystalline ETFE Panel** *(use **5V 5W** for continuous-RX or winter PNW sites)* | \$4–\$6 | Feeds external `3.60 V` `LiFePO4` MPPT ONLY (Option A1) or `RAK19007` Solar JST (Option A2) |
| Antenna | **915 MHz 5.0 dBi Fiberglass Omni + IPEX-to-N-Female Pigtail** | \$4 | Tuned VSWR `< 1.5` at 902–928 MHz |
| Enclosure | **IP67 ABS Junction Box + Gore-Tex ePTFE Breather Vent** | \$2 | Prevents condensation pressure cycling |
| **Total** | | **~\$41** | |

### Pacific Northwest Winter Solar Link & SX1262 DC-DC Power Profiles
Semtech SX1262 Rev 2.1 DC-DC specifications (`4.6 mA` active LoRa RX (`~5.2 mA` with `RxBoostedGain`), `0.6 mA` warm RC sleep, **`118 mA` `+22 dBm` LoRa TX**, plus `SKY13373` RF switch and `nRF52840` MCU):
- **Active Default `v2` Firmware Profile (`receive_bounded` Continuous RX with Active-Preamble Extension `L-13b` + `WFE`-Paced Loop, `2%` TX)**:
  `0.98 * 11.8 mA + 0.02 * 124 mA = 14.0 mA @ 3.2 V = 0.0448 W` -> **`1.08 Wh / day`**.
  - **Zero-Sun Dark Autonomy (`10.24 Wh` `LiFePO4`)**: **`9.5 days`** with zero solar harvest (plus `< 3.05 V` `P0Sos`-only reserve shedding and `< 2.85 V` critical cutoff).
  - **Worst-Case December Overcast Harvest (`0.55` Peak Sun-Hours/Day on `5 V 5 W` Panel @ `70%` MPPT Efficiency)**: `5.0 W * 0.55 h * 0.70 = 1.92 Wh / day` -> **`1.78x` net daily winter surplus**.
- **Optional Duty-Cycled Low-Power Profile (`hal-sx1262` `start_rx_duty_cycle_6ms_6ms` `0x94` + `DIO1` Edge Sleep)**:
  Average draw drops to **`0.55 Wh / day`** (**`18.6 days`** zero-sun autonomy).
- **Production Lockout & Bootloader Hardening (`H-11`)**: For field deployments exposed to physical tampering, enable `UICR.APPROTECT` (`0x00`) to disable SWD flash readout and provision a signed UF2/MCUboot bootloader.

---

## 2. Role B — \$28 Pocket & Home Relay + USB SLIP+CRC16 LoRa Modem (`ESP32-S3 + SX1262`)

Compiles into a bootable bare-metal `xtensa-esp32s3-none-elf` ESP32-S3 flash image (`heltec_v3`, verified non-vacuously by `./scripts/flash_heltec_v3.sh --check-only` into a `0xE9` image `C-7`/`M-21`) driving the onboard `SX1262` 915 MHz LoRa radio (`48 KiB` SRAM DTN mailbox, `384` routes), hardware `RNG`-seeded flash-persisted identity (`0x3F0000`, `DestinationId`-derived alias `Heltec-XXXX` with zero Wi-Fi MAC leakage `C-6`), `SSD1306` `128x64` OLED, `GPIO0` `"I'M OKAY"` button, dual-polarity `GPIO37` `ADC_Ctrl` (`Heltec V3/V3.1` active-LOW and `Heltec V3.2` active-HIGH auto-probed `M-plus`), `TIMG0` 15s hardware watchdog, embedded `< 130 KB` gzipped WASM Captive-Portal ROM (`PORTAL_DIST_MANIFEST`) with strict `'wasm-unsafe-eval'` CSP headers (`L-01`), and dual `UART0` (`GPIO43/44`) + multi-chunk `USB-Serial-JTAG` (`GPIO20/19`, full `> 64 B` frame loop `M-12`) **RFC 1055 SLIP `0xC0` + `CRC-16/CCITT-FALSE`** LoRa modem bridge (`L-02`).

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3 / V3.2)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash, `160 KiB` DRAM heap, `48 KiB` SRAM DTN) + `SX1262` + OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + Pocket / Desktop Case** | \$6 | Carry in a backpack/car kit or leave plugged into a home wall outlet / `mesh-gateway` USB-C port |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Hardware UX, Honest OLED Wording, & Battery Policy (`node-esp32s3-portal`)
1. **Universal 2-Second Physical `"I'M OKAY"` Button (Honest Echo-vs-Delivery OLED Lifecycle `C-5` + Uncalibrated Clock Safety `L-16`)**: Holding `USER` (`GPIO0`) for **2 seconds** originates a signed `[Relay Button] <Owner> is OKAY` `SosBroadcast` (`QoS P0` + 16-bit PoW, `timestamp_s = 0` when wall-clock is uncalibrated, Euclidean `~1.1 km` grid coarsening when GPS is configured) and updates the OLED honestly across **`QUEUED: I'M OKAY`** -> **`TX DONE: I'M OKAY`** -> **`ECHO HEARD (NOT DELIVERY ACK)`** (explicitly distinguishing an overheard neighbor rebroadcast from an end-to-end delivery receipt `C-5`).
2. **Camera-Scan Wi-Fi QR Sticker & EDNS0-Clean Captive DNS**: Top-case QR sticker encodes `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` (`encode_captive_dns_wildcard_reply` rejects RFC 1035 compression pointers, echoes TXID + 1 question, and strips `EDNS0` `OPT` records).
3. **Dual-Persona Citizen & Accessible `Senior-First Mode` UI (`M-14`)**: Defaults to the General-Public Citizen UI (`default_senior_mode = false`) with a persisted **`Senior-First Mode`** toggle, ARIA live regions, keyboard focus & `Escape` dismissal, and 2-step accidental-tap SOS confirmation across **all** hazard/check-in buttons.
4. **Power & Radio Conservation Policy**: `PortalPowerState` keeps Wi-Fi active `24/7` on wall power (`VBUS >= 4.6V`) and sleeps Wi-Fi after `15 minutes` idle on battery (`< 2s` button tap wakes Wi-Fi for `15 minutes`).

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub (`mesh-gateway`)

- **Host**: Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --bind 127.0.0.1:8080 --lora-serial /dev/ttyUSB0` (`0600` sealed runtime keys + `fsync` parent dir `L-22`, strict CLI flag validation, non-sensitive `/healthz` + `/api/health` `L-10`, and auto-reconnecting SLIP+CRC16 serial bridge `M-12`).
- **Backhaul**: Starlink Mini Ethernet/Wi-Fi WAN providing **keyed-`BLAKE3` PSK-authenticated** (`--wormhole-psk-hex` / `wormhole.key`, sequence + `+/- 60 s` timestamp + 128-packet replay window `H-1`/`M-13`) `--wormhole-peer` UDP and `/ws/wormhole` bridges (`Cost = 1,200` `WORMHOLE_TRANSIT` bias), live HTTP POST `cellfall.sms.v3` 2-way family SMS relay (`H-2`, `H-3`, `H-4`, `H-8`, `L-21`, post-auth webhook rate limiter `M-plus`), `SignedBulletin v2` hazard feeds, and loop-tagged `0x94 0xC3` Meshtastic SOS translation.

---

## 4. 1-Command USB-C Flashing & Hardware Pinout Verification

> **Antenna Safety Warning**: Always attach the 915 MHz SMA / IPEX antenna **before** applying USB-C or battery power.

### A. Flashing Role B — `Heltec WiFi LoRa 32 (V3 / V3.2)` (`ESP32-S3 + SX1262 + SSD1306 OLED`)
- **Verified BSP**: `SX1262 SPI2` (`NSS=8, SCK=9, MOSI=10, MISO=11, RST=12, BUSY=13, DIO1=14`), `SSD1306 OLED` (`Vext=36, SDA=17, SCL=18, RST=21`), `USER=0`, `VBAT=1` + dual-polarity `ADC_Ctrl=37`, `UART0=43/44` + `USB-Serial-JTAG=20/19` (`SLIP + CRC-16/CCITT-FALSE`).
- **Build & Flash Command**:
  ```bash
  ./scripts/flash_heltec_v3.sh --check-only
  ./scripts/flash_heltec_v3.sh /dev/ttyUSB0
  ```

### B. Flashing Role A — `RAKwireless WisBlock RAK4631` (`nRF52840 + SX1262` UF2)
- **Verified BSP**: `SX1262 SPI` (`NSS=P1.10, SCK=P1.11, MOSI=P1.12, MISO=P1.13, NRST=P1.06, BUSY=P1.14, DIO1=P1.15, ANT_SW_PWR=P1.05`), `VBAT=P0.05` (`AIN3`, `40 µs` `TACQ`, compiler-fenced DMA), `WB_IO2=P1.02` (driven LOW in `Reset` + external `10 kΩ` pull-down to `GND`), `WDT` 15s hardware watchdog (withheld on `>= 8` radio errors `M-15`), `LFXO -> LFRC` calibrated clock fallback (`L-06`).
- **Build & Flash Command**:
  ```bash
  # Either plain cargo build (via build.rs -Tmemory.x --nmagic) OR UF2 packager:
  (cd firmware/node-nrf52-solar && cargo build --release --target thumbv7em-none-eabihf)
  ./scripts/flash_rak4631.sh --check-only
  ./scripts/flash_rak4631.sh
  ```

### C. Field-Testing Android BLE GATT, Wi-Fi Direct & `192.168.4.1` Relay Sync (`mobile-app`)
- **Physical Radio Transports (`CellFallTransportPlugin.kt` + `MeshForegroundService.kt` + `mesh_transport.dart`)**:
  - **Process-Scoped Dual-Role BLE GATT (`247` ATT MTU / `<= 240 B` chunks, `H-9`, `L-23`)**: Survives `MainActivity` destruction + clean `onDetachedFromEngine` teardown (`M-08`), Android 14+ `START_STICKY` permission precheck + `try/catch (SecurityException)` (`M-09`), `5 s` GATT write watchdog (`L-23`), CCCD decoupled from `15 s`-debounced announces (`H-9`), and `StrongBox`-backed `AndroidKeyStore` `AES-256-GCM` fail-closed seed vault (`M-05`, `L-25`).
  - **Bidirectional Wi-Fi Direct (`WifiP2pManager` + UDP `19151` GO/Client Discovery `L-24`) & Post-Auth UDP `19150` Mesh (`128`-Peer Cap `H-7`)**: Full FFI cryptographic verification before peer insertion, `C-4` first-contact `DestinationId` public-key binding, KCI-signed `<= 52 B` LoRa-MTU DM sealing (`H-10`), honest link-confirmed SOS status (`C-5`), and `152 B` timestamped `DeliveryAckReceipt` custody release (`L-07`).

---

## 5. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
