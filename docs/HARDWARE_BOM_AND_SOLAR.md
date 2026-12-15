# CellFall™ COTS Hardware BOM, Cold-Weather LiFePO4 Solar Sizing & Build Guide

> **Parity rule (Pass-5, `P-17`)**: every firmware value below names the implementing file and symbol (`firmware/node-nrf52-solar/...` for the RAK4631 repeater, `firmware/node-esp32s3-portal/...` for the Heltec relay). Item IDs refer to [`docs/CLAUDE_REDTEAM_AUDIT_BRIEF.md`](CLAUDE_REDTEAM_AUDIT_BRIEF.md); wire-level details are in [`docs/PROTOCOL_SPEC.md`](PROTOCOL_SPEC.md).

All CellFall™ sub-GHz nodes operate in the unlicensed **US/Canada 902–928 MHz FCC Part 15.247** ISM band using unified **`500 kHz` Digital Transmission System (`DTS_SF9_500K`, SF9, CR `4/5`, `16-symbol` preamble; `ToA = 264.4 ms` for a `206 B` frame up to `284.9 ms` for a full `220 B` frame, `< 400 ms` dwell; `crates/mesh-core/src/airtime.rs` `LoRaModulation::time_on_air_us`)** modulation across both solar repeaters and pocket/home relays (no ham license required; the `EU868EtsiG3` regional profile enforces the ETSI EN 300 220 `10.0%` rolling 60 s transmitter duty ceiling, `AirtimeController::EU868_G3_MAX_TX_US_PER_60S`).

---

## 1. Role A — \$41 Rooftop / Tree Solar Repeater (`172 KiB` Coalescing SRAM Heap + `32 KiB` Internal NVMC Flash DTN Log)

Designed for rooftops, chimneys, apartment balconies, and tall conifers. Uses `nRF52840 + SX1262` (`node-nrf52-solar`) in Semtech DC-DC buck mode (`SetRegulatorMode`) with `RxBoostedGain` (register `0x08AC = 0x96`) and `GetDeviceErrors`/`ClearDeviceErrors` monitoring (`firmware/hal-sx1262`, `L-05`).

- **Image layout (`C-7`, `M-17`, `NEW-FW-7`, `NEW-FW-9`)**: the `v2` bare-metal firmware (`rak4631_solar`, with `build.rs` passing `-Tmemory.x` and `--nmagic` so plain `cargo build --locked --release --target thumbv7em-none-eabihf` emits a bootable ELF) reserves `0x00000000..0x00026000` (`152 KiB`) for the pre-flashed Nordic `S140 v6` SoftDevice (`0x00001000..0x00026000` on Adafruit `RAK4631` UF2 bootloaders; compatible with standalone `>= 0.7.0` UF2 bootloaders only when flashed alongside `S140 v6.1.1`) and links the application into **`FLASH 0x00026000..0x000E2000` (`752 KiB`)** (`memory.x`), directly below `BOOT_EPOCH_PAGE_B` (`0x000E2000..0x000E3000`) and the `32 KiB` DTN ring (`0x000E3000..0x000EB000`).
- **SRAM**: a `172 KiB` coalescing SRAM heap (`freelist_alloc::HEAP_WORDS`; `256` active routes, priority-isolated `P0Sos`/`P1Verified` exact dedup tables + `512 B` `P2/P3` 24 h Bloom filter, `16 KiB` SRAM DTN) and a 64-bit stack canary **`0xC311_FA11_D00D_BEEF`** checked every loop iteration (`STACK_CANARY_MAGIC`, `assert_stack_guard_intact`, `L-14`).
- **Identity & Brownout-Safe A/B Boot-Epoch Pages (`H-11`, `N-7`, `NEW-FW-9`, `NEW-FW-11`, `L-09`)**: on first boot the firmware samples the hardware `RNG` (`sample_nrf52840_trng_32`, fail-closed after 3 restarts, `N-8`) and stores a salt with magic + `CRC-32C` on its own **write-once NVMC page `0x000EB000`**; the per-boot announce epoch is logged across **two alternating `CRC-32C`-authenticated 2-word (`[epoch_u32, crc32c_u32]`) pages — `BOOT_EPOCH_PAGE_A` (`0x000EC000`) and `BOOT_EPOCH_PAGE_B` (`0x000E2000`)** — committing `next_epoch` to the standby page **before** erasing an exhausted active page so mid-erase solar brownouts never reset `announce_seq` (`BootEpochLog`, `NEW-FW-9`). The identity seed is `BLAKE3::derive_key("cellfall.nrf52840.trng-ficr.identity.v2", salt || FICR)`; master seed, provisioning entropy/salt buffers, and `ed25519-dalek` / `x25519-dalek` secret keys are zeroized (`L-09`), runtime nonces use a domain-separated PRNG subkey (`L-15`), and `UICR.APPROTECT` (`0x00`) is programmed on first boot followed immediately by a one-time `SCB->AIRCR` `SYSRESETREQ` so SWD debug lockout latches at the hardware reset pin (`enforce_uicr_approtect`, `NEW-FW-11`).
- **Non-volatile DTN custody & uncalibrated clock safety (`M-16`, `N-6`, `NEW-FW-12`)**: priority `P0Sos`/`P1Verified` DTN custody is mirrored into a **circular log of `256 B` slots (`QspiDtnSlot::SLOT_BYTES`) in `8 × 4 KiB` internal `nRF52840` `NVMC` sectors at `0x000E3000..0x000EB000`** (`QspiDtnRing`, `NvmcDtnFlash`; `CRC-32C` per slot), with release tombstones so custody released by a verified `DeliveryAckReceipt` is not reloaded after a reset (`recover_valid_frames`, `recover_dtn_from_flash`). While the solar repeater's wall clock is uncalibrated (`< 1,700,000,000`), journaled flash slots record `expires_epoch_s = 0` (expiring only by ring wraparound or tombstone release across resets while enforcing the `72 h` continuous-uptime TTL in SRAM starting from `uptime = 0` on boot, `NEW-FW-12`).
- *(Note `L-12`: bare `RAK4631` modules do **not** populate an onboard QSPI flash IC; external `2 MB` QSPI NOR expansion requires mounting the optional `RAK15001` `GD25Q16C` WisBlock Flash module wired to `SCK=P0.03, CSN=P0.26, IO0=P0.30, IO1=P0.29, IO2=P0.28, IO3=P0.02` (`board_rak4631.rs` `pins`).)*

> **CRITICAL CHARGER VOLTAGE, NTC, PULL-DOWN & `3V3_S` RAIL RULES (`RAK19007` vs. `LiFePO4`)**:
> 1. The onboard charger IC on the `RAKwireless RAK19007` WisBlock Base Board regulates to **`4.20 V` (standard `3.7 V` Li-Ion)**—**NEVER allow `RAK19007`'s `5 V` Solar JST or USB-C `4.20 V` charger to charge a `3.2 V` (`3.65 V` max) `LiFePO4` cell**!
> 2. **Option A1 (`LiFePO4` + External `3.60 V` MPPT)** — the only supported `LiFePO4` wiring:
>    - The `5 V` solar panel connects **only** to the external `3.60 V` `LiFePO4` solar MPPT (`CN3058E` / `BQ25185`) input.
>    - The MPPT battery output connects **only** to the `LiFePO4` cell. The MPPT does not feed the `3V3` rail or any other `RAK19007` input.
>    - The cell connects to the `RAK19007` `VBAT` JST (`VBAT` sense on `P0.05`/`AIN3`); the `RAK19007` `5 V` Solar JST stays **disconnected** (disconnect the `LiFePO4` harness, or use an ideal-diode block, whenever USB-C is plugged in on the bench).
>    - The MPPT's **`10 kΩ` NTC thermistor is bonded directly to the `LiFePO4` cell casing** (primary `< 0°C` charge protection, because the `nRF52840` on-die `TEMP` sensor runs `~2–4°C` warmer than an exposed cell).
>    - `WB_IO2` (`P1.02`) drives the MPPT charge-enable (`CE`) input, with an **external `10 kΩ` pull-down from `P1.02` to `GND`** so charging stays inhibited during the `~0.3 s` power-on reset window; firmware also drives `P1.02` LOW as its first GPIO action in `Reset` (`M+a`).
>    - **`RAK19007` `3V3_S` Switched Peripheral Rail Note (`M+d`)**: On `RAK19007`, `WB_IO2` (`P1.02`) also gates the switched `3V3_S` sensor rail. Core Role A repeater components (`RAK4631` `nRF52840`, `SX1262` RF transceiver + `ANT_SW_PWR` `P1.05`, and internal `NVMC` DTN flash) run directly off unswitched `VDD`/`VBAT` and **must never be wired to `3V3_S`**; any optional WisBlock sensor module populated on `3V3_S` powers down whenever `apply_solar_charge_policy` drives `P1.02` LOW (cold/hot inhibit or `>= 3.60 V` full-charge cutoff).
> 3. **Option A2 (`3.7 V` Protected Li-Ion Direct JST)**: Plugs directly into `RAK19007`'s `4.20 V` `VBAT` & `5 V` Solar JST connectors using a protected `3.7 V` Li-Ion cell with `10 kΩ` NTC.

**Firmware charge gate on `P1.02` (Option A1, `board_rak4631.rs` `apply_solar_charge_policy`, `M+d`, `N-16`)**: charging is enabled only at `+3°C..+40°C` and held at `+1°C..+45°C`; it **stops at `VBAT >= 3.60 V` and re-enables at `VBAT <= 3.45 V`**; an MPPT trickle pre-charge is allowed at `2.0..2.5 V` so a deeply discharged cell can recover; below `2.0 V` the reading is treated as an open battery lead and charging stays off.

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + 915 MHz LoRa | **RAKwireless WisBlock RAK4631 + RAK19007 Base** *(or Seeed XIAO nRF52840 + Wio-SX1262)* | \$23 | `nRF52840` (`172 KiB` `CoalescingHeap`, `16 KiB` SRAM DTN + `32 KiB` NVMC flash DTN log) + `Semtech SX1262` (+22 dBm DC-DC TX) |
| **Option A1** Battery + MPPT *(Sub-Freezing Roofs)* | **3.2V 3200mAh 26650 LiFePO4 (`10.24 Wh`) + `CN3058E` / `BQ25185` 3.60V LiFePO4 Solar MPPT + Cell-Bonded `10 kΩ` NTC + `10 kΩ` `P1.02` Pull-Down** | \$8 | Panel → MPPT → cell → `RAK19007` `VBAT`; `P1.02` → MPPT `CE`. Primary `< 0°C` cutoff via the MPPT's cell-bonded NTC; secondary firmware gate on `P1.02` (enable `+3°C..+40°C`, hold `+1°C..+45°C`, stop at `>= 3.60 V`, re-enable at `<= 3.45 V`, trickle pre-charge `2.0..2.5 V`, off below `2.0 V`) |
| *— OR Option A2* *(Mild Climates, Direct JST)* | *Protected 3.7V 3500mAh 18650 Li-Ion (`12.95 Wh`) with `10 kΩ` NTC Thermistor* | *( \$6 )* | *Plugs directly into `RAK19007` `4.20 V` Li-Ion `VBAT` & `5 V` Solar JST connectors (`+1°C..+45°C` charge)* |
| Solar Panel | **5V 3W–5W Monocrystalline ETFE Panel** *(use **5V 5W** for continuous-RX or winter PNW sites)* | \$4–\$6 | Option A1: feeds the external `3.60 V` `LiFePO4` MPPT input only. Option A2: feeds the `RAK19007` Solar JST |
| Antenna | **915 MHz 5.0 dBi Fiberglass Omni + IPEX-to-N-Female Pigtail** | \$4 | Tuned VSWR `< 1.5` at 902–928 MHz |
| Enclosure | **IP67 ABS Junction Box + Gore-Tex ePTFE Breather Vent** | \$2 | Prevents condensation pressure cycling |
| **Total** | | **~\$41** | |

### Pacific Northwest Winter Solar Link & SX1262 DC-DC Power Profiles
Semtech SX1262 Rev 2.1 DC-DC specifications (`4.6 mA` active LoRa RX (`~5.2 mA` with `RxBoostedGain`), `0.6 mA` warm RC sleep, **`118 mA` `+22 dBm` LoRa TX**, plus `SKY13373` RF switch and `nRF52840` MCU):
- **Active Default `v2` Firmware Profile (`receive_bounded` Continuous RX with Active-Preamble Extension `L-13b` + `WFE`-Paced Loop, `2%` TX)**:
  `0.98 * 11.8 mA + 0.02 * 124 mA = 14.0 mA @ 3.2 V = 0.0448 W` -> **`1.08 Wh / day`**.
  - **Zero-Sun Dark Autonomy (`10.24 Wh` `LiFePO4`)**: **`9.5 days`** with zero solar harvest (plus critical-reserve mode below `3.05 V`, `SolarTelemetry::critical_reserve_mode`, which suppresses routine announces and handles only `P0Sos` frames).
  - **Worst-Case December Overcast Harvest (`0.55` Peak Sun-Hours/Day on `5 V 5 W` Panel @ `70%` MPPT Efficiency)**: `5.0 W * 0.55 h * 0.70 = 1.92 Wh / day` -> **`1.78x` net daily winter surplus**.
- **Optional Duty-Cycled Low-Power Profile (`hal-sx1262` `receive_duty_cycle`, `SetRxDutyCycle` `0x94`, `6 ms RX / 6 ms sleep`, + `DIO1` Edge Sleep)**:
  Average draw drops to **`0.55 Wh / day`** (**`18.6 days`** zero-sun autonomy).
- **Production Lockout (`H-11`, `NEW-FW-11`)**: the firmware programs `UICR.APPROTECT` (`0x00`) on first boot and triggers an immediate one-time `SYSRESETREQ` to latch SWD flash readout disable (`enforce_uicr_approtect`). A signed UF2/MCUboot bootloader is a deployment recommendation for tamper-exposed sites; it is not part of this repository.

---

## 2. Role B — \$28 Pocket & Home Relay + USB SLIP+CRC16 LoRa Modem (`ESP32-S3 + SX1262`)

Compiles into a bare-metal `xtensa-esp32s3-none-elf` ESP32-S3 flash image (`heltec_v3`) paired with `firmware/node-esp32s3-portal/partitions.csv`. `./scripts/flash_heltec_v3.sh --check-only` builds it, verifies `ET_EXEC` / `EM_XTENSA` (`e_machine == 94`), merges `partitions.csv` via `espflash save-image`, checks the `0xE9` image header, and fails closed when the `+esp` Xtensa toolchain or `espflash` is missing (`C-7`, `M-21`, `NEW-FW-4`, `NEW-TOOLS-1`; gate `G8`). The relay drives the onboard `SX1262` 915 MHz LoRa radio (`48 KiB` SRAM DTN mailbox `ESP32S3_SRAM_DTN_BUDGET_BYTES`, `384` routes `ESP32S3_MAX_ROUTES`, `notify_tx_done` hardware RTT anchoring `C-1`) and has:
- **Partition-isolated write-once TRNG identity + alternating A/B boot-epoch sectors (`C-6`, `L-09`, `NEW-FW-1`, `NEW-FW-4`, `NEW-FW-5`)**: `partitions.csv` limits the `factory` app partition to `0x10000..0x3F0000` (`3,968 KiB`) and reserves dedicated `4 KiB` raw data partitions `cf_epoch_a` (`0x003FC000`), `cf_epoch_b` (`0x003FD000`), and write-once `cf_identity` (`0x003FE000`). All `esp_rom_spiflash_*` reads, writes, and erases execute from `#[ram]` IRAM functions inside a `critical_section` with `Cache_Suspend_ICache` + `Cache_Suspend_DCache` / `Cache_Resume_*` so XIP flash cache fetches never collide with SPI0 flash operations (`NEW-FW-5`). The identity seed (`BLAKE3::derive_key("cellfall.heltec-v3.trng-identity.v2", salt || MAC)`) uses a `DestinationId`-derived alias **`Relay-XXXX`** (`C-6`), and provisioning entropy, salt, master seed, and dalek secret key buffers are zeroized (`L-09`);
- an `SSD1306` `128x64` OLED, the `GPIO0` `"I'M OKAY"` button, and dual-polarity `GPIO37` `ADC_Ctrl` (`Heltec V3/V3.1` active-LOW and `Heltec V3.2` active-HIGH auto-probed, `M+c`);
- a `TIMG0` 15 s hardware watchdog whose feed is gated on `board.radio_healthy()` (`consecutive_radio_faults < 5`, withholding `wdt.feed()` so wedged `SX1262` silicon triggers a clean hardware reset, matching Role A `M-15`, `NEW-FW-10`);
- an embedded gzipped WASM Captive-Portal (`board_heltec_v3.rs` `EMBEDDED_PORTAL_DIST`) under the **`200 KB` gzip budget enforced by `web-portal/build_portal.sh`**, plus host-tested HTTP response helpers (`format_captive_http_response`, `serve_captive_http_request`) that attach `mesh_core::CAPTIVE_PORTAL_CSP_VALUE` (`connect-src 'self'`, `NEW-WEB-1`). Because the standalone bare-metal `heltec_v3` binary does not link an `esp-wifi` / TCP stack (`set_wifi_portal_stack_present(false)`), the OLED honestly displays **`MESH REPEATER READY / 915MHz LoRa + SLIP`** rather than advertising an unserved `Emergency-Text-Network` SSID (`L-01`, `NEW-FW-2`; live HTTP/WebSocket captive-portal serving runs on `mesh-gateway` tethered to the Heltec V3 over USB-C SLIP);
- **`1,024 B` ISR-backed `UART0` (`GPIO43/44`, `RxFifoFull` + `RxTimeout`)** + multi-chunk `USB-Serial-JTAG` (`GPIO20/19`, full `> 64 B` frame loop `M-12b`) **RFC 1055 SLIP `0xC0` + `CRC-16/CCITT-FALSE`** LoRa modem bridge (`L-02`, `NEW-FW-3`).

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3 / V3.2)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash, `172 KiB` DRAM heap, `48 KiB` SRAM DTN) + `SX1262` + OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + Pocket / Desktop Case** | \$6 | Carry in a backpack/car kit or leave plugged into a home wall outlet / `mesh-gateway` USB-C port |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Hardware UX, Honest OLED Wording, & Battery Policy (`node-esp32s3-portal`)
1. **Universal 2-Second Physical `"I'M OKAY"` Button (Honest Echo-vs-Delivery OLED Lifecycle `C-5` + Uncalibrated Clock Safety `L-16` + `<Owner> OK` Signed Payload `NEW-FW-8`)**: Holding `USER` (`GPIO0`) for **2 seconds** originates a signed `"<Owner> OK"` (e.g. `"Relay-XXXX OK"`, `<= 25 B` LoRa budget, `src/lib.rs`) `SosBroadcast` (`QoS P0` + 16-bit PoW, canonical `battery_pct <= 100`, `timestamp_s = 0` when the wall clock is uncalibrated, `~1.1 km` half-away-from-zero grid coarsening when GPS is configured, `i32::MIN` sentinel coordinates without a fix) and updates the OLED across **`QUEUED: I'M OKAY`** -> **`TX DONE: I'M OKAY`** -> **`ECHO HEARD: I'M OKAY`** / **`Not delivery confirm`** (`src/lib.rs`), distinguishing an overheard neighbor rebroadcast from an end-to-end delivery receipt (`C-5`).
2. **Camera-Scan Wi-Fi QR Sticker & EDNS0-Clean Captive DNS**: Top-case QR sticker for `mesh-gateway` AP deployments encodes `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` (`encode_captive_dns_wildcard_reply` rejects RFC 1035 compression pointers, echoes TXID + 1 question, and strips `EDNS0` `OPT` records, verified across `200,000` mutated fuzz inputs).
3. **Dual-Persona Citizen & Accessible `Senior-First Mode` UI (`M-14`)**: Defaults to the General-Public Citizen UI (`default_senior_mode = false`) with a persisted **`Senior-First Mode`** toggle, ARIA live regions, keyboard focus & `Escape` dismissal, and a 2-step accidental-tap confirmation, shown as a modal dialog, that always applies, in every mode, to the Medical SOS, Hazard and "I Need Help" buttons (`web-portal/app.js` `openConfirmPanel`, `mobile-app/lib/main.dart`).
4. **Power & Radio Conservation Policy**: When a Wi-Fi portal stack is present (`wifi_portal_stack_present = true`), Wi-Fi stays active `24/7` on wall power (`VBUS >= 4.6V`) and sleeps after `15 minutes` idle on battery (`< 2s` button tap wakes Wi-Fi for `15 minutes`); on the standalone `heltec_v3` repeater image (`wifi_portal_stack_present = false`), Wi-Fi remains in `SleepingPowerSave`.

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub (`mesh-gateway`)

- **Host**: Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --bind 127.0.0.1 --port 8080 --lora-serial /dev/ttyUSB0` (`0600` sealed runtime keys + `fsync` parent dir `L-22`, strict CLI flag validation `Lx-3`, liveness-only `/healthz` + `/api/health` `L-10`, shared `CAPTIVE_PORTAL_CSP_VALUE` on every HTTP route including `404` `NEW-WEB-1`, and auto-reconnecting SLIP+CRC16 serial bridge `M-12a`). Public `/ws` clients are limited to `<= 4` connections per IPv4 `/32` or IPv6 `/64` (`64` total, `120 s` idle) and must register with a signature over the gateway's per-connection `welcome` nonce (`H-5`, `H-8`); no `--demo-mode` plaintext decryption exists on the gateway (`H-10`).
- **Backhaul (`P-10`, `M-13`, `N-3`, `NEW-GW-2..5`)**: Starlink Mini Ethernet/Wi-Fi WAN carrying the gateway-to-gateway **`/ws/wormhole` WebSocket link** (`--wormhole-peer`), authenticated per envelope by a 32-byte keyed-`BLAKE3` MAC (`"cellfall.wormhole.v2"`, PSK from `--wormhole-psk-hex`, the `CELLFALL_WORMHOLE_PSK_HEX` environment variable or the `0600` `wormhole.psk` file; monotonic sequence + `+/- 60 s` timestamp + 128-entry replay window, with per-peer and sender sequence state persisted **synchronously and fail-closed** in `wormhole_replay_state.json`, `NEW-GW-3`; `Cost = 1,200` `WORMHOLE_TRANSIT` bias). A gateway with configured peers refuses to start without an explicit PSK unless `--allow-ephemeral-dev-psk` is given (in-memory development key, nothing written). The optional `--lora-udp` SLIP modem bridge authenticates each frame under the direction-separated domain `"cellfall.lora-udp.v1"` (`0x01` GW->Modem, `0x02` Modem->GW) + configured peer `SocketAddr` check when `--lora-udp-psk-hex` is given (`NEW-GW-4`); without it, both its bind and peer addresses must be loopback.
- **Services**: `cellfall.sms.v3` 2-way family SMS relay over HTTPS (rustls; plaintext `http://` provider URLs allowed only for `127.0.0.1`, `localhost` or `[::1]`, `N-14`) with 18-bit SMS PoW, atomic single-lock transcript digest + per-sender, per-connection, per-phone, per-IP and global quota reservation & rollback (`H-3`, `H-4`), one fixed `"sms_auth_rejected"` error (`L-24b`), post-auth webhook rate limiter (`M+f`), trusted-key-verified `SignedBulletin v2` hazard feeds with separate SOS/bulletin digest caches (`NEW-GW-5`), and loop-tagged `0x94 0xC3` Meshtastic SOS translation.

---

## 4. 1-Command USB-C Flashing & Hardware Pinout Verification

> **Antenna Safety Warning**: Always attach the 915 MHz SMA / IPEX antenna **before** applying USB-C or battery power.

Build outputs go outside the source tree: the portal bundle to `$CARGO_TARGET_DIR/portal-dist` (override with `PORTAL_DIST_DIR`) and the RAK4631 UF2 to `$CARGO_TARGET_DIR/uf2`, each under `<repo>/target` when `CARGO_TARGET_DIR` is unset; the gateway's default `--portal-dir` follows the same rule (`Lx-5`).

### A. Flashing Role B — `Heltec WiFi LoRa 32 (V3 / V3.2)` (`ESP32-S3 + SX1262 + SSD1306 OLED`)
- **Verified BSP**: `SX1262 SPI2` (`NSS=8, SCK=9, MOSI=10, MISO=11, RST=12, BUSY=13, DIO1=14`), `SSD1306 OLED` (`Vext=36, SDA=17, SCL=18, RST=21`), `USER=0`, `VBAT=1` + dual-polarity `ADC_Ctrl=37`, `1,024 B` ISR-buffered `UART0=43/44` + `USB-Serial-JTAG=20/19` (`SLIP + CRC-16/CCITT-FALSE`), `partitions.csv` (`cf_epoch_a` `0x3FC000`, `cf_epoch_b` `0x3FD000`, `cf_identity` `0x3FE000`).
- **Build & Flash Command** (requires the `+esp` Xtensa Rust toolchain and `espflash`):
  ```bash
  ./scripts/flash_heltec_v3.sh --check-only
  ./scripts/flash_heltec_v3.sh /dev/ttyUSB0
  ```

### B. Flashing Role A — `RAKwireless WisBlock RAK4631` (`nRF52840 + SX1262` UF2)
- **Verified BSP**: `SX1262 SPI` (`NSS=P1.10, SCK=P1.11, MOSI=P1.12, MISO=P1.13, NRST=P1.06, BUSY=P1.14, DIO1=P1.15, ANT_SW_PWR=P1.05`), `VBAT=P0.05` (`AIN3`, `40 µs` `TACQ`, compiler-fenced DMA `M+b`), `WB_IO2=P1.02` (MPPT `CE` + `3V3_S`; driven LOW in `Reset` + external `10 kΩ` pull-down to `GND`), `WDT` 15 s hardware watchdog whose feed is withheld after **`>= 5` consecutive radio faults** (`lib.rs` `MAX_CONSECUTIVE_RADIO_FAULTS`, `feed_wdt_if_healthy`, `M-15`), `LFXO -> LFRC` calibrated clock fallback (`init_power_clocks_and_rtc0`, `L-06`).
- **Build & Flash Command**:
  ```bash
  # Either plain cargo build (via build.rs -Tmemory.x --nmagic) OR UF2 packager:
  (cd firmware/node-nrf52-solar && cargo build --locked --release --target thumbv7em-none-eabihf)
  ./scripts/flash_rak4631.sh --check-only
  ./scripts/flash_rak4631.sh
  ```

### C. Field-Testing Android BLE GATT, Wi-Fi Direct & `192.168.4.1` Relay Sync (`mobile-app`)
- **Physical Radio Transports (`CellFallTransportPlugin.kt` + `MeshForegroundService.kt` + `mesh_transport.dart`)**:
  - **Process-Scoped Dual-Role BLE GATT (`247` ATT MTU / `<= 240 B` chunks, `H-9`, `L-23`, `NEW-MOB-4..7`)**: Survives `MainActivity` destruction + clean `onDetachedFromEngine` teardown (`M-08`), Android 14+ `START_STICKY` permission precheck + `try/catch (SecurityException)` (`M-09`), `5 s` GATT write watchdog + `bleRxBuffers.clear()` on `stopTransports` (`L-23`, `NEW-MOB-6`), single-listener `bleTxQueue` (`<= 192` chunks, `MAX_TX_QUEUE_CHUNKS`) + `15 s`-debounced announces decoupled from CCCD (`H-9`, `NEW-MOB-4`), `@Volatile` Bluetooth socket teardown (`NEW-MOB-5`), client-signed registration over the gateway's per-connection `welcome` nonce (`4 s` TCP connect + `10 s` registration deadline, `H-8`, `NEW-MOB-2`), monotonic per-sender `announce_seq` enforcement (`NEW-MOB-3`), and `StrongBox`-backed `AndroidKeyStore` `AES-256-GCM` fail-closed seed vault (without `setUnlockedDeviceRequired`, so background screen-locked mesh sync works reliably, `M-05`, `L-25`, `NEW-MOB-7`).
  - **Bidirectional Wi-Fi Direct (`WifiP2pManager` + UDP `19151` GO/Client Discovery `L-24`) & Post-Auth UDP `19150` Mesh (`128`-Peer Cap `H-7`)**: Full FFI cryptographic verification before peer insertion (a UDP peer is recorded only for a fresh verified frame, `N-2`), `C-4` first-contact `DestinationId` public-key binding, KCI-signed `<= 52 B` LoRa-MTU DM sealing with zero unsigned FFI symbols in release `libmesh_ffi.so` (`H-10`, `N-11`), honest SOS confirmation (`C-5`: always enqueuing signed SOS frames in the local DTN outbox before send, defaulting missing GPS coordinates to `i32::MIN`, displaying `"Sending SOS…"` over WebSocket until a matching `rf_tx_queued` RF/wormhole dispatch acknowledgment arrives, and displaying `"Not sent yet — saved, will retry"` on `relay_unavailable`), native FFI 18-bit SMS PoW mining (`H-3`), and `152 B` timestamped `DeliveryAckReceipt` custody release (`L-07`).

---

## 5. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
