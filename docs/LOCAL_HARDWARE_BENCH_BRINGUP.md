# CellFall™ Local Hardware Bench Bring-Up & Physical Radio Verification Guide

> **Patent Pending** — U.S. Provisional Patent Application filed December 15, 2026 (`Wire v2` / `v0.1.0` baseline).

This runbook guides a local Antigravity desktop session (Windows 11 + PowerShell / WSL2 Ubuntu, Linux, or macOS with direct USB-C serial & UF2 mass-storage access) through bringing up all four physical **CellFall™** hardware targets on the bench.

---

## 0. Mandatory Pre-Power RF & LiFePO4 Safety Gates (STOP — Read Before Plugging Anything In!)

1. **915 MHz Antenna First (Always)**:
   - Attach a tuned **902–928 MHz SMA or IPEX antenna** to **every** `RAK4631` and `Heltec WiFi LoRa 32 V3/V3.2` board **before** connecting USB-C or battery power. Never let the `Semtech SX1262` (+22 dBm PA) transmit into an open RF port.
2. **RAK19007 `4.20 V` Charger vs. `3.2 V` (`3.65 V` Max) `LiFePO4` Safety Rule**:
   - The onboard charger IC on the `RAKwireless RAK19007` WisBlock Base Board regulates to **`4.20 V` (Li-Ion)** — **NEVER connect a `3.2 V` `LiFePO4` cell while `5 V` solar is connected to `RAK19007`'s Solar JST, and disconnect the `LiFePO4` harness (or use an ideal-diode block) before plugging USB-C into `RAK19007` on the bench!**
   - Perform **Phase 1** below using a current-limited bench power supply **before** attaching a live `LiFePO4` cell.

---

## 1. Local Workspace Setup & Prebuilt `v0.1.0` Binaries

### Option A — Unpack `cellfall-v0.1.0-local-bench-bringup.zip` (Zero-Compile Fast Path Included!)
Unpack the handoff archive into your local project directory (e.g., `S:\Antigravity Files\cellfall-bench`):
- `cellfall/` — Full `Wire v2` (`v0.1.0` / `main`) source repository + `docs/` + `scripts/`.
- `prebuilt-v0.1.0/` — Official CI-built `v0.1.0` release firmware & portal assets (`SHA256SUMS.txt` verified):
  - `cellfall_rak4631_solar.uf2` (`Family 0xADA52840`, ARM Cortex-M4F vector table @ `0x00026000`, `MSP=0x20040000`) — Ready for drag-and-drop onto the `RAK4631` USB UF2 drive.
  - `heltec_v3_flash_image.bin` (`4 MiB` merged `0xE9` ESP32-S3 flash image including bootloader + `partitions.csv` + embedded `<200 KB` gzipped WASM ROM) — Flash directly at offset `0x0` with `espflash write-bin --chip esp32s3 0x0 prebuilt-v0.1.0/heltec_v3_flash_image.bin --monitor` (or `esptool.py --chip esp32s3 write_flash 0x0 prebuilt-v0.1.0/heltec_v3_flash_image.bin`).
  - `portal-dist/` (extracted from `cellfall-captive-portal-v0.1.0.zip`) — Built `<200 KB` gzipped WASM Captive-Portal assets ready for `mesh-gateway --portal-dir`.

### Option B — Clone Directly from GitHub + Download `v0.1.0` Release Assets
```powershell
# PowerShell (Windows — e.g., S:\Antigravity Files\cellfall)
git clone https://github.com/yetti-bear/cellfall.git "S:\Antigravity Files\cellfall"
gh release download v0.1.0 --repo yetti-bear/cellfall --dir "S:\Antigravity Files\cellfall\prebuilt-v0.1.0"
```

### Local Toolchain Prerequisites (For Rebuilding / Iterating From Source)
- **Rust Stable + Targets**:
  ```bash
  rustup target add thumbv7em-none-eabihf wasm32-unknown-unknown
  cargo install wasm-bindgen-cli espflash espup cargo-ndk
  ```
- **ESP32-S3 Xtensa Rust Toolchain (`+esp`)** *(needed only when modifying & rebuilding Role B `heltec_v3` from source)*:
  ```bash
  espup install && source ~/export-esp.sh
  ```
- **Windows 11 USB Tips**:
  - You can flash `cellfall_rak4631_solar.uf2` natively in Windows File Explorer by dragging it onto the `RAK4631` drive, and run `espflash` / `cargo run -p mesh-gateway -- --lora-serial COMx` natively on Windows without WSL2.
  - If running inside WSL2 Ubuntu, pass USB devices through from Administrator PowerShell via `usbipd list` -> `usbipd bind --busid <BUSID>` -> `usbipd attach --wsl --busid <BUSID>`.

---

## 2. Phase 1 — Role A Power Path Verification (`RAK4631 + RAK19007 + 3.60 V LiFePO4 MPPT`)

Perform all 7 electrical checks **with a bench power supply in place of the `LiFePO4` cell first**:

1. **Solar Isolation Check**: Confirm the `5 V` solar panel connects **only** to the external `3.60 V` `LiFePO4` MPPT (`CN3058E` / `BQ25185`) input — **never** to the `RAK19007` `5 V` Solar JST (`4.20 V` Li-Ion charger). Confirm the MPPT output connects **only** to the battery node (feeding `RAK19007` `VBAT` JST, `P0.05`/`AIN3`).
2. **Cell-Bonded `10 kΩ` NTC Cutoff (`< 0°C`)**: Confirm the `10 kΩ` NTC thermistor is thermally bonded to the cell casing and wired to the MPPT NTC pins. Chill the NTC below `0°C` (ice pack / cold spray) and verify MPPT charge current drops to **`0 mA`**.
3. **Reset-Window `P1.02` (`WB_IO2`) Pull-Down Check (`M+a`)**: Fit the external **`10 kΩ` pull-down resistor from `P1.02` (`WB_IO2`) to `GND`**. Hold `RST` LOW on `RAK19007` and measure with a DMM: `P1.02 == 0.00 V` and MPPT `CE` is inhibited during reset.
4. **MPPT `CE` Polarity Verification**: Verify against your specific MPPT breakout (`CN3058E` / `BQ25185`) that `P1.02 = LOW (0 V)` **inhibits** charging and `P1.02 = HIGH (3.3 V)` enables charging.
5. **`3V3_S` Switched Rail Isolation (`M+d`, `B-FW-1`)**: On `RAK19007`, `WB_IO2` (`P1.02`) also switches `3V3_S`. With `P1.02` LOW (charge inhibited), measure `3V3_S == 0 V` while confirming `RAK4631` `VDD` and `SX1262` stay powered and healthy. Ensure zero core peripherals are wired to `3V3_S`.
6. **`VBAT` Divider Calibration (`× 1.73` on `P0.05`/`AIN3`)**: Sweep a current-limited bench supply across `3.30 V -> 3.62 V -> 3.42 V`:
   - Confirm `P1.02` drives LOW (charge **STOP**) at **`VBAT >= 3.60 V`**.
   - Confirm `P1.02` re-enables HIGH at **`VBAT <= 3.45 V`** (when die temp is `+3°C..+40°C`).
   - Record any DMM vs. ADC millivolt offset in `firmware/node-nrf52-solar/src/board_rak4631.rs`.
7. **Deep-Discharge Trickle & Open-Lead Guard**: Sweep bench supply to `2.20 V` (confirm trickle pre-charge allowed `2.0..2.5 V`), drop below `1.90 V` (confirm open-lead inhibit drives `P1.02` LOW `< 2.0 V`), and test `< 3.05 V` critical-reserve mode (`SolarTelemetry::critical_reserve_mode` suppresses routine announces and relays `P0Sos` only).

---

## 3. Phase 2 — Role A Firmware Flash & Non-Volatile Verification (`RAK4631`)

1. **Attach 915 MHz LoRa Antenna** to `RAK4631` IPEX connector (**before** USB-C!). Ensure `LiFePO4` cell is **disconnected** while plugging USB-C into `RAK19007`.
2. **Enter UF2 Bootloader & Flash**:
   - Double-tap `RST` on `RAK19007` so the `RAK4631` USB mass-storage drive mounts.
   - Copy `prebuilt-v0.1.0/cellfall_rak4631_solar.uf2` onto the `RAK4631` drive (or build & flash from source via `./scripts/flash_rak4631.sh`).
3. **First-Boot Hardware Checks**:
   - Confirm one-time `UICR.APPROTECT` (`0x00`) write + immediate `SYSRESETREQ` latch (`enforce_uicr_approtect`, `NEW-FW-11`).
   - Confirm write-once TRNG salt at NVMC `0x000EB000` persists across power cycles (same `DestinationId` announced over RF after reset).
4. **Brownout-Safe A/B Boot-Epoch Stress Test (`0x000EC000` / `0x000E2000`)**:
   - Power-cycle `RAK4631` 3–5 times (including rapid boot resets) and confirm over a companion Heltec/Gateway sniffer that `announce_seq` monotonically advances across boots and never rewinds.

---

## 4. Phase 3 — Role B Flash, SLIP Stress & Honest OLED Check (`Heltec WiFi LoRa 32 V3 / V3.2`)

1. **Attach 915 MHz SMA Antenna** to the Heltec V3 SMA bulkhead **before** plugging in USB-C.
2. **Flash Over USB-C**:
   - **Fast path (using official `v0.1.0` merged binary on Windows `COMx`, macOS, or Linux)**:
     ```bash
     espflash write-bin --chip esp32s3 0x0 prebuilt-v0.1.0/heltec_v3_flash_image.bin --monitor
     ```
   - **Full local source build + flash (Gate `G8`)**:
     ```bash
     ./scripts/flash_heltec_v3.sh --check-only
     ./scripts/flash_heltec_v3.sh /dev/ttyUSB0   # or COMx on Windows
     ```
3. **Partition & Identity Persistence Check**:
   - Verify boot banner and confirm `partitions.csv` layout (`factory 0x10000..0x3F0000`, `cf_epoch_a 0x3FC000`, `cf_epoch_b 0x3FD000`, `cf_identity 0x3FE000`), dual-polarity `GPIO37` `ADC_Ctrl` battery readout (`V3/V3.1` vs `V3.2`), and OLED resting banner: **`MESH REPEATER READY / 915MHz LoRa + SLIP`**.
   - Power-cycle twice and confirm the `Relay-XXXX` alias and `DestinationId` remain identical while the boot epoch increments cleanly via IRAM cache-suspended flash writes (`NEW-FW-5`).
4. **Physical 2-Second `"I'M OKAY"` Button & Honest Echo-vs-Delivery OLED Check (`C-5`)**:
   - Hold `USER` (`GPIO0`) for **`>= 2,000 ms`**.
   - Confirm OLED transitions **`QUEUED: I'M OKAY`** -> **`TX DONE: I'M OKAY`**.
   - With `RAK4631` powered nearby (keep 2–3 meters separation on bench or use SMA attenuators so RSSI doesn't saturate), confirm `RAK4631` rebroadcasts the signed `<Owner> OK` `SosBroadcast` and the Heltec OLED displays **`ECHO HEARD: I'M OKAY`** / **`Not delivery confirm`**.

---

## 5. Phase 4 — Role C Tethered `mesh-gateway` + USB-C SLIP Stress + Captive Portal

1. **Start `mesh-gateway` Tethered to Heltec V3 Over USB-C SLIP (`RFC 1055 + CRC-16/CCITT-FALSE`)**:
   ```bash
   cargo run --locked --release -p mesh-gateway -- \
     --bind 127.0.0.1 \
     --port 8080 \
     --portal-dir ./prebuilt-v0.1.0/portal-dist \
     --lora-serial /dev/ttyUSB0
   ```
   *(On native Windows PowerShell, replace `/dev/ttyUSB0` with `COM4` or whichever COM port Device Manager shows for the Heltec V3.)*
2. **50-Frame Max-MTU SLIP Stress Test**:
   - Open `http://127.0.0.1:8080` in two browser windows (testing both default **General-Public Citizen UI** and **`⚙ Settings -> Senior-First Mode`**).
   - Send 50 max-size frames / SOS / KCI-signed `<= 52 B` DMs across the USB-C SLIP serial bridge -> Heltec V3 -> 915 MHz LoRa (`DTS_SF9_500K`) -> `RAK4631` repeater.
   - Confirm **`0` `CRC-16` SLIP framing errors and `0` `UART0` TX truncations** in gateway logs (if any `UART0` 1,024-spin truncation appears on `heltec_v3.rs:421–444`, patch `UART0` FIFO wait timeout per `B-FW-7`).

---

## 6. Phase 5 — Role D Android Physical Radio Bring-Up (`mobile-app`, Gate `G9`)

1. **Cross-Compile Android `libmesh_ffi.so` JNI Libraries**:
   ```bash
   ./mobile-app/scripts/build_android_jni.sh
   ```
2. **Run Dart Unit Tests & Deploy to Physical Android Handsets**:
   ```bash
   (cd mobile-app && flutter test && flutter run --release)
   ```
3. **Physical Handset Field Checks**:
   - **Honest SOS Outbox Lifecycle (`C-5`)**: Trigger SOS offline -> confirm `"Not sent yet — saved, will retry"` + local DTN outbox retention; connect to `mesh-gateway` `/ws` -> confirm `"Sending SOS…"` upgrades to `"Transmitted SOS"` **only** on matching `rf_tx_queued`, and marks `"Delivered"` only on a verified `152 B` `DeliveryAckReceipt`.
   - **Screen-Locked Background Mesh Sync (`M-05`, `NEW-MOB-7`)**: Lock the Android handset screen for 3 minutes and confirm `MeshForegroundService` Dual-Role BLE GATT (`247` ATT MTU) + Wi-Fi Direct / UDP `19150` continues relaying frames cleanly without `AndroidKeyStore` unlock errors.

---

## Trademark Notice

**CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
