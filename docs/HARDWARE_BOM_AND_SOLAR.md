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

## 2. Role B — \$28 "Kitchen Counter Box" & Pocket Captive-Portal Relay (Senior-Friendly)

Broadcasts the plain-English **`Emergency-Text-Network`** Wi-Fi Captive Portal (`http://192.168.4.1`) serving the `< 200 KB` WASM Web App in **Simple / Family View** so older parents or unprepared neighbors can check in with zero technical jargon.

| Component | Recommended COTS Part | Est. Cost | Notes |
| :--- | :--- | :--- | :--- |
| MCU + Wi-Fi + BLE + LoRa | **Heltec WiFi LoRa 32 (V3)** *(or LilyGO T-Beam Supreme / Seeed XIAO ESP32S3 + Wio-SX1262)* | \$19 | `ESP32-S3` (8 MB Flash) + `SX1262` + high-contrast OLED + physical `USER` button |
| Battery + Case | **3000mAh Protected 18650 Cell + High-Visibility Desktop Case** | \$6 | Leave plugged into kitchen wall outlet; automatically fails over to 18650 battery during blackouts |
| Antenna | **915 MHz Half-Wave Whip (SMA)** | \$3 | Always attach antenna before powering USB-C! |
| **Total** | | **~\$28** | |

### Caregiver Pre-Setup & Zero-Phone Hardware Check-In (`node-esp32s3-portal`)
1. **No-Phone Physical `"I'M OKAY"` Button**: Holding the large physical button on the box for **2 seconds** broadcasts `[Home Box Button] <Name> is OKAY at home` (`QoS P0`) directly over 915 MHz LoRa and displays **`SENT: I AM OKAY! / Family notified via neighborhood radio`** on the built-in OLED—working even if an older resident's smartphone battery is dead or misplaced.
2. **Camera-Scan Wi-Fi Sticker (Zero Settings Menu Navigation)**: Print a large QR sticker on top of the box encoding `WIFI:T:nopass;S:Emergency-Text-Network;H:false;;` labeled:
   > **"CELL TOWERS DOWN? 1. Hold Button 2 Seconds to Tell Family 'I'm Okay' — OR — 2. Point Phone Camera at QR Code to Text Family."**
3. **Automatic Battery-Conservation Policy**:
   - **Wall-Outlet / USB Powered (`VBUS >= 4.6V`)**: Wi-Fi portal stays active **24/7** and pre-loads verified family contacts.
   - **Blackout Internal Battery**: Idles in low-power LoRa + BLE repeater mode (`~14 mA`); a quick tap on the box button wakes the `Emergency-Text-Network` Wi-Fi portal for **15 minutes** (auto-extending while any family member or neighbor browser is connected).

---

## 3. Role C — \$145 Shelter / Vehicle Starlink & Wi-Fi HaLow Hub

- **Host**: Existing Linux mini-PC, laptop, or Raspberry Pi running `mesh-gateway --port 8080`
- **Sub-GHz LoRa Interface**: USB-C `RAK4631` or `Heltec V3`
- **Optional High-Bandwidth Regional Radio**: `Morse Micro MM6108` 915 MHz **802.11ah Wi-Fi HaLow** bridge (`1–4 Mbps` at `~1 km` for voice memos, damage photos, and offline `.apk` / map distribution)
- **Backhaul**: Starlink Mini Ethernet/Wi-Fi WAN providing Mesh-to-Mesh QUIC/WebSocket wormholes, `3/hr` rate-limited 2-way family SMS check-in relay (transparently merged into the senior Family Contact list), signed NWS/USGS bulletins, and `0x94 0xC3` serial bridging to legacy neighborhood Meshtastic repeaters.

---

## 4. PCB Silkscreen & Enclosure Marking + Trademark Notice

- Mark physical enclosures and custom PCB silkscreens as **`CELLFALL™ // EMERGENCY RADIO`** (do not use `®` until USPTO federal registration issues).
- **CellFall™** and **CELLFALL™** are trademarks of Yetti-Bear.
