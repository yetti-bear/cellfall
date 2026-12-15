#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use hal_sx1262::RfRegion;
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameType, QoSClass, TriageCheckIn, TriageCode, WireFrame,
};
use mesh_core::TransportClass;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_GATT: InterfaceId = InterfaceId(1);
pub const IFACE_WIFI_PORTAL: InterfaceId = InterfaceId(2);

pub const CAPTIVE_PORTAL_SSID: &str = "Emergency-Text-Network";
pub const WIFI_JOIN_QR_PAYLOAD: &str = "WIFI:T:nopass;S:Emergency-Text-Network;H:false;;";
pub const CAPTIVE_PORTAL_IPV4: [u8; 4] = [192, 168, 4, 1];
pub const BATTERY_PORTAL_WAKE_MS: u64 = 15 * 60 * 1000;
pub const PHYSICAL_OKAY_HOLD_MS: u64 = 2_000;
/// Bounded in-SRAM DTN mailbox footprint (`48 KiB` << `512 KiB` ESP32-S3 SRAM, `D-03`).
pub const ESP32S3_SRAM_DTN_BUDGET_BYTES: usize = 48 * 1024;
/// Exact ESP32-S3 route-table capacity (`384` routes, matching `FIRMWARE_ESP32S3_MAX_ROUTES` in `mesh-sim`, `EV-3`).
pub const ESP32S3_MAX_ROUTES: usize = 384;
/// Periodic repeater route-announcement interval (`15 minutes`, `B-02`).
pub const PORTAL_ANNOUNCE_INTERVAL_MS: u64 = 15 * 60 * 1000;

/// Sentinel coordinate (`i32::MIN`) marking an unfixed/absent GPS coordinate on standalone button nodes
/// so `(0, 0)` never masquerades as a real fix at Null Island (`0.00°N, 0.00°E`, `L-16`). Shared with the
/// WASM and FFI clients through `mesh_core::wire` (`N-10`).
pub const UNKNOWN_COORD_E6: i32 = mesh_core::wire::UNKNOWN_COORD_E6;

/// Coarsens GPS microdegrees (`1e-6 deg`) to `0.01 deg` (`~1.1 km` neighborhood grid, `D-11`, `§4 #5`)
/// on unencrypted physical-button `"I'M OKAY"` broadcasts so passive RF scanners cannot pinpoint exact homes,
/// preserving `UNKNOWN_COORD_E6` (`i32::MIN`) when no GPS fix is available (`L-16`).
pub const fn coarsen_neighborhood_coord_e6(coord_e6: i32) -> i32 {
    if coord_e6 == UNKNOWN_COORD_E6 {
        UNKNOWN_COORD_E6
    } else {
        mesh_core::wire::coarsen_coord_e6(coord_e6)
    }
}

/// RFC 1055 SLIP (`0xC0`) packet framing with a mandatory trailing 2-byte big-endian `CRC-16/CCITT-FALSE`
/// (`init = 0xFFFF`, `poly = 0x1021`) integrity check for USB-Serial / UART LoRa bridging between
/// `Heltec WiFi LoRa 32 V3` (`ESP32-S3 + SX1262`) and `mesh-gateway` (`L-02`, `P2-13`, `§ 112(a) #13`).
pub mod slip {
    use alloc::vec::Vec;
    use mesh_core::wire::LORA_MAX_FRAME_LEN;

    pub const END: u8 = 0xC0;
    pub const ESC: u8 = 0xDB;
    pub const ESC_END: u8 = 0xDC;
    pub const ESC_ESC: u8 = 0xDD;
    pub const CRC_TRAILER_BYTES: usize = 2;
    pub const MAX_DECODED_BYTES: usize = LORA_MAX_FRAME_LEN + CRC_TRAILER_BYTES;

    /// Computes `CRC-16/CCITT-FALSE` (`init = 0xFFFF`, `poly = 0x1021`, `crc(b"123456789") == 0x29B1`).
    pub const fn crc16_ccitt_false(bytes: &[u8]) -> u16 {
        let mut crc: u16 = 0xFFFF;
        let mut i = 0;
        while i < bytes.len() {
            crc ^= (bytes[i] as u16) << 8;
            let mut bit = 0;
            while bit < 8 {
                if (crc & 0x8000) != 0 {
                    crc = (crc << 1) ^ 0x1021;
                } else {
                    crc <<= 1;
                }
                bit += 1;
            }
            i += 1;
        }
        crc
    }

    #[inline]
    fn push_escaped(out: &mut Vec<u8>, b: u8) {
        match b {
            END => {
                out.push(ESC);
                out.push(ESC_END);
            }
            ESC => {
                out.push(ESC);
                out.push(ESC_ESC);
            }
            other => out.push(other),
        }
    }

    pub fn encode_frame(payload: &[u8]) -> Vec<u8> {
        let crc = crc16_ccitt_false(payload).to_be_bytes();
        let mut out = Vec::with_capacity(payload.len() + 10);
        out.push(END);
        for &b in payload {
            push_escaped(&mut out, b);
        }
        push_escaped(&mut out, crc[0]);
        push_escaped(&mut out, crc[1]);
        out.push(END);
        out
    }

    pub struct SlipDecoder {
        buf: [u8; MAX_DECODED_BYTES],
        len: usize,
        in_escape: bool,
        overflowed: bool,
    }

    impl Default for SlipDecoder {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SlipDecoder {
        pub const fn new() -> Self {
            Self {
                buf: [0u8; MAX_DECODED_BYTES],
                len: 0,
                in_escape: false,
                overflowed: false,
            }
        }

        /// Feeds one serial byte; returns `Some(frame_bytes)` when a complete non-empty `<= 220 B` frame
        /// terminates at `END` AND its 2-byte `CRC-16/CCITT-FALSE` trailer verifies (`L-02`, `P2-13`).
        pub fn push_byte(&mut self, byte: u8) -> Option<Vec<u8>> {
            match byte {
                END => {
                    let valid = !self.overflowed
                        && !self.in_escape
                        && self.len > CRC_TRAILER_BYTES
                        && self.len <= MAX_DECODED_BYTES;
                    let out = if valid {
                        let body_len = self.len - CRC_TRAILER_BYTES;
                        let body = &self.buf[..body_len];
                        let rx_crc =
                            u16::from_be_bytes([self.buf[body_len], self.buf[body_len + 1]]);
                        if crc16_ccitt_false(body) == rx_crc {
                            Some(body.to_vec())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    self.len = 0;
                    self.in_escape = false;
                    self.overflowed = false;
                    out
                }
                ESC => {
                    if self.in_escape {
                        self.overflowed = true;
                    } else {
                        self.in_escape = true;
                    }
                    None
                }
                b => {
                    let decoded = if self.in_escape {
                        self.in_escape = false;
                        match b {
                            ESC_END => END,
                            ESC_ESC => ESC,
                            _ => {
                                self.overflowed = true;
                                return None;
                            }
                        }
                    } else {
                        b
                    };
                    if !self.overflowed {
                        if self.len < MAX_DECODED_BYTES {
                            self.buf[self.len] = decoded;
                            self.len += 1;
                        } else {
                            self.overflowed = true;
                        }
                    }
                    None
                }
            }
        }
    }

    /// Fixed-capacity zero-heap RX ring buffer (`1,024 B` default — holds `>= 2` worst-case fully escaped
    /// `222 B` SLIP frames) fed by the `UART0` `RxFifoFull` / `RxTimeout` interrupt handler so host SLIP
    /// bursts never overflow the `128 B` hardware UART FIFO during SX1262 RX/TX slices (`NEW-FW-3`).
    pub struct SerialRxRing<const N: usize> {
        buf: [u8; N],
        head: usize,
        tail: usize,
        len: usize,
    }

    impl<const N: usize> SerialRxRing<N> {
        pub const fn new() -> Self {
            Self {
                buf: [0u8; N],
                head: 0,
                tail: 0,
                len: 0,
            }
        }

        pub const fn len(&self) -> usize {
            self.len
        }

        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        pub fn push_byte(&mut self, byte: u8) -> bool {
            if self.len >= N || N == 0 {
                return false;
            }
            self.buf[self.tail] = byte;
            self.tail = (self.tail + 1) % N;
            self.len += 1;
            true
        }

        pub fn push_slice(&mut self, bytes: &[u8]) -> usize {
            let mut pushed = 0usize;
            for &b in bytes {
                if !self.push_byte(b) {
                    break;
                }
                pushed += 1;
            }
            pushed
        }

        pub fn pop_byte(&mut self) -> Option<u8> {
            if self.len == 0 || N == 0 {
                return None;
            }
            let b = self.buf[self.head];
            self.head = (self.head + 1) % N;
            self.len -= 1;
            Some(b)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalWifiState {
    AlwaysOnExternalPower,
    ButtonWoken { sleep_at_ms: u64 },
    SleepingPowerSave,
}

/// Honest delivery lifecycle for the physical `"I'M OKAY"` check-in button (`D-11`, `P2-05`, `C-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OkayCheckInState {
    Idle,
    /// Signed `SosBroadcast` constructed and queued for SX1262 CAD + RF transmission.
    Queued { at_ms: u64 },
    /// Frame physically transmitted on 915 MHz LoRa (`IRQ_TX_DONE`), awaiting overheard neighbor rebroadcast.
    TransmittedRf { at_ms: u64 },
    /// Overheard our own signed `(local_id, pending_okay_packet_id)` echoed by a 1+ hop neighbor (`C-5`:
    /// explicitly labeled `"ECHO HEARD — Not delivery confirm"` on OLED, never a delivery confirmation!).
    RelayedByNeighbor { at_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OledScreenLines {
    pub line1: String,
    pub line2: String,
    pub line3: String,
    pub line4: String,
}

/// Power-aware state machine, physical `"I'M OKAY"` hardware button handler, & `48 KiB` SRAM DTN router
/// for the Pocket & Home Captive-Portal Relay (`Heltec WiFi LoRa 32 V3` / `LilyGO T-Beam Supreme`).
pub struct Esp32PortalController {
    pub router: MeshRouter,
    pub region: RfRegion,
    pub wifi_state: PortalWifiState,
    /// `NEW-FW-2` / `L-01` / `P-17`: `false` on standalone LoRa+SLIP modem firmware builds that do not link
    /// a Wi-Fi AP / TCP / HTTP stack yet, suppressing any `"CELLFALL PORTAL ON / Scan QR"` OLED prompt.
    pub wifi_portal_stack_present: bool,
    pub node_owner_label: String,
    pub default_senior_mode: bool,
    pub okay_state: OkayCheckInState,
    pub pending_okay_packet_id: Option<u32>,
    pub flash_spilled_frames: usize,
}

impl Esp32PortalController {
    pub fn new(mut hw_efuse_seed: [u8; 32], node_owner_label: &str, region: RfRegion) -> Self {
        use zeroize::Zeroize;
        let out = Self::new_with_seed_ref(&hw_efuse_seed, node_owner_label, region);
        hw_efuse_seed.zeroize();
        out
    }

    /// Constructs the controller from a borrowed seed slice so no by-value 32-byte seed copy is pushed
    /// across call frames (`L-09`).
    pub fn new_with_seed_ref(
        hw_efuse_seed: &[u8; 32],
        node_owner_label: &str,
        region: RfRegion,
    ) -> Self {
        let id = IdentityKeypair::from_seed_ref(hw_efuse_seed);
        let caps = AnnouncePayload::CAP_REPEATER
            | AnnouncePayload::CAP_DTN_MAILBOX
            | AnnouncePayload::CAP_CAPTIVE_PORTAL;
        let mut router = MeshRouter::new(
            id,
            node_owner_label,
            caps,
            ESP32S3_SRAM_DTN_BUDGET_BYTES,
            ESP32S3_MAX_ROUTES,
        );
        router.airtime.modulation = match region {
            RfRegion::Us915 | RfRegion::Au915 => LoRaModulation::DTS_SF9_500K,
            RfRegion::Eu868 => LoRaModulation::URBAN_SF9_250K,
        };
        router.airtime.region = region.regulatory_region();
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_GATT, TransportClass::LocalPersonal);
        router.add_interface(IFACE_WIFI_PORTAL, TransportClass::HighBandwidthMesh);

        Self {
            router,
            region,
            wifi_state: PortalWifiState::SleepingPowerSave,
            wifi_portal_stack_present: true,
            node_owner_label: String::from(node_owner_label),
            default_senior_mode: false,
            okay_state: OkayCheckInState::Idle,
            pending_okay_packet_id: None,
            flash_spilled_frames: 0,
        }
    }

    /// Marks whether an active Wi-Fi AP / captive HTTP server stack is linked into the running firmware
    /// image (`NEW-FW-2`, `L-01`, `P-17`). When `false`, `wifi_state` remains `SleepingPowerSave` and the
    /// OLED never prompts users to scan a Wi-Fi QR code.
    pub fn set_wifi_portal_stack_present(&mut self, present: bool) {
        self.wifi_portal_stack_present = present;
        if !present {
            self.wifi_state = PortalWifiState::SleepingPowerSave;
        }
    }

    pub fn set_default_senior_mode(&mut self, enabled: bool) {
        self.default_senior_mode = enabled;
    }

    pub fn drain_flash_spill(&mut self) -> Vec<WireFrame> {
        let mut out = Vec::new();
        while let Some(f) = self.router.qspi_spill_queue.pop_front() {
            self.flash_spilled_frames = self.flash_spilled_frames.saturating_add(1);
            out.push(f);
        }
        out
    }

    pub fn update_power_policy(
        &mut self,
        vbus_mv: u16,
        wake_button_tapped: bool,
        connected_wifi_clients: u8,
        now_ms: u64,
    ) -> PortalWifiState {
        if !self.wifi_portal_stack_present {
            self.wifi_state = PortalWifiState::SleepingPowerSave;
            return self.wifi_state;
        }
        if vbus_mv >= 4600 {
            self.wifi_state = PortalWifiState::AlwaysOnExternalPower;
            return self.wifi_state;
        }

        if wake_button_tapped {
            self.wifi_state = PortalWifiState::ButtonWoken {
                sleep_at_ms: now_ms + BATTERY_PORTAL_WAKE_MS,
            };
            return self.wifi_state;
        }

        match self.wifi_state {
            PortalWifiState::AlwaysOnExternalPower => {
                self.wifi_state = PortalWifiState::ButtonWoken {
                    sleep_at_ms: now_ms + BATTERY_PORTAL_WAKE_MS,
                };
            }
            PortalWifiState::ButtonWoken { sleep_at_ms } => {
                if connected_wifi_clients > 0 {
                    self.wifi_state = PortalWifiState::ButtonWoken {
                        sleep_at_ms: sleep_at_ms.max(now_ms + 5 * 60 * 1000),
                    };
                } else if now_ms >= sleep_at_ms {
                    self.wifi_state = PortalWifiState::SleepingPowerSave;
                }
            }
            PortalWifiState::SleepingPowerSave => {}
        }

        self.wifi_state
    }

    /// Handles a physical button press of duration `held_ms` (`D-11`, `P2-05`, `P2-34`, `L-16`):
    /// - Short tap (`< 2s`): wakes Wi-Fi `"Emergency-Text-Network"` portal for 15 minutes.
    /// - 2-second hold (`>= 2s`): queues an Ed25519-signed, neighborhood-coarsened `P0Sos` `"I AM OKAY"` check-in,
    ///   encoding `UNKNOWN_COORD_E6` (`i32::MIN`) instead of `(0, 0)` when no GPS fix is present and `timestamp_s = 0`
    ///   when the MCU clock has not yet received wall-clock epoch calibration (`L-16`).
    pub fn handle_physical_button(
        &mut self,
        held_ms: u64,
        vbus_mv: u16,
        battery_pct: u8,
        lat_e6: i32,
        lon_e6: i32,
        now_ms: u64,
    ) -> Vec<WireFrame> {
        self.update_power_policy(vbus_mv, true, 0, now_ms);
        if held_ms < PHYSICAL_OKAY_HOLD_MS {
            return Vec::new();
        }

        let (eff_lat, eff_lon) = if (lat_e6 == 0 && lon_e6 == 0)
            || lat_e6 == UNKNOWN_COORD_E6
            || lon_e6 == UNKNOWN_COORD_E6
        {
            (UNKNOWN_COORD_E6, UNKNOWN_COORD_E6)
        } else {
            (
                coarsen_neighborhood_coord_e6(lat_e6),
                coarsen_neighborhood_coord_e6(lon_e6),
            )
        };
        let now_s = now_ms / 1000;
        let calibrated_ts = if now_s >= 1_700_000_000 {
            now_s.min(u32::MAX as u64) as u32
        } else {
            0
        };

        let note = alloc::format!("{} OK", self.node_owner_label);
        let checkin = TriageCheckIn::new_signed(
            self.router.identity(),
            TriageCode::Safe,
            eff_lat,
            eff_lon,
            calibrated_ts,
            battery_pct,
            &note,
            TriageCheckIn::MAX_SIGNED_LORA_NOTE_BYTES,
        );
        let Ok(actions) = self.router.originate_frame(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            FrameFlags::NONE,
            DestinationId::BROADCAST,
            checkin.encode(),
            now_s,
        ) else {
            return Vec::new();
        };

        let frames: Vec<WireFrame> = actions
            .into_iter()
            .filter_map(|act| match act {
                RouterAction::Transmit {
                    interface_id,
                    frame,
                    ..
                } if interface_id == IFACE_LORA_SUBGHZ => Some(frame),
                _ => None,
            })
            .collect();

        if let Some(first) = frames.first() {
            self.pending_okay_packet_id = Some(first.header.packet_id);
            self.okay_state = OkayCheckInState::Queued { at_ms: now_ms };
        }
        frames
    }

    pub fn mark_okay_rf_transmitted(&mut self, now_ms: u64) {
        if self.pending_okay_packet_id.is_some() {
            self.okay_state = OkayCheckInState::TransmittedRf { at_ms: now_ms };
        }
    }

    /// Transitions `TransmittedRf -> RelayedByNeighbor` STRICTLY when overhearing a neighbor's RF repeat
    /// (`hop_count >= 1`) of our own Ed25519-signed `(local_id, pending_okay_packet_id)` `SosBroadcast` (`P2-05`).
    pub fn observe_overheard_rf_frame(&mut self, frame: &WireFrame, now_ms: u64) -> bool {
        let Some(expected_pid) = self.pending_okay_packet_id else {
            return false;
        };
        if !matches!(self.okay_state, OkayCheckInState::TransmittedRf { .. }) {
            return false;
        }
        if frame.header.frame_type != FrameType::SosBroadcast
            || frame.header.source != self.router.local_id()
            || frame.header.packet_id != expected_pid
            || frame.header.hop_count < 1
        {
            return false;
        }
        let Ok(triage) = TriageCheckIn::decode(frame.payload_without_pow()) else {
            return false;
        };
        if !triage.verify_signature(self.router.local_id()) {
            return false;
        }
        self.okay_state = OkayCheckInState::RelayedByNeighbor { at_ms: now_ms };
        true
    }

    /// Renders honest, plain-English 4-line status text (`<= 21` cols) for the Heltec V3 OLED (`D-11`, `C-5`):
    /// Never displays delivery-style `"RELAYED"` confirmation on an overheard 1-hop echo (`C-5`).
    pub fn render_oled_lines(&self, battery_pct: u8, now_ms: u64) -> OledScreenLines {
        let batt_line = if battery_pct > 100 {
            String::from("Battery: USB / N/A")
        } else {
            alloc::format!("Node Battery: {}%", battery_pct)
        };
        match self.okay_state {
            OkayCheckInState::Queued { at_ms } if now_ms.saturating_sub(at_ms) <= 60_000 => {
                return OledScreenLines {
                    line1: String::from("QUEUED: I'M OKAY"),
                    line2: String::from("Waiting clear RF"),
                    line3: String::from("on 915 MHz mesh.."),
                    line4: batt_line,
                };
            }
            OkayCheckInState::TransmittedRf { at_ms }
                if now_ms.saturating_sub(at_ms) <= 60_000 =>
            {
                return OledScreenLines {
                    line1: String::from("TX DONE: I'M OKAY"),
                    line2: String::from("Sent on 915 MHz"),
                    line3: String::from("Wait peer repeat"),
                    line4: batt_line,
                };
            }
            OkayCheckInState::RelayedByNeighbor { at_ms }
                if now_ms.saturating_sub(at_ms) <= 60_000 =>
            {
                return OledScreenLines {
                    line1: String::from("ECHO HEARD: I'M OKAY"),
                    line2: String::from("1+ hop echo heard"),
                    line3: String::from("Not delivery confirm"),
                    line4: batt_line,
                };
            }
            _ => {}
        }

        if !self.wifi_portal_stack_present {
            let pwr_line = if battery_pct > 100 {
                String::from("Power: USB / N/A")
            } else {
                alloc::format!("Battery: {}% Ready", battery_pct)
            };
            return OledScreenLines {
                line1: String::from("MESH REPEATER READY"),
                line2: pwr_line,
                line3: String::from("915MHz LoRa + SLIP"),
                line4: String::from("Hold 2s: I'M OKAY"),
            };
        }

        if self.wifi_ap_enabled() {
            OledScreenLines {
                line1: String::from("CELLFALL PORTAL ON"),
                line2: String::from("Scan QR on case OR"),
                line3: String::from("Hold button 2 sec"),
                line4: String::from("to send: I'M OKAY"),
            }
        } else {
            OledScreenLines {
                line1: String::from("MESH STANDBY READY"),
                line2: alloc::format!("Battery: {}% Ready", battery_pct.min(100)),
                line3: String::from("Tap: Turn on Wi-Fi"),
                line4: String::from("Hold 2s: I'M OKAY"),
            }
        }
    }

    pub const fn wifi_ap_enabled(&self) -> bool {
        self.wifi_portal_stack_present
            && !matches!(self.wifi_state, PortalWifiState::SleepingPowerSave)
    }
}

pub mod board_heltec_v3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_heltec_v3::*;
    use core::convert::Infallible;
    use embedded_hal::delay::DelayNs;

    #[derive(Default, Clone, Copy)]
    struct MockDelay {
        total_ms: u32,
    }
    impl DelayNs for MockDelay {
        fn delay_ns(&mut self, ns: u32) {
            self.total_ms = self.total_ms.saturating_add(ns / 1_000_000);
        }
        fn delay_ms(&mut self, ms: u32) {
            self.total_ms = self.total_ms.saturating_add(ms);
        }
    }

    #[derive(Default)]
    struct MockPin {
        high: bool,
    }
    impl embedded_hal::digital::ErrorType for MockPin {
        type Error = Infallible;
    }
    impl embedded_hal::digital::OutputPin for MockPin {
        fn set_low(&mut self) -> Result<(), Self::Error> {
            self.high = false;
            Ok(())
        }
        fn set_high(&mut self) -> Result<(), Self::Error> {
            self.high = true;
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockI2c {
        writes: Vec<Vec<u8>>,
    }
    impl embedded_hal::i2c::ErrorType for MockI2c {
        type Error = Infallible;
    }
    impl embedded_hal::i2c::I2c for MockI2c {
        fn transaction(
            &mut self,
            _address: u8,
            operations: &mut [embedded_hal::i2c::Operation<'_>],
        ) -> Result<(), Self::Error> {
            for op in operations {
                if let embedded_hal::i2c::Operation::Write(bytes) = op {
                    self.writes.push(bytes.to_vec());
                }
            }
            Ok(())
        }
    }

    // Shared fixtures for the one-claim `I'M OKAY` controller tests (`G2` test split).
    const OKAY_LAT_E6: i32 = 45_523_064;
    const OKAY_LON_E6: i32 = -122_676_483;

    fn okay_controller() -> Esp32PortalController {
        Esp32PortalController::new([0x55; 32], "Alex (SE)", RfRegion::Us915)
    }

    fn press_short(ctrl: &mut Esp32PortalController) -> Vec<WireFrame> {
        ctrl.handle_physical_button(300, 0, 88, OKAY_LAT_E6, OKAY_LON_E6, 10_000)
    }

    /// Short press (Wi-Fi wake) at `10 s`, then the `2.5 s` `I'M OKAY` hold at `15 s`.
    fn controller_after_okay_hold() -> (Esp32PortalController, Vec<WireFrame>) {
        let mut ctrl = okay_controller();
        press_short(&mut ctrl);
        let hold_frames =
            ctrl.handle_physical_button(2_500, 0, 88, OKAY_LAT_E6, OKAY_LON_E6, 15_000);
        (ctrl, hold_frames)
    }

    fn okay_hold_frame() -> WireFrame {
        let (_, hold_frames) = controller_after_okay_hold();
        hold_frames[0].clone()
    }

    fn okay_hold_checkin() -> TriageCheckIn {
        TriageCheckIn::decode(okay_hold_frame().payload_without_pow()).unwrap()
    }

    /// The hold frame has been reported as transmitted on RF at `16.3 s`.
    fn controller_after_rf_tx() -> (Esp32PortalController, WireFrame) {
        let (mut ctrl, hold_frames) = controller_after_okay_hold();
        ctrl.mark_okay_rf_transmitted(16_300);
        (ctrl, hold_frames[0].clone())
    }

    /// A `DeliveryAck` that carries no valid signature over our `I'M OKAY` (`P2-05`).
    fn unauthenticated_delivery_ack(ctrl: &Esp32PortalController) -> WireFrame {
        WireFrame::new(
            QoSClass::P1Verified,
            FrameType::DeliveryAck,
            4,
            FrameFlags::NONE,
            0,
            ctrl.router.local_id(),
            DestinationId([0x99; 16]),
            1,
            alloc::vec![0u8; 64],
        )
        .unwrap()
    }

    /// After RF TX, the unauthenticated ack (`17.5 s`) and our own `hop_count == 0` frame (`17.6 s`) are offered.
    fn controller_after_rejected_echoes() -> (Esp32PortalController, WireFrame) {
        let (mut ctrl, hold_frame) = controller_after_rf_tx();
        let spoof_ack = unauthenticated_delivery_ack(&ctrl);
        ctrl.observe_overheard_rf_frame(&spoof_ack, 17_500);
        ctrl.observe_overheard_rf_frame(&hold_frame, 17_600);
        (ctrl, hold_frame)
    }

    fn neighbor_rebroadcast_of(frame: &WireFrame) -> WireFrame {
        let mut relayed = frame.clone();
        relayed.header.hop_count = 1;
        relayed.header.hop_limit -= 1;
        relayed
    }

    /// A neighbor's `hop_count >= 1` rebroadcast of our signed `SosBroadcast` was overheard at `18 s`.
    fn controller_after_neighbor_echo() -> Esp32PortalController {
        let (mut ctrl, hold_frame) = controller_after_rejected_echoes();
        ctrl.observe_overheard_rf_frame(&neighbor_rebroadcast_of(&hold_frame), 18_000);
        ctrl
    }

    /// L-16: hold with no GPS fix (`0, 0`) on an uncalibrated boot clock (`22 s` uptime).
    fn unfixed_okay_checkin() -> TriageCheckIn {
        let mut ctrl = okay_controller();
        let unfixed_frames = ctrl.handle_physical_button(2_500, 0, 75, 0, 0, 22_000);
        TriageCheckIn::decode(unfixed_frames[0].payload_without_pow()).unwrap()
    }

    #[test]
    fn new_controller_defaults_senior_mode_off() {
        assert!(!okay_controller().default_senior_mode);
    }

    #[test]
    fn new_controller_starts_with_wifi_ap_asleep() {
        assert!(!okay_controller().wifi_ap_enabled());
    }

    #[test]
    fn short_press_emits_no_frames() {
        let mut ctrl = okay_controller();
        assert!(press_short(&mut ctrl).is_empty());
    }

    #[test]
    fn short_press_wakes_wifi_ap() {
        let mut ctrl = okay_controller();
        press_short(&mut ctrl);
        assert!(ctrl.wifi_ap_enabled());
    }

    #[test]
    fn okay_hold_emits_exactly_one_frame() {
        let (_, hold_frames) = controller_after_okay_hold();
        assert_eq!(hold_frames.len(), 1);
    }

    #[test]
    fn okay_hold_frame_fits_lora_frame_limit() {
        assert!(okay_hold_frame().wire_len() <= mesh_core::wire::LORA_MAX_FRAME_LEN);
    }

    #[test]
    fn okay_hold_frame_is_p0_sos() {
        assert_eq!(okay_hold_frame().header.qos, QoSClass::P0Sos);
    }

    #[test]
    fn okay_hold_checkin_signature_verifies() {
        let (ctrl, hold_frames) = controller_after_okay_hold();
        let decoded = TriageCheckIn::decode(hold_frames[0].payload_without_pow()).unwrap();
        assert!(decoded.verify_signature(ctrl.router.local_id()));
    }

    #[test]
    fn okay_hold_checkin_code_is_safe() {
        assert_eq!(okay_hold_checkin().code, TriageCode::Safe);
    }

    #[test]
    fn okay_hold_coarsens_latitude_to_neighborhood_grid() {
        // Per-axis 0.01-deg rounding: 45.523064 -> 45.520000 (`§4 #5`).
        assert_eq!(okay_hold_checkin().lat_e6, 45_520_000);
    }

    #[test]
    fn okay_hold_coarsens_longitude_to_neighborhood_grid() {
        // Per-axis 0.01-deg rounding: -122.676483 -> -122.680000 (`§4 #5`).
        assert_eq!(okay_hold_checkin().lon_e6, -122_680_000);
    }

    #[test]
    fn oled_shows_queued_after_okay_hold() {
        let (ctrl, _) = controller_after_okay_hold();
        assert_eq!(ctrl.render_oled_lines(88, 16_000).line1, "QUEUED: I'M OKAY");
    }

    #[test]
    fn oled_shows_tx_done_after_rf_transmit() {
        let (ctrl, _) = controller_after_rf_tx();
        assert_eq!(
            ctrl.render_oled_lines(88, 17_000).line1,
            "TX DONE: I'M OKAY"
        );
    }

    #[test]
    fn unauthenticated_delivery_ack_does_not_confirm_okay() {
        // P2-05 regression: an unsigned or forged `DeliveryAck` must not confirm the OLED.
        let (mut ctrl, _) = controller_after_rf_tx();
        let spoof_ack = unauthenticated_delivery_ack(&ctrl);
        assert!(!ctrl.observe_overheard_rf_frame(&spoof_ack, 17_500));
    }

    #[test]
    fn own_zero_hop_frame_does_not_confirm_okay() {
        let (mut ctrl, hold_frame) = controller_after_rf_tx();
        let spoof_ack = unauthenticated_delivery_ack(&ctrl);
        ctrl.observe_overheard_rf_frame(&spoof_ack, 17_500);
        assert!(!ctrl.observe_overheard_rf_frame(&hold_frame, 17_600)); // hop_count == 0
    }

    #[test]
    fn rejected_echoes_leave_oled_at_tx_done() {
        let (ctrl, _) = controller_after_rejected_echoes();
        assert_eq!(
            ctrl.render_oled_lines(88, 17_700).line1,
            "TX DONE: I'M OKAY"
        );
    }

    #[test]
    fn neighbor_rebroadcast_confirms_okay_echo() {
        // Only a neighbor's overheard rebroadcast (`hop_count >= 1`) of our signed `SosBroadcast` counts (`C-5`).
        let (mut ctrl, hold_frame) = controller_after_rejected_echoes();
        assert!(ctrl.observe_overheard_rf_frame(&neighbor_rebroadcast_of(&hold_frame), 18_000));
    }

    #[test]
    fn oled_shows_echo_heard_after_neighbor_rebroadcast() {
        let ctrl = controller_after_neighbor_echo();
        assert_eq!(
            ctrl.render_oled_lines(88, 19_000).line1,
            "ECHO HEARD: I'M OKAY"
        );
    }

    #[test]
    fn oled_echo_screen_disclaims_delivery_confirmation() {
        let ctrl = controller_after_neighbor_echo();
        assert_eq!(
            ctrl.render_oled_lines(88, 19_000).line3,
            "Not delivery confirm"
        );
    }

    #[test]
    fn unfixed_gps_stamps_unknown_latitude() {
        assert_eq!(unfixed_okay_checkin().lat_e6, UNKNOWN_COORD_E6);
    }

    #[test]
    fn unfixed_gps_stamps_unknown_longitude() {
        assert_eq!(unfixed_okay_checkin().lon_e6, UNKNOWN_COORD_E6);
    }

    #[test]
    fn uncalibrated_clock_stamps_zero_timestamp() {
        assert_eq!(unfixed_okay_checkin().timestamp_s, 0);
    }

    #[test]
    fn adc_800_mv_maps_to_3920_mv_vbat() {
        assert_eq!(adc_mv_to_vbat_mv(800), 3920);
    }

    #[test]
    fn vbat_3920_mv_reads_70_to_76_percent() {
        assert!((70..=76).contains(&vbat_mv_to_percent(adc_mv_to_vbat_mv(800))));
    }

    // M-plus: Heltec V3 (`GPIO37=LOW` active -> 810 mV, `HIGH` -> 12 mV) vs Heltec V3.2 (`LOW` -> 15 mV,
    // `HIGH` -> 790 mV) vs USB-only without LiPo (`LOW` -> 10 mV, `HIGH` -> 12 mV -> `None`, never a fake 82%).
    #[test]
    fn heltec_v3_vbat_uses_active_low_adc_ctrl_reading() {
        assert_eq!(select_heltec_vbat_adc_mv(810, 12), Some(810));
    }

    #[test]
    fn heltec_v3_2_vbat_uses_active_high_adc_ctrl_reading() {
        assert_eq!(select_heltec_vbat_adc_mv(15, 790), Some(790));
    }

    #[test]
    fn usb_only_board_reports_no_battery_reading() {
        assert_eq!(select_heltec_vbat_adc_mv(10, 12), None);
    }

    type TestOled = Ssd1306Oled<MockI2c, MockPin, MockPin>;

    fn initialized_oled() -> (TestOled, MockDelay) {
        let mut oled = Ssd1306Oled::new(
            MockI2c::default(),
            MockPin { high: false },
            MockPin { high: true },
        );
        let mut delay = MockDelay::default();
        oled.init_with_delay(&mut delay).unwrap();
        (oled, delay)
    }

    fn oled_after_draw() -> TestOled {
        let (mut oled, _) = initialized_oled();
        let lines = OledScreenLines {
            line1: String::from("TX DONE: I'M OKAY"),
            line2: String::from("Sent on 915 MHz"),
            line3: String::from("Wait peer repeat"),
            line4: String::from("Node Battery: 94%"),
        };
        oled.draw_lines(&lines).unwrap();
        oled
    }

    #[test]
    fn oled_init_runs_vext_and_reset_settle_delays() {
        let (_, delay) = initialized_oled();
        assert!(
            delay.total_ms >= 30,
            "SSD1306 Vext + RST settle delays must run (`P2-L6`)"
        );
    }

    #[test]
    fn oled_init_drives_vext_low() {
        let (oled, _) = initialized_oled();
        assert!(!oled.vext_active_low.high);
    }

    #[test]
    fn glyph_5_differs_from_glyph_s() {
        assert_ne!(
            glyph_5x7(b'5'),
            glyph_5x7(b'S'),
            "'5' and 'S' glyphs must be distinct (`P2-L6`)"
        );
    }

    #[test]
    fn glyph_0_differs_from_glyph_o() {
        assert_ne!(
            glyph_5x7(b'0'),
            glyph_5x7(b'O'),
            "'0' and 'O' glyphs must be distinct (`P2-L6`)"
        );
    }

    #[test]
    fn oled_draw_lines_issues_18_i2c_writes() {
        assert_eq!(oled_after_draw().i2c.writes.len(), 18);
    }

    #[test]
    fn oled_draw_lines_sets_framebuffer_pixels() {
        assert!(oled_after_draw().framebuffer.iter().any(|&b| b != 0));
    }

    // L-02 / P2-13 / §112 #13: SLIP CRC-16/CCITT-FALSE vector, round-trip, and 1-bit tamper rejection.
    const SLIP_RAW_PKT: [u8; 5] = [0x01, slip::END, 0x42, slip::ESC, 0xFF];

    fn slip_last_frame(dec: &mut slip::SlipDecoder, bytes: &[u8]) -> Option<Vec<u8>> {
        let mut got = None;
        for &b in bytes {
            if let Some(f) = dec.push_byte(b) {
                got = Some(f);
            }
        }
        got
    }

    #[test]
    fn slip_crc16_matches_ccitt_false_check_vector() {
        assert_eq!(slip::crc16_ccitt_false(b"123456789"), 0x29B1);
    }

    #[test]
    fn slip_roundtrip_recovers_escaped_payload() {
        let encoded_slip = slip::encode_frame(&SLIP_RAW_PKT);
        let mut dec = slip::SlipDecoder::new();
        let got = slip_last_frame(&mut dec, &encoded_slip);
        assert_eq!(got.as_deref(), Some(&SLIP_RAW_PKT[..]));
    }

    #[test]
    fn slip_decoder_rejects_one_bit_corruption() {
        let encoded_slip = slip::encode_frame(&SLIP_RAW_PKT);
        let mut dec = slip::SlipDecoder::new();
        slip_last_frame(&mut dec, &encoded_slip);
        let mut corrupted_slip = encoded_slip.clone();
        corrupted_slip[2] ^= 0x04; // Flip 1 bit inside the SLIP body: CRC-16 must reject it.
        let bad_got = slip_last_frame(&mut dec, &corrupted_slip);
        assert!(
            bad_got.is_none(),
            "L-02: SLIP decoder must reject 1-bit CRC-16 corruption"
        );
    }

    // D-10: Type-A query WITH a trailing 11-byte EDNS0 OPT Additional RR (`ARCOUNT = 1`).
    const DNS_EDNS0_A_QUERY: [u8; 36] = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x07, b'c', b'a',
        b'p', b't', b'i', b'v', b'e', 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x29, 0x04, 0xD0,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    // Type-AAAA (IPv6) query: answered with a clean NOERROR NODATA (`ANCOUNT = 0`).
    const DNS_AAAA_QUERY: [u8; 23] = [
        0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, b'a', b'p',
        b'p', b'l', b'e', 0x00, 0x00, 0x1C, 0x00, 0x01,
    ];

    fn dns_reply(query: &[u8]) -> ([u8; 512], usize) {
        let mut dns_out = [0u8; 512];
        let n = encode_captive_dns_wildcard_reply(query, &mut dns_out).unwrap();
        (dns_out, n)
    }

    #[test]
    fn dns_edns0_a_query_gets_41_byte_reply() {
        assert_eq!(dns_reply(&DNS_EDNS0_A_QUERY).1, 41);
    }

    #[test]
    fn dns_edns0_a_reply_has_one_answer_and_no_authority_or_additional() {
        let (dns_out, _) = dns_reply(&DNS_EDNS0_A_QUERY);
        assert_eq!(&dns_out[6..12], &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn dns_edns0_a_reply_points_at_portal_ipv4() {
        let (dns_out, n) = dns_reply(&DNS_EDNS0_A_QUERY);
        assert_eq!(&dns_out[n - 4..n], &[192, 168, 4, 1]);
    }

    #[test]
    fn dns_aaaa_query_gets_23_byte_reply() {
        assert_eq!(dns_reply(&DNS_AAAA_QUERY).1, 23);
    }

    #[test]
    fn dns_aaaa_reply_has_zero_answers() {
        let (dns_out, _) = dns_reply(&DNS_AAAA_QUERY);
        assert_eq!(&dns_out[6..8], &[0x00, 0x00]);
    }

    // L-01 / P2-12: captive HTTP probe redirect, gzipped WASM route, and the shared CSP header.
    fn test_portal_bundle() -> PortalAssetBundle<'static> {
        PortalAssetBundle {
            index_html_gz: &[0x1f, 0x8b, 0x08],
            styles_css_gz: &[0x1f, 0x8b, 0x08],
            app_js_gz: &[0x1f, 0x8b, 0x08],
            mesh_wasm_gz: &[0x1f, 0x8b, 0x08, 0xAA],
        }
    }

    fn http_header(raw_http: &[u8]) -> &str {
        let hdr_end = raw_http
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        core::str::from_utf8(&raw_http[..hdr_end]).unwrap()
    }

    fn carries_shared_csp(raw_http: &[u8]) -> bool {
        let expected = alloc::format!(
            "\r\nContent-Security-Policy: {}\r\n",
            mesh_core::CAPTIVE_PORTAL_CSP_VALUE
        );
        let mut hdr = String::from(http_header(raw_http));
        hdr.push_str("\r\n");
        hdr.contains(&expected)
    }

    #[test]
    fn captive_probe_path_redirects_to_portal() {
        let bundle = test_portal_bundle();
        assert_eq!(
            route_captive_http_request(b"GET /hotspot-detect.html HTTP/1.1\r\n", &bundle),
            CaptiveHttpResponse::CaptiveRedirect302 {
                location: "http://192.168.4.1/"
            }
        );
    }

    #[test]
    fn wasm_path_routes_to_gzipped_wasm_asset() {
        let bundle = test_portal_bundle();
        assert_eq!(
            route_captive_http_request(b"GET /mesh_wasm.wasm HTTP/1.1\r\n", &bundle),
            CaptiveHttpResponse::GzippedAsset {
                content_type: "application/wasm",
                body_gz: &[0x1f, 0x8b, 0x08, 0xAA]
            }
        );
    }

    #[test]
    fn captive_csp_alias_is_the_shared_mesh_core_value() {
        assert_eq!(
            CAPTIVE_PORTAL_CSP_VALUE,
            mesh_core::CAPTIVE_PORTAL_CSP_VALUE
        );
    }

    #[test]
    fn captive_asset_response_carries_shared_csp_header() {
        let bundle = test_portal_bundle();
        let wasm_route = route_captive_http_request(b"GET /mesh_wasm.wasm HTTP/1.1\r\n", &bundle);
        let raw_http = format_captive_http_response(wasm_route);
        let hdr_str = http_header(&raw_http);
        assert!(
            hdr_str.contains("Content-Security-Policy:")
                && hdr_str.contains(mesh_core::CAPTIVE_PORTAL_CSP_VALUE),
            "L-01: Captive HTTP response must include strict Content-Security-Policy header"
        );
    }

    #[test]
    fn captive_redirect_response_carries_shared_csp_header() {
        let redirect = CaptiveHttpResponse::CaptiveRedirect302 {
            location: "http://192.168.4.1/",
        };
        assert!(carries_shared_csp(&format_captive_http_response(redirect)));
    }

    #[test]
    fn captive_not_found_response_carries_shared_csp_header() {
        let not_found = format_captive_http_response(CaptiveHttpResponse::NotFound404);
        assert!(carries_shared_csp(&not_found));
    }

    #[test]
    fn serve_captive_http_request_matches_route_then_format() {
        let bundle = test_portal_bundle();
        let raw_request = b"GET /mesh_wasm.wasm HTTP/1.1\r\n";
        assert_eq!(
            serve_captive_http_request(raw_request, &bundle),
            format_captive_http_response(route_captive_http_request(raw_request, &bundle))
        );
    }

    #[test]
    fn serve_captive_http_request_sends_shared_csp_for_every_route() {
        let bundle = test_portal_bundle();
        let requests: [&[u8]; 5] = [
            b"GET / HTTP/1.1\r\n",
            b"GET /mesh_wasm.wasm HTTP/1.1\r\n",
            b"GET /generate_204 HTTP/1.1\r\n",
            b"GET /unknown HTTP/1.1\r\n",
            b"garbage",
        ];
        assert!(requests
            .iter()
            .all(|raw| carries_shared_csp(&serve_captive_http_request(raw, &bundle))));
    }

    #[cfg(feature = "embed-portal-dist")]
    #[test]
    fn embedded_portal_dist_fits_200_kb_budget() {
        assert!(EMBEDDED_PORTAL_DIST.total_flash_bytes() < 200 * 1024);
    }

    #[cfg(feature = "embed-portal-dist")]
    #[test]
    fn embedded_portal_wasm_is_gzip() {
        assert_eq!(&EMBEDDED_PORTAL_DIST.mesh_wasm_gz[..2], &[0x1f, 0x8b]);
    }

    #[test]
    fn new_fw2_standalone_modem_hides_wifi_portal_qr_prompt_on_oled() {
        let mut ctrl = okay_controller();
        ctrl.set_wifi_portal_stack_present(false);
        assert_eq!(
            ctrl.update_power_policy(5_000, true, 0, 10_000),
            PortalWifiState::SleepingPowerSave
        );
        assert!(!ctrl.wifi_ap_enabled());
        let lines = ctrl.render_oled_lines(101, 10_000);
        assert_eq!(lines.line1, "MESH REPEATER READY");
        assert_eq!(lines.line2, "Power: USB / N/A");
        assert_eq!(lines.line3, "915MHz LoRa + SLIP");
        assert!(!lines.line2.contains("Scan QR"));
    }

    #[test]
    fn new_fw3_serial_rx_ring_buffers_back_to_back_max_slip_frames_without_loss() {
        let mut ring: slip::SerialRxRing<1024> = slip::SerialRxRing::new();
        let payload_a = [0xC0u8; 220]; // worst-case 100% SLIP-escaped 220 B frame (~446 B on wire)
        let payload_b = [0xDBu8; 220];
        let enc_a = slip::encode_frame(&payload_a);
        let enc_b = slip::encode_frame(&payload_b);
        assert!(enc_a.len() > 400 && enc_b.len() > 400);
        assert_eq!(ring.push_slice(&enc_a), enc_a.len());
        assert_eq!(ring.push_slice(&enc_b), enc_b.len());

        let mut dec = slip::SlipDecoder::new();
        let mut decoded = Vec::new();
        while let Some(b) = ring.pop_byte() {
            if let Some(f) = dec.push_byte(b) {
                decoded.push(f);
            }
        }
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], payload_a);
        assert_eq!(decoded[1], payload_b);
    }

    #[test]
    fn new_fw1_heltec_identity_salt_write_once_and_ab_epoch_survive_standby_erase_and_legacy_migration() {
        use crate::board_heltec_v3::heltec_flash_identity::*;

        // 1. Legacy 11-word combined record migrates once to write-once v2 salt + preserves legacy_epoch floor!
        let salt = [0x4Au8; 32];
        let legacy_ep = 17u32;
        let mut legacy_words = [BLANK_WORD; LEGACY_COMBINED_WORDS];
        legacy_words[0] = LEGACY_COMBINED_MAGIC;
        legacy_words[1] = legacy_ep;
        for i in 0..8 {
            legacy_words[2 + i] =
                u32::from_le_bytes([salt[i * 4], salt[i * 4 + 1], salt[i * 4 + 2], salt[i * 4 + 3]]);
        }
        let mut crc_in = [0u8; 40];
        crc_in[0..4].copy_from_slice(&LEGACY_COMBINED_MAGIC.to_le_bytes());
        crc_in[4..8].copy_from_slice(&legacy_ep.to_le_bytes());
        crc_in[8..40].copy_from_slice(&salt);
        legacy_words[10] = crc32c(&crc_in);

        assert_eq!(
            inspect_id_sector_header(&legacy_words),
            SaltResolution::MigrateLegacy {
                salt,
                legacy_epoch: 17
            }
        );

        let v2_rec = encode_salt_v2_record(&salt);
        let mut v2_words11 = [BLANK_WORD; LEGACY_COMBINED_WORDS];
        v2_words11[..SALT_V2_WORDS].copy_from_slice(&v2_rec);
        assert_eq!(
            inspect_id_sector_header(&v2_words11),
            SaltResolution::UseStoredV2(salt)
        );

        // 2. A/B epoch sectors advance from legacy floor 17 -> 18, survive full 512-record sector A fill,
        // and never roll back if power fails immediately after erasing standby sector B!
        let mut sec_a = [BLANK_WORD; WORDS_PER_SECTOR];
        let mut sec_b = [BLANK_WORD; WORDS_PER_SECTOR];
        let first = plan_epoch_advance(&sec_a, &sec_b, 17);
        assert_eq!(first.next_epoch, 18);
        sec_a[first.word_offset] = first.record_words[0];
        sec_a[first.word_offset + 1] = first.record_words[1];

        for _ in 0..511 {
            let p = plan_epoch_advance(&sec_a, &sec_b, 0);
            sec_a[p.word_offset] = p.record_words[0];
            sec_a[p.word_offset + 1] = p.record_words[1];
        }
        let stale_b = encode_epoch_record(2);
        sec_b[0] = stale_b[0];
        sec_b[1] = stale_b[1];

        let rollover = plan_epoch_advance(&sec_a, &sec_b, 0);
        assert_eq!(rollover.target, HeltecEpochSector::SectorB);
        assert!(rollover.erase_target_first);
        assert_eq!(rollover.next_epoch, 530);

        // Brownout right after erasing Sector B:
        sec_b.fill(BLANK_WORD);
        let after_brownout = plan_epoch_advance(&sec_a, &sec_b, 0);
        assert_eq!(after_brownout.next_epoch, 530);
    }

    struct HeltecMockSpi {
        device_errors: u16,
        last_cmd: u8,
        last_tx_payload: Vec<u8>,
    }
    impl embedded_hal_async::spi::ErrorType for HeltecMockSpi {
        type Error = Infallible;
    }
    impl embedded_hal_async::spi::SpiDevice for HeltecMockSpi {
        async fn transaction(
            &mut self,
            operations: &mut [embedded_hal_async::spi::Operation<'_, u8>],
        ) -> Result<(), Infallible> {
            use hal_sx1262::{opcodes, IRQ_CAD_DONE, IRQ_TX_DONE};
            let mut capture_next = false;
            for op in operations {
                match op {
                    embedded_hal_async::spi::Operation::Write(w) => {
                        if capture_next {
                            self.last_tx_payload = w.to_vec();
                            capture_next = false;
                        } else if let Some(&cmd) = w.first() {
                            self.last_cmd = cmd;
                            if cmd == opcodes::WRITE_BUFFER {
                                if w.len() > 2 {
                                    self.last_tx_payload = w[2..].to_vec();
                                } else {
                                    capture_next = true;
                                }
                            }
                        }
                    }
                    embedded_hal_async::spi::Operation::TransferInPlace(buf) => {
                        if buf.first().copied() == Some(opcodes::GET_DEVICE_ERRORS)
                            && buf.len() >= 4
                        {
                            let b = self.device_errors.to_be_bytes();
                            buf[2] = b[0];
                            buf[3] = b[1];
                        }
                        if buf.first().copied() == Some(opcodes::GET_IRQ_STATUS) && buf.len() >= 4 {
                            let irq = if self.last_cmd == opcodes::SET_CAD {
                                IRQ_CAD_DONE
                            } else if self.last_cmd == opcodes::SET_TX {
                                IRQ_TX_DONE
                            } else {
                                0
                            };
                            let b = irq.to_be_bytes();
                            buf[2] = b[0];
                            buf[3] = b[1];
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct HeltecWaitPin;
    impl embedded_hal::digital::ErrorType for HeltecWaitPin {
        type Error = Infallible;
    }
    impl embedded_hal_async::digital::Wait for HeltecWaitPin {
        async fn wait_for_high(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
        async fn wait_for_low(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
        async fn wait_for_rising_edge(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
        async fn wait_for_falling_edge(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
        async fn wait_for_any_edge(&mut self) -> Result<(), Infallible> {
            Ok(())
        }
    }

    fn block_on_sync<F: core::future::Future>(fut: F) -> F::Output {
        let waker = core::task::Waker::noop();
        let mut ctx = core::task::Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut ctx) {
            core::task::Poll::Ready(v) => v,
            core::task::Poll::Pending => panic!("mock future must resolve synchronously"),
        }
    }

    #[test]
    fn new_fw10_and_c1_heltec_board_node_tracks_radio_health_and_tx_done_rtt() {
        let mut node = HeltecV3BoardNode::new_with_seed_ref(
            &[0x59; 32],
            "Relay-5959",
            RfRegion::Us915,
            HeltecMockSpi {
                device_errors: 1 << 6, // PLL_LOCK_ERR
                last_cmd: 0,
                last_tx_payload: Vec::new(),
            },
            MockPin::default(),
            HeltecWaitPin,
            HeltecWaitPin,
            MockDelay::default(),
            MockI2c::default(),
            MockPin::default(),
            MockPin::default(),
        );
        assert!(node.radio_healthy());
        for _ in 0..(HeltecV3BoardNode::<
            HeltecMockSpi,
            MockPin,
            HeltecWaitPin,
            HeltecWaitPin,
            MockI2c,
            MockPin,
            MockPin,
            MockDelay,
        >::MAX_CONSECUTIVE_RADIO_FAULTS
            - 1)
        {
            assert!(block_on_sync(node.poll_radio_health()));
        }
        assert!(!block_on_sync(node.poll_radio_health()));
        assert!(!node.radio_healthy());

        // Construct a healthy Heltec node and verify C-1 TX_DONE tightens NeighborChallenge RTT window to 373 ms:
        let mut node = HeltecV3BoardNode::new_with_seed_ref(
            &[0x59; 32],
            "Relay-5959",
            RfRegion::Us915,
            HeltecMockSpi {
                device_errors: 0,
                last_cmd: 0,
                last_tx_payload: Vec::new(),
            },
            MockPin::default(),
            HeltecWaitPin,
            HeltecWaitPin,
            MockDelay::default(),
            MockI2c::default(),
            MockPin::default(),
            MockPin::default(),
        );
        assert!(block_on_sync(node.poll_radio_health()));
        assert!(node.radio_healthy());

        let peer_kp = IdentityKeypair::from_seed([0x62; 32]);
        let ann = AnnouncePayload::sign_new(&peer_kp, AnnouncePayload::CAP_REPEATER, 1, 0, "P");
        let mut ann_frame = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::Announce,
            8,
            FrameFlags::NONE,
            0,
            DestinationId::BROADCAST,
            peer_kp.destination_id(),
            3,
            ann.encode(),
        )
        .unwrap();
        ann_frame
            .attach_micro_pow(node.controller.router.pow_difficulty_bits)
            .unwrap();
        let actions = node.controller.router.handle_incoming(
            IFACE_LORA_SUBGHZ,
            None,
            9,
            ann_frame,
            mesh_core::wire::Millis::from_ms(1_000),
        );
        for act in actions {
            if let RouterAction::Transmit {
                interface_id,
                frame,
                ..
            } = act
            {
                if interface_id == IFACE_LORA_SUBGHZ {
                    let raw = frame.encode().unwrap();
                    let _ = block_on_sync(node.bridge_host_slip_frame_to_rf(&raw, 12_000)).unwrap();
                }
            }
        }
        let chal_f = WireFrame::decode(&node.radio.spi().last_tx_payload).unwrap();
        let chal =
            mesh_core::crypto::NeighborChallengePayload::decode(chal_f.payload_without_pow())
                .unwrap();
        let resp = mesh_core::crypto::NeighborResponsePayload::sign_new(
            &peer_kp,
            &chal.nonce,
            node.controller.router.local_id(),
            0,
        );
        let resp_f = WireFrame::new(
            QoSClass::P1Verified,
            FrameType::NeighborResponse,
            1,
            FrameFlags::NONE,
            0,
            node.controller.router.local_id(),
            peer_kp.destination_id(),
            4,
            resp.encode(),
        )
        .unwrap();
        // Response 900 ms after TX_DONE (`13_165 ms > 12_265 + 373`) is rejected by C-1:
        let _ = node.controller.router.handle_incoming(
            IFACE_LORA_SUBGHZ,
            None,
            9,
            resp_f,
            mesh_core::wire::Millis::from_ms(13_165),
        );
        assert!(node
            .controller
            .router
            .lookup_route(&peer_kp.destination_id(), 13)
            .is_none());
    }
}
