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
/// so `(0, 0)` never masquerades as a real fix at Null Island (`0.00°N, 0.00°E`, `L-16`).
pub const UNKNOWN_COORD_E6: i32 = i32::MIN;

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
    pub node_owner_label: String,
    pub default_senior_mode: bool,
    pub okay_state: OkayCheckInState,
    pub pending_okay_packet_id: Option<u32>,
    pub flash_spilled_frames: usize,
}

impl Esp32PortalController {
    pub fn new(mut hw_efuse_seed: [u8; 32], node_owner_label: &str, region: RfRegion) -> Self {
        use zeroize::Zeroize;
        let id = IdentityKeypair::from_seed(hw_efuse_seed);
        hw_efuse_seed.zeroize();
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
            node_owner_label: String::from(node_owner_label),
            default_senior_mode: false,
            okay_state: OkayCheckInState::Idle,
            pending_okay_packet_id: None,
            flash_spilled_frames: 0,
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
        !matches!(self.wifi_state, PortalWifiState::SleepingPowerSave)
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

    #[test]
    fn relay_signs_okay_coarsens_gps_and_rejects_unauthenticated_delivery_ack_spoof() {
        let mut ctrl =
            Esp32PortalController::new([0x55; 32], "Alex (SE)", RfRegion::Us915);
        assert!(!ctrl.default_senior_mode);
        assert!(!ctrl.wifi_ap_enabled());

        let short_frames =
            ctrl.handle_physical_button(300, 0, 88, 45_523_064, -122_676_483, 10_000);
        assert!(short_frames.is_empty());
        assert!(ctrl.wifi_ap_enabled());

        let hold_frames =
            ctrl.handle_physical_button(2_500, 0, 88, 45_523_064, -122_676_483, 15_000);
        assert_eq!(hold_frames.len(), 1);
        assert!(hold_frames[0].wire_len() <= mesh_core::wire::LORA_MAX_FRAME_LEN);
        assert_eq!(hold_frames[0].header.qos, QoSClass::P0Sos);
        let decoded = TriageCheckIn::decode(hold_frames[0].payload_without_pow()).unwrap();
        assert!(decoded.verify_signature(ctrl.router.local_id()));
        assert_eq!(decoded.code, TriageCode::Safe);
        // Euclidean 0.01-deg rounding: 45.523064 -> 45.520000; -122.676483 -> -122.680000 (`§4 #5`)!
        assert_eq!(decoded.lat_e6, 45_520_000);
        assert_eq!(decoded.lon_e6, -122_680_000);

        assert_eq!(ctrl.render_oled_lines(88, 16_000).line1, "QUEUED: I'M OKAY");
        ctrl.mark_okay_rf_transmitted(16_300);
        assert_eq!(ctrl.render_oled_lines(88, 17_000).line1, "TX DONE: I'M OKAY");

        // P2-05 regression proof: a random/forged DeliveryAck or hop_count=0 echo MUST NOT confirm OLED!
        let spoof_ack = WireFrame::new(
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
        .unwrap();
        assert!(!ctrl.observe_overheard_rf_frame(&spoof_ack, 17_500));
        assert!(!ctrl.observe_overheard_rf_frame(&hold_frames[0], 17_600)); // hop_count == 0
        assert_eq!(ctrl.render_oled_lines(88, 17_700).line1, "TX DONE: I'M OKAY");

        // Only a neighbor's overheard rebroadcast (`hop_count >= 1`) of our signed SosBroadcast transitions to ECHO HEARD (`C-5`)!
        let mut relayed = hold_frames[0].clone();
        relayed.header.hop_count = 1;
        relayed.header.hop_limit -= 1;
        assert!(ctrl.observe_overheard_rf_frame(&relayed, 18_000));
        let echoed_oled = ctrl.render_oled_lines(88, 19_000);
        assert_eq!(echoed_oled.line1, "ECHO HEARD: I'M OKAY");
        assert_eq!(echoed_oled.line3, "Not delivery confirm");

        // L-16: When no GPS fix (`0, 0`) and uncalibrated boot uptime (`15_000 ms`) are passed,
        // `handle_physical_button` must stamp `UNKNOWN_COORD_E6` (`i32::MIN`) and `timestamp_s = 0`!
        let unfixed_frames = ctrl.handle_physical_button(2_500, 0, 75, 0, 0, 22_000);
        let unfixed_triage =
            TriageCheckIn::decode(unfixed_frames[0].payload_without_pow()).unwrap();
        assert_eq!(unfixed_triage.lat_e6, UNKNOWN_COORD_E6);
        assert_eq!(unfixed_triage.lon_e6, UNKNOWN_COORD_E6);
        assert_eq!(unfixed_triage.timestamp_s, 0);
    }

    #[test]
    fn heltec_v3_oled_delays_distinct_glyphs_slip_crc16_csp_vbat_polarity_and_dns_work() {
        let vbat = adc_mv_to_vbat_mv(800);
        assert_eq!(vbat, 3920);
        assert!((70..=76).contains(&vbat_mv_to_percent(vbat)));

        // M-plus: Heltec V3 (`GPIO37=LOW` active -> 810 mV, `HIGH` -> 12 mV) vs Heltec V3.2 (`LOW` -> 15 mV, `HIGH` -> 790 mV)
        // vs USB-only without LiPo (`LOW` -> 10 mV, `HIGH` -> 12 mV -> `None`, never a fake 82% battery)!
        assert_eq!(select_heltec_vbat_adc_mv(810, 12), Some(810));
        assert_eq!(select_heltec_vbat_adc_mv(15, 790), Some(790));
        assert_eq!(select_heltec_vbat_adc_mv(10, 12), None);

        let mut oled = Ssd1306Oled::new(
            MockI2c::default(),
            MockPin { high: false },
            MockPin { high: true },
        );
        let mut delay = MockDelay::default();
        oled.init_with_delay(&mut delay).unwrap();
        assert!(delay.total_ms >= 30, "SSD1306 Vext + RST settle delays must run (`P2-L6`)");
        assert!(!oled.vext_active_low.high);
        assert_ne!(glyph_5x7(b'5'), glyph_5x7(b'S'), "'5' and 'S' glyphs must be distinct (`P2-L6`)");
        assert_ne!(glyph_5x7(b'0'), glyph_5x7(b'O'), "'0' and 'O' glyphs must be distinct (`P2-L6`)");

        let lines = OledScreenLines {
            line1: String::from("TX DONE: I'M OKAY"),
            line2: String::from("Sent on 915 MHz"),
            line3: String::from("Wait peer repeat"),
            line4: String::from("Node Battery: 94%"),
        };
        oled.draw_lines(&lines).unwrap();
        assert_eq!(oled.i2c.writes.len(), 18);
        assert!(oled.framebuffer.iter().any(|&b| b != 0));

        // L-02 / P2-13 / §112 #13: SLIP CRC-16/CCITT-FALSE standard vector (`0x29B1`), round-trip, and 1-bit tamper rejection!
        assert_eq!(slip::crc16_ccitt_false(b"123456789"), 0x29B1);
        let raw_pkt = [0x01, slip::END, 0x42, slip::ESC, 0xFF];
        let encoded_slip = slip::encode_frame(&raw_pkt);
        let mut dec = slip::SlipDecoder::new();
        let mut got = None;
        for &b in &encoded_slip {
            if let Some(f) = dec.push_byte(b) {
                got = Some(f);
            }
        }
        assert_eq!(got.as_deref(), Some(&raw_pkt[..]));

        let mut corrupted_slip = encoded_slip.clone();
        corrupted_slip[2] ^= 0x04; // Flip 1 bit inside SLIP body -> CRC-16 MUST reject!
        let mut bad_got = None;
        for b in corrupted_slip {
            if let Some(f) = dec.push_byte(b) {
                bad_got = Some(f);
            }
        }
        assert!(bad_got.is_none(), "L-02: SLIP decoder must reject 1-bit CRC-16 corruption");

        // 3A. Type-A query WITH trailing 11-byte EDNS0 OPT Additional RR (`ARCOUNT = 1`) (`D-10`):
        let edns0_a_query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x07, b'c', b'a', b'p', b't', b'i', b'v', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut dns_out = [0u8; 512];
        let n = encode_captive_dns_wildcard_reply(&edns0_a_query, &mut dns_out).unwrap();
        assert_eq!(n, 41);
        assert_eq!(&dns_out[6..12], &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(&dns_out[n - 4..n], &[192, 168, 4, 1]);

        // 3B. Type-AAAA (IPv6) query returns clean NOERROR NODATA (`ANCOUNT = 0`)
        let aaaa_query = [
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x05, b'a', b'p', b'p', b'l', b'e', 0x00, 0x00, 0x1C, 0x00, 0x01,
        ];
        let n_aaaa = encode_captive_dns_wildcard_reply(&aaaa_query, &mut dns_out).unwrap();
        assert_eq!(n_aaaa, 23);
        assert_eq!(&dns_out[6..8], &[0x00, 0x00]);

        // 4. Captive HTTP probe 302 redirect, gzipped WASM route, & mandatory Content-Security-Policy header (`L-01`, `P2-12`)!
        let bundle = PortalAssetBundle {
            index_html_gz: &[0x1f, 0x8b, 0x08],
            styles_css_gz: &[0x1f, 0x8b, 0x08],
            app_js_gz: &[0x1f, 0x8b, 0x08],
            mesh_wasm_gz: &[0x1f, 0x8b, 0x08, 0xAA],
        };
        assert_eq!(
            route_captive_http_request(b"GET /hotspot-detect.html HTTP/1.1\r\n", &bundle),
            CaptiveHttpResponse::CaptiveRedirect302 {
                location: "http://192.168.4.1/"
            }
        );
        let wasm_route = route_captive_http_request(b"GET /mesh_wasm.wasm HTTP/1.1\r\n", &bundle);
        assert_eq!(
            wasm_route,
            CaptiveHttpResponse::GzippedAsset {
                content_type: "application/wasm",
                body_gz: &[0x1f, 0x8b, 0x08, 0xAA]
            }
        );
        let raw_http = format_captive_http_response(wasm_route);
        let hdr_end = raw_http
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let hdr_str = core::str::from_utf8(&raw_http[..hdr_end]).unwrap();
        assert!(
            hdr_str.contains("Content-Security-Policy:")
                && hdr_str.contains(CAPTIVE_PORTAL_CSP_VALUE),
            "L-01: Captive HTTP response must include strict Content-Security-Policy header"
        );

        #[cfg(feature = "embed-portal-dist")]
        {
            assert!(EMBEDDED_PORTAL_DIST.total_flash_bytes() < 200 * 1024);
            assert_eq!(&EMBEDDED_PORTAL_DIST.mesh_wasm_gz[..2], &[0x1f, 0x8b]);
        }
    }
}
