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
/// Bounded in-SRAM DTN mailbox footprint (`48 KiB` << `512 KiB` ESP32-S3 SRAM, `D-03`);
/// overflow custody frames spill to LittleFS flash.
pub const ESP32S3_SRAM_DTN_BUDGET_BYTES: usize = 48 * 1024;
/// Periodic repeater route-announcement interval (`15 minutes`, `B-02`).
pub const PORTAL_ANNOUNCE_INTERVAL_MS: u64 = 15 * 60 * 1000;

/// Coarsens GPS microdegrees (`1e-6 deg`) to `0.01 deg` (`~1.1 km` neighborhood grid, `D-11`)
/// on unencrypted physical-button `"I'M OKAY"` broadcasts so passive RF scanners cannot pinpoint exact homes.
pub const fn coarsen_neighborhood_coord_e6(coord_e6: i32) -> i32 {
    (coord_e6 / 10_000) * 10_000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalWifiState {
    AlwaysOnExternalPower,
    ButtonWoken { sleep_at_ms: u64 },
    SleepingPowerSave,
}

/// Honest delivery lifecycle for the physical `"I'M OKAY"` check-in button (`D-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OkayCheckInState {
    Idle,
    /// Frame constructed and queued for SX1262 CAD + RF transmission.
    Queued { at_ms: u64 },
    /// Frame physically transmitted on 915 MHz LoRa (`IRQ_TX_DONE`), awaiting neighbor relay/ACK.
    TransmittedRf { at_ms: u64 },
    /// Signed `DeliveryAck` or neighbor relay overheard on 915 MHz.
    ConfirmedAck { at_ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OledScreenLines {
    pub line1: String,
    pub line2: String,
    pub line3: String,
    pub line4: String,
}

/// Power-aware state machine, physical `"I'M OKAY"` hardware button handler, & `48 KiB` SRAM + Flash-spill DTN router
/// for the Pocket & Home Captive-Portal Relay (`Heltec WiFi LoRa 32 V3` / `LilyGO T-Beam Supreme`).
pub struct Esp32PortalController {
    pub router: MeshRouter,
    pub region: RfRegion,
    pub wifi_state: PortalWifiState,
    pub node_owner_label: String,
    pub default_senior_mode: bool,
    pub okay_state: OkayCheckInState,
    pub flash_spilled_frames: usize,
}

impl Esp32PortalController {
    pub fn new(hw_efuse_seed: [u8; 32], node_owner_label: &str, region: RfRegion) -> Self {
        let id = IdentityKeypair::from_seed(hw_efuse_seed);
        let caps = AnnouncePayload::CAP_REPEATER
            | AnnouncePayload::CAP_DTN_MAILBOX
            | AnnouncePayload::CAP_CAPTIVE_PORTAL;
        let mut router =
            MeshRouter::new(id, node_owner_label, caps, ESP32S3_SRAM_DTN_BUDGET_BYTES, 512);
        router.airtime.modulation = match region {
            RfRegion::Us915 | RfRegion::Au915 => LoRaModulation::DTS_SF9_500K,
            RfRegion::Eu868 => LoRaModulation::URBAN_SF9_250K,
        };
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

    /// Handles a physical button press of duration `held_ms` (`D-11`):
    /// - Short tap (`< 2s`): wakes Wi-Fi `"Emergency-Text-Network"` portal for 15 minutes.
    /// - 2-second hold (`>= 2s`): queues a neighborhood-coarsened `P0Sos` `"I AM OKAY"` check-in
    ///   (setting honest `OkayCheckInState::Queued` until SX1262 `transmit_frame` succeeds!).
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

        let note = alloc::format!("[Relay Button] {} is OKAY", self.node_owner_label);
        let checkin = TriageCheckIn {
            code: TriageCode::Safe,
            lat_e6: coarsen_neighborhood_coord_e6(lat_e6),
            lon_e6: coarsen_neighborhood_coord_e6(lon_e6),
            timestamp_s: (now_ms / 1000) as u32,
            battery_pct,
            note,
        };
        let Ok(actions) = self.router.originate_frame(
            QoSClass::P0Sos,
            FrameType::SosBroadcast,
            FrameFlags::NONE,
            DestinationId::BROADCAST,
            checkin.encode(),
            now_ms / 1000,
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

        if !frames.is_empty() {
            self.okay_state = OkayCheckInState::Queued { at_ms: now_ms };
        }
        frames
    }

    pub fn mark_okay_rf_transmitted(&mut self, now_ms: u64) {
        self.okay_state = OkayCheckInState::TransmittedRf { at_ms: now_ms };
    }

    pub fn mark_okay_ack_confirmed(&mut self, now_ms: u64) {
        self.okay_state = OkayCheckInState::ConfirmedAck { at_ms: now_ms };
    }

    /// Renders honest, plain-English 4-line status text for the Heltec V3 OLED (`D-11`).
    pub fn render_oled_lines(&self, battery_pct: u8, now_ms: u64) -> OledScreenLines {
        match self.okay_state {
            OkayCheckInState::Queued { at_ms } if now_ms.saturating_sub(at_ms) <= 60_000 => {
                return OledScreenLines {
                    line1: String::from("QUEUED: I'M OKAY"),
                    line2: String::from("Waiting clear RF"),
                    line3: String::from("on 915MHz mesh..."),
                    line4: alloc::format!("Node Battery: {}%", battery_pct.min(100)),
                };
            }
            OkayCheckInState::TransmittedRf { at_ms }
                if now_ms.saturating_sub(at_ms) <= 60_000 =>
            {
                return OledScreenLines {
                    line1: String::from("TX DONE: I'M OKAY"),
                    line2: String::from("Broadcast 915MHz"),
                    line3: String::from("Awaiting peer ACK"),
                    line4: alloc::format!("Node Battery: {}%", battery_pct.min(100)),
                };
            }
            OkayCheckInState::ConfirmedAck { at_ms }
                if now_ms.saturating_sub(at_ms) <= 60_000 =>
            {
                return OledScreenLines {
                    line1: String::from("ACKED: I AM OKAY!"),
                    line2: String::from("Neighbor relay"),
                    line3: String::from("confirmed receipt"),
                    line4: alloc::format!("Node Battery: {}%", battery_pct.min(100)),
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
    impl embedded_hal_async::digital::Wait for MockPin {
        async fn wait_for_high(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        async fn wait_for_low(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        async fn wait_for_rising_edge(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        async fn wait_for_falling_edge(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        async fn wait_for_any_edge(&mut self) -> Result<(), Self::Error> {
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
    fn relay_coarsens_gps_uses_honest_oled_lifecycle_and_caps_sram_dtn() {
        let mut ctrl =
            Esp32PortalController::new([0x55; 32], "Alex (SE Hawthorne)", RfRegion::Us915);
        assert!(!ctrl.default_senior_mode);
        assert!(!ctrl.wifi_ap_enabled());

        let short_frames =
            ctrl.handle_physical_button(300, 0, 88, 45_523_064, -122_676_483, 10_000);
        assert!(short_frames.is_empty());
        assert!(ctrl.wifi_ap_enabled());

        let hold_frames =
            ctrl.handle_physical_button(2_500, 0, 88, 45_523_064, -122_676_483, 15_000);
        assert_eq!(hold_frames.len(), 1);
        assert_eq!(hold_frames[0].header.qos, QoSClass::P0Sos);
        let decoded = TriageCheckIn::decode(hold_frames[0].payload_without_pow()).unwrap();
        assert_eq!(decoded.code, TriageCode::Safe);
        // Exact house coordinates (45.523064, -122.676483) must be coarsened to ~1.1km grid (45.520000, -122.670000)!
        assert_eq!(decoded.lat_e6, 45_520_000);
        assert_eq!(decoded.lon_e6, -122_670_000);
        assert!(decoded.note.contains("Alex (SE Hawthorne) is OKAY"));

        // Honest OLED state transitions: Queued -> TX DONE -> ACKED!
        assert_eq!(ctrl.render_oled_lines(88, 16_000).line1, "QUEUED: I'M OKAY");
        ctrl.mark_okay_rf_transmitted(16_300);
        assert_eq!(ctrl.render_oled_lines(88, 17_000).line1, "TX DONE: I'M OKAY");
        ctrl.mark_okay_ack_confirmed(18_000);
        assert_eq!(ctrl.render_oled_lines(88, 19_000).line1, "ACKED: I AM OKAY!");
    }

    #[test]
    fn heltec_v3_oled_edns0_clean_captive_dns_aaaa_nodata_and_http_work() {
        let vbat = adc_mv_to_vbat_mv(800);
        assert_eq!(vbat, 3920);
        assert!((70..=76).contains(&vbat_mv_to_percent(vbat)));

        let mut oled = Ssd1306Oled::new(
            MockI2c::default(),
            MockPin { high: false },
            MockPin { high: true },
        );
        oled.init().unwrap();
        assert!(!oled.vext_active_low.high);
        let lines = OledScreenLines {
            line1: String::from("TX DONE: I'M OKAY"),
            line2: String::from("Broadcast 915MHz"),
            line3: String::from("Awaiting peer ACK"),
            line4: String::from("Node Battery: 94%"),
        };
        oled.draw_lines(&lines).unwrap();
        assert_eq!(oled.i2c.writes.len(), 18);
        assert!(oled.framebuffer.iter().any(|&b| b != 0));

        // 3A. Type-A query WITH trailing 11-byte EDNS0 OPT Additional RR (`ARCOUNT = 1`) (`D-10`):
        // Must strip EDNS0 Additional RR so Answer RR is never placed after Additional!
        let edns0_a_query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // ARCOUNT=1
            0x07, b'c', b'a', b'p', b't', b'i', b'v', b'e', 0x00, 0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN
            // Trailing EDNS0 OPT RR (11 bytes):
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut dns_out = [0u8; 512];
        let n = encode_captive_dns_wildcard_reply(&edns0_a_query, &mut dns_out).unwrap();
        // Clean reply must be 12B hdr + 13B QNAME/QTYPE/QCLASS + 16B Answer = 41 bytes (EDNS0 stripped, ARCOUNT=0)!
        assert_eq!(n, 41);
        assert_eq!(&dns_out[6..12], &[0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // ANCOUNT=1, NS=0, AR=0
        assert_eq!(&dns_out[n - 4..n], &[192, 168, 4, 1]);

        // 3B. Type-AAAA (IPv6, QTYPE = 28 = 0x001C) query must return clean NOERROR NODATA (`ANCOUNT = 0`)!
        let aaaa_query = [
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x05, b'a', b'p', b'p', b'l', b'e', 0x00, 0x00, 0x1C, 0x00, 0x01,
        ];
        let n_aaaa = encode_captive_dns_wildcard_reply(&aaaa_query, &mut dns_out).unwrap();
        assert_eq!(n_aaaa, 23); // Header + Question only, ANCOUNT=0!
        assert_eq!(&dns_out[6..8], &[0x00, 0x00]);

        // 4. Captive HTTP probe 302 redirect & gzipped WASM route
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
        assert_eq!(
            route_captive_http_request(b"GET /mesh_wasm.wasm HTTP/1.1\r\n", &bundle),
            CaptiveHttpResponse::GzippedAsset {
                content_type: "application/wasm",
                body_gz: &[0x1f, 0x8b, 0x08, 0xAA]
            }
        );

        #[cfg(feature = "embed-portal-dist")]
        {
            assert!(EMBEDDED_PORTAL_DIST.total_flash_bytes() < 200 * 1024);
            assert_eq!(&EMBEDDED_PORTAL_DIST.mesh_wasm_gz[..2], &[0x1f, 0x8b]);
        }
    }
}
