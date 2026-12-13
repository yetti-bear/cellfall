#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use hal_sx1262::RfRegion;
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{
    DestinationId, FrameFlags, FrameType, QoSClass, TriageCheckIn, TriageCode, WireFrame,
};
use mesh_core::TransportClass;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_GATT: InterfaceId = InterfaceId(1);
pub const IFACE_WIFI_PORTAL: InterfaceId = InterfaceId(2);

/// Plain-English Wi-Fi network name so older neighbors immediately recognize it without jargon.
pub const CAPTIVE_PORTAL_SSID: &str = "Emergency-Text-Network";
/// Standard iOS/Android Camera-app auto-join Wi-Fi QR payload printed on the Kitchen Counter Box label.
pub const WIFI_JOIN_QR_PAYLOAD: &str = "WIFI:T:nopass;S:Emergency-Text-Network;H:false;;";
pub const CAPTIVE_PORTAL_IPV4: [u8; 4] = [192, 168, 4, 1];
/// 15-minute Wi-Fi AP auto-sleep timeout when operating on internal battery without USB VBUS.
pub const BATTERY_PORTAL_WAKE_MS: u64 = 15 * 60 * 1000;
/// Holding the physical Kitchen Box button for >= 2,000 ms sends an automatic "I'M OKAY" beacon
/// even if the resident's smartphone battery is dead!
pub const PHYSICAL_OKAY_HOLD_MS: u64 = 2_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalWifiState {
    /// USB / Home battery present (`VBUS >= 4600 mV`): Captive-Portal Wi-Fi AP stays active 24/7.
    AlwaysOnExternalPower,
    /// Running on internal battery after user pressed physical button: active until `sleep_at_ms`.
    ButtonWoken { sleep_at_ms: u64 },
    /// Wi-Fi radio powered down (~14 mA LoRa + BLE repeater mode) to preserve multi-day battery life.
    SleepingPowerSave,
}

/// 4-line plain-English 128x64 OLED display model designed for older adults without jargon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OledScreenLines {
    pub line1: String,
    pub line2: String,
    pub line3: String,
    pub line4: String,
}

/// Power-aware state machine, physical "I'M OKAY" hardware button handler, & 2 MB DTN router
/// for the Pocket & Home Captive-Portal Relay (`Heltec WiFi LoRa 32 V3` / `LilyGO T-Beam Supreme`).
pub struct Esp32PortalController {
    pub router: MeshRouter,
    pub region: RfRegion,
    pub wifi_state: PortalWifiState,
    pub node_owner_label: String,
    /// Defaults to `false` (General-Public Citizen UI). Can be persisted as `true` in NVS when
    /// deploying a dedicated home relay box for an older relative so captive browsers auto-enable
    /// Senior-First Mode without opening Settings.
    pub default_senior_mode: bool,
    pub last_okay_sent_ms: Option<u64>,
}

impl Esp32PortalController {
    pub fn new(hw_efuse_seed: [u8; 32], node_owner_label: &str, region: RfRegion) -> Self {
        let id = IdentityKeypair::from_seed(hw_efuse_seed);
        let caps = AnnouncePayload::CAP_REPEATER
            | AnnouncePayload::CAP_DTN_MAILBOX
            | AnnouncePayload::CAP_CAPTIVE_PORTAL;
        let mut router = MeshRouter::new(id, node_owner_label, caps, 2 * 1024 * 1024, 1024);
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_GATT, TransportClass::LocalPersonal);
        router.add_interface(IFACE_WIFI_PORTAL, TransportClass::HighBandwidthMesh);

        Self {
            router,
            region,
            wifi_state: PortalWifiState::SleepingPowerSave,
            node_owner_label: String::from(node_owner_label),
            default_senior_mode: false,
            last_okay_sent_ms: None,
        }
    }

    pub fn set_default_senior_mode(&mut self, enabled: bool) {
        self.default_senior_mode = enabled;
    }

    /// Evaluates VBUS voltage, short physical wake tap, and active client count to control ESP32-S3 Wi-Fi AP power.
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

    /// Handles a physical button press of duration `held_ms` on the Pocket / Home Relay:
    /// - Short tap (`< 2s`): wakes Wi-Fi `"Emergency-Text-Network"` portal for 15 minutes.
    /// - 2-second hold (`>= 2s`): broadcasts a `P0Sos` `"I AM OKAY"` check-in across 915 MHz LoRa
    ///   with zero smartphone needed (ideal for wet gloves, dark blackouts, or dead phone batteries).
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
            lat_e6,
            lon_e6,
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

        self.last_okay_sent_ms = Some(now_ms);
        actions
            .into_iter()
            .filter_map(|act| match act {
                RouterAction::Transmit {
                    interface_id,
                    frame,
                    ..
                } if interface_id == IFACE_LORA_SUBGHZ => Some(frame),
                _ => None,
            })
            .collect()
    }

    /// Renders clear, plain-English 4-line status text for the Heltec V3 built-in OLED screen.
    pub fn render_oled_lines(&self, battery_pct: u8, now_ms: u64) -> OledScreenLines {
        if let Some(sent_ms) = self.last_okay_sent_ms {
            if now_ms.saturating_sub(sent_ms) <= 60_000 {
                return OledScreenLines {
                    line1: String::from("SENT: I AM OKAY!"),
                    line2: String::from("Contacts notified"),
                    line3: String::from("over 915MHz mesh."),
                    line4: alloc::format!("Node Battery: {}%", battery_pct.min(100)),
                };
            }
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
    fn relay_defaults_to_public_mode_short_tap_wakes_wifi_and_2s_hold_broadcasts_im_okay() {
        let mut ctrl =
            Esp32PortalController::new([0x55; 32], "Alex (SE Hawthorne)", RfRegion::Us915);
        assert!(!ctrl.default_senior_mode);
        assert!(!ctrl.wifi_ap_enabled());

        ctrl.set_default_senior_mode(true);
        assert!(ctrl.default_senior_mode);
        ctrl.set_default_senior_mode(false);

        let short_frames = ctrl.handle_physical_button(300, 0, 88, 45_523_064, -122_676_483, 10_000);
        assert!(short_frames.is_empty());
        assert!(ctrl.wifi_ap_enabled());

        let hold_frames =
            ctrl.handle_physical_button(2_500, 0, 88, 45_523_064, -122_676_483, 15_000);
        assert_eq!(hold_frames.len(), 1);
        assert_eq!(hold_frames[0].header.qos, QoSClass::P0Sos);
        let decoded = TriageCheckIn::decode(&hold_frames[0].payload).unwrap();
        assert_eq!(decoded.code, TriageCode::Safe);
        assert!(decoded.note.contains("Alex (SE Hawthorne) is OKAY"));

        let oled = ctrl.render_oled_lines(88, 20_000);
        assert_eq!(oled.line1, "SENT: I AM OKAY!");
    }

    #[test]
    fn heltec_v3_ssd1306_oled_captive_dns_http_and_battery_divider_work() {
        // 1. 18650 ADC divider (800 mV on GPIO1 * 4.90 = 3920 mV -> ~73%)
        let vbat = adc_mv_to_vbat_mv(800);
        assert_eq!(vbat, 3920);
        assert!((70..=76).contains(&vbat_mv_to_percent(vbat)));

        // 2. SSD1306 128x64 I2C init + 4-line rasterizer
        let mut oled = Ssd1306Oled::new(MockI2c::default(), MockPin { high: false }, MockPin { high: true });
        oled.init().unwrap();
        assert!(!oled.vext_active_low.high, "Vext GPIO36 must be driven LOW to power OLED");
        let lines = OledScreenLines {
            line1: String::from("SENT: I AM OKAY!"),
            line2: String::from("Contacts notified"),
            line3: String::from("over 915MHz mesh."),
            line4: String::from("Node Battery: 94%"),
        };
        oled.draw_lines(&lines).unwrap();
        // Init cmd + window cmd + 16 x 64-byte GDDRAM chunks = 18 I2C writes, non-zero pixels rendered
        assert_eq!(oled.i2c.writes.len(), 18);
        assert!(oled.framebuffer.iter().any(|&b| b != 0));

        // 3. Captive DNS wildcard reply -> 192.168.4.1
        let fake_dns_query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, b'c', b'a', b'p', b't', b'i', b'v', b'e', 0x00, 0x00, 0x01, 0x00, 0x01,
        ];
        let mut dns_out = [0u8; 512];
        let n = encode_captive_dns_wildcard_reply(&fake_dns_query, &mut dns_out).unwrap();
        assert_eq!(&dns_out[n - 4..n], &[192, 168, 4, 1]);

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
