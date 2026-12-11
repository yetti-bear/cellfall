#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use hal_sx1262::RfRegion;
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::router::{InterfaceId, MeshRouter};
use mesh_core::TransportClass;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_GATT: InterfaceId = InterfaceId(1);
pub const IFACE_WIFI_PORTAL: InterfaceId = InterfaceId(2);

pub const CAPTIVE_PORTAL_SSID: &str = "CELLFALL-SOS-MESH";
pub const CAPTIVE_PORTAL_IPV4: [u8; 4] = [192, 168, 4, 1];
/// 15-minute Wi-Fi AP auto-sleep timeout when operating on internal battery without USB VBUS.
pub const BATTERY_PORTAL_WAKE_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortalWifiState {
    /// USB / Home battery present (`VBUS >= 4600 mV`): Captive-Portal Wi-Fi AP stays active 24/7.
    AlwaysOnExternalPower,
    /// Running on internal battery after user pressed physical PRG/USER button: active until `sleep_at_ms`.
    ButtonWoken { sleep_at_ms: u64 },
    /// Wi-Fi radio powered down (~14 mA LoRa + BLE repeater mode) to preserve multi-day battery life.
    SleepingPowerSave,
}

/// Power-aware state machine & 2 MB DTN router for `Heltec WiFi LoRa 32 V3` / `LilyGO T-Beam Supreme`.
pub struct Esp32PortalController {
    pub router: MeshRouter,
    pub region: RfRegion,
    pub wifi_state: PortalWifiState,
}

impl Esp32PortalController {
    pub fn new(hw_efuse_seed: [u8; 32], alias: &str, region: RfRegion) -> Self {
        let id = IdentityKeypair::from_seed(hw_efuse_seed);
        let caps = AnnouncePayload::CAP_REPEATER
            | AnnouncePayload::CAP_DTN_MAILBOX
            | AnnouncePayload::CAP_CAPTIVE_PORTAL;
        let mut router = MeshRouter::new(id, alias, caps, 2 * 1024 * 1024, 1024);
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_GATT, TransportClass::LocalPersonal);
        router.add_interface(IFACE_WIFI_PORTAL, TransportClass::HighBandwidthMesh);

        Self {
            router,
            region,
            wifi_state: PortalWifiState::SleepingPowerSave,
        }
    }

    /// Evaluates VBUS voltage, physical wake button press, and active client count to control ESP32-S3 Wi-Fi AP power.
    pub fn update_power_policy(
        &mut self,
        vbus_mv: u16,
        wake_button_pressed: bool,
        connected_wifi_clients: u8,
        now_ms: u64,
    ) -> PortalWifiState {
        if vbus_mv >= 4600 {
            self.wifi_state = PortalWifiState::AlwaysOnExternalPower;
            return self.wifi_state;
        }

        if wake_button_pressed {
            self.wifi_state = PortalWifiState::ButtonWoken {
                sleep_at_ms: now_ms + BATTERY_PORTAL_WAKE_MS,
            };
            return self.wifi_state;
        }

        match self.wifi_state {
            PortalWifiState::AlwaysOnExternalPower => {
                // External power just dropped! Give 15-minute grace window before sleeping Wi-Fi AP.
                self.wifi_state = PortalWifiState::ButtonWoken {
                    sleep_at_ms: now_ms + BATTERY_PORTAL_WAKE_MS,
                };
            }
            PortalWifiState::ButtonWoken { sleep_at_ms } => {
                if connected_wifi_clients > 0 {
                    // Extend wake window while an emergency bystander is actively messaging!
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

    pub const fn wifi_ap_enabled(&self) -> bool {
        !matches!(self.wifi_state, PortalWifiState::SleepingPowerSave)
    }
}
