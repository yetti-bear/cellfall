#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use hal_sx1262::{RadioError, RfRegion, Sx1262Radio};
use mesh_core::airtime::{recommend_lora_profile, LoRaModulation};
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{WireFrame, LORA_MAX_FRAME_LEN};
use mesh_core::TransportClass;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_NUS: InterfaceId = InterfaceId(1);

/// Battery & solar telemetry sampled from RAK19007 / nRF52840 SAADC + NTC thermistor.
#[derive(Debug, Clone, Copy)]
pub struct SolarTelemetry {
    pub lifepo4_mv: u16,
    pub solar_input_mv: u16,
    pub temp_celsius: i8,
}

impl SolarTelemetry {
    /// LiFePO4 cold-weather charge protection: block solar charging below 0°C while continuing discharge down to -20°C!
    pub const fn allow_charging(&self) -> bool {
        self.temp_celsius >= 1 && self.lifepo4_mv < 3650
    }

    /// Low-voltage load-shedding threshold (preserve deep-reserve for P0 SOS only below 3.05V).
    pub const fn critical_reserve_mode(&self) -> bool {
        self.lifepo4_mv < 3050
    }
}

/// Hardware-independent async repeater & DTN mailbox task instantiated by the `embassy-nrf` board runner
/// on `RAK4631 (nRF52840 + SX1262)` and `Seeed XIAO nRF52840 + Wio-SX1262`.
pub struct SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1>,
    pub router: MeshRouter,
    current_mod: LoRaModulation,
}

impl<SPI, NRST, BUSY, DIO1, SpiE, PinE> SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
{
    /// Constructs a 256 KB flash-backed DTN solar repeater (~9.5 mA continuous RX duty-cycle draw).
    pub fn new(
        device_hw_seed: [u8; 32],
        alias: &str,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        region: RfRegion,
    ) -> Self {
        let id = IdentityKeypair::from_seed(device_hw_seed);
        let caps = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;
        let mut router = MeshRouter::new(id, alias, caps, 262_144, 512);
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_NUS, TransportClass::LocalPersonal);

        let current_mod = LoRaModulation::URBAN_SF9_250K;
        let radio = Sx1262Radio::new(spi, nrst, busy, dio1, region, current_mod);
        Self {
            radio,
            router,
            current_mod,
        }
    }

    pub async fn boot(&mut self, default_channel_slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        self.radio.init(default_channel_slot).await
    }

    /// Processes one duty-cycled SX1262 LoRa receive & directed-forward tick, returning any frames
    /// destined for connected local BLE GATT clients.
    pub async fn step_lora_cycle(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
    ) -> Result<Vec<WireFrame>, RadioError<SpiE, PinE>> {
        let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
        let meta = self.radio.receive_duty_cycle(&mut rx_buf).await?;

        let mut ble_egress = Vec::new();
        if let Ok(frame) = WireFrame::decode(&rx_buf[..meta.len]) {
            // In deep battery reserve (<3.05V after 10+ sunless days), only forward P0 life-safety SOS!
            if telemetry.critical_reserve_mode()
                && frame.header.qos != mesh_core::wire::QoSClass::P0Sos
            {
                return Ok(ble_egress);
            }

            let actions =
                self.router
                    .handle_incoming(IFACE_LORA_SUBGHZ, None, meta.snr_db, frame, now_ms);
            for act in actions {
                if let RouterAction::Transmit {
                    interface_id,
                    frame: out_f,
                    ..
                } = act
                {
                    if interface_id == IFACE_LORA_SUBGHZ {
                        if let Ok(raw) = out_f.encode() {
                            let _ = self.radio.transmit_frame(&raw).await;
                        }
                    } else if interface_id == IFACE_BLE_NUS {
                        ble_egress.push(out_f);
                    }
                }
            }
        }

        // Periodically adapt SF9 (urban dense) <-> SF11 (sparse long-range) based on live neighbor SNR.
        let active_peers = self.router.routes().len();
        let next_mod = recommend_lora_profile(self.current_mod, active_peers, meta.snr_db);
        if next_mod != self.current_mod {
            self.current_mod = next_mod;
            self.router.airtime.modulation = next_mod;
            let _ = self.radio.apply_modulation(next_mod).await;
        }

        Ok(ble_egress)
    }
}
