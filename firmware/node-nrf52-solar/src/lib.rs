#![cfg_attr(not(test), no_std)]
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

pub mod board_rak4631;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_rak4631::*;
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

    #[test]
    fn rak4631_ant_sw_pwr_lifepo4_cold_charge_qspi_dtn_and_uf2_blocks_work() {
        // 1. P1.05 SKY13373 RF switch + LiFePO4 < +1C cold-charge cutoff
        let mut rails = Rak4631PowerRails::new(MockPin::default(), MockPin::default());
        rails.enable_rf_switch().unwrap();
        assert!(rails.ant_sw_pwr.high, "P1.05 LORA_ANT_SW_PWR must be HIGH on RAK4631");

        let subzero = SolarTelemetry {
            lifepo4_mv: 3280,
            solar_input_mv: 5100,
            temp_celsius: -4,
        };
        assert!(!rails.apply_solar_charge_policy(subzero).unwrap());
        assert!(!rails.charge_enable_gate.high);

        let mild_winter = SolarTelemetry {
            lifepo4_mv: 3320,
            solar_input_mv: 5100,
            temp_celsius: 4,
        };
        assert!(rails.apply_solar_charge_policy(mild_winter).unwrap());
        assert!(rails.charge_enable_gate.high);

        // 2. SAADC 12-bit LiFePO4 voltage divider (~2635/4095 -> ~1930 mV * 1.73 = ~3338 mV)
        let mv = saadc_12bit_to_lifepo4_mv(2635);
        assert!((3320..=3360).contains(&mv), "expected ~3.34V LiFePO4, got {mv} mV");

        // 3. MX25R1635F QSPI NOR-flash 256-byte DTN slot roundtrip + bit-rot detection
        let mut slot = [0u8; QspiDtnSlot::SLOT_BYTES];
        let sample_frame = [0x41u8; 64];
        assert!(QspiDtnSlot::encode_slot(0, 1_900_000_000, &sample_frame, &mut slot));
        let (qos, exp, decoded) = QspiDtnSlot::decode_slot(&slot).unwrap();
        assert_eq!(qos, 0);
        assert_eq!(exp, 1_900_000_000);
        assert_eq!(decoded, &sample_frame);
        slot[20] ^= 0xFF;
        assert!(QspiDtnSlot::decode_slot(&slot).is_none(), "corrupted flash slot must fail checksum");

        // 4. 512-byte Adafruit nRF52840 UF2 bootloader block (Family 0xADA52840, Base 0x26000)
        let mut uf2_blk = [0u8; 512];
        uf2::encode_uf2_block(uf2::RAK4631_APP_FLASH_BASE, 0, 1, b"CELLFALL", &mut uf2_blk);
        assert_eq!(&uf2_blk[0..4], &0x0A32_4655u32.to_le_bytes());
        assert_eq!(&uf2_blk[28..32], &0xADA5_2840u32.to_le_bytes());
        assert_eq!(&uf2_blk[32..40], b"CELLFALL");
        assert_eq!(&uf2_blk[508..512], &0x0AB1_6F30u32.to_le_bytes());
    }
}
