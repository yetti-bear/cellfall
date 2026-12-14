#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use hal_sx1262::{HostNoopDelay, RadioError, RfRegion, Sx1262Radio};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::dtn::DEFAULT_TTL_SECONDS;
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{Millis, QoSClass, WireFrame, LORA_MAX_FRAME_LEN};
use mesh_core::TransportClass;

use crate::board_rak4631::QspiDtnRing;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_NUS: InterfaceId = InterfaceId(1);

/// Bounded in-SRAM DTN mailbox footprint (`16 KiB` << `256 KiB` nRF52840 SRAM, `D-03`);
/// overflow custody frames spill into `QspiDtnRing` (`MX25R1635F` QSPI NOR flash).
pub const NRF52_SRAM_DTN_BUDGET_BYTES: usize = 16 * 1024;
/// Periodic repeater route-announcement interval (`15 minutes`, well within 2.0% LoRa announce cap, `B-02`).
pub const REPEATER_ANNOUNCE_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Bounded RX slice timeout (`2,500 ms`) so `poll_timers` and periodic `originate_announce` always run (`B-02`).
pub const LORA_RX_SLICE_TIMEOUT_MS: u32 = 2_500;

/// Battery & solar telemetry sampled from nRF52840 SAADC + NTC thermistor.
#[derive(Debug, Clone, Copy)]
pub struct SolarTelemetry {
    pub lifepo4_mv: u16,
    pub solar_input_mv: u16,
    pub temp_celsius: i8,
}

impl SolarTelemetry {
    /// Cold-weather LiFePO4 charge threshold (`>= +3°C` initial enable; Schmitt hysteresis in `Rak4631PowerRails`).
    pub const fn allow_charging(&self) -> bool {
        self.temp_celsius >= 3 && self.lifepo4_mv < 3600
    }

    /// Low-voltage load-shedding threshold (preserve deep-reserve for P0 SOS only below 3.05V).
    pub const fn critical_reserve_mode(&self) -> bool {
        self.lifepo4_mv < 3050
    }
}

/// Hardware-independent async repeater & QSPI-backed DTN mailbox task for `RAK4631 (nRF52840 + SX1262)`.
pub struct SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, DELAY = HostNoopDelay> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY>,
    pub router: MeshRouter,
    pub qspi_overflow: QspiDtnRing<64>,
    last_announce_ms: Option<u64>,
}

impl<SPI, NRST, BUSY, DIO1, SpiE, PinE>
    SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, HostNoopDelay>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
{
    pub fn new(
        device_hw_seed: [u8; 32],
        alias: &str,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        region: RfRegion,
    ) -> Self {
        Self::new_with_delay(
            device_hw_seed,
            alias,
            spi,
            nrst,
            busy,
            dio1,
            HostNoopDelay,
            region,
        )
    }
}

impl<SPI, NRST, BUSY, DIO1, DELAY, SpiE, PinE>
    SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, DELAY>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
    DELAY: DelayNs,
{
    /// Constructs a `16 KiB` SRAM + `MX25R1635F` QSPI-overflow DTN solar repeater synchronized on
    /// FCC Part 15.247 `500 kHz` DTS (`DTS_SF9_500K` on US915/AU915, `URBAN_SF9_250K` on EU868, `D-04`/`D-06`).
    pub fn new_with_delay(
        device_hw_seed: [u8; 32],
        alias: &str,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        delay: DELAY,
        region: RfRegion,
    ) -> Self {
        let id = IdentityKeypair::from_seed(device_hw_seed);
        let caps = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;
        let mut router = MeshRouter::new(id, alias, caps, NRF52_SRAM_DTN_BUDGET_BYTES, 256);
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_NUS, TransportClass::LocalPersonal);

        let modulation = match region {
            RfRegion::Us915 | RfRegion::Au915 => LoRaModulation::DTS_SF9_500K,
            RfRegion::Eu868 => LoRaModulation::URBAN_SF9_250K,
        };
        router.airtime.modulation = modulation;

        let radio = Sx1262Radio::new_with_delay(spi, nrst, busy, dio1, delay, region, modulation);
        Self {
            radio,
            router,
            qspi_overflow: QspiDtnRing::new(),
            last_announce_ms: None,
        }
    }

    pub async fn boot(&mut self, default_channel_slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        self.radio.init(default_channel_slot).await
    }

    /// Flushes any SRAM-evicted DTN custody frames into checksummed 256-byte QSPI NOR-flash slots (`D-03`).
    pub fn drain_qspi_spill(&mut self, now_s: u64) -> usize {
        let mut spilled = 0usize;
        while let Some(evicted) = self.router.qspi_spill_queue.pop_front() {
            if let Ok(raw) = evicted.encode() {
                let expires = (now_s.saturating_add(DEFAULT_TTL_SECONDS)).min(u32::MAX as u64) as u32;
                if self
                    .qspi_overflow
                    .append_overflow(evicted.header.qos as u8, expires, &raw)
                {
                    spilled += 1;
                }
            }
        }
        spilled
    }

    /// Services opportunistic fallback timers (`poll_timers`) and periodic signed `originate_announce` beacons (`B-02`).
    pub async fn service_timers_and_announce(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
        ble_egress: &mut Vec<WireFrame>,
    ) {
        let now_s = now_ms / 1000;
        let timer_actions = self.router.poll_timers(Millis(now_ms));
        self.dispatch_actions(timer_actions, ble_egress).await;

        let should_announce = !telemetry.critical_reserve_mode()
            && match self.last_announce_ms {
                None => true,
                Some(prev_ms) => now_ms.saturating_sub(prev_ms) >= REPEATER_ANNOUNCE_INTERVAL_MS,
            };
        if should_announce {
            self.last_announce_ms = Some(now_ms);
            let ann_actions = self.router.originate_announce(now_s);
            self.dispatch_actions(ann_actions, ble_egress).await;
        }
        self.drain_qspi_spill(now_s);
    }

    async fn dispatch_actions(
        &mut self,
        actions: Vec<RouterAction>,
        ble_egress: &mut Vec<WireFrame>,
    ) {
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

    /// Processes one bounded LoRa receive + timer/announce tick (`B-02`, `D-02`..`D-06`),
    /// returning any frames destined for connected local BLE GATT clients.
    pub async fn step_lora_cycle(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
    ) -> Result<Vec<WireFrame>, RadioError<SpiE, PinE>> {
        let mut ble_egress = Vec::new();
        self.service_timers_and_announce(now_ms, telemetry, &mut ble_egress)
            .await;

        let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
        match self
            .radio
            .receive_bounded(LORA_RX_SLICE_TIMEOUT_MS, &mut rx_buf)
            .await
        {
            Ok(meta) => {
                if let Ok(frame) = WireFrame::decode(&rx_buf[..meta.len]) {
                    if !(telemetry.critical_reserve_mode()
                        && frame.header.qos != QoSClass::P0Sos)
                    {
                        let actions = self.router.handle_incoming(
                            IFACE_LORA_SUBGHZ,
                            None,
                            meta.snr_db,
                            frame,
                            Millis(now_ms),
                        );
                        self.dispatch_actions(actions, &mut ble_egress).await;
                        self.drain_qspi_spill(now_ms / 1000);
                    }
                }
                Ok(ble_egress)
            }
            Err(RadioError::Timeout) => Ok(ble_egress),
            Err(e) => Err(e),
        }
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
    fn rak4631_schmitt_cold_charge_500khz_dts_16k_dtn_qspi_spill_and_uf2_work() {
        let mut rails = Rak4631PowerRails::new(MockPin::default(), MockPin::default());
        rails.enable_rf_switch().unwrap();
        assert!(rails.ant_sw_pwr.high);

        // Schmitt-trigger cold-charge hysteresis: +2C from cold start stays OFF until >= +3C!
        let chilly = SolarTelemetry {
            lifepo4_mv: 3300,
            solar_input_mv: 5100,
            temp_celsius: 2,
        };
        assert!(!rails.apply_solar_charge_policy(chilly).unwrap());
        assert!(!rails.charge_enable_gate.high);

        // >= +3C enables charging:
        let warm_enough = SolarTelemetry {
            lifepo4_mv: 3320,
            solar_input_mv: 5100,
            temp_celsius: 4,
        };
        assert!(rails.apply_solar_charge_policy(warm_enough).unwrap());
        assert!(rails.charge_enable_gate.high);

        // Once charging is ON, +2C keeps charging ON without chatter until < +1C!
        assert!(rails.apply_solar_charge_policy(chilly).unwrap());
        assert!(rails.charge_enable_gate.high);

        let subzero = SolarTelemetry {
            lifepo4_mv: 3280,
            solar_input_mv: 5100,
            temp_celsius: 0,
        };
        assert!(!rails.apply_solar_charge_policy(subzero).unwrap());
        assert!(!rails.charge_enable_gate.high);

        // SAADC 12-bit voltage divider
        let mv = saadc_12bit_to_lifepo4_mv(2635);
        assert!((3320..=3360).contains(&mv));

        // QSPI DTN ring overflow & bit-rot checksum
        let mut ring: QspiDtnRing<4> = QspiDtnRing::new();
        assert!(ring.append_overflow(0, 1_900_000_000, &[0x42; 72]));
        assert_eq!(ring.len(), 1);
        let (qos, exp, body) = QspiDtnSlot::decode_slot(&ring.slots[0]).unwrap();
        assert_eq!(qos, 0);
        assert_eq!(exp, 1_900_000_000);
        assert_eq!(body.len(), 72);
        ring.slots[0][18] ^= 0xFF;
        assert!(QspiDtnSlot::decode_slot(&ring.slots[0]).is_none());

        // UF2 block framing
        let mut uf2_blk = [0u8; 512];
        uf2::encode_uf2_block(uf2::RAK4631_APP_FLASH_BASE, 0, 1, b"CELLFALL", &mut uf2_blk);
        assert_eq!(&uf2_blk[0..4], &0x0A32_4655u32.to_le_bytes());
        assert_eq!(&uf2_blk[28..32], &0xADA5_2840u32.to_le_bytes());
        assert_eq!(&uf2_blk[508..512], &0x0AB1_6F30u32.to_le_bytes());
    }
}
