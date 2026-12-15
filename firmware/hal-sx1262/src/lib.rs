#![no_std]
#![forbid(unsafe_code)]

use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::{Operation, SpiDevice};
use mesh_core::airtime::LoRaModulation;
use mesh_core::wire::LORA_MAX_FRAME_LEN;

/// Semtech SX1262 SPI Command Opcodes & Errata Registers (Datasheet Rev 2.1 §13 & §15).
pub mod opcodes {
    pub const CLEAR_IRQ_STATUS: u8 = 0x02;
    pub const CLEAR_DEVICE_ERRORS: u8 = 0x07;
    pub const SET_DIO_IRQ_PARAMS: u8 = 0x08;
    pub const WRITE_REGISTER: u8 = 0x0D;
    pub const WRITE_BUFFER: u8 = 0x0E;
    pub const GET_IRQ_STATUS: u8 = 0x12;
    pub const GET_RX_BUFFER_STATUS: u8 = 0x13;
    pub const GET_PACKET_STATUS: u8 = 0x14;
    pub const GET_DEVICE_ERRORS: u8 = 0x17;
    pub const READ_REGISTER: u8 = 0x1D;
    pub const READ_BUFFER: u8 = 0x1E;
    pub const SET_STANDBY: u8 = 0x80;
    pub const SET_RX: u8 = 0x82;
    pub const SET_TX: u8 = 0x83;
    pub const SET_RF_FREQUENCY: u8 = 0x86;
    pub const SET_CAD_PARAMS: u8 = 0x88;
    pub const CALIBRATE: u8 = 0x89;
    pub const SET_PACKET_TYPE: u8 = 0x8A;
    pub const SET_MODULATION_PARAMS: u8 = 0x8B;
    pub const SET_PACKET_PARAMS: u8 = 0x8C;
    pub const SET_TX_PARAMS: u8 = 0x8E;
    pub const SET_BUFFER_BASE_ADDRESS: u8 = 0x8F;
    pub const SET_RX_DUTY_CYCLE: u8 = 0x94;
    pub const SET_PA_CONFIG: u8 = 0x95;
    pub const SET_REGULATOR_MODE: u8 = 0x96;
    pub const SET_DIO3_AS_TCXO_CTRL: u8 = 0x97;
    pub const CALIBRATE_IMAGE: u8 = 0x98;
    pub const SET_DIO2_AS_RF_SWITCH_CTRL: u8 = 0x9D;
    pub const SET_CAD: u8 = 0xC5;

    /// Semtech SX1262 Errata §15.1: 500 kHz LoRa BW Sensitivity Optimization register.
    pub const REG_TX_MODULATION: u16 = 0x0889;
    /// Semtech SX1262 Datasheet §9.6 Table 9-3: Rx Boosted Gain (`0x96`, `+3 dB` LNA sensitivity, `L-05`).
    pub const REG_RX_GAIN: u16 = 0x08AC;
    pub const RX_BOOSTED_GAIN_VAL: u8 = 0x96;
    /// Semtech SX1262 Errata §15.2: Better Resistance to Antenna Mismatch PA clamp register.
    pub const REG_TX_CLAMP_CONFIG: u16 = 0x08D8;
}

pub const IRQ_TX_DONE: u16 = 1 << 0;
pub const IRQ_RX_DONE: u16 = 1 << 1;
pub const IRQ_PREAMBLE_DETECTED: u16 = 1 << 2;
pub const IRQ_SYNC_WORD_VALID: u16 = 1 << 3;
pub const IRQ_HEADER_VALID: u16 = 1 << 4;
pub const IRQ_HEADER_ERR: u16 = 1 << 5;
pub const IRQ_CRC_ERR: u16 = 1 << 6;
pub const IRQ_CAD_DONE: u16 = 1 << 7;
pub const IRQ_CAD_DETECTED: u16 = 1 << 8;
pub const IRQ_TIMEOUT: u16 = 1 << 9;

/// Zero-cost no-op `DelayNs` adapter available strictly in unit tests (`P2-20`: production
/// firmware must supply a real hardware `DelayNs` timer for `>= 200 us` `NRESET` pulses).
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub struct HostNoopDelay;

#[cfg(test)]
impl DelayNs for HostNoopDelay {
    fn delay_ns(&mut self, _ns: u32) {}
}

/// Sub-GHz unlicensed ISM regulatory region table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfRegion {
    /// FCC Part 15.247 North America (902.0–928.0 MHz, >= 500 kHz DTS channels, max +22 dBm SX1262 PA).
    Us915,
    /// Australia / New Zealand (915.0–928.0 MHz, 500 kHz DTS channels).
    Au915,
    /// ETSI EN 300 220 Europe (869.4–869.65 MHz 250 kHz sub-band `g3`, 10% TX duty cycle, <= 500 mW ERP).
    Eu868,
}

impl RfRegion {
    /// Maps RF hardware region to `mesh_core` regulatory airtime & duty-cycle enforcement (`P2-40`).
    pub const fn regulatory_region(self) -> mesh_core::airtime::RegulatoryRegion {
        match self {
            Self::Us915 | Self::Au915 => mesh_core::airtime::RegulatoryRegion::Us915FccDts,
            Self::Eu868 => mesh_core::airtime::RegulatoryRegion::Eu868EtsiG3,
        }
    }

    /// Computes deterministic channel center frequency in Hz from a slot index (`D-04`, `D-06`),
    /// preserving `>= 500 kHz` guard from ISM band edges for `500 kHz` DTS channels.
    pub const fn channel_freq_hz(self, slot: u8) -> u32 {
        match self {
            Self::Us915 => {
                let idx = (slot % 48) as u32;
                902_750_000 + (idx * 500_000)
            }
            Self::Au915 => {
                let idx = (slot % 23) as u32;
                915_750_000 + (idx * 500_000)
            }
            Self::Eu868 => 869_525_000,
        }
    }

    pub const fn image_cal_bytes(self) -> (u8, u8) {
        match self {
            Self::Us915 | Self::Au915 => (0xE1, 0xE9),
            Self::Eu868 => (0xD7, 0xDB),
        }
    }

    pub const fn max_sx1262_tx_dbm(self) -> i8 {
        match self {
            Self::Us915 | Self::Au915 => 22,
            Self::Eu868 => 22,
        }
    }
}

/// Converts frequency in Hz to Semtech SX1262 32 MHz XTAL PLL step register (`freq * 2^25 / 32e6`).
pub const fn freq_hz_to_pll_steps(freq_hz: u32) -> u32 {
    (((freq_hz as u64) << 25) / 32_000_000) as u32
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxMetadata {
    pub len: usize,
    pub rssi_dbm: i16,
    pub snr_db: i8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioError<SpiE, PinE> {
    Spi(SpiE),
    Pin(PinE),
    ChannelBusyCadDetected,
    CrcError,
    Timeout,
    FrameTooLarge,
    DeviceFault(u16),
}

/// Portable `#![no_std]` async Semtech SX1262 driver for `nRF52840` (`RAK4631`) and `ESP32-S3` (`Heltec V3`),
/// implementing full Semtech Rev 2.1 datasheet bring-up and Errata §15.1 / §15.2 workarounds (`D-07`, `D-08`, `P2-20`, `L-05`).
pub struct Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY> {
    spi: SPI,
    nrst: NRST,
    busy: BUSY,
    dio1: DIO1,
    delay: DELAY,
    region: RfRegion,
    modulation: LoRaModulation,
}

impl<SPI, NRST, BUSY, DIO1, DELAY, SpiE, PinE> Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
    DELAY: DelayNs,
{
    pub fn new_with_delay(
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        delay: DELAY,
        region: RfRegion,
        modulation: LoRaModulation,
    ) -> Self {
        Self {
            spi,
            nrst,
            busy,
            dio1,
            delay,
            region,
            modulation,
        }
    }

    pub const fn modulation(&self) -> LoRaModulation {
        self.modulation
    }

    pub const fn spi(&self) -> &SPI {
        &self.spi
    }

    pub fn delay_mut(&mut self) -> &mut DELAY {
        &mut self.delay
    }

    async fn wait_ready(&mut self) -> Result<(), RadioError<SpiE, PinE>> {
        self.busy.wait_for_low().await.map_err(RadioError::Pin)
    }

    async fn read_register(&mut self, addr: u16) -> Result<u8, RadioError<SpiE, PinE>> {
        let a = addr.to_be_bytes();
        let mut cmd = [opcodes::READ_REGISTER, a[0], a[1], 0x00, 0x00];
        self.wait_ready().await?;
        self.spi
            .transaction(&mut [Operation::TransferInPlace(&mut cmd)])
            .await
            .map_err(RadioError::Spi)?;
        Ok(cmd[4])
    }

    async fn write_register(&mut self, addr: u16, val: u8) -> Result<(), RadioError<SpiE, PinE>> {
        let a = addr.to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::WRITE_REGISTER, a[0], a[1], val])
            .await
            .map_err(RadioError::Spi)
    }

    /// Reads the 16-bit SX1262 `OpError` flags via `GetDeviceErrors` (`0x17`, Datasheet §13.6.1, `L-05`, `M-15`).
    /// Bits `0..8` indicate `RC64K_CALIB_ERR`, `RC13M_CALIB_ERR`, `PLL_CALIB_ERR`, `ADC_CALIB_ERR`,
    /// `IMG_CALIB_ERR`, `XOSC_START_ERR`, `PLL_LOCK_ERR`, or `PA_RAMP_ERR`.
    pub async fn get_device_errors(&mut self) -> Result<u16, RadioError<SpiE, PinE>> {
        let mut cmd = [opcodes::GET_DEVICE_ERRORS, 0x00, 0x00, 0x00];
        self.wait_ready().await?;
        self.spi
            .transaction(&mut [Operation::TransferInPlace(&mut cmd)])
            .await
            .map_err(RadioError::Spi)?;
        Ok(u16::from_be_bytes([cmd[2], cmd[3]]))
    }

    pub async fn clear_device_errors(&mut self) -> Result<(), RadioError<SpiE, PinE>> {
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::CLEAR_DEVICE_ERRORS, 0x00, 0x00])
            .await
            .map_err(RadioError::Spi)
    }

    /// Full Semtech SX1262 Rev 2.1 datasheet + Errata §15.1 & §15.2 hardware bring-up (`D-07`, `L-05`):
    pub async fn init(&mut self, default_slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        self.nrst.set_low().map_err(RadioError::Pin)?;
        self.delay.delay_us(200);
        self.nrst.set_high().map_err(RadioError::Pin)?;
        self.delay.delay_us(150);
        self.wait_ready().await?;

        // 1. STDBY_RC
        self.spi
            .write(&[opcodes::SET_STANDBY, 0x00])
            .await
            .map_err(RadioError::Spi)?;

        // 2. Enable internal DC-DC buck regulator (0x01) instead of LDO default!
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_REGULATOR_MODE, 0x01])
            .await
            .map_err(RadioError::Spi)?;

        // 3. DIO3 as 1.8V TCXO supply (5ms startup delay = 320 * 15.625us = 0x000140)
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_DIO3_AS_TCXO_CTRL, 0x02, 0x00, 0x01, 0x40])
            .await
            .map_err(RadioError::Spi)?;

        // 4. Mandatory post-TCXO full block calibration + GetDeviceErrors / ClearDeviceErrors (`L-05`)
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::CALIBRATE, 0x7F])
            .await
            .map_err(RadioError::Spi)?;
        let _ = self.get_device_errors().await?;
        self.clear_device_errors().await?;

        // 5. Regional ISM image rejection calibration (902-928 MHz -> 0xE1, 0xE9)
        let (im1, im2) = self.region.image_cal_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::CALIBRATE_IMAGE, im1, im2])
            .await
            .map_err(RadioError::Spi)?;

        // 6. DIO2 automatic RF TX/RX switch
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_DIO2_AS_RF_SWITCH_CTRL, 0x01])
            .await
            .map_err(RadioError::Spi)?;

        // 7. PacketType = LoRa (0x01) & FIFO base addresses
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_PACKET_TYPE, 0x01])
            .await
            .map_err(RadioError::Spi)?;
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_BUFFER_BASE_ADDRESS, 0x00, 0x00])
            .await
            .map_err(RadioError::Spi)?;

        // 8. Enable Rx Boosted Gain (`0x08AC = 0x96`, `+3 dB` LNA sensitivity, `L-05` / `P2-30`)
        //    and Semtech SX1262 Errata §15.2 PA Over-Voltage Clamp Protection (`0x08D8 |= 0x1E`)!
        self.write_register(opcodes::REG_RX_GAIN, opcodes::RX_BOOSTED_GAIN_VAL)
            .await?;
        let clamp = self.read_register(opcodes::REG_TX_CLAMP_CONFIG).await?;
        self.write_register(opcodes::REG_TX_CLAMP_CONFIG, clamp | 0x1E)
            .await?;

        // 9. SX1262 optimal +22 dBm PA config: paDutyCycle=0x04, hpMax=0x07, deviceSel=0x00, paLut=0x01
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01])
            .await
            .map_err(RadioError::Spi)?;
        let dbm = self.region.max_sx1262_tx_dbm() as u8;
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_TX_PARAMS, dbm, 0x04])
            .await
            .map_err(RadioError::Spi)?;

        self.set_channel(default_slot).await?;
        self.apply_modulation(self.modulation).await?;
        let post_err = self.get_device_errors().await?;
        // Fail bring-up if PLL_LOCK_ERR (bit 6) or PA_RAMP_ERR (bit 8) persists after clear (`M-15`).
        if (post_err & ((1 << 6) | (1 << 8))) != 0 {
            return Err(RadioError::DeviceFault(post_err));
        }
        Ok(())
    }

    pub async fn set_channel(&mut self, slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        let freq_hz = self.region.channel_freq_hz(slot);
        let steps = freq_hz_to_pll_steps(freq_hz).to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_RF_FREQUENCY,
                steps[0],
                steps[1],
                steps[2],
                steps[3],
            ])
            .await
            .map_err(RadioError::Spi)
    }

    pub async fn apply_modulation(
        &mut self,
        m: LoRaModulation,
    ) -> Result<(), RadioError<SpiE, PinE>> {
        self.modulation = m;
        let bw_reg = match m.bandwidth_hz {
            125_000 => 0x04,
            250_000 => 0x05,
            500_000 => 0x06,
            _ => 0x06,
        };
        let cr_reg = m.coding_rate_denom.saturating_sub(4).clamp(1, 4);
        let ldro = u8::from(m.low_data_rate_opt);
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_MODULATION_PARAMS,
                m.spreading_factor,
                bw_reg,
                cr_reg,
                ldro,
            ])
            .await
            .map_err(RadioError::Spi)?;

        // Semtech SX1262 Errata §15.1: Clear bit 2 of RegTxModulation (0x0889) for 500 kHz LoRa BW,
        // or set bit 2 for < 500 kHz BW (`D-07`).
        let tx_mod = self.read_register(opcodes::REG_TX_MODULATION).await?;
        let patched = if m.bandwidth_hz == 500_000 {
            tx_mod & !0x04
        } else {
            tx_mod | 0x04
        };
        self.write_register(opcodes::REG_TX_MODULATION, patched)
            .await
    }

    /// Forces the SX1262 back to `STDBY_RC` (`0x80, 0x00`) after an unexpected DIO1 guard timeout.
    pub async fn enter_standby(&mut self) -> Result<(), RadioError<SpiE, PinE>> {
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_STANDBY, 0x00])
            .await
            .map_err(RadioError::Spi)
    }

    /// Runs hardware Channel Activity Detection (4-symbol LoRa CAD) prior to transmitting!
    pub async fn channel_clear_cad(&mut self) -> Result<bool, RadioError<SpiE, PinE>> {
        self.clear_irq(0xFFFF).await?;
        let irq_mask = (IRQ_CAD_DONE | IRQ_CAD_DETECTED | IRQ_TIMEOUT).to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_DIO_IRQ_PARAMS,
                irq_mask[0],
                irq_mask[1],
                irq_mask[0],
                irq_mask[1],
                0,
                0,
                0,
                0,
            ])
            .await
            .map_err(RadioError::Spi)?;
        let peak = self.modulation.spreading_factor + 13;
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_CAD_PARAMS, 0x02, peak, 10, 0x00, 0, 0, 0])
            .await
            .map_err(RadioError::Spi)?;
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_CAD])
            .await
            .map_err(RadioError::Spi)?;

        self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
        let irq = self.read_irq().await?;
        self.clear_irq(0xFFFF).await?;
        if (irq & IRQ_TIMEOUT) != 0 || (irq & IRQ_CAD_DONE) == 0 {
            let _ = self.enter_standby().await;
            return Err(RadioError::Timeout);
        }
        Ok((irq & IRQ_CAD_DETECTED) == 0)
    }

    /// Transmits a CellFall™ wire frame (`<= 220 bytes`, `ToA <= 285 ms < 400 ms` FCC §15.247) after CAD check.
    pub async fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), RadioError<SpiE, PinE>> {
        if frame.is_empty() || frame.len() > LORA_MAX_FRAME_LEN {
            return Err(RadioError::FrameTooLarge);
        }
        if !self.channel_clear_cad().await? {
            return Err(RadioError::ChannelBusyCadDetected);
        }

        let pre = self.modulation.preamble_symbols.to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_PACKET_PARAMS,
                pre[0],
                pre[1],
                0x00,
                frame.len() as u8,
                0x01,
                0x00,
            ])
            .await
            .map_err(RadioError::Spi)?;

        let mut tx_cmd = [0u8; 2 + LORA_MAX_FRAME_LEN];
        tx_cmd[0] = opcodes::WRITE_BUFFER;
        tx_cmd[1] = 0x00;
        tx_cmd[2..2 + frame.len()].copy_from_slice(frame);
        self.wait_ready().await?;
        self.spi
            .write(&tx_cmd[..2 + frame.len()])
            .await
            .map_err(RadioError::Spi)?;

        self.clear_irq(0xFFFF).await?;
        let mask = (IRQ_TX_DONE | IRQ_TIMEOUT).to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_DIO_IRQ_PARAMS,
                mask[0],
                mask[1],
                mask[0],
                mask[1],
                0,
                0,
                0,
                0,
            ])
            .await
            .map_err(RadioError::Spi)?;

        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_TX, 0x00, 0xFA, 0x00])
            .await
            .map_err(RadioError::Spi)?;

        self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
        let irq = self.read_irq().await?;
        self.clear_irq(0xFFFF).await?;
        if (irq & IRQ_TIMEOUT) != 0 || (irq & IRQ_TX_DONE) == 0 {
            let _ = self.enter_standby().await;
            Err(RadioError::Timeout)
        } else {
            Ok(())
        }
    }

    /// Enters Semtech AN1200.36 preamble-matched RX Duty-Cycle mode (`rxPeriod = 6.0 ms`, `sleepPeriod = 6.0 ms`).
    pub async fn receive_duty_cycle(
        &mut self,
        out_buf: &mut [u8; LORA_MAX_FRAME_LEN],
    ) -> Result<RxMetadata, RadioError<SpiE, PinE>> {
        self.configure_rx_packet_params().await?;
        self.clear_irq(0xFFFF).await?;
        let mask = (IRQ_RX_DONE | IRQ_HEADER_ERR | IRQ_CRC_ERR | IRQ_TIMEOUT).to_be_bytes();
        let all_irq = (IRQ_RX_DONE
            | IRQ_PREAMBLE_DETECTED
            | IRQ_SYNC_WORD_VALID
            | IRQ_HEADER_VALID
            | IRQ_HEADER_ERR
            | IRQ_CRC_ERR
            | IRQ_TIMEOUT)
            .to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_DIO_IRQ_PARAMS,
                all_irq[0],
                all_irq[1],
                mask[0],
                mask[1],
                0,
                0,
                0,
                0,
            ])
            .await
            .map_err(RadioError::Spi)?;

        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_RX_DUTY_CYCLE,
                0x00,
                0x01,
                0x80,
                0x00,
                0x01,
                0x80,
            ])
            .await
            .map_err(RadioError::Spi)?;

        self.finish_rx_readout(out_buf).await
    }

    /// Bounded continuous RX slice (`timeout_ms <= 262_000 ms`) using SX1262 hardware `SetRx` RTC timer.
    pub async fn receive_bounded(
        &mut self,
        timeout_ms: u32,
        out_buf: &mut [u8; LORA_MAX_FRAME_LEN],
    ) -> Result<RxMetadata, RadioError<SpiE, PinE>> {
        self.configure_rx_packet_params().await?;
        self.clear_irq(0xFFFF).await?;
        let mask = (IRQ_RX_DONE | IRQ_HEADER_ERR | IRQ_CRC_ERR | IRQ_TIMEOUT).to_be_bytes();
        let all_irq = (IRQ_RX_DONE
            | IRQ_PREAMBLE_DETECTED
            | IRQ_SYNC_WORD_VALID
            | IRQ_HEADER_VALID
            | IRQ_HEADER_ERR
            | IRQ_CRC_ERR
            | IRQ_TIMEOUT)
            .to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_DIO_IRQ_PARAMS,
                all_irq[0],
                all_irq[1],
                mask[0],
                mask[1],
                0,
                0,
                0,
                0,
            ])
            .await
            .map_err(RadioError::Spi)?;

        let steps = (timeout_ms.clamp(10, 260_000).saturating_mul(64)).min(0x00FF_FFFE);
        let sb = steps.to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_RX, sb[1], sb[2], sb[3]])
            .await
            .map_err(RadioError::Spi)?;

        self.finish_rx_readout(out_buf).await
    }

    async fn configure_rx_packet_params(&mut self) -> Result<(), RadioError<SpiE, PinE>> {
        let pre = self.modulation.preamble_symbols.to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_PACKET_PARAMS,
                pre[0],
                pre[1],
                0x00,
                LORA_MAX_FRAME_LEN as u8,
                0x01,
                0x00,
            ])
            .await
            .map_err(RadioError::Spi)
    }

    async fn finish_rx_readout(
        &mut self,
        out_buf: &mut [u8; LORA_MAX_FRAME_LEN],
    ) -> Result<RxMetadata, RadioError<SpiE, PinE>> {
        self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
        let mut irq = self.read_irq().await?;
        // L-13b: If the 2.5s MCU guard woke while a packet preamble/header is actively mid-flight,
        // allow one additional wait cycle (`<= 300 ms` packet ToA) so we never abort an in-flight frame!
        if (irq & (IRQ_RX_DONE | IRQ_TIMEOUT | IRQ_CRC_ERR | IRQ_HEADER_ERR)) == 0
            && (irq & (IRQ_PREAMBLE_DETECTED | IRQ_SYNC_WORD_VALID | IRQ_HEADER_VALID)) != 0
        {
            self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
            irq = self.read_irq().await?;
        }
        self.clear_irq(0xFFFF).await?;
        if (irq & IRQ_TIMEOUT) != 0 {
            return Err(RadioError::Timeout);
        }
        if (irq & (IRQ_CRC_ERR | IRQ_HEADER_ERR)) != 0 {
            return Err(RadioError::CrcError);
        }
        if (irq & IRQ_RX_DONE) == 0 {
            let _ = self.enter_standby().await;
            return Err(RadioError::Timeout);
        }

        let mut rx_stat = [opcodes::GET_RX_BUFFER_STATUS, 0, 0, 0];
        self.wait_ready().await?;
        self.spi
            .transfer_in_place(&mut rx_stat)
            .await
            .map_err(RadioError::Spi)?;
        if rx_stat[2] == 0 {
            return Err(RadioError::CrcError);
        }
        let len = (rx_stat[2] as usize).min(LORA_MAX_FRAME_LEN);
        let offset = rx_stat[3];

        let mut read_buf = [0u8; 3 + LORA_MAX_FRAME_LEN];
        read_buf[0] = opcodes::READ_BUFFER;
        read_buf[1] = offset;
        self.wait_ready().await?;
        self.spi
            .transfer_in_place(&mut read_buf[..3 + len])
            .await
            .map_err(RadioError::Spi)?;
        out_buf[..len].copy_from_slice(&read_buf[3..3 + len]);

        let mut pkt_stat = [opcodes::GET_PACKET_STATUS, 0, 0, 0, 0];
        self.wait_ready().await?;
        self.spi
            .transfer_in_place(&mut pkt_stat)
            .await
            .map_err(RadioError::Spi)?;
        let rssi_dbm = -((pkt_stat[2] as i16) / 2);
        let snr_db = (pkt_stat[3] as i8) / 4;

        Ok(RxMetadata {
            len,
            rssi_dbm,
            snr_db,
        })
    }

    async fn read_irq(&mut self) -> Result<u16, RadioError<SpiE, PinE>> {
        let mut buf = [opcodes::GET_IRQ_STATUS, 0, 0, 0];
        self.wait_ready().await?;
        self.spi
            .transfer_in_place(&mut buf)
            .await
            .map_err(RadioError::Spi)?;
        Ok(u16::from_be_bytes([buf[2], buf[3]]))
    }

    async fn clear_irq(&mut self, mask: u16) -> Result<(), RadioError<SpiE, PinE>> {
        let b = mask.to_be_bytes();
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::CLEAR_IRQ_STATUS, b[0], b[1]])
            .await
            .map_err(RadioError::Spi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us915_500khz_dts_channels_stay_strictly_inside_fcc_part_15_band_with_guard() {
        for slot in 0..64 {
            let hz = RfRegion::Us915.channel_freq_hz(slot);
            // Center frequency +- 250 kHz must stay strictly inside 902.0..=928.0 MHz!
            assert!(
                (902_500_000..=927_500_000).contains(&hz),
                "slot {slot} out of FCC 902-928 MHz 500kHz guard band: {hz}"
            );
        }
        assert_eq!(freq_hz_to_pll_steps(915_000_000), 959_447_040);
        // Verify max 220B LoRa frame ToA on DTS_SF9_500K (16-sym preamble) is < 400 ms FCC dwell limit!
        let max_toa_us = LoRaModulation::DTS_SF9_500K.time_on_air_us(LORA_MAX_FRAME_LEN);
        assert!(
            max_toa_us < 400_000,
            "220B DTS_SF9_500K ToA {max_toa_us} us must be < 400,000 us"
        );
        // Verify Semtech AN1200.36 RX duty-cycle lock invariant: T_preamble > 2*T_rx + T_sleep (18.0 ms)
        let t_sym_us = ((1u64 << 9) * 1_000_000) / 500_000;
        let t_preamble_us =
            (LoRaModulation::DTS_SF9_500K.preamble_symbols as u64) * t_sym_us;
        assert!(
            t_preamble_us + (4 * t_sym_us) > 18_000,
            "Preamble duration must exceed 2*6ms + 6ms = 18ms duty cycle window"
        );
        assert_eq!(
            RfRegion::Eu868.regulatory_region(),
            mesh_core::airtime::RegulatoryRegion::Eu868EtsiG3
        );
    }

    #[tokio::test]
    async fn sx1262_rx_rejects_zero_irq_and_header_err_without_reading_stale_fifo() {
        extern crate std;
        use core::convert::Infallible;

        #[derive(Default)]
        struct MockPin;
        impl embedded_hal::digital::ErrorType for MockPin {
            type Error = Infallible;
        }
        impl OutputPin for MockPin {
            fn set_low(&mut self) -> Result<(), Infallible> {
                Ok(())
            }
            fn set_high(&mut self) -> Result<(), Infallible> {
                Ok(())
            }
        }
        impl Wait for MockPin {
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

        struct MockSpi {
            next_irq: u16,
            saw_read_buffer: bool,
            saw_standby: bool,
        }
        impl embedded_hal_async::spi::ErrorType for MockSpi {
            type Error = Infallible;
        }
        impl SpiDevice for MockSpi {
            async fn transaction(
                &mut self,
                operations: &mut [Operation<'_, u8>],
            ) -> Result<(), Infallible> {
                for op in operations {
                    match op {
                        Operation::Write(w) => {
                            if w.first().copied() == Some(opcodes::SET_STANDBY) {
                                self.saw_standby = true;
                            }
                            if w.first().copied() == Some(opcodes::READ_BUFFER) {
                                self.saw_read_buffer = true;
                            }
                        }
                        Operation::TransferInPlace(buf) => {
                            if buf.first().copied() == Some(opcodes::GET_IRQ_STATUS) && buf.len() >= 4 {
                                let b = self.next_irq.to_be_bytes();
                                buf[2] = b[0];
                                buf[3] = b[1];
                            }
                            if buf.first().copied() == Some(opcodes::READ_BUFFER) {
                                self.saw_read_buffer = true;
                            }
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        // 1. Software DIO1 guard timeout (`irq == 0`): must force SET_STANDBY and return Timeout without READ_BUFFER!
        let mut radio = Sx1262Radio::new_with_delay(
            MockSpi {
                next_irq: 0,
                saw_read_buffer: false,
                saw_standby: false,
            },
            MockPin,
            MockPin,
            MockPin,
            HostNoopDelay,
            RfRegion::Us915,
            LoRaModulation::DTS_SF9_500K,
        );
        let mut rx = [0xAAu8; LORA_MAX_FRAME_LEN];
        assert_eq!(radio.receive_bounded(50, &mut rx).await, Err(RadioError::Timeout));
        assert!(radio.spi.saw_standby, "irq==0 must return radio to STDBY_RC");
        assert!(!radio.spi.saw_read_buffer, "irq==0 must NEVER read stale RX FIFO");

        // 2. IRQ_HEADER_ERR (`1 << 5`): must return CrcError without READ_BUFFER!
        radio.spi.next_irq = IRQ_HEADER_ERR;
        radio.spi.saw_read_buffer = false;
        assert_eq!(radio.receive_duty_cycle(&mut rx).await, Err(RadioError::CrcError));
        assert!(!radio.spi.saw_read_buffer, "IRQ_HEADER_ERR must NEVER read RX FIFO");
    }

    #[tokio::test]
    async fn sx1262_init_programs_rx_boosted_gain_checks_device_errors_and_completes_inflight_rx() {
        extern crate std;
        use core::convert::Infallible;
        use std::vec::Vec;

        #[derive(Default)]
        struct TestPin;
        impl embedded_hal::digital::ErrorType for TestPin {
            type Error = Infallible;
        }
        impl OutputPin for TestPin {
            fn set_low(&mut self) -> Result<(), Infallible> {
                Ok(())
            }
            fn set_high(&mut self) -> Result<(), Infallible> {
                Ok(())
            }
        }
        impl Wait for TestPin {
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

        struct FullMockSpi {
            reg_writes: Vec<(u16, u8)>,
            device_error_flags: u16,
            saw_get_device_errors: usize,
            irq_sequence: Vec<u16>,
            payload: Vec<u8>,
            saw_standby: bool,
        }
        impl embedded_hal_async::spi::ErrorType for FullMockSpi {
            type Error = Infallible;
        }
        impl SpiDevice for FullMockSpi {
            async fn transaction(
                &mut self,
                operations: &mut [Operation<'_, u8>],
            ) -> Result<(), Infallible> {
                for op in operations {
                    match op {
                        Operation::Write(w) => {
                            if w.first().copied() == Some(opcodes::WRITE_REGISTER) && w.len() == 4 {
                                let addr = u16::from_be_bytes([w[1], w[2]]);
                                self.reg_writes.push((addr, w[3]));
                            }
                            if w.first().copied() == Some(opcodes::SET_STANDBY) {
                                self.saw_standby = true;
                            }
                        }
                        Operation::TransferInPlace(buf) => match buf.first().copied() {
                            Some(opcodes::GET_DEVICE_ERRORS) if buf.len() >= 4 => {
                                self.saw_get_device_errors += 1;
                                let b = self.device_error_flags.to_be_bytes();
                                buf[2] = b[0];
                                buf[3] = b[1];
                            }
                            Some(opcodes::GET_IRQ_STATUS) if buf.len() >= 4 => {
                                let irq = if self.irq_sequence.is_empty() {
                                    0
                                } else {
                                    self.irq_sequence.remove(0)
                                };
                                let b = irq.to_be_bytes();
                                buf[2] = b[0];
                                buf[3] = b[1];
                            }
                            Some(opcodes::GET_RX_BUFFER_STATUS) if buf.len() >= 4 => {
                                buf[2] = self.payload.len() as u8;
                                buf[3] = 0;
                            }
                            Some(opcodes::READ_BUFFER) if buf.len() >= 3 + self.payload.len() => {
                                buf[3..3 + self.payload.len()].copy_from_slice(&self.payload);
                            }
                            Some(opcodes::GET_PACKET_STATUS) if buf.len() >= 4 => {
                                buf[2] = 140; // -70 dBm
                                buf[3] = 32; // +8 dB
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        // 1. Healthy bring-up writes RxBoostedGain (0x08AC = 0x96) and polls GetDeviceErrors (`L-05`).
        let mut radio = Sx1262Radio::new_with_delay(
            FullMockSpi {
                reg_writes: Vec::new(),
                device_error_flags: 0,
                saw_get_device_errors: 0,
                irq_sequence: std::vec![IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID, IRQ_RX_DONE],
                payload: std::vec![0xCA, 0xFE, 0x42],
                saw_standby: false,
            },
            TestPin,
            TestPin,
            TestPin,
            HostNoopDelay,
            RfRegion::Us915,
            LoRaModulation::DTS_SF9_500K,
        );
        radio.init(0).await.expect("healthy SX1262 init must succeed");
        assert!(
            radio
                .spi()
                .reg_writes
                .contains(&(opcodes::REG_RX_GAIN, opcodes::RX_BOOSTED_GAIN_VAL)),
            "L-05: init() must write RxBoostedGain (0x08AC = 0x96)"
        );
        assert!(radio.spi().saw_get_device_errors >= 2);

        // 2. L-13b: In-flight packet (`IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID` at first guard wake,
        //    followed by `IRQ_RX_DONE`) completes cleanly without aborting to STDBY_RC!
        radio.spi.saw_standby = false;
        let mut out = [0u8; LORA_MAX_FRAME_LEN];
        let meta = radio
            .receive_bounded(2500, &mut out)
            .await
            .expect("L-13b: mid-flight frame must finish readout instead of aborting");
        assert_eq!(meta.len, 3);
        assert_eq!(&out[..3], &[0xCA, 0xFE, 0x42]);
        assert!(!radio.spi().saw_standby);

        // 3. M-15: Persistent PLL_LOCK_ERR (`1 << 6`) surfaces `RadioError::DeviceFault`!
        radio.spi.device_error_flags = 1 << 6;
        assert_eq!(
            radio.init(0).await,
            Err(RadioError::DeviceFault(1 << 6)),
            "M-15: persistent PLL_LOCK_ERR must fail closed as RadioError::DeviceFault"
        );
    }
}
