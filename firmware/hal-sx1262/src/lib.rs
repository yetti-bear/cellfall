#![no_std]
#![forbid(unsafe_code)]

use embedded_hal::digital::OutputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use mesh_core::airtime::LoRaModulation;
use mesh_core::wire::LORA_MAX_FRAME_LEN;

/// Semtech SX1262 SPI Command Opcodes (Datasheet Rev 2.1 Section 13).
pub mod opcodes {
    pub const CLEAR_IRQ_STATUS: u8 = 0x02;
    pub const SET_DIO_IRQ_PARAMS: u8 = 0x08;
    pub const WRITE_BUFFER: u8 = 0x0E;
    pub const GET_IRQ_STATUS: u8 = 0x12;
    pub const GET_RX_BUFFER_STATUS: u8 = 0x13;
    pub const GET_PACKET_STATUS: u8 = 0x14;
    pub const READ_BUFFER: u8 = 0x1E;
    pub const SET_STANDBY: u8 = 0x80;
    pub const SET_RX: u8 = 0x82;
    pub const SET_TX: u8 = 0x83;
    pub const SET_RF_FREQUENCY: u8 = 0x86;
    pub const SET_CAD_PARAMS: u8 = 0x88;
    pub const SET_PACKET_TYPE: u8 = 0x8A;
    pub const SET_MODULATION_PARAMS: u8 = 0x8B;
    pub const SET_PACKET_PARAMS: u8 = 0x8C;
    pub const SET_TX_PARAMS: u8 = 0x8E;
    pub const SET_BUFFER_BASE_ADDRESS: u8 = 0x8F;
    pub const SET_RX_DUTY_CYCLE: u8 = 0x94;
    pub const SET_PA_CONFIG: u8 = 0x95;
    pub const SET_DIO3_AS_TCXO_CTRL: u8 = 0x97;
    pub const SET_DIO2_AS_RF_SWITCH_CTRL: u8 = 0x9D;
    pub const SET_CAD: u8 = 0xC5;
}

pub const IRQ_TX_DONE: u16 = 1 << 0;
pub const IRQ_RX_DONE: u16 = 1 << 1;
pub const IRQ_CRC_ERR: u16 = 1 << 6;
pub const IRQ_CAD_DONE: u16 = 1 << 7;
pub const IRQ_CAD_DETECTED: u16 = 1 << 8;
pub const IRQ_TIMEOUT: u16 = 1 << 9;

/// Sub-GHz unlicensed ISM regulatory region table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfRegion {
    /// FCC Part 15.247 North America (902.0–928.0 MHz, max +22 dBm integrated SX1262 PA / +30 dBm ext PA).
    Us915,
    /// Australia / New Zealand (915.0–928.0 MHz).
    Au915,
    /// ETSI EN 300 220 Europe (869.4–869.65 MHz high-power 27 dBm / 10% sub-band).
    Eu868,
}

impl RfRegion {
    /// Computes deterministic channel center frequency in Hz from a slot index (`0..64` on US915).
    pub const fn channel_freq_hz(self, slot: u8) -> u32 {
        match self {
            Self::Us915 => {
                // 64 x 250 kHz channels centered from 903.0 MHz to 926.75 MHz inside 902–928 MHz ISM.
                let idx = (slot % 64) as u32;
                903_000_000 + (idx * 375_000) % 24_000_000
            }
            Self::Au915 => {
                let idx = (slot % 32) as u32;
                915_500_000 + (idx * 375_000) % 12_000_000
            }
            Self::Eu868 => 869_525_000,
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
}

/// Portable `#![no_std]` async Semtech SX1262 driver for `nRF52840` (`RAK4631`) and `ESP32-S3` (`Heltec V3`).
pub struct Sx1262Radio<SPI, NRST, BUSY, DIO1> {
    spi: SPI,
    nrst: NRST,
    busy: BUSY,
    dio1: DIO1,
    region: RfRegion,
    modulation: LoRaModulation,
}

impl<SPI, NRST, BUSY, DIO1, SpiE, PinE> Sx1262Radio<SPI, NRST, BUSY, DIO1>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
{
    pub fn new(
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        region: RfRegion,
        modulation: LoRaModulation,
    ) -> Self {
        Self {
            spi,
            nrst,
            busy,
            dio1,
            region,
            modulation,
        }
    }

    async fn wait_ready(&mut self) -> Result<(), RadioError<SpiE, PinE>> {
        self.busy.wait_for_low().await.map_err(RadioError::Pin)
    }

    /// Initializes TCXO (DIO3 1.8V on RAK4631/Heltec V3), DIO2 RF switch, +22 dBm high-efficiency PA,
    /// US915 channel frequency, and LoRa SF9/SF11 modulation parameters.
    pub async fn init(&mut self, default_slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        self.nrst.set_low().map_err(RadioError::Pin)?;
        self.nrst.set_high().map_err(RadioError::Pin)?;
        self.wait_ready().await?;

        // STDBY_RC
        self.spi
            .write(&[opcodes::SET_STANDBY, 0x00])
            .await
            .map_err(RadioError::Spi)?;
        // DIO3 as 1.8V TCXO supply (5ms startup delay = 320 * 15.625us = 0x000140)
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_DIO3_AS_TCXO_CTRL, 0x02, 0x00, 0x01, 0x40])
            .await
            .map_err(RadioError::Spi)?;
        // DIO2 automatic RF TX/RX switch
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_DIO2_AS_RF_SWITCH_CTRL, 0x01])
            .await
            .map_err(RadioError::Spi)?;
        // PacketType = LoRa (0x01)
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_PACKET_TYPE, 0x01])
            .await
            .map_err(RadioError::Spi)?;
        // Buffer base addresses: TX=0x00, RX=0x00
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_BUFFER_BASE_ADDRESS, 0x00, 0x00])
            .await
            .map_err(RadioError::Spi)?;
        // SX1262 optimal +22 dBm PA config: paDutyCycle=0x04, hpMax=0x07, deviceSel=0x00 (SX1262), paLut=0x01
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_PA_CONFIG, 0x04, 0x07, 0x00, 0x01])
            .await
            .map_err(RadioError::Spi)?;
        // TX Power clamped to regional limit (+22 dBm), rampTime = 200us (0x04)
        let dbm = self.region.max_sx1262_tx_dbm() as u8;
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_TX_PARAMS, dbm, 0x04])
            .await
            .map_err(RadioError::Spi)?;

        self.set_channel(default_slot).await?;
        self.apply_modulation(self.modulation).await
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
            _ => 0x05,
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
            .map_err(RadioError::Spi)
    }

    /// Runs hardware Channel Activity Detection (4-symbol LoRa CAD) prior to transmitting!
    pub async fn channel_clear_cad(&mut self) -> Result<bool, RadioError<SpiE, PinE>> {
        self.clear_irq(0xFFFF).await?;
        let irq_mask = (IRQ_CAD_DONE | IRQ_CAD_DETECTED).to_be_bytes();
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
        // CAD_ON_4_SYMB (0x02), cadDetPeak = SF + 13, cadDetMin = 10, CAD_ONLY (0x00)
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
        Ok((irq & IRQ_CAD_DETECTED) == 0)
    }

    /// Transmits a CellFall wire frame (`<= 220 bytes`) after verifying hardware CAD is clear.
    pub async fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), RadioError<SpiE, PinE>> {
        if frame.len() > LORA_MAX_FRAME_LEN {
            return Err(RadioError::FrameTooLarge);
        }
        if !self.channel_clear_cad().await? {
            return Err(RadioError::ChannelBusyCadDetected);
        }

        let pre = self.modulation.preamble_symbols.to_be_bytes();
        // Explicit header (0x00), payload_len, CRC ON (0x01), Standard IQ (0x00)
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

        // 3-second hardware watchdog TX timeout (192,000 * 15.625us = 0x02EE00)
        self.wait_ready().await?;
        self.spi
            .write(&[opcodes::SET_TX, 0x02, 0xEE, 0x00])
            .await
            .map_err(RadioError::Spi)?;

        self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
        let irq = self.read_irq().await?;
        self.clear_irq(0xFFFF).await?;
        if (irq & IRQ_TIMEOUT) != 0 {
            Err(RadioError::Timeout)
        } else {
            Ok(())
        }
    }

    /// Enters ultra-low-power SX1262 RX Duty-Cycle mode (~4.8–9.5 mA combined system current on nRF52840!)
    /// and awaits the next incoming LoRa packet.
    pub async fn receive_duty_cycle(
        &mut self,
        out_buf: &mut [u8; LORA_MAX_FRAME_LEN],
    ) -> Result<RxMetadata, RadioError<SpiE, PinE>> {
        self.clear_irq(0xFFFF).await?;
        let mask = (IRQ_RX_DONE | IRQ_CRC_ERR).to_be_bytes();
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

        // Duty cycle: rxPeriod=3ms (192 steps), sleepPeriod=5ms (320 steps) -> catches 8-12 symbol preamble reliably!
        self.wait_ready().await?;
        self.spi
            .write(&[
                opcodes::SET_RX_DUTY_CYCLE,
                0x00,
                0x00,
                0xC0,
                0x00,
                0x01,
                0x40,
            ])
            .await
            .map_err(RadioError::Spi)?;

        self.dio1.wait_for_high().await.map_err(RadioError::Pin)?;
        let irq = self.read_irq().await?;
        self.clear_irq(0xFFFF).await?;
        if (irq & IRQ_CRC_ERR) != 0 {
            return Err(RadioError::CrcError);
        }

        let mut rx_stat = [opcodes::GET_RX_BUFFER_STATUS, 0, 0, 0];
        self.wait_ready().await?;
        self.spi
            .transfer_in_place(&mut rx_stat)
            .await
            .map_err(RadioError::Spi)?;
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
    fn us915_channels_stay_strictly_inside_fcc_part_15_band() {
        for slot in 0..64 {
            let hz = RfRegion::Us915.channel_freq_hz(slot);
            assert!(
                (902_500_000..=927_500_000).contains(&hz),
                "slot {slot} out of FCC 902-928 MHz band: {hz}"
            );
        }
        // 915.0 MHz -> 915e6 * 2^25 / 32e6 = 959,447,040 steps
        assert_eq!(freq_hz_to_pll_steps(915_000_000), 959_447_040);
    }
}
