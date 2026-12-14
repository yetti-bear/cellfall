//! Hardware Board Support Package (BSP) & Drag-and-Drop UF2 Packager for
//! **RAKwireless WisBlock RAK4631** (`Nordic nRF52840` + `Semtech SX1262` on `RAK19007` Base).
//!
//! Hardware Power & Battery Architecture (`D-05`):
//! - `RAK19007`'s onboard charger IC is a `4.20 V` Li-Ion charger; NEVER attach a bare `3.2 V` (`3.65 V` max)
//!   `LiFePO4` cell directly to `RAK19007`'s `VBAT` JST connector!
//! - Supported field configurations:
//!   1. **External `3.6 V` `LiFePO4` Solar MPPT (`CN3058E` / `BQ25185`)** feeding the `3V3` / protected rail,
//!      with `WB_IO2` (`P1.02`, `3V3_S` switched rail / external MPPT `CE` gate) enforcing Schmitt-trigger
//!      cold-temperature charge inhibit (`enable >= +3°C`, `inhibit < +1°C`).
//!   2. **Protected `3.7 V` (`4.2 V` max) Industrial Li-Ion Cell** on `RAK19007` `VBAT` with `10 kΩ` NTC thermistor.

use crate::SolarTelemetry;
use embedded_hal::digital::OutputPin;

/// Verified RAKwireless WisBlock RAK4631 (`nRF52840` port*32 + pin numbering) hardware pin table.
pub mod pins {
    pub const fn nrf_pin(port: u8, pin: u8) -> u8 {
        port * 32 + pin
    }

    // Internal RAK4631 PCB traces between nRF52840 and Semtech SX1262:
    pub const LORA_NSS: u8 = nrf_pin(1, 10); // P1.10 (42)
    pub const LORA_SCK: u8 = nrf_pin(1, 11); // P1.11 (43)
    pub const LORA_MOSI: u8 = nrf_pin(1, 12); // P1.12 (44)
    pub const LORA_MISO: u8 = nrf_pin(1, 13); // P1.13 (45)
    pub const LORA_NRST: u8 = nrf_pin(1, 6); // P1.06 (38)
    pub const LORA_BUSY: u8 = nrf_pin(1, 14); // P1.14 (46)
    pub const LORA_DIO1: u8 = nrf_pin(1, 15); // P1.15 (47)
    /// CRITICAL on RAK4631: Active-HIGH power supply to the SKY13373 RF antenna switch!
    pub const LORA_ANT_SW_PWR: u8 = nrf_pin(1, 5); // P1.05 (37)

    // RAK19007 WisBlock Base Board Battery SAADC, Switched 3V3_S Rail, & Status LEDs:
    pub const VBAT_AIN3: u8 = nrf_pin(0, 5); // P0.05 / AIN3 (1.73x divider)
    pub const SOLAR_VBUS_AIN2: u8 = nrf_pin(0, 4); // P0.04 / AIN2
    /// RAK19007 `WB_IO2` (`P1.02`): switches `3V3_S` peripheral rail & external `LiFePO4` MPPT `CE` gate (`D-05`).
    pub const WB_IO2_3V3_S_EN: u8 = nrf_pin(1, 2); // P1.02 (34)
    pub const LED_GREEN: u8 = nrf_pin(1, 3); // P1.03 (35)
    pub const LED_BLUE: u8 = nrf_pin(1, 4); // P1.04 (36)

    // External 2 MB QSPI NOR Flash (Macronix MX25R1635F) for 72h DTN Custody Ring:
    pub const QSPI_SCK: u8 = nrf_pin(0, 19);
    pub const QSPI_CSN: u8 = nrf_pin(0, 17);
    pub const QSPI_IO0: u8 = nrf_pin(0, 20);
    pub const QSPI_IO1: u8 = nrf_pin(0, 21);
    pub const QSPI_IO2: u8 = nrf_pin(0, 22);
    pub const QSPI_IO3: u8 = nrf_pin(0, 23);
}

/// Converts 12-bit `nRF52840` SAADC raw count (`0..4095`, `0.6V` internal ref, `1/5` gain = `3000 mV` full-scale)
/// across the RAK19007 `1.73x` (`1MΩ / 1.5MΩ` nominal) divider into battery millivolts.
pub const fn saadc_12bit_to_lifepo4_mv(raw_12bit: u16) -> u16 {
    let clamped = if raw_12bit > 4095 { 4095 } else { raw_12bit };
    let pin_mv = (clamped as u32 * 3000) / 4095;
    ((pin_mv * 173) / 100) as u16
}

/// Hardware rail controller for RAK4631 RF Antenna Switch (`P1.05`) and Schmitt-trigger
/// cold-weather external `LiFePO4` MPPT charge-enable / `3V3_S` rail (`P1.02`, `D-05`).
pub struct Rak4631PowerRails<ANTSW, CHGGATE> {
    pub ant_sw_pwr: ANTSW,
    pub charge_enable_gate: CHGGATE,
    charging_enabled: bool,
}

impl<ANTSW, CHGGATE, PinE> Rak4631PowerRails<ANTSW, CHGGATE>
where
    ANTSW: OutputPin<Error = PinE>,
    CHGGATE: OutputPin<Error = PinE>,
{
    pub const fn new(ant_sw_pwr: ANTSW, charge_enable_gate: CHGGATE) -> Self {
        Self {
            ant_sw_pwr,
            charge_enable_gate,
            charging_enabled: false,
        }
    }

    /// Enables the RAK4631 SKY13373 RF antenna switch (`P1.05 = HIGH`) prior to SX1262 duty-cycle RX / TX.
    pub fn enable_rf_switch(&mut self) -> Result<(), PinE> {
        self.ant_sw_pwr.set_high()
    }

    /// Enforces Schmitt-trigger hysteresis (`enable >= +3°C` & `< 3600 mV`, `inhibit < +1°C` or `>= 3650 mV`)
    /// so external `LiFePO4` MPPT gates never chatter near freezing (`D-05`).
    pub fn apply_solar_charge_policy(&mut self, telemetry: SolarTelemetry) -> Result<bool, PinE> {
        let next_state = if self.charging_enabled {
            telemetry.temp_celsius >= 1 && telemetry.lifepo4_mv < 3650
        } else {
            telemetry.temp_celsius >= 3 && telemetry.lifepo4_mv < 3600
        };
        self.charging_enabled = next_state;
        if next_state {
            self.charge_enable_gate.set_high()?;
        } else {
            self.charge_enable_gate.set_low()?;
        }
        Ok(next_state)
    }
}

/// Persistent 256-byte QSPI NOR-flash DTN mailbox slot format (`16 slots` per `4,096-byte` MX25R1635F erase sector).
/// Layout: `[Magic 0xCF 0xD7 (2B) | Len (1B) | QoS (1B) | ExpiresEpochS (4B BE) | Fnv32Checksum (4B BE) | FrameBytes (<=220B)]`
pub struct QspiDtnSlot;

impl QspiDtnSlot {
    pub const SLOT_BYTES: usize = 256;
    pub const SECTOR_BYTES: usize = 4096;
    pub const SLOTS_PER_SECTOR: usize = Self::SECTOR_BYTES / Self::SLOT_BYTES;
    const MAGIC: [u8; 2] = [0xCF, 0xD7];

    pub fn encode_slot(
        qos: u8,
        expires_epoch_s: u32,
        wire_frame: &[u8],
        out_slot: &mut [u8; Self::SLOT_BYTES],
    ) -> bool {
        if wire_frame.is_empty() || wire_frame.len() > 220 {
            return false;
        }
        out_slot.fill(0xFF);
        out_slot[0..2].copy_from_slice(&Self::MAGIC);
        out_slot[2] = wire_frame.len() as u8;
        out_slot[3] = qos;
        out_slot[4..8].copy_from_slice(&expires_epoch_s.to_be_bytes());
        let csum = fnv1a_32(wire_frame);
        out_slot[8..12].copy_from_slice(&csum.to_be_bytes());
        out_slot[12..12 + wire_frame.len()].copy_from_slice(wire_frame);
        true
    }

    pub fn decode_slot(slot: &[u8; Self::SLOT_BYTES]) -> Option<(u8, u32, &[u8])> {
        if slot[0..2] != Self::MAGIC {
            return None;
        }
        let len = slot[2] as usize;
        if len == 0 || len > 220 {
            return None;
        }
        let qos = slot[3];
        let expires = u32::from_be_bytes([slot[4], slot[5], slot[6], slot[7]]);
        let expected_csum = u32::from_be_bytes([slot[8], slot[9], slot[10], slot[11]]);
        let body = &slot[12..12 + len];
        if fnv1a_32(body) != expected_csum {
            return None;
        }
        Some((qos, expires, body))
    }
}

/// Bounded circular QSPI DTN overflow ring backing the `16 KiB` SRAM `DtnMailbox` (`D-03`).
pub struct QspiDtnRing<const SLOTS: usize> {
    pub slots: [[u8; QspiDtnSlot::SLOT_BYTES]; SLOTS],
    write_head: usize,
    stored_count: usize,
}

impl<const SLOTS: usize> QspiDtnRing<SLOTS> {
    pub const fn new() -> Self {
        Self {
            slots: [[0xFF; QspiDtnSlot::SLOT_BYTES]; SLOTS],
            write_head: 0,
            stored_count: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.stored_count
    }

    pub const fn is_empty(&self) -> bool {
        self.stored_count == 0
    }

    pub fn append_overflow(&mut self, qos: u8, expires_epoch_s: u32, raw_frame: &[u8]) -> bool {
        if SLOTS == 0 {
            return false;
        }
        let mut buf = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        if !QspiDtnSlot::encode_slot(qos, expires_epoch_s, raw_frame, &mut buf) {
            return false;
        }
        self.slots[self.write_head] = buf;
        self.write_head = (self.write_head + 1) % SLOTS;
        if self.stored_count < SLOTS {
            self.stored_count += 1;
        }
        true
    }
}

const fn fnv1a_32(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < bytes.len() {
        h ^= bytes[i] as u32;
        h = h.wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// Microsoft / Adafruit UF2 (`USB Flashing Format`) 512-byte block encoder for zero-probe USB-C drag-and-drop
/// flashing onto RAK4631 (`Adafruit_nRF52_Bootloader`, Family ID `0xADA52840`, App Base `0x00026000`).
pub mod uf2 {
    pub const UF2_MAGIC_START0: u32 = 0x0A32_4655;
    pub const UF2_MAGIC_START1: u32 = 0x9E5D_5157;
    pub const UF2_MAGIC_END: u32 = 0x0AB1_6F30;
    pub const UF2_FLAG_FAMILY_ID_PRESENT: u32 = 0x0000_2000;
    pub const NRF52840_UF2_FAMILY_ID: u32 = 0xADA5_2840;
    pub const RAK4631_APP_FLASH_BASE: u32 = 0x0002_6000;
    pub const PAYLOAD_PER_BLOCK: usize = 256;

    pub fn encode_uf2_block(
        target_addr: u32,
        block_no: u32,
        num_blocks: u32,
        payload_chunk: &[u8],
        out_block: &mut [u8; 512],
    ) {
        out_block.fill(0);
        let len = payload_chunk.len().min(PAYLOAD_PER_BLOCK);
        out_block[0..4].copy_from_slice(&UF2_MAGIC_START0.to_le_bytes());
        out_block[4..8].copy_from_slice(&UF2_MAGIC_START1.to_le_bytes());
        out_block[8..12].copy_from_slice(&UF2_FLAG_FAMILY_ID_PRESENT.to_le_bytes());
        out_block[12..16].copy_from_slice(&target_addr.to_le_bytes());
        out_block[16..20].copy_from_slice(&(PAYLOAD_PER_BLOCK as u32).to_le_bytes());
        out_block[20..24].copy_from_slice(&block_no.to_le_bytes());
        out_block[24..28].copy_from_slice(&num_blocks.to_le_bytes());
        out_block[28..32].copy_from_slice(&NRF52840_UF2_FAMILY_ID.to_le_bytes());
        out_block[32..32 + len].copy_from_slice(&payload_chunk[..len]);
        out_block[508..512].copy_from_slice(&UF2_MAGIC_END.to_le_bytes());
    }
}
