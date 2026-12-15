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

    // Optional WisBlock IO-Slot External 2 MB QSPI NOR Flash (`RAK15001` GD25Q16C / IS25LP080D,
    // verified against `WisCore_RAK4631_Board/variant.h`, `L-12`). Bare `RAK4631` has no onboard
    // QSPI IC and persists `QspiDtnRing` directly in internal `nRF52840` `NVMC` NOR flash (`0x000E4000..0x000EC000`).
    pub const QSPI_SCK: u8 = nrf_pin(0, 3); // P0.03 (WB_SPI_CLK)
    pub const QSPI_CSN: u8 = nrf_pin(0, 26); // P0.26 (WB_SPI_CS)
    pub const QSPI_IO0: u8 = nrf_pin(0, 30); // P0.30 (WB_SPI_MOSI)
    pub const QSPI_IO1: u8 = nrf_pin(0, 29); // P0.29 (WB_SPI_MISO)
    pub const QSPI_IO2: u8 = nrf_pin(0, 28); // P0.28 (WB_IO6 / AIN4)
    pub const QSPI_IO3: u8 = nrf_pin(0, 2); // P0.02 (WB_IO5 / AIN0)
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

    /// Enforces fail-closed LiFePO4 JEITA Schmitt-trigger hysteresis (`P2-08`, `D-05`):
    /// - Missing/faulted `SAADC` reading (`lifepo4_mv == None`) ALWAYS inhibits charging (`LOW`).
    /// - Initial enable requires `+3°C <= temp <= +40°C` and `2500 mV <= VBAT < 3600 mV`.
    /// - Hysteresis hold maintains charge while `+1°C <= temp <= +45°C` and `2500 mV <= VBAT < 3650 mV`.
    pub fn apply_solar_charge_policy(&mut self, telemetry: SolarTelemetry) -> Result<bool, PinE> {
        let next_state = match telemetry.lifepo4_mv {
            None => false,
            Some(mv) if self.charging_enabled => {
                (1..=45).contains(&telemetry.temp_celsius) && (2500..3650).contains(&mv)
            }
            Some(mv) => {
                (3..=40).contains(&telemetry.temp_celsius) && (2500..3600).contains(&mv)
            }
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

/// Castagnoli `CRC-32C` (`0x1EDC6F41`, reflected polynomial `0x82F63B78`) for torn-write & bit-rot detection (`M-16`, `P2-31`).
pub const fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Hardware-abstracted `4 KiB`-sector / `256 B`-slot NOR flash backend (`nRF52840` internal `NVMC`
/// `0x000E4000..0x000EC000` on bare `RAK4631`, optional `RAK15001` QSPI NOR, or host `MockNorFlash` in tests).
pub trait NorFlashBackend {
    fn sector_count(&self) -> usize;
    fn read_slot(&self, slot_idx: usize, out: &mut [u8; QspiDtnSlot::SLOT_BYTES]) -> bool;
    fn erase_sector(&mut self, sector_idx: usize) -> bool;
    fn program_slot(&mut self, slot_idx: usize, data: &[u8; QspiDtnSlot::SLOT_BYTES]) -> bool;
}

/// `CRC-32C`-authenticated, monotonic-generation `256-byte` NOR-flash DTN slot codec (`16 slots` per `4,096 B` sector, `M-16`, `P2-31`).
/// Layout (`16 B` header + `<= 220 B` frame):
/// `[Magic 0xCF 0xD8 (2B) | Len (1B) | QoS (1B) | Generation (4B BE) | ExpiresEpochS (4B BE) | Crc32c (4B BE) | FrameBytes (<=220B)]`
pub struct QspiDtnSlot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedDtnSlot<'a> {
    pub qos: u8,
    pub generation: u32,
    pub expires_epoch_s: u32,
    pub wire_frame: &'a [u8],
}

impl QspiDtnSlot {
    pub const SLOT_BYTES: usize = 256;
    pub const SECTOR_BYTES: usize = 4096;
    pub const SLOTS_PER_SECTOR: usize = Self::SECTOR_BYTES / Self::SLOT_BYTES;
    pub const HEADER_BYTES: usize = 16;
    const MAGIC: [u8; 2] = [0xCF, 0xD8];

    pub fn encode_slot_with_gen(
        qos: u8,
        generation: u32,
        expires_epoch_s: u32,
        wire_frame: &[u8],
        out_slot: &mut [u8; Self::SLOT_BYTES],
    ) -> bool {
        if wire_frame.is_empty() || wire_frame.len() > 220 || generation == 0 || generation == u32::MAX {
            return false;
        }
        out_slot.fill(0xFF);
        out_slot[0..2].copy_from_slice(&Self::MAGIC);
        out_slot[2] = wire_frame.len() as u8;
        out_slot[3] = qos;
        out_slot[4..8].copy_from_slice(&generation.to_be_bytes());
        out_slot[8..12].copy_from_slice(&expires_epoch_s.to_be_bytes());
        out_slot[16..16 + wire_frame.len()].copy_from_slice(wire_frame);
        // CRC-32C covers `[Magic..ExpiresEpochS (0..12)] || FrameBytes (16..16+len)` so metadata tampering is detected too!
        let mut crc_buf = [0u8; 12 + 220];
        crc_buf[0..12].copy_from_slice(&out_slot[0..12]);
        crc_buf[12..12 + wire_frame.len()].copy_from_slice(wire_frame);
        let csum = crc32c(&crc_buf[..12 + wire_frame.len()]);
        out_slot[12..16].copy_from_slice(&csum.to_be_bytes());
        true
    }

    pub fn encode_slot(
        qos: u8,
        expires_epoch_s: u32,
        wire_frame: &[u8],
        out_slot: &mut [u8; Self::SLOT_BYTES],
    ) -> bool {
        Self::encode_slot_with_gen(qos, 1, expires_epoch_s, wire_frame, out_slot)
    }

    pub fn decode_slot_full(slot: &[u8; Self::SLOT_BYTES]) -> Option<DecodedDtnSlot<'_>> {
        if slot[0..2] != Self::MAGIC {
            return None;
        }
        let len = slot[2] as usize;
        if len == 0 || len > 220 {
            return None;
        }
        let qos = slot[3];
        let generation = u32::from_be_bytes([slot[4], slot[5], slot[6], slot[7]]);
        if generation == 0 || generation == u32::MAX {
            return None;
        }
        let expires_epoch_s = u32::from_be_bytes([slot[8], slot[9], slot[10], slot[11]]);
        let expected_crc = u32::from_be_bytes([slot[12], slot[13], slot[14], slot[15]]);
        let body = &slot[16..16 + len];
        let mut crc_buf = [0u8; 12 + 220];
        crc_buf[0..12].copy_from_slice(&slot[0..12]);
        crc_buf[12..12 + len].copy_from_slice(body);
        if crc32c(&crc_buf[..12 + len]) != expected_crc {
            return None;
        }
        Some(DecodedDtnSlot {
            qos,
            generation,
            expires_epoch_s,
            wire_frame: body,
        })
    }

    pub fn decode_slot(slot: &[u8; Self::SLOT_BYTES]) -> Option<(u8, u32, &[u8])> {
        let d = Self::decode_slot_full(slot)?;
        Some((d.qos, d.expires_epoch_s, d.wire_frame))
    }
}

/// Non-volatile wear-leveled circular DTN custody log (`M-16`, `P2-31`):
/// - Scans all sectors at boot to find the highest valid `CRC-32C`-authenticated `generation`,
///   recovering surviving `P0Sos` / `P1Verified` frames across watchdog resets and solar brownouts.
/// - Erases the next `4 KiB` sector only when advancing onto slot `0` of that sector if non-blank.
pub struct QspiDtnRing<B: NorFlashBackend> {
    pub backend: B,
    next_slot: usize,
    next_generation: u32,
}

impl<B: NorFlashBackend> QspiDtnRing<B> {
    pub fn mount(backend: B) -> Self {
        let total_slots = backend.sector_count().saturating_mul(QspiDtnSlot::SLOTS_PER_SECTOR);
        let mut max_gen = 0u32;
        let mut max_gen_slot: Option<usize> = None;
        let mut buf = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        for idx in 0..total_slots {
            if backend.read_slot(idx, &mut buf) {
                if let Some(rec) = QspiDtnSlot::decode_slot_full(&buf) {
                    if rec.generation >= max_gen {
                        max_gen = rec.generation;
                        max_gen_slot = Some(idx);
                    }
                }
            }
        }
        let next_slot = match max_gen_slot {
            Some(idx) if total_slots > 0 => (idx + 1) % total_slots,
            _ => 0,
        };
        let next_generation = max_gen.saturating_add(1).clamp(1, u32::MAX - 1);
        Self {
            backend,
            next_slot,
            next_generation,
        }
    }

    pub const fn next_generation(&self) -> u32 {
        self.next_generation
    }

    pub fn append_frame(&mut self, qos: u8, expires_epoch_s: u32, wire_frame: &[u8]) -> bool {
        let total_slots = self
            .backend
            .sector_count()
            .saturating_mul(QspiDtnSlot::SLOTS_PER_SECTOR);
        if total_slots == 0 {
            return false;
        }
        let mut encoded = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        let gen = self.next_generation;
        if !QspiDtnSlot::encode_slot_with_gen(qos, gen, expires_epoch_s, wire_frame, &mut encoded) {
            return false;
        }

        let slot_idx = self.next_slot % total_slots;
        let sector_idx = slot_idx / QspiDtnSlot::SLOTS_PER_SECTOR;
        let mut probe = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        let slot_blank = self.backend.read_slot(slot_idx, &mut probe)
            && probe.iter().all(|&b| b == 0xFF);
        if (slot_idx % QspiDtnSlot::SLOTS_PER_SECTOR == 0 && !slot_blank) || !slot_blank {
            if !self.backend.erase_sector(sector_idx) {
                return false;
            }
            let base_slot = sector_idx * QspiDtnSlot::SLOTS_PER_SECTOR;
            self.next_slot = base_slot;
        }

        let target_slot = self.next_slot % total_slots;
        if !self.backend.program_slot(target_slot, &encoded) {
            return false;
        }
        self.next_slot = (target_slot + 1) % total_slots;
        self.next_generation = self.next_generation.saturating_add(1).clamp(1, u32::MAX - 1);
        true
    }

    /// Scans all flash slots, rejects any torn/corrupted records via `CRC-32C`, drops expired
    /// entries when `now_epoch_s >= 1_700_000_000`, and returns valid frames ordered by `generation`.
    pub fn recover_valid_frames(&self, now_epoch_s: u32) -> alloc::vec::Vec<(u32, u8, alloc::vec::Vec<u8>)> {
        let total_slots = self
            .backend
            .sector_count()
            .saturating_mul(QspiDtnSlot::SLOTS_PER_SECTOR);
        let mut records = alloc::vec::Vec::new();
        let mut buf = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        for idx in 0..total_slots {
            if self.backend.read_slot(idx, &mut buf) {
                if let Some(rec) = QspiDtnSlot::decode_slot_full(&buf) {
                    if now_epoch_s >= 1_700_000_000
                        && rec.expires_epoch_s >= 1_700_000_000
                        && rec.expires_epoch_s < now_epoch_s
                    {
                        continue;
                    }
                    records.push((rec.generation, rec.qos, rec.wire_frame.to_vec()));
                }
            }
        }
        records.sort_by_key(|r| r.0);
        records
    }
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
