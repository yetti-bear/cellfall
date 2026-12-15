//! Hardware Board Support Package (BSP) & Drag-and-Drop UF2 Packager for
//! **RAKwireless WisBlock RAK4631** (`Nordic nRF52840` + `Semtech SX1262` on `RAK19007` Base).
//!
//! Hardware Power & Battery Architecture (`D-05`, `M+d`):
//! - `RAK19007`'s onboard charger IC is a `4.20 V` Li-Ion charger; NEVER attach a bare `3.2 V` (`3.65 V` max)
//!   `LiFePO4` cell directly to `RAK19007`'s `VBAT` JST connector!
//! - Supported field configurations:
//!   1. **BOM Option A1: external `3.60 V` `LiFePO4` Solar MPPT (`CN3058E` / `BQ25185`)**. The `5 V` panel and the
//!      `LiFePO4` cell connect ONLY to the MPPT (its `10 kΩ` NTC bonded to the cell casing); the cell output feeds
//!      `RAK19007` `VBAT` (`P0.05` / `AIN3` sense) with the `RAK19007` `5 V` Solar JST left disconnected.
//!      `WB_IO2` (`P1.02`) drives the MPPT `CE` gate (external `10 kΩ` pull-down to `GND`, driven LOW first in
//!      `Reset`) and enforces the `M+d` / `N-16` voltage bands (`LIFEPO4_*_MV`) plus the Schmitt-trigger
//!      cold-temperature charge inhibit (`enable >= +3°C`, `inhibit < +1°C`).
//!      **Shared `3V3_S` rail note (`M+d`)**: on `RAK19007`, `WB_IO2` (`P1.02`) also gates the switched `3V3_S`
//!      WisBlock sensor-slot rail, so a charge cutoff (`P1.02 = LOW`) switches `3V3_S` off as well. Zero required
//!      repeater peripherals sit on `3V3_S` (`nRF52840` + internal `NVMC` DTN ring, `SX1262`, `SKY13373` RF switch
//!      on `P1.05`, `VBAT` sense on `P0.05`, and LEDs are all powered continuously from unswitched `3V3` / `VBAT`);
//!      do not place always-on peripherals on `3V3_S` unless MPPT `CE` is moved to a dedicated GPIO (e.g., `WB_IO1` / `P0.17`).
//!   2. **BOM Option A2: protected `3.7 V` (`4.2 V` max) Industrial Li-Ion Cell** on `RAK19007` `VBAT` with `10 kΩ` NTC thermistor.

use crate::SolarTelemetry;
use alloc::vec::Vec;
use embedded_hal::digital::OutputPin;
use mesh_core::wire::CALIBRATED_EPOCH_FLOOR_S;
use zeroize::Zeroize;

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
    /// RAK19007 `WB_IO2` (`P1.02`): simultaneously switches `RAK19007`'s `3V3_S` sensor rail AND (in Option A1)
    /// the external `LiFePO4` MPPT `CE` gate (`D-05`, `M+d`: charge cutoff also turns off `3V3_S`, where no required core hardware sits).
    pub const WB_IO2_3V3_S_EN: u8 = nrf_pin(1, 2); // P1.02 (34)
    pub const LED_GREEN: u8 = nrf_pin(1, 3); // P1.03 (35)
    pub const LED_BLUE: u8 = nrf_pin(1, 4); // P1.04 (36)

    // Optional WisBlock IO-Slot External 2 MB QSPI NOR Flash (`RAK15001` GD25Q16C / IS25LP080D,
    // verified against `WisCore_RAK4631_Board/variant.h`, `L-12`). Bare `RAK4631` has no onboard
    // QSPI IC and persists `QspiDtnRing` directly in internal `nRF52840` `NVMC` NOR flash (`0x000E3000..0x000EB000`, `N-7`).
    pub const QSPI_SCK: u8 = nrf_pin(0, 3); // P0.03 (WB_SPI_CLK)
    pub const QSPI_CSN: u8 = nrf_pin(0, 26); // P0.26 (WB_SPI_CS)
    pub const QSPI_IO0: u8 = nrf_pin(0, 30); // P0.30 (WB_SPI_MOSI)
    pub const QSPI_IO1: u8 = nrf_pin(0, 29); // P0.29 (WB_SPI_MISO)
    pub const QSPI_IO2: u8 = nrf_pin(0, 28); // P0.28 (WB_IO6 / AIN4)
    pub const QSPI_IO3: u8 = nrf_pin(0, 2); // P0.02 (WB_IO5 / AIN0)
}

/// Internal `nRF52840` flash map of a bare `RAK4631` (`N-7`, `NEW-FW-7`, `NEW-FW-9`), shared by `memory.x`,
/// `NvmcDtnFlash`, the identity-salt page, the alternating A/B boot-epoch pages, and `scripts/flash_rak4631.sh`:
/// - `0x00000000..0x00026000` (`152 KiB`): MBR + Nordic S140 SoftDevice v6 (`NEW-FW-7`).
/// - `0x00026000..0x000E2000` (`752 KiB`): application `FLASH` (`memory.x`).
/// - `0x000E2000..0x000E3000` (`  4 KiB`): alternating boot-epoch Page B (`CRC-32C` 2-word records, `NEW-FW-9`).
/// - `0x000E3000..0x000EB000` (` 32 KiB`): `QspiDtnRing` (`8 x 4 KiB` pages, `128 x 256 B` slots, release tombstones `N-6`).
/// - `0x000EB000..0x000EC000` (`  4 KiB`): write-once identity salt page (magic + `CRC-32C`, never erased by epoch wear-leveling).
/// - `0x000EC000..0x000ED000` (`  4 KiB`): alternating boot-epoch Page A (`CRC-32C` 2-word records + legacy `N-7` salt read).
/// - `0x000ED000..0x00100000`: Adafruit bootloader / LittleFS region, never written by this firmware.
pub mod flash_map {
    /// `nRF52840` `NVMC` erase-page size.
    pub const PAGE_BYTES: u32 = 4096;
    pub const APP_FLASH_BASE: u32 = 0x0002_6000;
    /// `memory.x` `FLASH` `LENGTH` (`752K`, `NEW-FW-9`).
    pub const APP_FLASH_LENGTH: u32 = 752 * 1024;
    pub const APP_FLASH_END: u32 = APP_FLASH_BASE + APP_FLASH_LENGTH;
    pub const BOOT_EPOCH_PAGE_B: u32 = 0x000E_2000;
    pub const BOOT_EPOCH_PAGE_B_END: u32 = BOOT_EPOCH_PAGE_B + PAGE_BYTES;
    pub const DTN_RING_BASE: u32 = 0x000E_3000;
    pub const DTN_RING_SECTORS: u32 = 8;
    pub const DTN_RING_END: u32 = DTN_RING_BASE + DTN_RING_SECTORS * PAGE_BYTES;
    pub const IDENTITY_SALT_PAGE: u32 = 0x000E_B000;
    pub const IDENTITY_SALT_PAGE_END: u32 = IDENTITY_SALT_PAGE + PAGE_BYTES;
    pub const BOOT_EPOCH_PAGE_A: u32 = 0x000E_C000;
    pub const BOOT_EPOCH_PAGE_A_END: u32 = BOOT_EPOCH_PAGE_A + PAGE_BYTES;
    /// Alias for Page A (`0x000EC000`), where legacy pre-`N-7` words `0..10` reside.
    pub const BOOT_EPOCH_PAGE: u32 = BOOT_EPOCH_PAGE_A;
    pub const BOOT_EPOCH_PAGE_END: u32 = BOOT_EPOCH_PAGE_A_END;
    /// First address of the bootloader-owned tail, never programmed or erased by this firmware.
    pub const BOOTLOADER_RESERVED_BASE: u32 = 0x000E_D000;

    const fn disjoint(a_start: u32, a_end: u32, b_start: u32, b_end: u32) -> bool {
        a_end <= b_start || b_end <= a_start
    }

    // N-7 / NEW-FW-9: compile-time proof that application FLASH, Epoch Page B, DTN ring, salt page, and Epoch Page A never overlap.
    const _: () = {
        assert!(APP_FLASH_END == 0x000E_2000);
        assert!(APP_FLASH_END <= BOOT_EPOCH_PAGE_B);
        assert!(BOOT_EPOCH_PAGE_B_END == DTN_RING_BASE);
        assert!(DTN_RING_END == 0x000E_B000);
        assert!(BOOT_EPOCH_PAGE_B % PAGE_BYTES == 0);
        assert!(DTN_RING_BASE % PAGE_BYTES == 0);
        assert!(IDENTITY_SALT_PAGE % PAGE_BYTES == 0);
        assert!(BOOT_EPOCH_PAGE_A % PAGE_BYTES == 0);
        assert!(disjoint(
            APP_FLASH_BASE,
            APP_FLASH_END,
            BOOT_EPOCH_PAGE_B,
            BOOT_EPOCH_PAGE_B_END
        ));
        assert!(disjoint(
            BOOT_EPOCH_PAGE_B,
            BOOT_EPOCH_PAGE_B_END,
            DTN_RING_BASE,
            DTN_RING_END
        ));
        assert!(disjoint(
            DTN_RING_BASE,
            DTN_RING_END,
            IDENTITY_SALT_PAGE,
            IDENTITY_SALT_PAGE_END
        ));
        assert!(disjoint(
            DTN_RING_BASE,
            DTN_RING_END,
            BOOT_EPOCH_PAGE_A,
            BOOT_EPOCH_PAGE_A_END
        ));
        assert!(disjoint(
            IDENTITY_SALT_PAGE,
            IDENTITY_SALT_PAGE_END,
            BOOT_EPOCH_PAGE_A,
            BOOT_EPOCH_PAGE_A_END
        ));
        assert!(BOOT_EPOCH_PAGE_A_END <= BOOTLOADER_RESERVED_BASE);
        assert!(APP_FLASH_BASE == super::uf2::RAK4631_APP_FLASH_BASE);
        assert!(PAGE_BYTES as usize == super::QspiDtnSlot::SECTOR_BYTES);
    };
}

/// Write-once identity-salt record layout and migration planning (`N-7`, `H-11`).
/// Record words `0..8` hold the `32 B` salt, word `8` holds `SALT_MAGIC`, word `9` holds `CRC-32C(salt)`.
/// The same layout sits at words `0..10` of the legacy (pre-`N-7`) shared salt + epoch page.
pub mod identity_salt {
    pub const SALT_BYTES: usize = 32;
    pub const RECORD_WORDS: usize = 10;
    pub const SALT_MAGIC: u32 = 0xCF5A_1702;
    pub const BLANK_WORD: u32 = 0xFFFF_FFFF;

    /// Action the boot code takes for the dedicated salt page at `flash_map::IDENTITY_SALT_PAGE`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SaltPageAction {
        /// The salt page already holds a valid record: use it, write nothing.
        UseStored,
        /// Copy the valid legacy salt from the epoch page once (before any epoch-page erase).
        MigrateLegacy { erase_salt_page_first: bool },
        /// No valid salt anywhere: provision a fresh hardware-RNG salt.
        ProvisionFresh { erase_salt_page_first: bool },
    }

    /// Salt bytes held in record words `0..8` (little-endian words).
    pub fn salt_from_record(record: &[u32; RECORD_WORDS]) -> [u8; SALT_BYTES] {
        let mut salt = [0u8; SALT_BYTES];
        for (i, chunk) in salt.chunks_exact_mut(4).enumerate() {
            chunk.copy_from_slice(&record[i].to_le_bytes());
        }
        salt
    }

    /// Encodes `salt` as a complete `[salt | SALT_MAGIC | CRC-32C]` record.
    pub fn record_for_salt(salt: &[u8; SALT_BYTES]) -> [u32; RECORD_WORDS] {
        let mut record = [0u32; RECORD_WORDS];
        for (i, chunk) in salt.chunks_exact(4).enumerate() {
            record[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        record[8] = SALT_MAGIC;
        record[9] = super::crc32c(salt);
        record
    }

    /// `true` when `record` carries `SALT_MAGIC` and a matching `CRC-32C` over its salt words.
    pub fn record_is_valid(record: &[u32; RECORD_WORDS]) -> bool {
        use zeroize::Zeroize;
        if record[8] != SALT_MAGIC {
            return false;
        }
        let mut salt = salt_from_record(record);
        let valid = super::crc32c(&salt) == record[9];
        salt.zeroize();
        valid
    }

    pub fn record_is_blank(record: &[u32; RECORD_WORDS]) -> bool {
        record.iter().all(|&w| w == BLANK_WORD)
    }

    /// Decides the salt-page action. A valid salt-page record always wins; a torn or corrupted (non-blank,
    /// invalid) salt-page record is erased first; a valid legacy record is migrated before provisioning fresh.
    pub fn plan_salt_page(
        salt_page_record: &[u32; RECORD_WORDS],
        legacy_epoch_page_record: &[u32; RECORD_WORDS],
    ) -> SaltPageAction {
        if record_is_valid(salt_page_record) {
            return SaltPageAction::UseStored;
        }
        let erase_salt_page_first = !record_is_blank(salt_page_record);
        if record_is_valid(legacy_epoch_page_record) {
            SaltPageAction::MigrateLegacy {
                erase_salt_page_first,
            }
        } else {
            SaltPageAction::ProvisionFresh {
                erase_salt_page_first,
            }
        }
    }
}

/// Brownout-safe alternating A/B boot-epoch log across `flash_map::BOOT_EPOCH_PAGE_A` (`0x000EC000`) and
/// `flash_map::BOOT_EPOCH_PAGE_B` (`0x000E2000`) (`NEW-FW-9`):
/// - Each v2 epoch record occupies 2 consecutive 32-bit words (`[EPOCH_V2_TAG | epoch24, CRC-32C(word0_le)]`)
///   at even word offsets `16, 18, ..., 1022` (`504` records per `4 KiB` page; words `0..16` stay reserved so
///   legacy pre-`N-7` salt words `0..10` on Page A are never clobbered before migration).
/// - When the active page fills, the standby page is erased and programmed BEFORE the previous page is ever
///   erased, so power loss mid-erase or mid-program can NEVER roll `boot_epoch` backward!
pub mod boot_epoch {
    pub const WORDS_PER_PAGE: usize = 1024;
    pub const EPOCH_START_WORD: usize = 16;
    pub const MAX_EPOCH: u32 = 0x00FF_FFFE;
    pub const BLANK_WORD: u32 = 0xFFFF_FFFF;
    const EPOCH_TAG_MASK: u32 = 0xFF00_0000;
    const EPOCH_VALUE_MASK: u32 = 0x00FF_FFFF;
    const EPOCH_V2_TAG: u32 = 0xCE00_0000;
    const LEGACY_V1_TAG: u32 = 0xCF00_0000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EpochPage {
        PageA,
        PageB,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct EpochAdvancePlan {
        pub target_page: EpochPage,
        pub erase_target_first: bool,
        pub word_offset: usize,
        pub next_epoch: u32,
        pub record_words: [u32; 2],
    }

    pub const fn encode_record(epoch: u32) -> [u32; 2] {
        let clamped = if epoch == 0 {
            1
        } else if epoch > MAX_EPOCH {
            MAX_EPOCH
        } else {
            epoch
        };
        let w0 = EPOCH_V2_TAG | (clamped & EPOCH_VALUE_MASK);
        let w1 = super::crc32c(&w0.to_le_bytes());
        [w0, w1]
    }

    pub const fn decode_record(w0: u32, w1: u32) -> Option<u32> {
        if (w0 & EPOCH_TAG_MASK) != EPOCH_V2_TAG {
            return None;
        }
        let ep = w0 & EPOCH_VALUE_MASK;
        if ep == 0 || ep > MAX_EPOCH {
            return None;
        }
        if super::crc32c(&w0.to_le_bytes()) != w1 {
            return None;
        }
        Some(ep)
    }

    /// Scans one `1024`-word page for valid v2 2-word `[EPOCH_V2_TAG | ep, CRC-32C]` records (and, when
    /// `allow_legacy_v1` is `true`, legacy 1-word `0xCF00_0000 | ep` entries on Page A).
    /// Returns `(highest_valid_epoch, next_clean_append_word_offset, page_is_completely_blank_from_16)`.
    pub fn scan_page(
        words: &[u32; WORDS_PER_PAGE],
        allow_legacy_v1: bool,
    ) -> (u32, Option<usize>, bool) {
        let mut max_v2 = 0u32;
        let mut last_non_blank_pair_end = EPOCH_START_WORD;
        let mut all_blank = true;

        let mut off = EPOCH_START_WORD;
        while off + 1 < WORDS_PER_PAGE {
            let w0 = words[off];
            let w1 = words[off + 1];
            if w0 != BLANK_WORD || w1 != BLANK_WORD {
                all_blank = false;
                last_non_blank_pair_end = off + 2;
                if let Some(ep) = decode_record(w0, w1) {
                    if ep > max_v2 {
                        max_v2 = ep;
                    }
                }
            }
            off += 2;
        }

        let mut max_legacy = 0u32;
        if max_v2 == 0 && allow_legacy_v1 {
            for &w in &words[EPOCH_START_WORD..WORDS_PER_PAGE] {
                if w != BLANK_WORD && (w & EPOCH_TAG_MASK) == LEGACY_V1_TAG {
                    let ep = w & EPOCH_VALUE_MASK;
                    if ep > max_legacy && ep <= MAX_EPOCH {
                        max_legacy = ep;
                    }
                }
            }
        }

        // Only append to a 2-word slot strictly after ALL non-blank words (including any torn half-record or legacy v1 words)
        // so NOR flash words are never reprogrammed without an intervening standby-page erase!
        let next_append = if last_non_blank_pair_end + 1 < WORDS_PER_PAGE {
            Some(last_non_blank_pair_end)
        } else {
            None
        };

        (max_v2.max(max_legacy), next_append, all_blank)
    }

    /// Computes a brownout-safe epoch advance plan across Page A and Page B (`NEW-FW-9`).
    /// Invariant: the page holding `last_epoch` (`> 0`) is NEVER marked `erase_target_first = true`!
    pub fn plan_epoch_advance(
        page_a: &[u32; WORDS_PER_PAGE],
        page_b: &[u32; WORDS_PER_PAGE],
    ) -> EpochAdvancePlan {
        let (max_a, append_a, blank_a) = scan_page(page_a, true);
        let (max_b, append_b, blank_b) = scan_page(page_b, false);

        let last_epoch = max_a.max(max_b);
        let next_epoch = last_epoch.saturating_add(1).clamp(1, MAX_EPOCH);
        let record_words = encode_record(next_epoch);

        if max_a >= max_b {
            if let Some(off) = append_a {
                EpochAdvancePlan {
                    target_page: EpochPage::PageA,
                    erase_target_first: false,
                    word_offset: off,
                    next_epoch,
                    record_words,
                }
            } else {
                // Page A is full and holds `last_epoch`; switch to standby Page B (erasing Page B if dirty)
                // while Page A remains intact throughout the erase + program!
                EpochAdvancePlan {
                    target_page: EpochPage::PageB,
                    erase_target_first: !blank_b,
                    word_offset: EPOCH_START_WORD,
                    next_epoch,
                    record_words,
                }
            }
        } else if let Some(off) = append_b {
            EpochAdvancePlan {
                target_page: EpochPage::PageB,
                erase_target_first: false,
                word_offset: off,
                next_epoch,
                record_words,
            }
        } else {
            // Page B is full and holds `last_epoch`; switch to standby Page A while Page B remains intact!
            EpochAdvancePlan {
                target_page: EpochPage::PageA,
                erase_target_first: !blank_a,
                word_offset: EPOCH_START_WORD,
                next_epoch,
                record_words,
            }
        }
    }
}

/// Converts 12-bit `nRF52840` SAADC raw count (`0..4095`, `0.6V` internal ref, `1/5` gain = `3000 mV` full-scale)
/// across the RAK19007 `1.73x` (`1MΩ / 1.5MΩ` nominal) divider into battery millivolts.
pub const fn saadc_12bit_to_lifepo4_mv(raw_12bit: u16) -> u16 {
    let clamped = if raw_12bit > 4095 { 4095 } else { raw_12bit };
    let pin_mv = (clamped as u32 * 3000) / 4095;
    ((pin_mv * 173) / 100) as u16
}

/// `M+d` / `N-16` (BOM Option A1): `VBAT` at or above this level cuts `LiFePO4` charging (gate LOW, latched).
pub const LIFEPO4_CHARGE_CUTOFF_MV: u16 = 3_600;
/// `M+d` / `N-16`: a latched full-charge cutoff clears only once `VBAT` falls to or below this level (hysteresis).
pub const LIFEPO4_CHARGE_RESUME_MV: u16 = 3_450;
/// `M+d` / `N-16`: `VBAT` below this level (and at or above `LIFEPO4_PRECHARGE_FLOOR_MV`) only enables the MPPT's
/// own current-limited trickle pre-charge stage.
pub const LIFEPO4_PRECHARGE_CEILING_MV: u16 = 2_500;
/// `M+d` / `N-16`: `VBAT` below this level is treated as an open / disconnected cell lead; charging stays off.
pub const LIFEPO4_PRECHARGE_FLOOR_MV: u16 = 2_000;
/// Cold-start charge window (`+3..=+40°C`) and the wider hold window once the gate is enabled (`+1..=+45°C`).
pub const LIFEPO4_START_MIN_C: i8 = 3;
pub const LIFEPO4_START_MAX_C: i8 = 40;
pub const LIFEPO4_HOLD_MIN_C: i8 = 1;
pub const LIFEPO4_HOLD_MAX_C: i8 = 45;

/// External MPPT `CE` gate decision (`M+d`, `N-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiFePO4ChargeMode {
    /// Gate LOW: no `VBAT` reading, open lead (`< 2,000 mV`), full-charge latch, or outside the temperature window.
    Inhibited,
    /// Gate HIGH for `2,000..2,500 mV`: current is limited by the MPPT's built-in pre-charge stage, not by firmware.
    TricklePreCharge,
    /// Gate HIGH for `2,500..3,600 mV`: normal MPPT charging (`3.60 V` CV regulation inside the MPPT).
    Charging,
}

impl LiFePO4ChargeMode {
    pub const fn gate_enabled(self) -> bool {
        !matches!(self, Self::Inhibited)
    }
}

/// Fail-closed `LiFePO4` charge-gate state machine (`M+d`, `N-16`, `P2-08`, `D-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiFePO4ChargePolicy {
    gate_enabled: bool,
    cutoff_latched: bool,
}

impl Default for LiFePO4ChargePolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl LiFePO4ChargePolicy {
    /// Power-on state: gate LOW and full-charge cutoff latched, so a reset inside the `3,451..3,599 mV`
    /// hysteresis band never restarts a charge cycle until `VBAT <= LIFEPO4_CHARGE_RESUME_MV` is observed.
    pub const fn new() -> Self {
        Self {
            gate_enabled: false,
            cutoff_latched: true,
        }
    }

    pub const fn gate_enabled(&self) -> bool {
        self.gate_enabled
    }

    pub const fn cutoff_latched(&self) -> bool {
        self.cutoff_latched
    }

    /// Pure transition for one `VBAT` / temperature sample:
    /// - `None` (faulted `SAADC`) inhibits and leaves the cutoff latch unchanged.
    /// - `VBAT >= 3,600 mV` sets the cutoff latch; `VBAT <= 3,450 mV` clears it.
    /// - `VBAT < 2,000 mV` (open lead), a set latch, or a temperature outside the window inhibits.
    /// - The cold-start window (`+3..=+40°C`) applies while the gate is LOW, the hold window (`+1..=+45°C`) while HIGH.
    /// - `2,000..2,500 mV` selects `TricklePreCharge`, `2,500..3,600 mV` selects `Charging`.
    pub const fn next(
        self,
        lifepo4_mv: Option<u16>,
        temp_celsius: i8,
    ) -> (Self, LiFePO4ChargeMode) {
        let mv = match lifepo4_mv {
            Some(mv) => mv,
            None => {
                return (
                    Self {
                        gate_enabled: false,
                        cutoff_latched: self.cutoff_latched,
                    },
                    LiFePO4ChargeMode::Inhibited,
                )
            }
        };
        let cutoff_latched = if mv >= LIFEPO4_CHARGE_CUTOFF_MV {
            true
        } else if mv <= LIFEPO4_CHARGE_RESUME_MV {
            false
        } else {
            self.cutoff_latched
        };
        let temp_ok = if self.gate_enabled {
            temp_celsius >= LIFEPO4_HOLD_MIN_C && temp_celsius <= LIFEPO4_HOLD_MAX_C
        } else {
            temp_celsius >= LIFEPO4_START_MIN_C && temp_celsius <= LIFEPO4_START_MAX_C
        };
        let mode = if mv < LIFEPO4_PRECHARGE_FLOOR_MV || cutoff_latched || !temp_ok {
            LiFePO4ChargeMode::Inhibited
        } else if mv < LIFEPO4_PRECHARGE_CEILING_MV {
            LiFePO4ChargeMode::TricklePreCharge
        } else {
            LiFePO4ChargeMode::Charging
        };
        (
            Self {
                gate_enabled: mode.gate_enabled(),
                cutoff_latched,
            },
            mode,
        )
    }

    /// Applies one telemetry sample and returns the resulting gate decision.
    pub fn step(&mut self, telemetry: &SolarTelemetry) -> LiFePO4ChargeMode {
        let (next, mode) = self.next(telemetry.lifepo4_mv, telemetry.temp_celsius);
        *self = next;
        mode
    }
}

/// Hardware rail controller for RAK4631 RF Antenna Switch (`P1.05`) and Schmitt-trigger
/// cold-weather external `LiFePO4` MPPT charge-enable gate (`P1.02` / `WB_IO2`, `D-05`, `M+d`).
/// Note (`M+d`): on `RAK19007`, `P1.02` (`WB_IO2`) also switches the optional `3V3_S` sensor-slot rail,
/// so `Inhibited` (`LOW`) turns off `3V3_S` as well; zero required core repeater components sit on `3V3_S`.
pub struct Rak4631PowerRails<ANTSW, CHGGATE> {
    pub ant_sw_pwr: ANTSW,
    pub charge_enable_gate: CHGGATE,
    charge_policy: LiFePO4ChargePolicy,
    charge_mode: LiFePO4ChargeMode,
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
            charge_policy: LiFePO4ChargePolicy::new(),
            charge_mode: LiFePO4ChargeMode::Inhibited,
        }
    }

    /// Enables the RAK4631 SKY13373 RF antenna switch (`P1.05 = HIGH`) prior to SX1262 duty-cycle RX / TX.
    pub fn enable_rf_switch(&mut self) -> Result<(), PinE> {
        self.ant_sw_pwr.set_high()
    }

    /// Last gate decision applied by `apply_solar_charge_policy` (`Inhibited` after power-on).
    pub const fn charge_mode(&self) -> LiFePO4ChargeMode {
        self.charge_mode
    }

    /// Enforces the fail-closed `LiFePO4` charge policy (`M+d`, `N-16`, `P2-08`, `D-05`) on `P1.02` (`WB_IO2`,
    /// which drives both external MPPT `CE` and `RAK19007`'s switched `3V3_S` sensor rail, where no required core
    /// peripherals sit):
    /// - Missing/faulted `SAADC` reading (`lifepo4_mv == None`) or `VBAT < 2,000 mV` (open lead) ALWAYS inhibits (`LOW`).
    /// - `VBAT >= 3,600 mV` cuts charging and latches it off until `VBAT <= 3,450 mV`.
    /// - `2,000..2,500 mV` enables the MPPT's current-limited trickle pre-charge; `2,500..3,600 mV` normal charging.
    /// - Initial enable requires `+3°C <= temp <= +40°C`; once enabled the gate holds while `+1°C <= temp <= +45°C`.
    ///
    /// Returns `true` when the gate is driven HIGH.
    pub fn apply_solar_charge_policy(&mut self, telemetry: SolarTelemetry) -> Result<bool, PinE> {
        let mode = self.charge_policy.step(&telemetry);
        self.charge_mode = mode;
        if mode.gate_enabled() {
            self.charge_enable_gate.set_high()?;
        } else {
            self.charge_enable_gate.set_low()?;
        }
        Ok(mode.gate_enabled())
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
/// `0x000E3000..0x000EB000` on bare `RAK4631` (`N-7`), optional `RAK15001` QSPI NOR, or host `MockNorFlash` in tests).
/// `program_slot` follows NOR semantics: it can only clear bits, and `0xFF` bytes leave flash unchanged.
pub trait NorFlashBackend {
    fn sector_count(&self) -> usize;
    fn read_slot(&self, slot_idx: usize, out: &mut [u8; QspiDtnSlot::SLOT_BYTES]) -> bool;
    fn erase_sector(&mut self, sector_idx: usize) -> bool;
    fn program_slot(&mut self, slot_idx: usize, data: &[u8; QspiDtnSlot::SLOT_BYTES]) -> bool;
}

/// `CRC-32C`-authenticated, monotonic-generation `256-byte` NOR-flash DTN slot codec (`16 slots` per `4,096 B` sector, `M-16`, `P2-31`).
/// Layout (`16 B` header + `<= 220 B` frame, bytes `236..256` stay erased when the record is written):
/// `[Magic 0xCF 0xD8 (2B) | Len (1B) | QoS (1B) | Generation (4B BE) | ExpiresEpochS (4B BE) | Crc32c (4B BE) | FrameBytes (<=220B)]`
///
/// Release tombstones (`N-6`): two independent word-aligned `8 B` tail regions (`240..248`, `248..256`) each may hold
/// `[TOMBSTONE_MAGIC (4B) | CRC-32C(TOMBSTONE_MAGIC || Generation || record Crc32c) (4B BE)]`. A slot is released only
/// if one region holds that exact value, so a torn (partially programmed) tombstone never hides a live record. A region
/// that is neither erased nor valid is never programmed again (NOR bit-clear / `nWRITE` limits); the spare region is used.
pub struct QspiDtnSlot;

// N-6: tombstone regions sit in the always-erased slot tail, word-aligned for `NVMC` 32-bit programming.
const _: () = {
    assert!(
        QspiDtnSlot::HEADER_BYTES + QspiDtnSlot::MAX_FRAME_BYTES
            <= QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[0]
    );
    assert!(
        QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[0] + QspiDtnSlot::TOMBSTONE_REGION_BYTES
            <= QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[1]
    );
    assert!(
        QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[1] + QspiDtnSlot::TOMBSTONE_REGION_BYTES
            <= QspiDtnSlot::SLOT_BYTES
    );
    assert!(QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[0] % 4 == 0);
    assert!(QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[1] % 4 == 0);
    assert!(QspiDtnSlot::TOMBSTONE_REGION_BYTES % 4 == 0);
    assert!(QspiDtnSlot::SECTOR_BYTES % QspiDtnSlot::SLOT_BYTES == 0);
};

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
    pub const MAX_FRAME_BYTES: usize = 220;
    /// Byte offsets of the two release-tombstone regions in the slot tail (`N-6`).
    pub const TOMBSTONE_REGION_OFFSETS: [usize; 2] = [240, 248];
    pub const TOMBSTONE_REGION_BYTES: usize = 8;
    const MAGIC: [u8; 2] = [0xCF, 0xD8];
    const TOMBSTONE_MAGIC: [u8; 4] = [0xCF, 0xD8, 0x7B, 0x01];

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

    /// Release tombstone bound to this slot's record (`Generation` bytes `4..8` and record `Crc32c` bytes `12..16`, `N-6`).
    pub fn release_tombstone_for(
        slot: &[u8; Self::SLOT_BYTES],
    ) -> [u8; Self::TOMBSTONE_REGION_BYTES] {
        let mut crc_input = [0u8; 12];
        crc_input[0..4].copy_from_slice(&Self::TOMBSTONE_MAGIC);
        crc_input[4..8].copy_from_slice(&slot[4..8]);
        crc_input[8..12].copy_from_slice(&slot[12..16]);
        let mut out = [0u8; Self::TOMBSTONE_REGION_BYTES];
        out[0..4].copy_from_slice(&Self::TOMBSTONE_MAGIC);
        out[4..8].copy_from_slice(&crc32c(&crc_input).to_be_bytes());
        out
    }

    /// `true` when either tail region holds the complete tombstone for this slot's record (`N-6`).
    pub fn is_release_tombstoned(slot: &[u8; Self::SLOT_BYTES]) -> bool {
        let expected = Self::release_tombstone_for(slot);
        Self::TOMBSTONE_REGION_OFFSETS
            .iter()
            .any(|&off| slot[off..off + Self::TOMBSTONE_REGION_BYTES] == expected)
    }

    fn tombstone_region_erased(slot: &[u8; Self::SLOT_BYTES], offset: usize) -> bool {
        slot[offset..offset + Self::TOMBSTONE_REGION_BYTES]
            .iter()
            .all(|&b| b == 0xFF)
    }
}

/// Position of one written DTN record: its slot index and the generation stamped into it (`N-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtnRecordLocation {
    pub slot: usize,
    pub generation: u32,
}

impl DtnRecordLocation {
    pub const fn sector(&self) -> usize {
        self.slot / QspiDtnSlot::SLOTS_PER_SECTOR
    }
}

/// Result of `QspiDtnRing::append_record` (`N-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtnAppendOutcome {
    /// Location of the written and read-back-verified record, or `None` if encoding, erase, or programming failed.
    pub record: Option<DtnRecordLocation>,
    /// Sector erased to make room; every record previously stored in it (and its tombstones) is gone.
    pub erased_sector: Option<usize>,
}

/// Result of `QspiDtnRing::release_slot` (`N-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtnReleaseOutcome {
    /// A complete tombstone was programmed and verified by read-back.
    Released,
    /// The record already carried a valid tombstone.
    AlreadyReleased,
    /// The slot no longer holds that generation (erased or rewritten); nothing to release.
    Superseded,
    /// No erased tombstone region was left or read-back failed; the record stays restorable (fail-safe).
    Failed,
}

/// One live (un-released, unexpired) record returned by `QspiDtnRing::recover_live_records` (`N-6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredDtnRecord {
    pub location: DtnRecordLocation,
    pub qos: u8,
    pub expires_epoch_s: u32,
    pub wire_frame: Vec<u8>,
}

/// Non-volatile wear-leveled circular DTN custody log (`M-16`, `P2-31`, `N-6`):
/// - Scans all sectors at boot to find the highest valid `CRC-32C`-authenticated `generation`
///   (tombstoned records still count, so generations stay monotonic across releases).
/// - Writes only into erased slots: a torn or occupied slot inside the current sector is skipped so live
///   neighbours survive; a `4 KiB` sector is erased only when the write head reaches its occupied first slot.
/// - Recovery returns only records without a valid release tombstone, so released custody never reloads.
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

    pub fn total_slots(&self) -> usize {
        self.backend
            .sector_count()
            .saturating_mul(QspiDtnSlot::SLOTS_PER_SECTOR)
    }

    /// Appends one record and reports where it landed plus any sector erased to make room (`M-16`, `N-6`).
    /// The record is reported only after a read-back matches the encoded slot exactly.
    pub fn append_record(
        &mut self,
        qos: u8,
        expires_epoch_s: u32,
        wire_frame: &[u8],
    ) -> DtnAppendOutcome {
        let mut outcome = DtnAppendOutcome {
            record: None,
            erased_sector: None,
        };
        let total_slots = self.total_slots();
        if total_slots == 0 {
            return outcome;
        }
        let generation = self.next_generation;
        let mut encoded = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        if !QspiDtnSlot::encode_slot_with_gen(
            qos,
            generation,
            expires_epoch_s,
            wire_frame,
            &mut encoded,
        ) {
            return outcome;
        }

        let mut target = self.next_slot % total_slots;
        let mut probe = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        let mut skipped = 0usize;
        loop {
            let blank =
                self.backend.read_slot(target, &mut probe) && probe.iter().all(|&b| b == 0xFF);
            if blank {
                break;
            }
            if target % QspiDtnSlot::SLOTS_PER_SECTOR == 0
                || skipped >= QspiDtnSlot::SLOTS_PER_SECTOR
            {
                let sector_idx = target / QspiDtnSlot::SLOTS_PER_SECTOR;
                if !self.backend.erase_sector(sector_idx) {
                    return outcome;
                }
                outcome.erased_sector = Some(sector_idx);
                target = sector_idx * QspiDtnSlot::SLOTS_PER_SECTOR;
                break;
            }
            target = (target + 1) % total_slots;
            skipped += 1;
        }

        let programmed = self.backend.program_slot(target, &encoded);
        // Advance past the target even after a failed program so a partial write is never reused.
        self.next_slot = (target + 1) % total_slots;
        self.next_generation = self.next_generation.saturating_add(1).clamp(1, u32::MAX - 1);
        if programmed && self.backend.read_slot(target, &mut probe) && probe == encoded {
            outcome.record = Some(DtnRecordLocation {
                slot: target,
                generation,
            });
        }
        outcome
    }

    pub fn append_frame(&mut self, qos: u8, expires_epoch_s: u32, wire_frame: &[u8]) -> bool {
        self.append_record(qos, expires_epoch_s, wire_frame)
            .record
            .is_some()
    }

    /// Writes a release tombstone for the record at `location` (`N-6`). Only the first fully erased tail region is
    /// programmed (all other bytes stay `0xFF`), then verified by read-back; a torn region is never reprogrammed.
    pub fn release_slot(&mut self, location: DtnRecordLocation) -> DtnReleaseOutcome {
        if location.slot >= self.total_slots() {
            return DtnReleaseOutcome::Superseded;
        }
        let mut slot = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        if !self.backend.read_slot(location.slot, &mut slot) {
            return DtnReleaseOutcome::Failed;
        }
        match QspiDtnSlot::decode_slot_full(&slot) {
            Some(rec) if rec.generation == location.generation => {}
            _ => return DtnReleaseOutcome::Superseded,
        }
        if QspiDtnSlot::is_release_tombstoned(&slot) {
            return DtnReleaseOutcome::AlreadyReleased;
        }
        let tombstone = QspiDtnSlot::release_tombstone_for(&slot);
        for &offset in QspiDtnSlot::TOMBSTONE_REGION_OFFSETS.iter() {
            if !QspiDtnSlot::tombstone_region_erased(&slot, offset) {
                continue;
            }
            let mut patch = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
            patch[offset..offset + QspiDtnSlot::TOMBSTONE_REGION_BYTES].copy_from_slice(&tombstone);
            // A failed program may still have cleared bits, so the read-back below decides in every case.
            let _ = self.backend.program_slot(location.slot, &patch);
            if !self.backend.read_slot(location.slot, &mut slot) {
                return DtnReleaseOutcome::Failed;
            }
            if QspiDtnSlot::is_release_tombstoned(&slot) {
                return DtnReleaseOutcome::Released;
            }
        }
        DtnReleaseOutcome::Failed
    }

    /// Scans all slots and returns live records ordered by `generation` (`M-16`, `P2-31`, `N-6`): torn or corrupted
    /// records fail `CRC-32C`, tombstoned (released) records are skipped, and expired records are dropped only when
    /// both `now_epoch_s` and the stored expiry are calibrated wall-clock values (`>= CALIBRATED_EPOCH_FLOOR_S`).
    pub fn recover_live_records(&self, now_epoch_s: u64) -> Vec<RecoveredDtnRecord> {
        let mut records = Vec::new();
        let mut buf = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        for idx in 0..self.total_slots() {
            if !self.backend.read_slot(idx, &mut buf) {
                continue;
            }
            let Some(rec) = QspiDtnSlot::decode_slot_full(&buf) else {
                continue;
            };
            if QspiDtnSlot::is_release_tombstoned(&buf) {
                continue;
            }
            let expires_s = u64::from(rec.expires_epoch_s);
            if now_epoch_s >= CALIBRATED_EPOCH_FLOOR_S
                && expires_s >= CALIBRATED_EPOCH_FLOOR_S
                && expires_s < now_epoch_s
            {
                continue;
            }
            records.push(RecoveredDtnRecord {
                location: DtnRecordLocation {
                    slot: idx,
                    generation: rec.generation,
                },
                qos: rec.qos,
                expires_epoch_s: rec.expires_epoch_s,
                wire_frame: rec.wire_frame.to_vec(),
            });
        }
        records.sort_by_key(|r| r.location.generation);
        records
    }

    /// Compatibility view of `recover_live_records`: `(generation, qos, frame)` tuples ordered by `generation`.
    pub fn recover_valid_frames(&self, now_epoch_s: u32) -> Vec<(u32, u8, Vec<u8>)> {
        self.recover_live_records(u64::from(now_epoch_s))
            .into_iter()
            .map(|r| (r.location.generation, r.qos, r.wire_frame))
            .collect()
    }
}

/// Register-level hardware RNG used by the fail-closed sampler (`N-8`).
pub trait HwRngPeripheral {
    /// Busy-waits (bounded) for a fresh `EVENTS_VALRDY`. Returns `false` on timeout WITHOUT reading `VALUE`.
    fn wait_value_ready(&mut self) -> bool;
    /// Reads `VALUE` and clears `EVENTS_VALRDY`. Called only right after `wait_value_ready()` returned `true`.
    fn take_value(&mut self) -> u8;
    /// Stops the generator, clears `EVENTS_VALRDY`, and starts it again.
    fn restart(&mut self);
}

/// Maximum RNG restarts per draw before `fill_from_hw_rng_fail_closed` gives up (`N-8`).
pub const HW_RNG_MAX_RESTARTS: u32 = 3;

/// Fills `out` from the hardware RNG (`N-8`). `VALUE` is read only after a fresh `EVENTS_VALRDY`; a timeout restarts
/// the generator and retries. After `HW_RNG_MAX_RESTARTS` restarts within one draw, `out` is zeroized and `false` is
/// returned so the caller fails closed: no path yields stale, partial, or uninitialized bytes.
pub fn fill_from_hw_rng_fail_closed<R: HwRngPeripheral>(rng: &mut R, out: &mut [u8]) -> bool {
    let mut restarts = 0u32;
    let mut idx = 0usize;
    while idx < out.len() {
        if rng.wait_value_ready() {
            out[idx] = rng.take_value();
            idx += 1;
            continue;
        }
        if restarts >= HW_RNG_MAX_RESTARTS {
            out.zeroize();
            return false;
        }
        restarts += 1;
        rng.restart();
    }
    true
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

/// Shared host-test doubles for this crate (`MockPin`, `MockNorFlash`).
#[cfg(test)]
pub(crate) mod test_support {
    use super::{NorFlashBackend, QspiDtnSlot};
    use alloc::vec::Vec;
    use core::convert::Infallible;
    use embedded_hal_async::digital::Wait;

    #[derive(Default)]
    pub(crate) struct MockPin {
        pub(crate) high: bool,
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
    impl Wait for MockPin {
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

    /// Host NOR flash model: erase sets `0xFF`, programming can ONLY clear bits (`&= data[i]`).
    pub(crate) struct MockNorFlash {
        pub(crate) bytes: Vec<u8>,
        /// When set, the next `program_slot` applies only slot bytes below this offset (torn program model).
        pub(crate) torn_program_byte_limit: Option<usize>,
    }
    impl MockNorFlash {
        pub(crate) fn new(sectors: usize) -> Self {
            Self {
                bytes: alloc::vec![0xFFu8; sectors * QspiDtnSlot::SECTOR_BYTES],
                torn_program_byte_limit: None,
            }
        }

        /// Clears bits at `slot`/`offset` the way a partially completed program would.
        pub(crate) fn clear_bits(&mut self, slot_idx: usize, offset: usize, data: &[u8]) {
            let base = slot_idx * QspiDtnSlot::SLOT_BYTES + offset;
            for (i, &b) in data.iter().enumerate() {
                self.bytes[base + i] &= b;
            }
        }
    }
    impl NorFlashBackend for MockNorFlash {
        fn sector_count(&self) -> usize {
            self.bytes.len() / QspiDtnSlot::SECTOR_BYTES
        }
        fn read_slot(&self, slot_idx: usize, out: &mut [u8; QspiDtnSlot::SLOT_BYTES]) -> bool {
            let off = slot_idx * QspiDtnSlot::SLOT_BYTES;
            if off + QspiDtnSlot::SLOT_BYTES > self.bytes.len() {
                return false;
            }
            out.copy_from_slice(&self.bytes[off..off + QspiDtnSlot::SLOT_BYTES]);
            true
        }
        fn erase_sector(&mut self, sector_idx: usize) -> bool {
            let off = sector_idx * QspiDtnSlot::SECTOR_BYTES;
            if off + QspiDtnSlot::SECTOR_BYTES > self.bytes.len() {
                return false;
            }
            self.bytes[off..off + QspiDtnSlot::SECTOR_BYTES].fill(0xFF);
            true
        }
        fn program_slot(&mut self, slot_idx: usize, data: &[u8; QspiDtnSlot::SLOT_BYTES]) -> bool {
            let off = slot_idx * QspiDtnSlot::SLOT_BYTES;
            if off + QspiDtnSlot::SLOT_BYTES > self.bytes.len() {
                return false;
            }
            let limit = self
                .torn_program_byte_limit
                .take()
                .unwrap_or(QspiDtnSlot::SLOT_BYTES)
                .min(QspiDtnSlot::SLOT_BYTES);
            for i in 0..limit {
                self.bytes[off + i] &= data[i];
            }
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{MockNorFlash, MockPin};
    use super::*;

    const ANY_FRAME: [u8; 72] = [0x42; 72];
    const REGION_A: usize = QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[0];
    const REGION_B: usize = QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[1];

    fn telemetry(lifepo4_mv: Option<u16>, temp_celsius: i8) -> SolarTelemetry {
        SolarTelemetry {
            lifepo4_mv,
            solar_input_mv: 5100,
            temp_celsius,
        }
    }

    /// Runs a power-on policy over `path` (mV, `+25°C`) and returns the decision for the last sample.
    fn mode_after(path: &[u16]) -> LiFePO4ChargeMode {
        let mut policy = LiFePO4ChargePolicy::new();
        let mut mode = LiFePO4ChargeMode::Inhibited;
        for &mv in path {
            mode = policy.step(&telemetry(Some(mv), 25));
        }
        mode
    }

    fn rails() -> Rak4631PowerRails<MockPin, MockPin> {
        Rak4631PowerRails::new(MockPin::default(), MockPin::default())
    }

    /// Rails whose gate was enabled inside the cold-start window (`3,320 mV`, `+4°C`).
    fn enabled_rails() -> Rak4631PowerRails<MockPin, MockPin> {
        let mut r = rails();
        let _ = r.apply_solar_charge_policy(telemetry(Some(3_320), 4));
        r
    }

    fn ring_with_one_record(sectors: usize) -> (QspiDtnRing<MockNorFlash>, DtnRecordLocation) {
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(sectors));
        let location = ring
            .append_record(0, 1_900_000_000, &ANY_FRAME)
            .record
            .expect("blank ring accepts a record");
        (ring, location)
    }

    fn slot_bytes(
        ring: &QspiDtnRing<MockNorFlash>,
        slot_idx: usize,
    ) -> [u8; QspiDtnSlot::SLOT_BYTES] {
        let mut buf = [0u8; QspiDtnSlot::SLOT_BYTES];
        assert!(ring.backend.read_slot(slot_idx, &mut buf));
        buf
    }

    /// Partially programmed tombstone (first 3 bytes only) in the region at `offset`.
    fn tear_tombstone_region(
        ring: &mut QspiDtnRing<MockNorFlash>,
        location: DtnRecordLocation,
        offset: usize,
    ) {
        let tombstone = QspiDtnSlot::release_tombstone_for(&slot_bytes(ring, location.slot));
        ring.backend
            .clear_bits(location.slot, offset, &tombstone[..3]);
    }

    // ---- L-12 / RF switch / SAADC / slot codec / UF2 ----

    #[test]
    fn rak4631_qspi_io_slot_pins_match_wiscore_variant() {
        // L-12: WisCore_RAK4631_Board QSPI IO-slot pins (`P0.03/26/30/29/28/02`), NOT nRF52840-DK pins (`P0.19/17/20..23`).
        assert_eq!(pins::QSPI_SCK, 3);
        assert_eq!(pins::QSPI_CSN, 26);
        assert_eq!(pins::QSPI_IO0, 30);
        assert_eq!(pins::QSPI_IO1, 29);
        assert_eq!(pins::QSPI_IO2, 28);
        assert_eq!(pins::QSPI_IO3, 2);
    }

    #[test]
    fn rf_switch_enable_drives_antenna_switch_high() {
        let mut r = rails();
        r.enable_rf_switch().unwrap();
        assert!(r.ant_sw_pwr.high);
    }

    #[test]
    fn saadc_2635_counts_map_to_nominal_lifepo4_mv() {
        let mv = saadc_12bit_to_lifepo4_mv(2635);
        assert!((3320..=3360).contains(&mv));
    }

    #[test]
    fn qspi_dtn_slot_roundtrip_preserves_qos_expiry_and_length() {
        let mut slot = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        assert!(QspiDtnSlot::encode_slot(
            0,
            1_900_000_000,
            &ANY_FRAME,
            &mut slot
        ));
        let (qos, exp, body) = QspiDtnSlot::decode_slot(&slot).unwrap();
        assert_eq!((qos, exp, body.len()), (0, 1_900_000_000, 72));
    }

    #[test]
    fn qspi_dtn_slot_metadata_tamper_fails_crc32c() {
        let mut slot = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        assert!(QspiDtnSlot::encode_slot(
            0,
            1_900_000_000,
            &ANY_FRAME,
            &mut slot
        ));
        // Metadata tamper (`expires_epoch_s` byte 9) MUST also fail CRC-32C (`M-16`, `P2-31`)!
        slot[9] ^= 0x01;
        assert!(QspiDtnSlot::decode_slot(&slot).is_none());
    }

    #[test]
    fn uf2_block_carries_start_and_end_magic() {
        let mut uf2_blk = [0u8; 512];
        uf2::encode_uf2_block(uf2::RAK4631_APP_FLASH_BASE, 0, 1, b"CELLFALL", &mut uf2_blk);
        assert_eq!(&uf2_blk[0..4], &0x0A32_4655u32.to_le_bytes());
        assert_eq!(&uf2_blk[508..512], &0x0AB1_6F30u32.to_le_bytes());
    }

    #[test]
    fn uf2_block_carries_nrf52840_family_id() {
        let mut uf2_blk = [0u8; 512];
        uf2::encode_uf2_block(uf2::RAK4631_APP_FLASH_BASE, 0, 1, b"CELLFALL", &mut uf2_blk);
        assert_eq!(&uf2_blk[28..32], &0xADA5_2840u32.to_le_bytes());
    }

    // ---- P2-08 / D-05 temperature window on the charge gate ----

    #[test]
    fn charge_gate_stays_low_when_vbat_reading_is_missing() {
        let mut r = rails();
        assert!(!r.apply_solar_charge_policy(telemetry(None, 22)).unwrap());
        assert!(!r.charge_enable_gate.high);
    }

    #[test]
    fn charge_gate_cold_start_inhibited_at_2c() {
        let mut r = rails();
        assert!(!r
            .apply_solar_charge_policy(telemetry(Some(3_300), 2))
            .unwrap());
        assert!(!r.charge_enable_gate.high);
    }

    #[test]
    fn charge_gate_cold_start_inhibited_at_42c() {
        let mut r = rails();
        assert!(!r
            .apply_solar_charge_policy(telemetry(Some(3_300), 42))
            .unwrap());
    }

    #[test]
    fn charge_gate_enables_inside_cold_start_window() {
        let mut r = rails();
        assert!(r
            .apply_solar_charge_policy(telemetry(Some(3_320), 4))
            .unwrap());
        assert!(r.charge_enable_gate.high);
    }

    #[test]
    fn charge_gate_holds_at_2c_once_enabled() {
        let mut r = enabled_rails();
        assert!(r
            .apply_solar_charge_policy(telemetry(Some(3_300), 2))
            .unwrap());
    }

    #[test]
    fn charge_gate_holds_at_44c_once_enabled() {
        let mut r = enabled_rails();
        assert!(r
            .apply_solar_charge_policy(telemetry(Some(3_350), 44))
            .unwrap());
    }

    #[test]
    fn charge_gate_cuts_above_45c_once_enabled() {
        let mut r = enabled_rails();
        assert!(!r
            .apply_solar_charge_policy(telemetry(Some(3_350), 46))
            .unwrap());
        assert!(!r.charge_enable_gate.high);
    }

    // ---- M+d / N-16 voltage bands (rising = approached from below, falling = from above) ----

    #[test]
    fn lifepo4_charge_thresholds_match_bom_option_a1() {
        assert_eq!(LIFEPO4_CHARGE_CUTOFF_MV, 3_600);
        assert_eq!(LIFEPO4_CHARGE_RESUME_MV, 3_450);
        assert_eq!(LIFEPO4_PRECHARGE_CEILING_MV, 2_500);
        assert_eq!(LIFEPO4_PRECHARGE_FLOOR_MV, 2_000);
    }

    #[test]
    fn charge_band_3599_mv_rising_charges() {
        assert_eq!(mode_after(&[3_300, 3_599]), LiFePO4ChargeMode::Charging);
    }

    #[test]
    fn charge_band_3599_mv_falling_stays_cut_off() {
        assert_eq!(
            mode_after(&[3_300, 3_650, 3_599]),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn charge_band_3600_mv_rising_cuts_off() {
        assert_eq!(
            mode_after(&[3_300, 3_599, 3_600]),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn charge_band_3600_mv_falling_stays_cut_off() {
        assert_eq!(
            mode_after(&[3_300, 3_700, 3_600]),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn charge_band_3451_mv_rising_charges() {
        assert_eq!(mode_after(&[3_300, 3_451]), LiFePO4ChargeMode::Charging);
    }

    #[test]
    fn charge_band_3451_mv_falling_stays_cut_off() {
        assert_eq!(
            mode_after(&[3_300, 3_600, 3_451]),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn charge_band_3450_mv_rising_charges() {
        assert_eq!(mode_after(&[3_300, 3_450]), LiFePO4ChargeMode::Charging);
    }

    #[test]
    fn charge_band_3450_mv_falling_resumes_charging() {
        assert_eq!(
            mode_after(&[3_300, 3_600, 3_450]),
            LiFePO4ChargeMode::Charging
        );
    }

    #[test]
    fn charge_band_2499_mv_rising_trickle_precharges() {
        assert_eq!(
            mode_after(&[2_400, 2_499]),
            LiFePO4ChargeMode::TricklePreCharge
        );
    }

    #[test]
    fn charge_band_2499_mv_falling_trickle_precharges() {
        assert_eq!(
            mode_after(&[3_300, 2_600, 2_499]),
            LiFePO4ChargeMode::TricklePreCharge
        );
    }

    #[test]
    fn charge_band_2000_mv_rising_trickle_precharges() {
        assert_eq!(
            mode_after(&[1_999, 2_000]),
            LiFePO4ChargeMode::TricklePreCharge
        );
    }

    #[test]
    fn charge_band_2000_mv_falling_trickle_precharges() {
        assert_eq!(
            mode_after(&[3_300, 2_100, 2_000]),
            LiFePO4ChargeMode::TricklePreCharge
        );
    }

    #[test]
    fn charge_band_1999_mv_rising_is_open_lead_inhibit() {
        assert_eq!(mode_after(&[1_500, 1_999]), LiFePO4ChargeMode::Inhibited);
    }

    #[test]
    fn charge_band_1999_mv_falling_is_open_lead_inhibit() {
        assert_eq!(
            mode_after(&[3_300, 2_000, 1_999]),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn charge_policy_powers_on_gate_low_with_cutoff_latched() {
        let policy = LiFePO4ChargePolicy::new();
        assert!(!policy.gate_enabled() && policy.cutoff_latched());
    }

    #[test]
    fn charge_policy_reset_inside_hysteresis_band_stays_inhibited() {
        assert_eq!(mode_after(&[3_500]), LiFePO4ChargeMode::Inhibited);
    }

    #[test]
    fn charge_policy_missing_vbat_does_not_clear_cutoff_latch() {
        let mut policy = LiFePO4ChargePolicy::new();
        let _ = policy.step(&telemetry(Some(3_650), 25));
        let _ = policy.step(&telemetry(None, 25));
        assert!(policy.cutoff_latched());
    }

    #[test]
    fn trickle_precharge_respects_cold_start_window() {
        let mut policy = LiFePO4ChargePolicy::new();
        assert_eq!(
            policy.step(&telemetry(Some(2_200), 2)),
            LiFePO4ChargeMode::Inhibited
        );
    }

    #[test]
    fn rails_report_inhibited_mode_after_power_on() {
        assert_eq!(rails().charge_mode(), LiFePO4ChargeMode::Inhibited);
    }

    #[test]
    fn rails_drive_gate_high_during_trickle_precharge() {
        let mut r = rails();
        assert!(r
            .apply_solar_charge_policy(telemetry(Some(2_200), 25))
            .unwrap());
        assert!(r.charge_enable_gate.high);
        assert_eq!(r.charge_mode(), LiFePO4ChargeMode::TricklePreCharge);
    }

    #[test]
    fn rails_drive_gate_low_for_open_lead() {
        let mut r = enabled_rails();
        assert!(!r
            .apply_solar_charge_policy(telemetry(Some(1_900), 25))
            .unwrap());
        assert!(!r.charge_enable_gate.high);
    }

    #[test]
    fn rails_cut_gate_at_full_charge_cutoff() {
        let mut r = enabled_rails();
        assert!(!r
            .apply_solar_charge_policy(telemetry(Some(3_600), 25))
            .unwrap());
        assert!(!r.charge_enable_gate.high);
    }

    // ---- N-7 flash map ----

    #[test]
    fn flash_map_application_flash_ends_at_epoch_page_b_below_dtn_ring_base() {
        assert_eq!(flash_map::APP_FLASH_END, 0x000E_2000);
        assert_eq!(flash_map::APP_FLASH_END, flash_map::BOOT_EPOCH_PAGE_B);
        assert_eq!(flash_map::BOOT_EPOCH_PAGE_B_END, flash_map::DTN_RING_BASE);
    }

    #[test]
    fn flash_map_places_ring_salt_and_epoch_pages_per_n7() {
        assert_eq!(
            (flash_map::DTN_RING_BASE, flash_map::DTN_RING_END),
            (0x000E_3000, 0x000E_B000)
        );
        assert_eq!(flash_map::IDENTITY_SALT_PAGE, 0x000E_B000);
        assert_eq!(flash_map::BOOT_EPOCH_PAGE_A, 0x000E_C000);
        assert_eq!(flash_map::BOOT_EPOCH_PAGE_B, 0x000E_2000);
    }

    #[test]
    fn memory_x_flash_region_matches_flash_map() {
        let memory_x = include_str!("../memory.x");
        assert!(memory_x.contains("FLASH (rx)  : ORIGIN = 0x00026000, LENGTH = 752K"));
        assert_eq!(flash_map::APP_FLASH_LENGTH, 752 * 1024);
    }

    #[test]
    fn memory_x_link_time_assert_guards_epoch_page_b_and_dtn_ring() {
        let memory_x = include_str!("../memory.x");
        assert!(memory_x.contains("ASSERT(ORIGIN(FLASH) + LENGTH(FLASH) <= 0x000E2000"));
    }

    #[test]
    fn salt_record_roundtrip_is_valid() {
        let salt = [0x5Au8; identity_salt::SALT_BYTES];
        let record = identity_salt::record_for_salt(&salt);
        assert!(identity_salt::record_is_valid(&record));
        assert_eq!(identity_salt::salt_from_record(&record), salt);
    }

    #[test]
    fn salt_page_with_valid_record_is_used_as_stored() {
        let stored = identity_salt::record_for_salt(&[0x11; 32]);
        let legacy = identity_salt::record_for_salt(&[0x22; 32]);
        assert_eq!(
            identity_salt::plan_salt_page(&stored, &legacy),
            identity_salt::SaltPageAction::UseStored
        );
    }

    #[test]
    fn blank_salt_page_migrates_valid_legacy_salt() {
        let blank = [identity_salt::BLANK_WORD; identity_salt::RECORD_WORDS];
        let legacy = identity_salt::record_for_salt(&[0x22; 32]);
        assert_eq!(
            identity_salt::plan_salt_page(&blank, &legacy),
            identity_salt::SaltPageAction::MigrateLegacy {
                erase_salt_page_first: false
            }
        );
    }

    #[test]
    fn blank_salt_page_without_legacy_salt_provisions_fresh() {
        let blank = [identity_salt::BLANK_WORD; identity_salt::RECORD_WORDS];
        assert_eq!(
            identity_salt::plan_salt_page(&blank, &blank),
            identity_salt::SaltPageAction::ProvisionFresh {
                erase_salt_page_first: false
            }
        );
    }

    #[test]
    fn torn_salt_page_is_erased_before_legacy_migration() {
        let mut torn = [identity_salt::BLANK_WORD; identity_salt::RECORD_WORDS];
        torn[0] = 0x1234_5678;
        let legacy = identity_salt::record_for_salt(&[0x22; 32]);
        assert_eq!(
            identity_salt::plan_salt_page(&torn, &legacy),
            identity_salt::SaltPageAction::MigrateLegacy {
                erase_salt_page_first: true
            }
        );
    }

    #[test]
    fn legacy_record_with_bad_crc_is_not_migrated() {
        let blank = [identity_salt::BLANK_WORD; identity_salt::RECORD_WORDS];
        let mut legacy = identity_salt::record_for_salt(&[0x22; 32]);
        legacy[3] ^= 1;
        assert_eq!(
            identity_salt::plan_salt_page(&blank, &legacy),
            identity_salt::SaltPageAction::ProvisionFresh {
                erase_salt_page_first: false
            }
        );
    }

    // ---- N-6 release tombstones ----

    #[test]
    fn tombstone_regions_stay_erased_after_max_length_record() {
        let mut slot = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        assert!(QspiDtnSlot::encode_slot(
            0,
            1,
            &[0u8; QspiDtnSlot::MAX_FRAME_BYTES],
            &mut slot
        ));
        assert!(slot[REGION_A..].iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn unreleased_record_is_recovered() {
        let (ring, location) = ring_with_one_record(1);
        let live = ring.recover_live_records(0);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].location, location);
    }

    #[test]
    fn released_record_is_not_recovered() {
        let (mut ring, location) = ring_with_one_record(1);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        assert!(ring.recover_live_records(0).is_empty());
    }

    #[test]
    fn released_record_stays_released_after_remount() {
        let (mut ring, location) = ring_with_one_record(1);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        let remounted = QspiDtnRing::mount(ring.backend);
        assert!(remounted.recover_live_records(0).is_empty());
    }

    #[test]
    fn tombstoned_record_still_counts_for_generation_after_remount() {
        let (mut ring, location) = ring_with_one_record(1);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        let remounted = QspiDtnRing::mount(ring.backend);
        assert_eq!(remounted.next_generation(), location.generation + 1);
    }

    #[test]
    fn second_release_reports_already_released() {
        let (mut ring, location) = ring_with_one_record(1);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        assert_eq!(
            ring.release_slot(location),
            DtnReleaseOutcome::AlreadyReleased
        );
    }

    #[test]
    fn torn_tombstone_region_does_not_hide_record() {
        let (mut ring, location) = ring_with_one_record(1);
        tear_tombstone_region(&mut ring, location, REGION_A);
        assert_eq!(ring.recover_live_records(0).len(), 1);
    }

    #[test]
    fn release_after_torn_region_completes_in_spare_region() {
        let (mut ring, location) = ring_with_one_record(1);
        tear_tombstone_region(&mut ring, location, REGION_A);
        let torn_a = slot_bytes(&ring, location.slot)[REGION_A..REGION_B].to_vec();
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        assert_eq!(
            &slot_bytes(&ring, location.slot)[REGION_A..REGION_B],
            &torn_a[..]
        );
        assert!(ring.recover_live_records(0).is_empty());
    }

    #[test]
    fn torn_program_during_release_falls_back_to_spare_region() {
        let (mut ring, location) = ring_with_one_record(1);
        ring.backend.torn_program_byte_limit = Some(REGION_A + 3);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Released);
        assert!(ring.recover_live_records(0).is_empty());
    }

    #[test]
    fn both_regions_torn_fails_release_and_record_still_restores() {
        let (mut ring, location) = ring_with_one_record(1);
        tear_tombstone_region(&mut ring, location, REGION_A);
        tear_tombstone_region(&mut ring, location, REGION_B);
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Failed);
        assert_eq!(ring.recover_live_records(0).len(), 1);
    }

    #[test]
    fn release_of_erased_slot_reports_superseded_and_writes_nothing() {
        let (mut ring, location) = ring_with_one_record(1);
        assert!(ring.backend.erase_sector(location.sector()));
        assert_eq!(ring.release_slot(location), DtnReleaseOutcome::Superseded);
        assert!(slot_bytes(&ring, location.slot).iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn tombstone_copied_from_another_record_is_rejected() {
        let (mut ring, first) = ring_with_one_record(1);
        let second = ring
            .append_record(0, 1_900_000_000, &ANY_FRAME)
            .record
            .unwrap();
        let foreign = QspiDtnSlot::release_tombstone_for(&slot_bytes(&ring, first.slot));
        ring.backend.clear_bits(second.slot, REGION_A, &foreign);
        assert!(!QspiDtnSlot::is_release_tombstoned(&slot_bytes(
            &ring,
            second.slot
        )));
    }

    #[test]
    fn append_skips_torn_slot_without_erasing_live_neighbour() {
        let (mut ring, first) = ring_with_one_record(2);
        ring.backend
            .clear_bits(first.slot + 1, 0, &[0xCF, 0xD8, 40, 0, 0, 0]);
        let mut remounted = QspiDtnRing::mount(ring.backend);
        let outcome = remounted.append_record(0, 1_900_000_000, &ANY_FRAME);
        assert_eq!(outcome.erased_sector, None);
        assert_eq!(outcome.record.map(|r| r.slot), Some(first.slot + 2));
        assert_eq!(remounted.recover_live_records(0).len(), 2);
    }

    #[test]
    fn append_reports_erased_sector_when_wrapping() {
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(1));
        for _ in 0..QspiDtnSlot::SLOTS_PER_SECTOR {
            assert!(ring.append_frame(0, 1_900_000_000, &ANY_FRAME));
        }
        let outcome = ring.append_record(0, 1_900_000_000, &ANY_FRAME);
        assert_eq!(outcome.erased_sector, Some(0));
        assert_eq!(outcome.record.map(|r| r.slot), Some(0));
    }

    #[test]
    fn recovery_drops_expired_records_when_clock_is_calibrated() {
        let (ring, _) = ring_with_one_record(1);
        assert!(ring.recover_live_records(1_900_000_001).is_empty());
    }

    #[test]
    fn recovery_keeps_records_when_given_an_uncalibrated_boot_epoch() {
        let (ring, _) = ring_with_one_record(1);
        assert_eq!(ring.recover_live_records(7).len(), 1);
    }

    // ---- N-8 fail-closed hardware RNG sampling ----

    /// Scripted RNG: `Some(v)` = `VALRDY` fires with `v`, `None` = timeout. Counts any `VALUE` read without `VALRDY`.
    struct ScriptedRng {
        script: Vec<Option<u8>>,
        pos: usize,
        ready_value: Option<u8>,
        stale_value_reads: usize,
        restarts: u32,
    }

    impl ScriptedRng {
        fn new(script: &[Option<u8>]) -> Self {
            Self {
                script: script.to_vec(),
                pos: 0,
                ready_value: None,
                stale_value_reads: 0,
                restarts: 0,
            }
        }
    }

    impl HwRngPeripheral for ScriptedRng {
        fn wait_value_ready(&mut self) -> bool {
            let next = self.script.get(self.pos).copied().flatten();
            self.pos += 1;
            self.ready_value = next;
            next.is_some()
        }
        fn take_value(&mut self) -> u8 {
            match self.ready_value.take() {
                Some(v) => v,
                None => {
                    self.stale_value_reads += 1;
                    0xEE
                }
            }
        }
        fn restart(&mut self) {
            self.restarts += 1;
        }
    }

    #[test]
    fn hw_rng_never_reads_value_after_valrdy_timeout() {
        let mut rng = ScriptedRng::new(&[None, Some(1), None, Some(2)]);
        let mut out = [0u8; 2];
        assert!(fill_from_hw_rng_fail_closed(&mut rng, &mut out));
        assert_eq!(rng.stale_value_reads, 0);
    }

    #[test]
    fn hw_rng_recovers_after_two_restarts() {
        let mut rng = ScriptedRng::new(&[None, None, Some(7), Some(8)]);
        let mut out = [0u8; 2];
        assert!(fill_from_hw_rng_fail_closed(&mut rng, &mut out));
        assert_eq!((out, rng.restarts), ([7, 8], 2));
    }

    #[test]
    fn hw_rng_fails_closed_after_three_restarts() {
        let mut rng = ScriptedRng::new(&[None, None, None, None, Some(9)]);
        let mut out = [0u8; 1];
        assert!(!fill_from_hw_rng_fail_closed(&mut rng, &mut out));
        assert_eq!(rng.restarts, HW_RNG_MAX_RESTARTS);
    }

    #[test]
    fn hw_rng_restart_budget_spans_the_whole_draw() {
        let mut rng =
            ScriptedRng::new(&[None, Some(1), None, Some(2), None, Some(3), None, Some(4)]);
        let mut out = [0u8; 4];
        assert!(!fill_from_hw_rng_fail_closed(&mut rng, &mut out));
    }

    #[test]
    fn hw_rng_failure_zeroizes_partial_output() {
        let mut rng = ScriptedRng::new(&[Some(0xA1), Some(0xA2), None, None, None, None]);
        let mut out = [0x55u8; 4];
        assert!(!fill_from_hw_rng_fail_closed(&mut rng, &mut out));
        assert_eq!(out, [0u8; 4]);
    }

    // ---- NEW-FW-9 alternating A/B CRC-32C boot-epoch brownout resilience ----

    #[test]
    fn boot_epoch_ab_advances_monotonically_across_multi_page_rollovers() {
        use super::boot_epoch::*;
        let mut page_a = [BLANK_WORD; WORDS_PER_PAGE];
        let mut page_b = [BLANK_WORD; WORDS_PER_PAGE];

        for expected in 1..=1_150u32 {
            let plan = plan_epoch_advance(&page_a, &page_b);
            assert_eq!(plan.next_epoch, expected);
            let dst = match plan.target_page {
                EpochPage::PageA => &mut page_a,
                EpochPage::PageB => &mut page_b,
            };
            if plan.erase_target_first {
                dst.fill(BLANK_WORD);
            }
            dst[plan.word_offset] = plan.record_words[0];
            dst[plan.word_offset + 1] = plan.record_words[1];
        }
    }

    #[test]
    fn boot_epoch_ab_survives_power_loss_mid_erase_of_standby_page_without_rollback() {
        use super::boot_epoch::*;
        let mut page_a = [BLANK_WORD; WORDS_PER_PAGE];
        let mut page_b = [BLANK_WORD; WORDS_PER_PAGE];

        // Fill Page A completely (`504` 2-word records: epochs `1..=504`), with standby Page B holding an older prior cycle record `3`.
        for _ in 1..=504u32 {
            let plan = plan_epoch_advance(&page_a, &page_b);
            page_a[plan.word_offset] = plan.record_words[0];
            page_a[plan.word_offset + 1] = plan.record_words[1];
        }
        let old = encode_record(3);
        page_b[EPOCH_START_WORD] = old[0];
        page_b[EPOCH_START_WORD + 1] = old[1];

        // Next boot (`505`) must target Page B with `erase_target_first = true` while leaving Page A untouched!
        let rollover = plan_epoch_advance(&page_a, &page_b);
        assert_eq!(rollover.target_page, EpochPage::PageB);
        assert!(rollover.erase_target_first);
        assert_eq!(rollover.next_epoch, 505);

        // Simulate brownout immediately after erasing Page B (BEFORE `505` is programmed):
        page_b.fill(BLANK_WORD);
        let after_brownout = plan_epoch_advance(&page_a, &page_b);
        assert_eq!(
            after_brownout.next_epoch, 505,
            "NEW-FW-9: brownout after standby-page erase must NEVER roll boot_epoch back to 1!"
        );
    }

    #[test]
    fn boot_epoch_ab_survives_torn_half_record_and_migrates_legacy_v1() {
        use super::boot_epoch::*;
        let mut page_a = [BLANK_WORD; WORDS_PER_PAGE];
        let page_b = [BLANK_WORD; WORDS_PER_PAGE];

        // Legacy v1 single-word record (`0xCF00_0000 | 42`) on Page A migrates seamlessly to `43`.
        page_a[EPOCH_START_WORD] = 0xCF00_002A;
        let migrated = plan_epoch_advance(&page_a, &page_b);
        assert_eq!(migrated.next_epoch, 43);
        page_a[migrated.word_offset] = migrated.record_words[0];
        page_a[migrated.word_offset + 1] = migrated.record_words[1];

        // Simulate torn write on boot `44`: only `word0` programmed, `word1` left `0xFFFF_FFFF`.
        let torn = plan_epoch_advance(&page_a, &page_b);
        assert_eq!(torn.next_epoch, 44);
        page_a[torn.word_offset] = torn.record_words[0];

        // Subsequent boot ignores torn `44` (CRC mismatch), sees intact `43`, and writes `44` into the next clean pair!
        let recovered = plan_epoch_advance(&page_a, &page_b);
        assert_eq!(recovered.next_epoch, 44);
        assert!(recovered.word_offset > torn.word_offset);
    }
}
