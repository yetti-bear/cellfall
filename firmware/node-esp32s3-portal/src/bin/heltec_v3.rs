//! Bootable bare-metal Xtensa ESP32-S3 firmware for **Heltec WiFi LoRa 32 (V3 / V3.2)** (`P2-06`).
//!
//! Hardware wiring (`ESP32-S3FN8` 8 MB Flash + `Semtech SX1262` 915 MHz LoRa + `SSD1306` 128x64 OLED):
//! - **SX1262 SPI2**: `NSS=GPIO8`, `SCK=GPIO9`, `MOSI=GPIO10`, `MISO=GPIO11`, `RST=GPIO12`, `BUSY=GPIO13`, `DIO1=GPIO14`
//! - **SSD1306 I2C0 OLED**: `Vext=GPIO36` (active-LOW), `SDA=GPIO17`, `SCL=GPIO18`, `RST=GPIO21` (`0x3C`)
//! - **User Controls & Power**: `PRG / I'M OKAY = GPIO0` (pull-up), `WHITE_LED = GPIO35`, `ADC_CTRL = GPIO37`, `VBAT_ADC = GPIO1`
//! - **RFC 1055 SLIP (`0xC0`) LoRa Host Bridge**:
//!   - `UART0` (`TX=GPIO43`, `RX=GPIO44` @ `115_200` baud — onboard CP2102 USB-C port `/dev/ttyUSB0`)
//!   - `UsbSerialJtag` (`USB_DEVICE` — native ESP32-S3 USB-Serial `/dev/ttyACM0` if wired via header)
//!
//! Modes of operation:
//! 1. **Standalone 915 MHz LoRa Repeater + `48 KiB` DTN Mailbox + Physical `"I'M OKAY"` Node**:
//!    Boots autonomously on USB-C or 3.7 V LiPo power, displays status on the SSD1306 OLED, repeats
//!    authenticated mesh frames with contention-scheduled TX + CAD backoff (`P2-21`), and transmits
//!    signed neighborhood-coarsened `"I'M OKAY"` check-ins on a 2-second `GPIO0` hold (displaying
//!    `"ECHO HEARD: I'M OKAY"` / `"Not delivery confirm"` on OLED strictly upon overhearing a neighbor
//!    repeat with `hop_count >= 1`, `P2-05`, `C-5`, `NEW-FW-8`).
//! 2. **USB-C SLIP LoRa Radio Modem for `mesh-gateway --lora-serial`**:
//!    Transparently bridges SLIP-framed (`0xC0` + `CRC-16/CCITT-FALSE`) `WireFrame` packets between an
//!    attached Linux/Pi/laptop `mesh-gateway` Captive-Portal/Wormhole host and the physical 915 MHz
//!    SX1262 transceiver (`P2-04`, `P2-06`), using an interrupt-backed `1,024 B` `UART0` RX ring buffer
//!    so `<= 222 B` SLIP frames never drop during LoRa RX/TX slices (`NEW-FW-3`).
//!    *(Note `L-01` / `NEW-FW-2` / `P-17`: this bare-metal image does not link a Wi-Fi AP / TCP / HTTP
//!    server stack; `set_wifi_portal_stack_present(false)` suppresses the Wi-Fi QR prompt on the OLED.)*

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use critical_section::Mutex;
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::spi::{ErrorType as SpiErrorType, Operation, SpiBus, SpiDevice};
use esp_hal::{
    analog::adc::{Adc, AdcConfig, Attenuation},
    clock::CpuClock,
    delay::Delay,
    efuse::{self, InterfaceMacAddress},
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    handler,
    i2c::master::{Config as I2cConfig, I2c},
    main, ram,
    rng::{Rng, TrngSource},
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::{Duration, Instant, Rate},
    timer::timg::{MwdtStage, TimerGroup},
    uart::{Config as UartConfig, RxConfig, Uart, UartInterrupt},
    usb::usb_serial_jtag::{Config as UsbSerialConfig, UsbSerialJtag},
    Blocking,
};
use esp_rom_sys::rom::spiflash::{
    esp_rom_spiflash_erase_sector, esp_rom_spiflash_read, esp_rom_spiflash_unlock,
    esp_rom_spiflash_write, ESP_ROM_SPIFLASH_RESULT_OK,
};
use hal_sx1262::RfRegion;
use mesh_core::crypto::IdentityKeypair;
use node_esp32s3_portal::board_heltec_v3::{
    heltec_flash_identity::{
        self, HeltecEpochSector, SaltResolution, BLANK_WORD, EPOCH_A_ADDR, EPOCH_A_SECTOR,
        EPOCH_B_ADDR, EPOCH_B_SECTOR, ID_SALT_ADDR, ID_SALT_SECTOR, LEGACY_COMBINED_WORDS,
        WORDS_PER_SECTOR,
    },
    select_heltec_vbat_adc_mv, HeltecV3BoardNode,
};
use node_esp32s3_portal::slip::{self, SerialRxRing, SlipDecoder};
use node_esp32s3_portal::UNKNOWN_COORD_E6;
use zeroize::Zeroize;

/// Interrupt-serviced `UART0` handle and `1,024-byte` RX ring buffer (`NEW-FW-3`).
static UART0_PORT: Mutex<RefCell<Option<Uart<'static, Blocking>>>> = Mutex::new(RefCell::new(None));
static UART0_RX_RING: Mutex<RefCell<SerialRxRing<1024>>> =
    Mutex::new(RefCell::new(SerialRxRing::new()));

#[handler]
fn uart0_rx_isr() {
    critical_section::with(|cs| {
        let mut port_ref = UART0_PORT.borrow_ref_mut(cs);
        if let Some(uart) = port_ref.as_mut() {
            let mut ring = UART0_RX_RING.borrow_ref_mut(cs);
            let mut chunk = [0u8; 64];
            while uart.read_ready() {
                match uart.read_buffered(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = ring.push_slice(&chunk[..n]);
                    }
                }
            }
            let pending = uart.interrupts();
            uart.clear_interrupts(pending);
        }
    });
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    esp_hal::system::software_reset()
}

// Populate valid ESP-IDF 2nd-stage bootloader application descriptor for `espflash`.
esp_bootloader_esp_idf::esp_app_desc!();

extern "C" {
    fn Cache_Suspend_ICache() -> u32;
    fn Cache_Suspend_DCache() -> u32;
    fn Cache_Resume_ICache(autoload: u32);
    fn Cache_Resume_DCache(autoload: u32);
}

/// IRAM-resident SPI flash read wrapper that suspends interrupts and flash-backed ICache/DCache
/// around `esp_rom_spiflash_read` (`NEW-FW-5`).
#[ram]
fn rom_spiflash_read_words(addr: u32, dst: &mut [u32]) -> bool {
    critical_section::with(|_| unsafe {
        let ic = Cache_Suspend_ICache();
        let dc = Cache_Suspend_DCache();
        let rc = esp_rom_spiflash_read(
            addr,
            dst.as_mut_ptr() as *const u32,
            (dst.len() * 4) as u32,
        );
        Cache_Resume_DCache(dc);
        Cache_Resume_ICache(ic);
        rc == ESP_ROM_SPIFLASH_RESULT_OK
    })
}

/// IRAM-resident SPI flash sector erase + read-back verification with ICache/DCache suspended (`NEW-FW-1`, `NEW-FW-5`).
#[ram]
fn rom_spiflash_erase_and_verify(sector: u32) -> bool {
    critical_section::with(|_| unsafe {
        let ic = Cache_Suspend_ICache();
        let dc = Cache_Suspend_DCache();
        let _ = esp_rom_spiflash_unlock();
        let rc = esp_rom_spiflash_erase_sector(sector);
        let mut probe = [0u32; 4];
        let rd = esp_rom_spiflash_read(sector * 4096, probe.as_mut_ptr() as *const u32, 16);
        Cache_Resume_DCache(dc);
        Cache_Resume_ICache(ic);
        rc == ESP_ROM_SPIFLASH_RESULT_OK
            && rd == ESP_ROM_SPIFLASH_RESULT_OK
            && probe == [BLANK_WORD; 4]
    })
}

/// IRAM-resident SPI flash word write (`<= 16` words) + read-back verification with ICache/DCache suspended (`NEW-FW-1`, `NEW-FW-5`).
#[ram]
fn rom_spiflash_write_and_verify(addr: u32, words: &[u32]) -> bool {
    if words.is_empty() || words.len() > 16 {
        return false;
    }
    let mut readback = [0u32; 16];
    let ok = critical_section::with(|_| unsafe {
        let ic = Cache_Suspend_ICache();
        let dc = Cache_Suspend_DCache();
        let _ = esp_rom_spiflash_unlock();
        let wr = esp_rom_spiflash_write(addr, words.as_ptr(), (words.len() * 4) as u32);
        let rd = esp_rom_spiflash_read(
            addr,
            readback.as_mut_ptr() as *const u32,
            (words.len() * 4) as u32,
        );
        Cache_Resume_DCache(dc);
        Cache_Resume_ICache(ic);
        wr == ESP_ROM_SPIFLASH_RESULT_OK
            && rd == ESP_ROM_SPIFLASH_RESULT_OK
            && readback[..words.len()] == *words
    });
    readback.zeroize();
    ok
}

/// Exclusive async SPI device adapter driving `NSS` (`GPIO8`) + `DelayNs` around `Spi<'_, Async>`.
struct ExclusiveAsyncSpiDevice<BUS, CS> {
    bus: BUS,
    cs: CS,
    delay: Delay,
}

impl<BUS, CS> ExclusiveAsyncSpiDevice<BUS, CS> {
    const fn new(bus: BUS, cs: CS) -> Self {
        Self {
            bus,
            cs,
            delay: Delay::new(),
        }
    }
}

impl<BUS: SpiErrorType, CS> SpiErrorType for ExclusiveAsyncSpiDevice<BUS, CS> {
    type Error = BUS::Error;
}

impl<BUS, CS> SpiDevice for ExclusiveAsyncSpiDevice<BUS, CS>
where
    BUS: SpiBus,
    CS: OutputPin,
{
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        let _ = self.cs.set_low();
        let mut result = Ok(());
        for op in operations {
            let step = match op {
                Operation::Read(buf) => self.bus.read(buf).await,
                Operation::Write(buf) => self.bus.write(buf).await,
                Operation::Transfer(read, write) => self.bus.transfer(read, write).await,
                Operation::TransferInPlace(buf) => self.bus.transfer_in_place(buf).await,
                Operation::DelayNs(ns) => {
                    self.delay.delay_ns(*ns);
                    Ok(())
                }
            };
            if let Err(e) = step {
                result = Err(e);
                break;
            }
        }
        let _ = self.bus.flush().await;
        let _ = self.cs.set_high();
        result
    }
}

/// Minimal zero-dependency single-threaded `block_on` executor for freestanding bare-metal futures.
fn block_on<F: Future>(mut fut: F) -> F::Output {
    unsafe fn clone_raw(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_raw, noop, noop, noop);

    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
        core::hint::spin_loop();
    }
}

/// Provisions (once on first boot from ESP32-S3 SAR-ADC hardware `TrngSource`) and persists a
/// write-once 256-bit cryptographic random device salt on dedicated SPI flash partition `cf_identity`
/// (`0x003FE000`, `CRC-32C`-checked, never erased on subsequent boots!), logs the monotonic boot epoch
/// across alternating A/B partitions `cf_epoch_a` (`0x003FC000`) / `cf_epoch_b` (`0x003FD000`) with
/// checked return codes and read-back verification (`NEW-FW-1`, `NEW-FW-4`, `NEW-FW-5`), mixes with
/// eFuse silicon identity, derives the public alias from `DestinationId` (NEVER from Wi-Fi MAC, `C-6`),
/// and zeroizes all temporary buffers and BLAKE3 hasher state (`L-09`, `P2-02`)!
fn provision_or_load_hardware_identity(
    fresh_trng_entropy: &mut [u8; 32],
    seed_out: &mut [u8; 32],
) -> (alloc::string::String, u32) {
    let mut id_hdr = [BLANK_WORD; LEGACY_COMBINED_WORDS];
    if !rom_spiflash_read_words(ID_SALT_ADDR, &mut id_hdr) {
        id_hdr.zeroize();
        fresh_trng_entropy.zeroize();
        esp_hal::system::software_reset();
    }

    let resolution = heltec_flash_identity::inspect_id_sector_header(&id_hdr);
    id_hdr.zeroize();

    let mut persisted_salt = [0u8; 32];
    let mut legacy_floor_epoch = 0u32;
    let mut migrate_to_v2_after_epoch = false;

    match resolution {
        SaltResolution::UseStoredV2(mut s) => {
            persisted_salt.copy_from_slice(&s);
            s.zeroize();
        }
        SaltResolution::MigrateLegacy {
            mut salt,
            legacy_epoch,
        } => {
            persisted_salt.copy_from_slice(&salt);
            salt.zeroize();
            legacy_floor_epoch = legacy_epoch;
            migrate_to_v2_after_epoch = true;
        }
        SaltResolution::ProvisionFresh { erase_first } => {
            persisted_salt.copy_from_slice(&fresh_trng_entropy[..]);
            if erase_first && !rom_spiflash_erase_and_verify(ID_SALT_SECTOR) {
                persisted_salt.zeroize();
                fresh_trng_entropy.zeroize();
                esp_hal::system::software_reset();
            }
            let mut v2_rec = heltec_flash_identity::encode_salt_v2_record(&persisted_salt);
            let wrote = rom_spiflash_write_and_verify(ID_SALT_ADDR, &v2_rec);
            v2_rec.zeroize();
            if !wrote {
                persisted_salt.zeroize();
                fresh_trng_entropy.zeroize();
                esp_hal::system::software_reset();
            }
        }
    }
    fresh_trng_entropy.zeroize();

    // Advance alternating A/B boot-epoch sectors (`0x003FC000` / `0x003FD000`, `NEW-FW-1`) before any
    // one-time legacy `ID_SALT_SECTOR` migration so `legacy_epoch` is committed on A/B flash first.
    let mut sec_a = Box::new([BLANK_WORD; WORDS_PER_SECTOR]);
    let mut sec_b = Box::new([BLANK_WORD; WORDS_PER_SECTOR]);
    if !rom_spiflash_read_words(EPOCH_A_ADDR, &mut sec_a[..])
        || !rom_spiflash_read_words(EPOCH_B_ADDR, &mut sec_b[..])
    {
        persisted_salt.zeroize();
        esp_hal::system::software_reset();
    }
    let epoch_plan =
        heltec_flash_identity::plan_epoch_advance(&sec_a, &sec_b, legacy_floor_epoch);
    drop(sec_a);
    drop(sec_b);

    let (target_sector, target_base) = match epoch_plan.target {
        HeltecEpochSector::SectorA => (EPOCH_A_SECTOR, EPOCH_A_ADDR),
        HeltecEpochSector::SectorB => (EPOCH_B_SECTOR, EPOCH_B_ADDR),
    };
    if epoch_plan.erase_target_first && !rom_spiflash_erase_and_verify(target_sector) {
        persisted_salt.zeroize();
        esp_hal::system::software_reset();
    }
    let epoch_write_addr = target_base + (epoch_plan.word_offset as u32) * 4;
    if !rom_spiflash_write_and_verify(epoch_write_addr, &epoch_plan.record_words) {
        persisted_salt.zeroize();
        esp_hal::system::software_reset();
    }

    if migrate_to_v2_after_epoch {
        let mut v2_rec = heltec_flash_identity::encode_salt_v2_record(&persisted_salt);
        let ok = rom_spiflash_erase_and_verify(ID_SALT_SECTOR)
            && rom_spiflash_write_and_verify(ID_SALT_ADDR, &v2_rec);
        v2_rec.zeroize();
        if !ok {
            persisted_salt.zeroize();
            esp_hal::system::software_reset();
        }
    }

    let mac = efuse::interface_mac_address(InterfaceMacAddress::Station);
    let mut hasher = blake3::Hasher::new_derive_key("cellfall.heltec-v3.trng-identity.v2");
    hasher.update(&persisted_salt);
    hasher.update(mac.as_bytes());
    let mut hash_out = *hasher.finalize().as_bytes();
    hasher.zeroize();
    seed_out.copy_from_slice(&hash_out);
    hash_out.zeroize();
    persisted_salt.zeroize();

    // C-6 / L-09: Derive the human-visible relay alias strictly from `DestinationId` via `from_seed_ref`
    // (zero by-value seed copies on the stack, NEVER derived from Wi-Fi MAC!).
    let dest = IdentityKeypair::from_seed_ref(seed_out).destination_id();
    let label = alloc::format!("Relay-{:02X}{:02X}", dest.0[0], dest.0[1]);
    (label, epoch_plan.next_epoch)
}

#[inline]
fn uptime_ms() -> u64 {
    Instant::now().duration_since_epoch().as_millis()
}

/// Drains all bytes currently buffered in `UART0_RX_RING` (plus any unread hardware FIFO tail) into `uart_slip`,
/// collecting complete `CRC-16/CCITT-FALSE`-verified SLIP frames before any blocking LoRa TX runs (`NEW-FW-3`).
fn drain_uart0_slip_frames(uart_slip: &mut SlipDecoder, out_frames: &mut Vec<Vec<u8>>) {
    let mut local_chunk = [0u8; 128];
    loop {
        let mut popped = 0usize;
        critical_section::with(|cs| {
            let mut port_ref = UART0_PORT.borrow_ref_mut(cs);
            let mut ring = UART0_RX_RING.borrow_ref_mut(cs);
            if let Some(uart) = port_ref.as_mut() {
                let mut hw = [0u8; 64];
                while uart.read_ready() {
                    match uart.read_buffered(&mut hw) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = ring.push_slice(&hw[..n]);
                        }
                    }
                }
            }
            while popped < local_chunk.len() {
                if let Some(b) = ring.pop_byte() {
                    local_chunk[popped] = b;
                    popped += 1;
                } else {
                    break;
                }
            }
        });
        if popped == 0 {
            break;
        }
        for &b in &local_chunk[..popped] {
            if let Some(frame_bytes) = uart_slip.push_byte(b) {
                if out_frames.len() < 8 {
                    out_frames.push(frame_bytes);
                }
            }
        }
        if out_frames.len() >= 8 {
            break;
        }
    }
}

/// Streams an outbound SLIP-encoded frame to `UART0` in bounded critical-section FIFO slices so `uart0_rx_isr`
/// stays responsive (`NEW-FW-3`).
fn write_uart0_slip_frame(encoded: &[u8]) {
    let mut off = 0usize;
    let mut spins = 0u16;
    while off < encoded.len() && spins < 1_024 {
        let step = critical_section::with(|cs| {
            let mut port_ref = UART0_PORT.borrow_ref_mut(cs);
            match port_ref.as_mut() {
                Some(uart) if uart.write_ready() => uart.write(&encoded[off..]).ok(),
                Some(_) => Some(0),
                None => None,
            }
        });
        match step {
            Some(0) => {
                spins += 1;
                core::hint::spin_loop();
            }
            Some(n) => {
                off += n;
            }
            None => break,
        }
    }
}

#[main]
fn main() -> ! {
    // 172 KiB internal DRAM heap (`48 KiB` DTN mailbox + `384` routes + `64 KiB` phone-commitment KDF scratch).
    esp_alloc::heap_allocator!(size: 172 * 1024);

    let mut peripherals =
        esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // 1. Hardware Watchdog Timer (15s timeout, fed ONLY while `node.radio_healthy()` holds, `NEW-FW-10`).
    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let mut wdt = timg0.wdt;
    wdt.set_timeout(MwdtStage::Stage0, Duration::from_millis(15_000));
    wdt.enable();
    wdt.feed();

    // 2. Cryptographic hardware TRNG seed provisioned write-once to `cf_identity` (`0x003FE000`, `C-6`, `NEW-FW-1`, `L-09`).
    let mut trng_entropy = [0u8; 32];
    {
        let _trng_src = TrngSource::new(peripherals.RNG, peripherals.ADC1.reborrow());
        Rng::new().read(&mut trng_entropy);
    }
    let mut hw_seed = [0u8; 32];
    let (node_label, boot_epoch) =
        provision_or_load_hardware_identity(&mut trng_entropy, &mut hw_seed);
    trng_entropy.zeroize();

    // 3. Semtech SX1262 915 MHz LoRa radio on SPI2 (`GPIO8..14`, 4 MHz Mode 0).
    let spi_bus = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(4))
            .with_mode(SpiMode::_0),
    )
    .expect("SPI2 config valid")
    .with_sck(peripherals.GPIO9)
    .with_mosi(peripherals.GPIO10)
    .with_miso(peripherals.GPIO11)
    .into_async();

    let lora_nss = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
    let lora_spi = ExclusiveAsyncSpiDevice::new(spi_bus, lora_nss);
    let lora_nrst = Output::new(peripherals.GPIO12, Level::High, OutputConfig::default());
    let lora_busy = Input::new(peripherals.GPIO13, InputConfig::default());
    let lora_dio1 = Input::new(peripherals.GPIO14, InputConfig::default());

    // 4. SSD1306 128x64 OLED on I2C0 (`Vext=GPIO36` active-LOW, `SDA=GPIO17`, `SCL=GPIO18`, `RST=GPIO21`).
    let vext_active_low = Output::new(peripherals.GPIO36, Level::Low, OutputConfig::default());
    let oled_rst = Output::new(peripherals.GPIO21, Level::High, OutputConfig::default());
    let oled_i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(400)),
    )
    .expect("I2C0 config valid")
    .with_sda(peripherals.GPIO17)
    .with_scl(peripherals.GPIO18);

    // 5. User `"I'M OKAY"` button (`GPIO0`), white activity LED (`GPIO35`), & VBAT ADC1 (`GPIO1` / `GPIO37`).
    let user_btn = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    let mut white_led = Output::new(peripherals.GPIO35, Level::Low, OutputConfig::default());
    let mut adc_ctrl = Output::new(peripherals.GPIO37, Level::Low, OutputConfig::default());

    let mut adc1_cfg = AdcConfig::new();
    let mut vbat_adc_pin = adc1_cfg.enable_pin(peripherals.GPIO1, Attenuation::_11dB);
    let mut adc1 = Adc::new(peripherals.ADC1, adc1_cfg).expect("ADC1 config valid");
    let mut adc_delay = Delay::new();

    // 6. Dual SLIP (`0xC0` + `CRC-16/CCITT-FALSE`) host serial bridges (`UART0` ISR-backed `1,024 B` ring `NEW-FW-3` + `UsbSerialJtag`):
    let mut uart0 = Uart::new(
        peripherals.UART0,
        UartConfig::default()
            .with_baudrate(115_200)
            .with_rx(RxConfig::default().with_fifo_full_threshold(32)),
    )
    .expect("UART0 115200 valid")
    .with_tx(peripherals.GPIO43)
    .with_rx(peripherals.GPIO44);
    uart0.set_interrupt_handler(uart0_rx_isr);
    critical_section::with(|cs| {
        uart0.listen(UartInterrupt::RxFifoFull | UartInterrupt::RxTimeout);
        UART0_PORT.borrow_ref_mut(cs).replace(uart0);
    });

    let mut usb_jtag = UsbSerialJtag::new(
        peripherals.USB_DEVICE,
        peripherals.GPIO20,
        peripherals.GPIO19,
        UsbSerialConfig::default(),
    )
    .expect("USB Serial JTAG valid");
    let mut uart_slip = SlipDecoder::new();
    let mut usb_slip = SlipDecoder::new();

    // 7. Construct & boot integrated Heltec V3 / V3.2 CellFall™ Mesh Node (`US915` default slot 0, `L-09` seed by ref).
    let mut node = HeltecV3BoardNode::new_with_seed_ref(
        &hw_seed,
        &node_label,
        RfRegion::Us915,
        lora_spi,
        lora_nrst,
        lora_busy,
        lora_dio1,
        Delay::new(),
        oled_i2c,
        oled_rst,
        vext_active_low,
    );
    hw_seed.zeroize();
    // NEW-FW-2 / L-01 / P-17: This standalone LoRa+SLIP firmware image does not run a Wi-Fi AP or HTTP server stack;
    // suppress the Wi-Fi QR prompt on the OLED and pass `vbus_mv = 0` rather than a hard-coded `5,000 mV`.
    node.controller.set_wifi_portal_stack_present(false);
    node.controller
        .router
        .set_announce_seq_floor(boot_epoch.saturating_mul(4096));

    // M-plus: Sample BOTH Heltec V3 (`GPIO37 = LOW`) and Heltec V3.2 (`GPIO37 = HIGH`) divider polarities
    // so both hardware revisions report accurate LiPo voltage and USB-only boards report `None` (`USB / N/A`)!
    let mut sample_dual_polarity_vbat = || -> Option<u16> {
        let _ = adc_ctrl.set_low();
        adc_delay.delay_ms(2);
        let mv_low = nb::block!(adc1.read_oneshot(&mut vbat_adc_pin))
            .map(|raw| ((raw as u32 * 3100) / 4095) as u16)
            .unwrap_or(0);
        let _ = adc_ctrl.set_high();
        adc_delay.delay_ms(2);
        let mv_high = nb::block!(adc1.read_oneshot(&mut vbat_adc_pin))
            .map(|raw| ((raw as u32 * 3100) / 4095) as u16)
            .unwrap_or(0);
        if mv_low > mv_high {
            let _ = adc_ctrl.set_high();
        } else {
            let _ = adc_ctrl.set_low();
        }
        select_heltec_vbat_adc_mv(mv_low, mv_high)
    };

    let mut last_adc_pin_mv: Option<u16> = sample_dual_polarity_vbat();

    let boot_now_ms = uptime_ms();
    if block_on(node.boot(0, 0, last_adc_pin_mv, boot_now_ms)).is_ok() && node.radio_healthy() {
        wdt.feed();
    }

    let mut last_adc_sample_ms = boot_now_ms;
    let mut rx_byte = [0u8; 1];
    let mut pending_slip_frames: Vec<Vec<u8>> = Vec::with_capacity(4);

    loop {
        if node.radio_healthy() {
            wdt.feed();
        }
        let now_ms = uptime_ms();

        // Periodically sample LiPo battery divider every 10 seconds across both V3 & V3.2 polarities (`M-plus`).
        if now_ms.saturating_sub(last_adc_sample_ms) >= 10_000 {
            last_adc_sample_ms = now_ms;
            last_adc_pin_mv = sample_dual_polarity_vbat();
        }

        // A. Drain ISR-buffered inbound SLIP (`CRC-16/CCITT-FALSE`) frames from `UART0_RX_RING` (`NEW-FW-3`).
        pending_slip_frames.clear();
        drain_uart0_slip_frames(&mut uart_slip, &mut pending_slip_frames);
        if !pending_slip_frames.is_empty() {
            let _ = white_led.set_high();
            for frame_bytes in &pending_slip_frames {
                let _ = block_on(node.bridge_host_slip_frame_to_rf(frame_bytes, uptime_ms()));
            }
            let _ = white_led.set_low();
        }

        // B. Drain inbound SLIP (`CRC-16/CCITT-FALSE`) frames over native UsbSerialJtag if attached.
        pending_slip_frames.clear();
        let mut usb_budget = 512usize;
        while usb_budget > 0 && usb_jtag.read_ready() {
            usb_budget -= 1;
            if let Ok(n) = usb_jtag.read(&mut rx_byte) {
                if n == 1 {
                    if let Some(frame_bytes) = usb_slip.push_byte(rx_byte[0]) {
                        if pending_slip_frames.len() < 8 {
                            pending_slip_frames.push(frame_bytes);
                        }
                    }
                }
            } else {
                break;
            }
        }
        if !pending_slip_frames.is_empty() {
            let _ = white_led.set_high();
            for frame_bytes in &pending_slip_frames {
                let _ = block_on(node.bridge_host_slip_frame_to_rf(frame_bytes, uptime_ms()));
            }
            let _ = white_led.set_low();
        }

        // C. Sample physical `GPIO0` `"I'M OKAY"` button & flush scheduled LoRa TX queue (`C-5`, `L-16`, `NEW-FW-2`).
        let gpio0_low = user_btn.is_low();
        let _ = block_on(node.poll_button_and_power(
            gpio0_low,
            0,
            last_adc_pin_mv,
            0,
            UNKNOWN_COORD_E6,
            UNKNOWN_COORD_E6,
            uptime_ms(),
        ));

        // D. Run one bounded SX1262 LoRa RX slice + router timers + jittered 15-min announce (`B-02`, `M-12`).
        if let Ok(host_frames) = block_on(node.step_lora_rx(uptime_ms())) {
            if !host_frames.is_empty() {
                let _ = white_led.set_high();
                for raw in &host_frames {
                    let encoded = slip::encode_frame(raw);
                    write_uart0_slip_frame(&encoded);
                    // M-12: Stream full >64 B SLIP frames across USB-Serial-JTAG 64-byte EP FIFO chunks + flush!
                    if usb_jtag.write_ready() {
                        let mut usb_off = 0usize;
                        let mut usb_spins = 0u16;
                        while usb_off < encoded.len() && usb_spins < 512 {
                            if !usb_jtag.write_ready() {
                                let _ = usb_jtag.flush();
                                usb_spins += 1;
                                continue;
                            }
                            match usb_jtag.write(&encoded[usb_off..]) {
                                Ok(0) => {
                                    let _ = usb_jtag.flush();
                                    usb_spins += 1;
                                }
                                Ok(n) => {
                                    usb_off += n;
                                    let _ = usb_jtag.flush();
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                let _ = white_led.set_low();
            }
        }
    }
}
