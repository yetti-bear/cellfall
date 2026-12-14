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
//!    signed neighborhood-coarsened `"I'M OKAY"` check-ins on a 2-second `GPIO0` hold (confirming
//!    `"RELAYED: I'M OKAY"` on OLED strictly upon overhearing a neighbor repeat with `hop_count >= 1`, `P2-05`).
//! 2. **USB-C SLIP LoRa Radio Modem for `mesh-gateway --lora-serial`**:
//!    Transparently bridges SLIP-framed (`0xC0`) `WireFrame` packets between an attached Linux/Pi/laptop
//!    `mesh-gateway` Captive-Portal/Wormhole host and the physical 915 MHz SX1262 transceiver (`P2-04`, `P2-06`).

#![no_std]
#![no_main]

extern crate alloc;

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::spi::{ErrorType as SpiErrorType, Operation, SpiBus, SpiDevice};
use esp_hal::{
    analog::adc::{Adc, AdcConfig, Attenuation},
    clock::CpuClock,
    delay::Delay,
    efuse::{self, InterfaceMacAddress},
    gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull},
    i2c::master::{Config as I2cConfig, I2c},
    main,
    spi::{
        master::{Config as SpiConfig, Spi},
        Mode as SpiMode,
    },
    time::{Duration, Instant, Rate},
    timer::timg::{MwdtStage, TimerGroup},
    uart::{Config as UartConfig, Uart},
    usb::usb_serial_jtag::{Config as UsbSerialConfig, UsbSerialJtag},
};
use hal_sx1262::RfRegion;
use node_esp32s3_portal::board_heltec_v3::HeltecV3BoardNode;
use node_esp32s3_portal::slip::{self, SlipDecoder};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    esp_hal::system::software_reset()
}

// Populate valid ESP-IDF 2nd-stage bootloader application descriptor for `espflash`.
esp_bootloader_esp_idf::esp_app_desc!();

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
    // SAFETY: `fut` stays pinned on this stack frame until `Poll::Ready` is returned.
    let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) {
            return val;
        }
        core::hint::spin_loop();
    }
}

fn derive_hardware_identity_seed() -> ([u8; 32], alloc::string::String) {
    let mac = efuse::interface_mac_address(InterfaceMacAddress::Station);
    let mac_bytes = mac.as_bytes();
    let mut hasher = blake3::Hasher::new_derive_key("cellfall.heltec-v3.efuse-identity.v1");
    hasher.update(mac_bytes);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(hasher.finalize().as_bytes());
    let label = alloc::format!("Heltec-{:02X}{:02X}", mac_bytes[4], mac_bytes[5]);
    (seed, label)
}

#[inline]
fn uptime_ms() -> u64 {
    Instant::now().duration_since_epoch().as_millis()
}

#[main]
fn main() -> ! {
    // 160 KiB internal DRAM heap (`48 KiB` DTN mailbox + `384` routes + `64 KiB` Balloon KDF scratch).
    esp_alloc::heap_allocator!(size: 160 * 1024);

    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // 1. Hardware Watchdog Timer (15s timeout, fed every superloop cycle so SPI/brownout stalls self-heal).
    let timg0 = TimerGroup::new(peripherals.TIMG0);
    let mut wdt = timg0.wdt;
    wdt.set_timeout(MwdtStage::Stage0, Duration::from_millis(15_000));
    wdt.enable();
    wdt.feed();

    // 2. Deterministic per-device identity derived from factory-burned ESP32-S3 eFuse MAC.
    let (efuse_seed, node_label) = derive_hardware_identity_seed();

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

    // 5. User `"I'M OKAY"` / Wi-Fi wake button (`GPIO0`), white activity LED (`GPIO35`), & VBAT ADC1 (`GPIO1` / `GPIO37`).
    let user_btn = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );
    let mut white_led = Output::new(peripherals.GPIO35, Level::Low, OutputConfig::default());
    let mut adc_ctrl = Output::new(peripherals.GPIO37, Level::Low, OutputConfig::default());

    let mut adc1_cfg = AdcConfig::new();
    let mut vbat_adc_pin = adc1_cfg.enable_pin(peripherals.GPIO1, Attenuation::_11dB);
    let mut adc1 = Adc::new(peripherals.ADC1, adc1_cfg).expect("ADC1 config valid");

    // 6. Dual SLIP (`0xC0`) host serial bridges:
    //    - UART0 (`GPIO43=TX`, `GPIO44=RX` @ 115200 baud) -> Heltec V3 onboard CP2102 USB-C port (`/dev/ttyUSB0`)
    //    - UsbSerialJtag (`USB_DEVICE`, `D+=GPIO20`, `D-=GPIO19`) -> Native ESP32-S3 USB-Serial (`/dev/ttyACM0`)
    let mut uart0 = Uart::new(
        peripherals.UART0,
        UartConfig::default().with_baudrate(115_200),
    )
    .expect("UART0 115200 valid")
    .with_tx(peripherals.GPIO43)
    .with_rx(peripherals.GPIO44);
    let mut usb_jtag = UsbSerialJtag::new(
        peripherals.USB_DEVICE,
        peripherals.GPIO20,
        peripherals.GPIO19,
        UsbSerialConfig::default(),
    )
    .expect("USB Serial JTAG valid");
    let mut uart_slip = SlipDecoder::new();
    let mut usb_slip = SlipDecoder::new();

    // 7. Construct & boot integrated Heltec V3 CellFall™ Mesh Node (`US915` default slot 0).
    let mut node = HeltecV3BoardNode::new_with_delay(
        efuse_seed,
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

    let mut last_adc_pin_mv: u16 = 816; // ~4.00 V nominal initial fallback before first ADC sample
    if let Ok(raw) = nb::block!(adc1.read_oneshot(&mut vbat_adc_pin)) {
        let mv = ((raw as u32 * 3100) / 4095) as u16;
        if (400..=1100).contains(&mv) {
            last_adc_pin_mv = mv;
        }
    }

    let boot_now_ms = uptime_ms();
    let _ = block_on(node.boot(0, 5000, last_adc_pin_mv, boot_now_ms));
    wdt.feed();

    let mut last_adc_sample_ms = boot_now_ms;
    let mut rx_byte = [0u8; 1];

    loop {
        wdt.feed();
        let now_ms = uptime_ms();

        // Periodically sample LiPo battery divider every 10 seconds (`GPIO37` + `GPIO1`).
        if now_ms.saturating_sub(last_adc_sample_ms) >= 10_000 {
            last_adc_sample_ms = now_ms;
            let _ = adc_ctrl.set_low();
            if let Ok(raw) = nb::block!(adc1.read_oneshot(&mut vbat_adc_pin)) {
                let mv = ((raw as u32 * 3100) / 4095) as u16;
                if (400..=1100).contains(&mv) {
                    last_adc_pin_mv = mv;
                }
            }
        }

        // A. Drain inbound SLIP frames from `mesh-gateway --lora-serial` over UART0 (CP2102 USB-C).
        let mut serial_budget = 512usize;
        while serial_budget > 0 && uart0.read_ready() {
            serial_budget -= 1;
            if let Ok(n) = uart0.read(&mut rx_byte) {
                if n == 1 {
                    if let Some(frame_bytes) = uart_slip.push_byte(rx_byte[0]) {
                        let _ = white_led.set_high();
                        let _ = block_on(node.bridge_host_slip_frame_to_rf(&frame_bytes, uptime_ms()));
                        let _ = white_led.set_low();
                    }
                }
            } else {
                break;
            }
        }

        // B. Drain inbound SLIP frames over native UsbSerialJtag if attached.
        let mut usb_budget = 512usize;
        while usb_budget > 0 && usb_jtag.read_ready() {
            usb_budget -= 1;
            if let Ok(n) = usb_jtag.read(&mut rx_byte) {
                if n == 1 {
                    if let Some(frame_bytes) = usb_slip.push_byte(rx_byte[0]) {
                        let _ = white_led.set_high();
                        let _ = block_on(node.bridge_host_slip_frame_to_rf(&frame_bytes, uptime_ms()));
                        let _ = white_led.set_low();
                    }
                }
            } else {
                break;
            }
        }

        // C. Sample physical `GPIO0` `"I'M OKAY"` button & flush scheduled LoRa TX queue (`P2-05`, `P2-21`).
        let gpio0_low = user_btn.is_low();
        let _ = block_on(node.poll_button_and_power(
            gpio0_low,
            5000,
            last_adc_pin_mv,
            0,
            0,
            0,
            uptime_ms(),
        ));

        // D. Run one bounded SX1262 LoRa RX slice + router timers + jittered 15-min announce (`B-02`, `P2-05`).
        if let Ok(host_frames) = block_on(node.step_lora_rx(uptime_ms())) {
            if !host_frames.is_empty() {
                let _ = white_led.set_high();
                for raw in &host_frames {
                    let encoded = slip::encode_frame(raw);
                    let mut off = 0usize;
                    while off < encoded.len() {
                        match uart0.write(&encoded[off..]) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => off += n,
                        }
                    }
                    if usb_jtag.write_ready() {
                        let _ = usb_jtag.write(&encoded);
                    }
                }
                let _ = white_led.set_low();
            }
        }
    }
}
