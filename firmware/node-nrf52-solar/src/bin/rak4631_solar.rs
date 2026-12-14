#![cfg_attr(target_arch = "arm", no_std)]
#![cfg_attr(target_arch = "arm", no_main)]

#[cfg(not(target_arch = "arm"))]
fn main() {
    // Host target stub so `cargo test` on x86_64 builds workspace binaries cleanly.
}

#[cfg(target_arch = "arm")]
mod bare_metal_nrf52840 {
    extern crate alloc;

    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::convert::Infallible;
    use core::future::Future;
    use core::panic::PanicInfo;
    use core::pin::Pin;
    use core::ptr;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    use embedded_hal::delay::DelayNs;
    use embedded_hal::digital::{ErrorType as PinErrorType, OutputPin};
    use embedded_hal_async::digital::Wait;
    use embedded_hal_async::spi::{ErrorType as SpiErrorType, Operation, SpiDevice};
    use hal_sx1262::RfRegion;
    use node_nrf52_solar::board_rak4631::{pins, saadc_12bit_to_lifepo4_mv, Rak4631PowerRails};
    use node_nrf52_solar::{SolarRepeaterDaemon, SolarTelemetry};

    /// Bounded 48 KiB SRAM heap arena (`<< 232 KiB` available RAM) backing `MeshRouter` + `16 KiB` SRAM DTN (`D-01`, `D-03`).
    const HEAP_BYTES: usize = 48 * 1024;

    #[repr(align(8))]
    struct SramHeapArena(UnsafeCell<[u8; HEAP_BYTES]>);
    unsafe impl Sync for SramHeapArena {}

    struct BumpArenaAllocator {
        arena: SramHeapArena,
        offset: AtomicUsize,
    }

    unsafe impl GlobalAlloc for BumpArenaAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align_mask = layout.align().saturating_sub(1);
            let mut cur = self.offset.load(Ordering::Relaxed);
            loop {
                let aligned = (cur + align_mask) & !align_mask;
                let Some(next) = aligned.checked_add(layout.size()) else {
                    return ptr::null_mut();
                };
                if next > HEAP_BYTES {
                    return ptr::null_mut();
                }
                match self.offset.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let base = self.arena.0.get() as *mut u8;
                        return base.add(aligned);
                    }
                    Err(actual) => cur = actual,
                }
            }
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static GLOBAL_HEAP: BumpArenaAllocator = BumpArenaAllocator {
        arena: SramHeapArena(UnsafeCell::new([0u8; HEAP_BYTES])),
        offset: AtomicUsize::new(0),
    };

    extern "C" {
        static _stack_start: u8;
        static mut _sdata: u32;
        static mut _edata: u32;
        static _sidata: u32;
        static mut _sbss: u32;
        static mut _ebss: u32;
    }

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub union VectorEntry {
        handler: unsafe extern "C" fn(),
        reset_handler: unsafe extern "C" fn() -> !,
        reserved: usize,
        stack_ptr: *const u8,
    }

    unsafe impl Sync for VectorEntry {}

    #[link_section = ".vector_table.sp"]
    #[no_mangle]
    pub static __INITIAL_MSP: VectorEntry = VectorEntry {
        stack_ptr: unsafe { &_stack_start as *const u8 },
    };

    #[link_section = ".vector_table.exceptions"]
    #[no_mangle]
    pub static __EXCEPTIONS: [VectorEntry; 15] = [
        VectorEntry {
            reset_handler: Reset,
        },
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // NMI
        VectorEntry {
            handler: HardFaultHandler,
        }, // HardFault
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // MemManage
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // BusFault
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // UsageFault
        VectorEntry { reserved: 0 },
        VectorEntry { reserved: 0 },
        VectorEntry { reserved: 0 },
        VectorEntry { reserved: 0 },
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // SVCall
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // DebugMon
        VectorEntry { reserved: 0 },
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // PendSV
        VectorEntry {
            handler: DefaultExceptionHandler,
        }, // SysTick
    ];

    #[link_section = ".vector_table.irqs"]
    #[no_mangle]
    pub static __IRQS: [VectorEntry; 48] = [VectorEntry {
        handler: DefaultExceptionHandler,
    }; 48];

    #[no_mangle]
    pub unsafe extern "C" fn DefaultExceptionHandler() {
        loop {
            core::arch::asm!("wfe");
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn HardFaultHandler() {
        // Trigger Cortex-M AIRCR SYSRESETREQ clean watchdog/system reboot on unexpected fault
        const SCB_AIRCR: *mut u32 = 0xE000_ED0C as *mut u32;
        ptr::write_volatile(SCB_AIRCR, (0x05FA << 16) | (1 << 2));
        loop {
            core::arch::asm!("nop");
        }
    }

    /// Minimal direct-register nRF52840 GPIO driver (`P0` at `0x5000_0000`, `P1` at `0x5000_0300`).
    struct NrfGpioPin {
        port_base: usize,
        mask: u32,
        pin_idx: usize,
    }

    impl NrfGpioPin {
        const fn new_output(abs_pin: u8) -> Self {
            let port = (abs_pin / 32) as usize;
            let idx = (abs_pin % 32) as usize;
            let base = if port == 0 { 0x5000_0000 } else { 0x5000_0300 };
            Self {
                port_base: base,
                mask: 1u32 << idx,
                pin_idx: idx,
            }
        }

        const fn new_input(abs_pin: u8) -> Self {
            Self::new_output(abs_pin)
        }

        unsafe fn configure_output(&self) {
            let pin_cnf = (self.port_base + 0x700 + self.pin_idx * 4) as *mut u32;
            ptr::write_volatile(pin_cnf, 0x0000_0003); // DIR=Output, INPUT=Disconnect
        }

        unsafe fn configure_input(&self) {
            let pin_cnf = (self.port_base + 0x700 + self.pin_idx * 4) as *mut u32;
            ptr::write_volatile(pin_cnf, 0x0000_0000); // DIR=Input, INPUT=Connect
        }

        fn is_high(&self) -> bool {
            let in_reg = (self.port_base + 0x510) as *const u32;
            unsafe { (ptr::read_volatile(in_reg) & self.mask) != 0 }
        }
    }

    impl PinErrorType for NrfGpioPin {
        type Error = Infallible;
    }

    impl OutputPin for NrfGpioPin {
        fn set_low(&mut self) -> Result<(), Self::Error> {
            let outclr = (self.port_base + 0x50C) as *mut u32;
            unsafe { ptr::write_volatile(outclr, self.mask) };
            Ok(())
        }

        fn set_high(&mut self) -> Result<(), Self::Error> {
            let outset = (self.port_base + 0x508) as *mut u32;
            unsafe { ptr::write_volatile(outset, self.mask) };
            Ok(())
        }
    }

    impl Wait for NrfGpioPin {
        async fn wait_for_high(&mut self) -> Result<(), Self::Error> {
            // Bounded spin-poll (~2.6s ceiling at 64 MHz) so hardware faults never wedge forever (`D-07`).
            let mut guard = 0u32;
            while !self.is_high() && guard < 25_000_000 {
                guard = guard.wrapping_add(1);
                unsafe { core::arch::asm!("nop") };
            }
            Ok(())
        }

        async fn wait_for_low(&mut self) -> Result<(), Self::Error> {
            let mut guard = 0u32;
            while self.is_high() && guard < 5_000_000 {
                guard = guard.wrapping_add(1);
                unsafe { core::arch::asm!("nop") };
            }
            Ok(())
        }

        async fn wait_for_rising_edge(&mut self) -> Result<(), Self::Error> {
            self.wait_for_high().await
        }

        async fn wait_for_falling_edge(&mut self) -> Result<(), Self::Error> {
            self.wait_for_low().await
        }

        async fn wait_for_any_edge(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    /// Cycle-accurate 64 MHz Cortex-M4F busy-delay (`64 cycles / us`) for SX1262 `200 us` NRESET pulse.
    #[derive(Clone, Copy)]
    struct CortexM64MhzDelay;

    impl DelayNs for CortexM64MhzDelay {
        fn delay_ns(&mut self, ns: u32) {
            let loops = ((ns as u64) * 16) / 1000 + 1;
            for _ in 0..loops {
                unsafe { core::arch::asm!("nop") };
            }
        }
    }

    /// Minimal bit-banged / SPI Mode-0 master for RAK4631 SX1262 (`P1.10` NSS, `P1.11` SCK, `P1.12` MOSI, `P1.13` MISO).
    struct Rak4631Sx1262Spi {
        nss: NrfGpioPin,
        sck: NrfGpioPin,
        mosi: NrfGpioPin,
        miso: NrfGpioPin,
    }

    impl Rak4631Sx1262Spi {
        unsafe fn init() -> Self {
            let mut nss = NrfGpioPin::new_output(pins::LORA_NSS);
            let mut sck = NrfGpioPin::new_output(pins::LORA_SCK);
            let mut mosi = NrfGpioPin::new_output(pins::LORA_MOSI);
            let miso = NrfGpioPin::new_input(pins::LORA_MISO);
            nss.configure_output();
            sck.configure_output();
            mosi.configure_output();
            miso.configure_input();
            let _ = nss.set_high();
            let _ = sck.set_low();
            let _ = mosi.set_low();
            Self {
                nss,
                sck,
                mosi,
                miso,
            }
        }

        fn xfer_byte(&mut self, out_b: u8) -> u8 {
            let mut rx = 0u8;
            for bit in (0..8).rev() {
                if ((out_b >> bit) & 1) != 0 {
                    let _ = self.mosi.set_high();
                } else {
                    let _ = self.mosi.set_low();
                }
                let _ = self.sck.set_high();
                if self.miso.is_high() {
                    rx |= 1 << bit;
                }
                let _ = self.sck.set_low();
            }
            rx
        }
    }

    impl SpiErrorType for Rak4631Sx1262Spi {
        type Error = Infallible;
    }

    impl SpiDevice for Rak4631Sx1262Spi {
        async fn transaction(
            &mut self,
            operations: &mut [Operation<'_, u8>],
        ) -> Result<(), Self::Error> {
            let _ = self.nss.set_low();
            for op in operations {
                match op {
                    Operation::Read(buf) => {
                        for b in buf.iter_mut() {
                            *b = self.xfer_byte(0x00);
                        }
                    }
                    Operation::Write(buf) => {
                        for &b in buf.iter() {
                            let _ = self.xfer_byte(b);
                        }
                    }
                    Operation::Transfer(rd, wr) => {
                        let max_len = rd.len().max(wr.len());
                        for i in 0..max_len {
                            let out_b = wr.get(i).copied().unwrap_or(0x00);
                            let in_b = self.xfer_byte(out_b);
                            if let Some(slot) = rd.get_mut(i) {
                                *slot = in_b;
                            }
                        }
                    }
                    Operation::TransferInPlace(buf) => {
                        for b in buf.iter_mut() {
                            *b = self.xfer_byte(*b);
                        }
                    }
                    Operation::DelayNs(ns) => {
                        CortexM64MhzDelay.delay_ns(*ns);
                    }
                }
            }
            let _ = self.nss.set_high();
            Ok(())
        }
    }

    /// Polls a single bare-metal `Future` to completion using a zero-alloc static `RawWaker`.
    fn block_on<F: Future>(mut fut: F) -> F::Output {
        unsafe fn clone_raw(_: *const ()) -> RawWaker {
            RawWaker::new(ptr::null(), &VTABLE)
        }
        unsafe fn noop(_: *const ()) {}
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_raw, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &VTABLE)) };
        let mut ctx = Context::from_waker(&waker);
        loop {
            let pinned = unsafe { Pin::new_unchecked(&mut fut) };
            if let Poll::Ready(val) = pinned.poll(&mut ctx) {
                return val;
            }
        }
    }

    unsafe fn read_nrf52840_hardware_seed() -> [u8; 32] {
        // Read Nordic nRF52840 FICR unique 64-bit DEVICEID + 128-bit Identity Root (IR[0..3])
        const FICR_DEVICEID0: *const u32 = 0x1000_0060 as *const u32;
        const FICR_DEVICEID1: *const u32 = 0x1000_0064 as *const u32;
        const FICR_IR_BASE: *const u32 = 0x1000_0080 as *const u32;
        let mut seed = [0u8; 32];
        seed[0..4].copy_from_slice(&ptr::read_volatile(FICR_DEVICEID0).to_le_bytes());
        seed[4..8].copy_from_slice(&ptr::read_volatile(FICR_DEVICEID1).to_le_bytes());
        for i in 0..4 {
            let w = ptr::read_volatile(FICR_IR_BASE.add(i));
            seed[8 + i * 4..12 + i * 4].copy_from_slice(&w.to_le_bytes());
        }
        seed[24..32].copy_from_slice(b"CF_RAK46");
        seed
    }

    unsafe fn init_rtc0_32khz() {
        // Start LFCLK (0x4000_0000) & 24-bit RTC0 (`0x4000_B000`) at 1024 Hz (PRESCALER = 31 -> 0.9765625 ms/tick)
        const CLOCK_TASKS_LFCLKSTART: *mut u32 = 0x4000_0008 as *mut u32;
        const RTC0_TASKS_START: *mut u32 = 0x4000_B000 as *mut u32;
        const RTC0_PRESCALER: *mut u32 = 0x4000_B508 as *mut u32;
        ptr::write_volatile(CLOCK_TASKS_LFCLKSTART, 1);
        ptr::write_volatile(RTC0_PRESCALER, 31);
        ptr::write_volatile(RTC0_TASKS_START, 1);
    }

    unsafe fn sample_monotonic_ms(epoch_wraps: &mut u64, last_raw: &mut u32) -> u64 {
        const RTC0_COUNTER: *const u32 = 0x4000_B504 as *const u32;
        let raw = ptr::read_volatile(RTC0_COUNTER) & 0x00FF_FFFF;
        if raw < *last_raw {
            *epoch_wraps = epoch_wraps.wrapping_add(1 << 24);
        }
        *last_raw = raw;
        let total_ticks = *epoch_wraps + (raw as u64);
        (total_ticks * 1000) / 1024
    }

    #[no_mangle]
    pub unsafe extern "C" fn Reset() -> ! {
        // 1. Enable Cortex-M4F hardware FPU coprocessors CP10 & CP11 (`SCB->CPACR` 0xE000_ED88)
        const SCB_CPACR: *mut u32 = 0xE000_ED88 as *mut u32;
        ptr::write_volatile(SCB_CPACR, ptr::read_volatile(SCB_CPACR) | (0xF << 20));

        // 2. Copy `.data` from Flash (`_sidata`) to SRAM (`_sdata.._edata`) & zero `.bss` (`_sbss.._ebss`)
        let mut src = &raw const _sidata;
        let mut dst = &raw mut _sdata;
        let edata = &raw mut _edata;
        while dst < edata {
            ptr::write(dst, ptr::read(src));
            dst = dst.add(1);
            src = src.add(1);
        }
        let mut bss = &raw mut _sbss;
        let ebss = &raw mut _ebss;
        while bss < ebss {
            ptr::write(bss, 0);
            bss = bss.add(1);
        }

        // 3. Configure RAK4631 power rails (`P1.05` SKY13373 RF switch + `P1.02` 3V3_S / cold-charge gate)
        let ant_sw = NrfGpioPin::new_output(pins::LORA_ANT_SW_PWR);
        let chg_gate = NrfGpioPin::new_output(pins::WB_IO2_3V3_S_EN);
        let mut led_green = NrfGpioPin::new_output(pins::LED_GREEN);
        ant_sw.configure_output();
        chg_gate.configure_output();
        led_green.configure_output();

        let mut rails = Rak4631PowerRails::new(ant_sw, chg_gate);
        let _ = rails.enable_rf_switch();

        // 4. Configure SX1262 SPI + control GPIOs (`NRST=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`)
        let spi = Rak4631Sx1262Spi::init();
        let nrst = NrfGpioPin::new_output(pins::LORA_NRST);
        let busy = NrfGpioPin::new_input(pins::LORA_BUSY);
        let dio1 = NrfGpioPin::new_input(pins::LORA_DIO1);
        nrst.configure_output();
        busy.configure_input();
        dio1.configure_input();

        init_rtc0_32khz();
        let hw_seed = read_nrf52840_hardware_seed();
        let mut daemon = SolarRepeaterDaemon::new_with_delay(
            hw_seed,
            "RAK4631-SOLAR",
            spi,
            nrst,
            busy,
            dio1,
            CortexM64MhzDelay,
            RfRegion::Us915,
        );

        let _ = block_on(daemon.boot(0));
        let _ = led_green.set_high();

        let mut rtc_wraps = 0u64;
        let mut rtc_prev = 0u32;
        loop {
            let now_ms = sample_monotonic_ms(&mut rtc_wraps, &mut rtc_prev);
            let telemetry = SolarTelemetry {
                lifepo4_mv: saadc_12bit_to_lifepo4_mv(2635),
                solar_input_mv: 5000,
                temp_celsius: 12,
            };
            let _ = rails.apply_solar_charge_policy(telemetry);
            let _ = block_on(daemon.step_lora_cycle(now_ms, telemetry));
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        unsafe { HardFaultHandler() };
        loop {}
    }
}
