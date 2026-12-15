#![cfg_attr(target_arch = "arm", no_std)]
#![cfg_attr(target_arch = "arm", no_main)]

/// Coalescing 8-byte-aligned free-list block allocator usable in both bare-metal Cortex-M4F SRAM
/// and host unit tests so long-running solar repeaters never leak heap across `Vec`/`BTreeMap` churn.
pub mod freelist_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// 172 KiB SRAM heap (`22,016 x 8-byte` words, leaving `60 KiB` stack/static headroom inside
    /// the `232 KiB` nRF52840 app RAM) — supports `256` full routes + `16 KiB` SRAM DTN + reserved
    /// priority dedup rings + `64 KiB` transient Balloon KDF scratch with `> 12 KiB` spare margin (`P2-03`, `E6`).
    pub const HEAP_WORDS: usize = (172 * 1024) / 8;
    const ALLOC_FLAG: usize = 1;
    const SIZE_MASK: usize = !7;

    #[repr(align(8))]
    pub struct CoalescingHeap {
        lock: AtomicBool,
        initialized: UnsafeCell<bool>,
        words: UnsafeCell<[u64; HEAP_WORDS]>,
    }

    unsafe impl Sync for CoalescingHeap {}

    impl CoalescingHeap {
        pub const fn new() -> Self {
            Self {
                lock: AtomicBool::new(false),
                initialized: UnsafeCell::new(false),
                words: UnsafeCell::new([0u64; HEAP_WORDS]),
            }
        }

        #[inline]
        fn acquire(&self) {
            while self
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                core::hint::spin_loop();
            }
        }

        #[inline]
        fn release(&self) {
            self.lock.store(false, Ordering::Release);
        }

        unsafe fn ensure_init(&self) -> (*mut u8, usize) {
            let base = (*self.words.get()).as_mut_ptr() as *mut u8;
            let total_bytes = HEAP_WORDS * 8;
            let init_ptr = self.initialized.get();
            if !*init_ptr {
                // Single free block header spanning the entire arena (header = 8 bytes, size includes header).
                ptr::write(base as *mut usize, total_bytes & SIZE_MASK);
                *init_ptr = true;
            }
            (base, total_bytes)
        }

        unsafe fn coalesce_all(base: *mut u8, total_bytes: usize) {
            let mut off = 0usize;
            while off < total_bytes {
                let hdr_ptr = base.add(off) as *mut usize;
                let hdr = ptr::read(hdr_ptr);
                let blk_size = hdr & SIZE_MASK;
                if blk_size < 8 || off + blk_size > total_bytes {
                    break;
                }
                if (hdr & ALLOC_FLAG) == 0 {
                    let mut merged = blk_size;
                    while off + merged < total_bytes {
                        let next_ptr = base.add(off + merged) as *const usize;
                        let next_hdr = ptr::read(next_ptr);
                        let next_size = next_hdr & SIZE_MASK;
                        if next_size >= 8
                            && (next_hdr & ALLOC_FLAG) == 0
                            && off + merged + next_size <= total_bytes
                        {
                            merged += next_size;
                        } else {
                            break;
                        }
                    }
                    if merged != blk_size {
                        ptr::write(hdr_ptr, merged & SIZE_MASK);
                    }
                    off += merged;
                } else {
                    off += blk_size;
                }
            }
        }
    }

    unsafe impl GlobalAlloc for CoalescingHeap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align = layout.align().max(8);
            if !align.is_power_of_two() {
                return ptr::null_mut();
            }
            let size_aligned = match layout.size().max(8).checked_add(7) {
                Some(s) => s & SIZE_MASK,
                None => return ptr::null_mut(),
            };

            self.acquire();
            let (base, total_bytes) = self.ensure_init();
            let mut result = ptr::null_mut();

            let mut off = 0usize;
            while off < total_bytes {
                let hdr_ptr = base.add(off) as *mut usize;
                let hdr = ptr::read(hdr_ptr);
                let blk_size = hdr & SIZE_MASK;
                if blk_size < 8 || off + blk_size > total_bytes {
                    break;
                }

                if (hdr & ALLOC_FLAG) == 0 {
                    let raw_payload_addr = (base as usize) + off + 8;
                    let aligned_payload_addr = (raw_payload_addr + (align - 1)) & !(align - 1);
                    let front_pad = aligned_payload_addr - raw_payload_addr;

                    if front_pad == 0 {
                        let needed = match 8usize.checked_add(size_aligned) {
                            Some(n) => n,
                            None => break,
                        };
                        if blk_size >= needed {
                            let rem = blk_size - needed;
                            if rem >= 8 {
                                ptr::write(hdr_ptr, needed | ALLOC_FLAG);
                                let split_ptr = base.add(off + needed) as *mut usize;
                                ptr::write(split_ptr, rem & SIZE_MASK);
                            } else {
                                ptr::write(hdr_ptr, blk_size | ALLOC_FLAG);
                            }
                            result = base.add(off + 8);
                            break;
                        }
                    } else if front_pad >= 8 {
                        let needed_after_pad = match 8usize.checked_add(size_aligned) {
                            Some(n) => n,
                            None => break,
                        };
                        if blk_size >= front_pad + needed_after_pad {
                            ptr::write(hdr_ptr, front_pad & SIZE_MASK);
                            let aligned_hdr_ptr = base.add(off + front_pad) as *mut usize;
                            let avail = blk_size - front_pad;
                            let rem = avail - needed_after_pad;
                            if rem >= 8 {
                                ptr::write(aligned_hdr_ptr, needed_after_pad | ALLOC_FLAG);
                                let tail_ptr =
                                    base.add(off + front_pad + needed_after_pad) as *mut usize;
                                ptr::write(tail_ptr, rem & SIZE_MASK);
                            } else {
                                ptr::write(aligned_hdr_ptr, avail | ALLOC_FLAG);
                            }
                            result = base.add(off + front_pad + 8);
                            break;
                        }
                    }
                }
                off += blk_size;
            }

            self.release();
            result
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if ptr.is_null() {
                return;
            }
            self.acquire();
            let (base, total_bytes) = self.ensure_init();
            let base_addr = base as usize;
            let p_addr = ptr as usize;
            if p_addr >= base_addr + 8 && p_addr < base_addr + total_bytes {
                let hdr_ptr = (p_addr - 8) as *mut usize;
                let hdr = ptr::read(hdr_ptr);
                let blk_size = hdr & SIZE_MASK;
                if blk_size >= 8 && (p_addr - 8 - base_addr) + blk_size <= total_bytes {
                    ptr::write(hdr_ptr, blk_size & SIZE_MASK);
                    Self::coalesce_all(base, total_bytes);
                }
            }
            self.release();
        }
    }
}

#[cfg(not(target_arch = "arm"))]
fn main() {
    // Host target entrypoint so workspace builds succeed on x86_64/aarch64 Linux/macOS/Windows.
}

#[cfg(all(test, not(target_arch = "arm")))]
mod host_alloc_tests {
    use super::freelist_alloc::{CoalescingHeap, HEAP_WORDS};
    use core::alloc::{GlobalAlloc, Layout};
    use mesh_core::router::RouteEntry;
    use node_nrf52_solar::{NRF52_MAX_ROUTES, NRF52_SRAM_DTN_BUDGET_BYTES};

    #[test]
    fn coalescing_freelist_survives_5000_churn_cycles_and_full_256_route_16k_dtn_peak_budget() {
        static TEST_HEAP: CoalescingHeap = CoalescingHeap::new();
        let route_entry_bytes = core::mem::size_of::<RouteEntry>();
        assert!(
            route_entry_bytes <= 256,
            "RouteEntry size ({route_entry_bytes}B) must stay bounded <= 256B"
        );

        unsafe {
            // 1. Simultaneously allocate 256 (`NRF52_MAX_ROUTES`) BTreeMap-sized route blocks + 16 KiB DTN
            // + 8 KiB dedup rings + 64 KiB phone-commitment KDF scratch (`P2-03` / `P-17` peak proof!).
            let route_blk = Layout::from_size_align(route_entry_bytes + 64, 8).unwrap();
            let mut live_ptrs = std::vec::Vec::new();
            for _ in 0..NRF52_MAX_ROUTES {
                let p = TEST_HEAP.alloc(route_blk);
                assert!(
                    !p.is_null(),
                    "256-route table must fit cleanly in 172 KiB heap"
                );
                live_ptrs.push((p, route_blk));
            }
            let dtn_layout = Layout::from_size_align(NRF52_SRAM_DTN_BUDGET_BYTES, 8).unwrap();
            let p_dtn = TEST_HEAP.alloc(dtn_layout);
            assert!(
                !p_dtn.is_null(),
                "16 KiB DTN mailbox must allocate alongside 256 routes"
            );
            live_ptrs.push((p_dtn, dtn_layout));

            let ring_layout = Layout::from_size_align(8 * 1024, 8).unwrap();
            let p_rings = TEST_HEAP.alloc(ring_layout);
            assert!(!p_rings.is_null());
            live_ptrs.push((p_rings, ring_layout));

            let balloon_64k = Layout::from_size_align(64 * 1024, 8).unwrap();
            let p_balloon = TEST_HEAP.alloc(balloon_64k);
            assert!(
                !p_balloon.is_null(),
                "64 KiB KDF scratch must STILL succeed at peak 256-route + 16 KiB DTN occupancy"
            );
            TEST_HEAP.dealloc(p_balloon, balloon_64k);

            for (p, l) in live_ptrs {
                TEST_HEAP.dealloc(p, l);
            }

            // 2. Simulate 5,000 cycles of LoRa packet buffers + 64 KiB Balloon KDF scratch allocations
            for i in 0..5_000usize {
                let l_pkt = Layout::from_size_align(256 + (i % 512), 8).unwrap();
                let l_tree = Layout::from_size_align(64, 16).unwrap();
                let p1 = TEST_HEAP.alloc(l_pkt);
                let p2 = TEST_HEAP.alloc(l_tree);
                assert!(!p1.is_null() && !p2.is_null());
                assert_eq!((p2 as usize) % 16, 0);

                if i % 50 == 0 {
                    let pb = TEST_HEAP.alloc(balloon_64k);
                    assert!(!pb.is_null(), "64 KiB Balloon KDF block must allocate cleanly");
                    TEST_HEAP.dealloc(pb, balloon_64k);
                }

                TEST_HEAP.dealloc(p1, l_pkt);
                TEST_HEAP.dealloc(p2, l_tree);
            }

            // 3. Full coalescing check: after freeing everything, a single (HEAP_WORDS*8 - 16) block must still succeed!
            let full_layout = Layout::from_size_align(HEAP_WORDS * 8 - 16, 8).unwrap();
            let full_ptr = TEST_HEAP.alloc(full_layout);
            assert!(
                !full_ptr.is_null(),
                "Coalescing heap leaked or left unmerged free blocks!"
            );
            TEST_HEAP.dealloc(full_ptr, full_layout);
        }
    }
}

#[cfg(target_arch = "arm")]
mod bare_metal_nrf52840 {
    extern crate alloc;

    use core::convert::Infallible;
    use core::future::Future;
    use core::panic::PanicInfo;
    use core::pin::Pin;
    use core::ptr;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    use embedded_hal::delay::DelayNs;
    use embedded_hal::digital::{ErrorType as PinErrorType, OutputPin};
    use embedded_hal_async::digital::Wait;
    use embedded_hal_async::spi::{ErrorType as SpiErrorType, Operation, SpiDevice};
    use hal_sx1262::RfRegion;
    use node_nrf52_solar::board_rak4631::{
        fill_from_hw_rng_fail_closed, flash_map, identity_salt, pins, saadc_12bit_to_lifepo4_mv,
        HwRngPeripheral, Rak4631PowerRails,
    };
    use node_nrf52_solar::{SolarRepeaterDaemon, SolarTelemetry};

    use crate::freelist_alloc::CoalescingHeap;

    #[global_allocator]
    static GLOBAL_HEAP: CoalescingHeap = CoalescingHeap::new();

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

    /// Unexpected exception or stray IRQ triggers a deterministic `SYSRESETREQ` recovery
    /// rather than wedging the remote solar repeater in an infinite `wfe` loop (`P2-29`).
    #[no_mangle]
    pub unsafe extern "C" fn DefaultExceptionHandler() {
        HardFaultHandler();
    }

    #[no_mangle]
    pub unsafe extern "C" fn HardFaultHandler() {
        const SCB_AIRCR: *mut u32 = 0xE000_ED0C as *mut u32;
        ptr::write_volatile(SCB_AIRCR, (0x05FA << 16) | (1 << 2));
        core::arch::asm!("dsb", options(nostack, preserves_flags));
        loop {
            core::arch::asm!("nop");
        }
    }

    /// Feeds channel 0 of the nRF52840 hardware Watchdog Timer (`WDT` at `0x4001_0000`, `P2-29`, `M-15`)
    /// ONLY while `RADIO_WDT_HEALTHY` is `true` so a wedged SX1262 transceiver triggers a clean hardware WDT reset!
    static RADIO_WDT_HEALTHY: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(true);

    const STACK_CANARY_MAGIC: u64 = 0xC311_FA11_D00D_BEEF;

    #[inline]
    unsafe fn feed_wdt_if_healthy() {
        if RADIO_WDT_HEALTHY.load(core::sync::atomic::Ordering::Relaxed) {
            const WDT_RR0: *mut u32 = 0x4001_0600 as *mut u32;
            ptr::write_volatile(WDT_RR0, 0x6E52_4635);
        }
    }

    /// Verifies both the 64-bit `.bss`-top stack canary AND live Cortex-M4F `MSP` headroom (`L-14`),
    /// forcing an immediate `SYSRESETREQ` via `HardFaultHandler` on stack overflow/corruption.
    #[inline]
    unsafe fn assert_stack_guard_intact() {
        let canary_ptr = (&raw const _ebss as usize) as *const u64;
        if ptr::read_volatile(canary_ptr) != STACK_CANARY_MAGIC {
            HardFaultHandler();
        }
        let msp: usize;
        core::arch::asm!("mrs {}, msp", out(reg) msp, options(nomem, nostack, preserves_flags));
        let min_safe_sp = (&raw const _ebss as usize).saturating_add(512);
        if msp <= min_safe_sp {
            HardFaultHandler();
        }
    }

    /// Configures the nRF52840 hardware Watchdog (`15 s` timeout, active during `WFE` sleep, paused on SWD halt).
    unsafe fn init_wdt_15s() {
        const WDT_TASKS_START: *mut u32 = 0x4001_0000 as *mut u32;
        const WDT_RUNSTATUS: *const u32 = 0x4001_0400 as *const u32;
        const WDT_CRV: *mut u32 = 0x4001_0504 as *mut u32;
        const WDT_RREN: *mut u32 = 0x4001_0508 as *mut u32;
        const WDT_CONFIG: *mut u32 = 0x4001_050C as *mut u32;

        if (ptr::read_volatile(WDT_RUNSTATUS) & 1) == 0 {
            ptr::write_volatile(WDT_CONFIG, 0x0000_0001); // SLEEP=Run, HALT=Pause
            ptr::write_volatile(WDT_CRV, 32_768 * 15);
            ptr::write_volatile(WDT_RREN, 0x0000_0001);
            ptr::write_volatile(WDT_TASKS_START, 1);
        }
        feed_wdt_if_healthy();
    }

    /// Minimal direct-register nRF52840 GPIO driver (`P0` at `0x5000_0000`, `P1` at `0x5000_0300`)
    /// with `SEVONPEND` + `GPIOTE.PORT` + `RTC0.COMPARE0` low-power `WFE` wakeup (`P2-41`).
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
            ptr::write_volatile(pin_cnf, 0x0000_0000); // DIR=Input, INPUT=Connect, No pull
        }

        unsafe fn set_sense_high(&self, enabled: bool) {
            let pin_cnf = (self.port_base + 0x700 + self.pin_idx * 4) as *mut u32;
            // SENSE=High (`2 << 16`) triggers GPIOTE.EVENTS_PORT to wake Cortex-M4F from WFE (`P2-41`).
            let val = if enabled { 2u32 << 16 } else { 0 };
            ptr::write_volatile(pin_cnf, val);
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
        /// Low-power System-ON `WFE` sleep (`~3 uA` CPU idle, `P2-41`, `M-15`):
        /// Feeds `WDT` ONLY while `RADIO_WDT_HEALTHY` holds!
        async fn wait_for_high(&mut self) -> Result<(), Self::Error> {
            const GPIOTE_EVENTS_PORT: *mut u32 = 0x4000_617C as *mut u32;
            const RTC0_EVENTS_COMPARE0: *mut u32 = 0x4000_B140 as *mut u32;
            const RTC0_COUNTER: *const u32 = 0x4000_B504 as *const u32;
            const RTC0_CC0: *mut u32 = 0x4000_B540 as *mut u32;
            const NVIC_ICPR0: *mut u32 = 0xE000_E280 as *mut u32;
            const WAKE_IRQ_MASK: u32 = (1 << 6) | (1 << 11);

            if self.is_high() {
                return Ok(());
            }

            unsafe {
                self.set_sense_high(true);
                for _slice in 0..10u8 {
                    feed_wdt_if_healthy();
                    if self.is_high() {
                        break;
                    }
                    let now_ticks = ptr::read_volatile(RTC0_COUNTER) & 0x00FF_FFFF;
                    let target_ticks = (now_ticks.wrapping_add(256)) & 0x00FF_FFFF; // ~250 ms @ 1024 Hz
                    ptr::write_volatile(RTC0_EVENTS_COMPARE0, 0);
                    ptr::write_volatile(GPIOTE_EVENTS_PORT, 0);
                    ptr::write_volatile(NVIC_ICPR0, WAKE_IRQ_MASK);
                    ptr::write_volatile(RTC0_CC0, target_ticks);

                    while !self.is_high() && ptr::read_volatile(RTC0_EVENTS_COMPARE0) == 0 {
                        core::arch::asm!("dsb", "wfe", options(nostack, preserves_flags));
                        ptr::write_volatile(GPIOTE_EVENTS_PORT, 0);
                        ptr::write_volatile(NVIC_ICPR0, WAKE_IRQ_MASK);
                    }
                    ptr::write_volatile(RTC0_EVENTS_COMPARE0, 0);
                    ptr::write_volatile(NVIC_ICPR0, WAKE_IRQ_MASK);
                }
                self.set_sense_high(false);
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

    /// Calibrated 64 MHz Cortex-M4F cycle delay (`>= 64 cycles / us`) for SX1262 `>= 200 us` NRESET pulse.
    #[derive(Clone, Copy)]
    struct CortexM64MhzDelay;

    impl DelayNs for CortexM64MhzDelay {
        fn delay_ns(&mut self, ns: u32) {
            let loops = ((ns as u64) * 24) / 1000 + 1;
            for _ in 0..loops {
                unsafe { core::arch::asm!("nop") };
            }
        }
    }

    /// SPI Mode-0 master for RAK4631 SX1262 (`P1.10` NSS, `P1.11` SCK, `P1.12` MOSI, `P1.13` MISO).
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

    const NVMC_READY: *const u32 = 0x4001_E400 as *const u32;
    const NVMC_CONFIG: *mut u32 = 0x4001_E504 as *mut u32;
    const NVMC_ERASEPAGE: *mut u32 = 0x4001_E508 as *mut u32;

    #[inline]
    unsafe fn wait_nvmc_ready() {
        let mut g = 0u32;
        while (ptr::read_volatile(NVMC_READY) & 1) == 0 && g < 4_000_000 {
            g = g.wrapping_add(1);
            core::arch::asm!("nop");
        }
    }

    /// On-chip `nRF52840` `NVMC` NOR flash backend (`0x000E_3000..0x000E_B000`, `8 x 4 KiB` erase pages = `128`
    /// `256 B` `CRC-32C` slots, `N-7` flash map) so bare `RAK4631` solar repeaters preserve `P0Sos`/`P1Verified`
    /// DTN custody across brownouts and watchdog resets without requiring external QSPI hardware (`M-16`, `P2-31`).
    /// `program_slot` skips all-`0xFF` words, so a release-tombstone patch programs only its own two words (`N-6`).
    struct NvmcDtnFlash;

    impl NvmcDtnFlash {
        const BASE_ADDR: usize = flash_map::DTN_RING_BASE as usize;
        const SECTORS: usize = flash_map::DTN_RING_SECTORS as usize;
    }

    impl node_nrf52_solar::board_rak4631::NorFlashBackend for NvmcDtnFlash {
        fn sector_count(&self) -> usize {
            Self::SECTORS
        }

        fn read_slot(
            &self,
            slot_idx: usize,
            out: &mut [u8; node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOT_BYTES],
        ) -> bool {
            let total_slots =
                Self::SECTORS * node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOTS_PER_SECTOR;
            if slot_idx >= total_slots {
                return false;
            }
            let addr = Self::BASE_ADDR
                + slot_idx * node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOT_BYTES;
            unsafe {
                for (i, b) in out.iter_mut().enumerate() {
                    *b = ptr::read_volatile((addr + i) as *const u8);
                }
            }
            true
        }

        fn erase_sector(&mut self, sector_idx: usize) -> bool {
            if sector_idx >= Self::SECTORS {
                return false;
            }
            let page_addr = Self::BASE_ADDR
                + sector_idx * node_nrf52_solar::board_rak4631::QspiDtnSlot::SECTOR_BYTES;
            unsafe {
                wait_nvmc_ready();
                ptr::write_volatile(NVMC_CONFIG, 2); // EEN = 2
                wait_nvmc_ready();
                ptr::write_volatile(NVMC_ERASEPAGE, page_addr as u32);
                wait_nvmc_ready();
                ptr::write_volatile(NVMC_CONFIG, 0);
                wait_nvmc_ready();
            }
            true
        }

        fn program_slot(
            &mut self,
            slot_idx: usize,
            data: &[u8; node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOT_BYTES],
        ) -> bool {
            let total_slots =
                Self::SECTORS * node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOTS_PER_SECTOR;
            if slot_idx >= total_slots {
                return false;
            }
            let addr = Self::BASE_ADDR
                + slot_idx * node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOT_BYTES;
            unsafe {
                wait_nvmc_ready();
                ptr::write_volatile(NVMC_CONFIG, 1); // WEN = 1
                wait_nvmc_ready();
                let dst_words = addr as *mut u32;
                for w_idx in 0..(node_nrf52_solar::board_rak4631::QspiDtnSlot::SLOT_BYTES / 4) {
                    let word = u32::from_le_bytes([
                        data[w_idx * 4],
                        data[w_idx * 4 + 1],
                        data[w_idx * 4 + 2],
                        data[w_idx * 4 + 3],
                    ]);
                    if word != 0xFFFF_FFFF {
                        ptr::write_volatile(dst_words.add(w_idx), word);
                        wait_nvmc_ready();
                    }
                }
                ptr::write_volatile(NVMC_CONFIG, 0); // REN = 0
                wait_nvmc_ready();
            }
            true
        }
    }

    /// Fail-closed stop (`N-8`, `N-7`): withholds every WDT feed so the running `15 s` hardware watchdog resets
    /// the MCU; if the watchdog is not running, requests `SYSRESETREQ` directly. Never returns.
    unsafe fn halt_until_watchdog_reset() -> ! {
        const WDT_RUNSTATUS: *const u32 = 0x4001_0400 as *const u32;
        RADIO_WDT_HEALTHY.store(false, core::sync::atomic::Ordering::Relaxed);
        if (ptr::read_volatile(WDT_RUNSTATUS) & 1) == 0 {
            HardFaultHandler();
        }
        loop {
            core::arch::asm!("nop");
        }
    }

    /// Register-level Nordic nRF52840 cryptographic `RNG` (`0x4000_D000`) for `fill_from_hw_rng_fail_closed` (`N-8`).
    struct Nrf52840HwRng;

    impl Nrf52840HwRng {
        const TASKS_START: *mut u32 = 0x4000_D000 as *mut u32;
        const TASKS_STOP: *mut u32 = 0x4000_D004 as *mut u32;
        const EVENTS_VALRDY: *mut u32 = 0x4000_D100 as *mut u32;
        const CONFIG: *mut u32 = 0x4000_D504 as *mut u32;
        const VALUE: *const u32 = 0x4000_D508 as *const u32;
        /// Bounded `EVENTS_VALRDY` busy-wait per byte (a healthy RNG with `DERCEN` needs far fewer spins).
        const VALRDY_GUARD_SPINS: u32 = 200_000;

        /// Enables digital bias correction (`CONFIG.DERCEN = 1`), clears `EVENTS_VALRDY`, and starts the generator.
        unsafe fn start() -> Self {
            ptr::write_volatile(Self::CONFIG, 1);
            ptr::write_volatile(Self::EVENTS_VALRDY, 0);
            ptr::write_volatile(Self::TASKS_START, 1);
            Self
        }
    }

    impl HwRngPeripheral for Nrf52840HwRng {
        fn wait_value_ready(&mut self) -> bool {
            let mut guard = 0u32;
            unsafe {
                while ptr::read_volatile(Self::EVENTS_VALRDY) == 0 {
                    if guard >= Self::VALRDY_GUARD_SPINS {
                        return false;
                    }
                    guard += 1;
                    core::arch::asm!("nop");
                }
            }
            true
        }

        fn take_value(&mut self) -> u8 {
            unsafe {
                let v = (ptr::read_volatile(Self::VALUE) & 0xFF) as u8;
                ptr::write_volatile(Self::EVENTS_VALRDY, 0);
                v
            }
        }

        fn restart(&mut self) {
            unsafe {
                ptr::write_volatile(Self::TASKS_STOP, 1);
                ptr::write_volatile(Self::EVENTS_VALRDY, 0);
                ptr::write_volatile(Self::TASKS_START, 1);
            }
        }
    }

    impl Drop for Nrf52840HwRng {
        fn drop(&mut self) {
            unsafe { ptr::write_volatile(Self::TASKS_STOP, 1) };
        }
    }

    /// Samples 32 true random bytes from the nRF52840 hardware `RNG` with digital bias correction, mixed with
    /// `RTC0` and `TEMP` jitter through a BLAKE3 pool (`H-11`, `P2-L1`). `N-8`: `VALUE` is read only after a fresh
    /// `EVENTS_VALRDY`; a timeout restarts the RNG (at most `HW_RNG_MAX_RESTARTS` times per draw), after which
    /// the draw fails closed via `halt_until_watchdog_reset` instead of returning stale or partial bytes.
    unsafe fn sample_nrf52840_trng_32() -> [u8; 32] {
        use zeroize::Zeroize;
        const RTC0_COUNTER: *const u32 = 0x4000_B504 as *const u32;

        let mut entropy = [0u8; 32];
        let drew = {
            let mut rng = Nrf52840HwRng::start();
            fill_from_hw_rng_fail_closed(&mut rng, &mut entropy)
        };
        if !drew {
            entropy.zeroize();
            halt_until_watchdog_reset();
        }
        let rtc_ticks = ptr::read_volatile(RTC0_COUNTER);

        // Mix one extra hardware die temperature conversion into the TRNG pool (`P2-L1`).
        let temp_c = sample_nrf52840_die_temp_c() as u8;
        let mut h = blake3::Hasher::new_derive_key("cellfall.nrf52840.trng.pool.v2");
        h.update(&entropy);
        h.update(&rtc_ticks.to_le_bytes());
        h.update(&[temp_c]);
        entropy.zeroize();
        let out = *h.finalize().as_bytes();
        h.zeroize();
        out
    }

    /// Ensures `UICR.APPROTECT` (`0x1000_1208`) SWD readout protection is programmed (`0x0000_0000`) on field
    /// silicon (`H-11`) and triggers an immediate `SYSRESETREQ` right after writing UICR so the AHB-AP debug
    /// lockout latches BEFORE any secret identity material is provisioned (`NEW-FW-11`).
    unsafe fn enforce_uicr_approtect() {
        const UICR_APPROTECT: *mut u32 = 0x1000_1208 as *mut u32;
        if ptr::read_volatile(UICR_APPROTECT as *const u32) == 0xFFFF_FFFF {
            wait_nvmc_ready();
            ptr::write_volatile(NVMC_CONFIG, 1); // WEN = 1
            wait_nvmc_ready();
            ptr::write_volatile(UICR_APPROTECT, 0x0000_0000);
            wait_nvmc_ready();
            ptr::write_volatile(NVMC_CONFIG, 0);
            wait_nvmc_ready();
            if ptr::read_volatile(UICR_APPROTECT as *const u32) != 0x0000_0000 {
                halt_until_watchdog_reset();
            }
            HardFaultHandler();
        }
    }

    /// Erases one `4 KiB` `NVMC` page.
    unsafe fn nvmc_erase_page(page_addr: u32) {
        wait_nvmc_ready();
        ptr::write_volatile(NVMC_CONFIG, 2); // EEN = 2
        wait_nvmc_ready();
        ptr::write_volatile(NVMC_ERASEPAGE, page_addr);
        wait_nvmc_ready();
        ptr::write_volatile(NVMC_CONFIG, 0);
        wait_nvmc_ready();
    }

    /// Programs consecutive erased 32-bit words starting at `addr` (one write per word, `nWRITE`).
    unsafe fn nvmc_program_words(addr: u32, words: &[u32]) {
        wait_nvmc_ready();
        ptr::write_volatile(NVMC_CONFIG, 1); // WEN = 1
        wait_nvmc_ready();
        let dst = addr as *mut u32;
        for (i, &w) in words.iter().enumerate() {
            ptr::write_volatile(dst.add(i), w);
            wait_nvmc_ready();
        }
        ptr::write_volatile(NVMC_CONFIG, 0);
        wait_nvmc_ready();
    }

    /// Reads the `[salt (8w) | SALT_MAGIC (1w) | CRC-32C (1w)]` record at words `0..10` of `page_addr`.
    unsafe fn read_salt_record(page_addr: u32) -> [u32; identity_salt::RECORD_WORDS] {
        let mut record = [0u32; identity_salt::RECORD_WORDS];
        let src = page_addr as *const u32;
        for (i, w) in record.iter_mut().enumerate() {
            *w = ptr::read_volatile(src.add(i));
        }
        record
    }

    /// Reads an entire `1024`-word (`4 KiB`) `NVMC` epoch page into `out`.
    unsafe fn read_epoch_page(
        page_addr: u32,
        out: &mut [u32; node_nrf52_solar::board_rak4631::boot_epoch::WORDS_PER_PAGE],
    ) {
        let src = page_addr as *const u32;
        for (i, w) in out.iter_mut().enumerate() {
            *w = ptr::read_volatile(src.add(i));
        }
    }

    /// Writes the identity-salt record once onto its dedicated page and verifies it by read-back (`N-7`).
    /// A record that does not read back intact fails closed (WDT reset); the next boot erases and retries.
    unsafe fn persist_identity_salt(
        salt: &[u8; identity_salt::SALT_BYTES],
        erase_salt_page_first: bool,
    ) {
        use zeroize::Zeroize;
        if erase_salt_page_first {
            nvmc_erase_page(flash_map::IDENTITY_SALT_PAGE);
        }
        let mut record = identity_salt::record_for_salt(salt);
        nvmc_program_words(flash_map::IDENTITY_SALT_PAGE, &record);
        let mut readback = read_salt_record(flash_map::IDENTITY_SALT_PAGE);
        let intact = readback == record;
        record.zeroize();
        readback.zeroize();
        if !intact {
            halt_until_watchdog_reset();
        }
    }

    /// Enforces `UICR.APPROTECT` + reset (`NEW-FW-11`), loads (or migrates / provisions once) the write-once
    /// 256-bit identity salt on `flash_map::IDENTITY_SALT_PAGE` (`0x000E_B000`, magic + `CRC-32C`, `N-7`),
    /// advances the alternating A/B `CRC-32C`-authenticated boot epoch across `BOOT_EPOCH_PAGE_A` (`0x000E_C000`)
    /// and `BOOT_EPOCH_PAGE_B` (`0x000E_2000`, `NEW-FW-9`), mixes the salt with `FICR` (`ER`, `IR`, `DEVICEID`),
    /// and zeroizes all temporary buffers and BLAKE3 hasher state (`H-11`, `P2-L1`, `L-09`).
    unsafe fn load_or_provision_seed_and_advance_epoch() -> ([u8; 32], u32) {
        use node_nrf52_solar::board_rak4631::boot_epoch::{self, EpochPage};
        use zeroize::Zeroize;

        const FICR_DEVICEID_BASE: *const u32 = 0x1000_0060 as *const u32;
        const FICR_ER_BASE: *const u32 = 0x1000_0080 as *const u32;
        const FICR_IR_BASE: *const u32 = 0x1000_0090 as *const u32;

        // 0. Latch `UICR.APPROTECT` with a one-time reset BEFORE generating or reading secret material (`NEW-FW-11`).
        enforce_uicr_approtect();

        // 1. Identity salt page (`N-7`): use, migrate once, or provision once.
        let mut salt_record = read_salt_record(flash_map::IDENTITY_SALT_PAGE);
        let mut legacy_record = read_salt_record(flash_map::BOOT_EPOCH_PAGE_A);
        let mut salt_bytes = match identity_salt::plan_salt_page(&salt_record, &legacy_record) {
            identity_salt::SaltPageAction::UseStored => {
                identity_salt::salt_from_record(&salt_record)
            }
            identity_salt::SaltPageAction::MigrateLegacy {
                erase_salt_page_first,
            } => {
                let salt = identity_salt::salt_from_record(&legacy_record);
                persist_identity_salt(&salt, erase_salt_page_first);
                salt
            }
            identity_salt::SaltPageAction::ProvisionFresh {
                erase_salt_page_first,
            } => {
                let salt = sample_nrf52840_trng_32();
                persist_identity_salt(&salt, erase_salt_page_first);
                salt
            }
        };
        salt_record.zeroize();
        legacy_record.zeroize();

        // 2. Alternating A/B `CRC-32C` 2-word boot-epoch log (`NEW-FW-9`): never erases the page holding `last_epoch`.
        let mut page_a_words = [boot_epoch::BLANK_WORD; boot_epoch::WORDS_PER_PAGE];
        let mut page_b_words = [boot_epoch::BLANK_WORD; boot_epoch::WORDS_PER_PAGE];
        read_epoch_page(flash_map::BOOT_EPOCH_PAGE_A, &mut page_a_words);
        read_epoch_page(flash_map::BOOT_EPOCH_PAGE_B, &mut page_b_words);
        let plan = boot_epoch::plan_epoch_advance(&page_a_words, &page_b_words);
        let target_base = match plan.target_page {
            EpochPage::PageA => flash_map::BOOT_EPOCH_PAGE_A,
            EpochPage::PageB => flash_map::BOOT_EPOCH_PAGE_B,
        };
        if plan.erase_target_first {
            nvmc_erase_page(target_base);
        }
        let target_addr = target_base + (plan.word_offset as u32) * 4;
        nvmc_program_words(target_addr, &plan.record_words);
        let rb0 = ptr::read_volatile(target_addr as *const u32);
        let rb1 = ptr::read_volatile((target_addr + 4) as *const u32);
        if [rb0, rb1] != plan.record_words {
            halt_until_watchdog_reset();
        }

        let mut ficr_raw = [0u8; 40];
        for i in 0..4 {
            let er_w = ptr::read_volatile(FICR_ER_BASE.add(i));
            ficr_raw[i * 4..i * 4 + 4].copy_from_slice(&er_w.to_le_bytes());
            let ir_w = ptr::read_volatile(FICR_IR_BASE.add(i));
            ficr_raw[16 + i * 4..20 + i * 4].copy_from_slice(&ir_w.to_le_bytes());
        }
        for j in 0..2 {
            let dev_w = ptr::read_volatile(FICR_DEVICEID_BASE.add(j));
            ficr_raw[32 + j * 4..36 + j * 4].copy_from_slice(&dev_w.to_le_bytes());
        }

        let mut kdf = blake3::Hasher::new_derive_key("cellfall.nrf52840.trng-ficr.identity.v2");
        kdf.update(&salt_bytes);
        kdf.update(&ficr_raw);
        let derived = *kdf.finalize().as_bytes();
        kdf.zeroize();
        salt_bytes.zeroize();
        ficr_raw.zeroize();

        (derived, plan.next_epoch)
    }

    /// Samples Nordic nRF52840 on-die temperature sensor (`TEMP` peripheral `0x4000_C000`, `0.25°C` units),
    /// applying conservative `-4°C` die self-heating derating near freezing (`< +20°C`).
    unsafe fn sample_nrf52840_die_temp_c() -> i8 {
        const TEMP_TASKS_START: *mut u32 = 0x4000_C000 as *mut u32;
        const TEMP_TASKS_STOP: *mut u32 = 0x4000_C004 as *mut u32;
        const TEMP_EVENTS_DATARDY: *mut u32 = 0x4000_C100 as *mut u32;
        const TEMP_VALUE: *const i32 = 0x4000_C508 as *const i32;

        ptr::write_volatile(TEMP_EVENTS_DATARDY, 0);
        ptr::write_volatile(TEMP_TASKS_START, 1);
        let mut guard = 0u32;
        while ptr::read_volatile(TEMP_EVENTS_DATARDY) == 0 && guard < 100_000 {
            guard = guard.wrapping_add(1);
            core::arch::asm!("nop");
        }
        if ptr::read_volatile(TEMP_EVENTS_DATARDY) == 0 {
            ptr::write_volatile(TEMP_TASKS_STOP, 1);
            return -55;
        }
        let quarter_deg = ptr::read_volatile(TEMP_VALUE);
        ptr::write_volatile(TEMP_EVENTS_DATARDY, 0);
        ptr::write_volatile(TEMP_TASKS_STOP, 1);
        let die_c = (quarter_deg / 4).clamp(-55, 125) as i8;
        if die_c < 20 {
            die_c.saturating_sub(4)
        } else {
            die_c
        }
    }

    /// Samples `RAK19007` / `RAK4631` `VBAT` divider on `P0.05` (`AIN3`, `PSELP = 4`) via 12-bit `SAADC`
    /// with `TACQ = 40 us` and `SeqCst` EasyDMA compiler fences (`M-plus`, `P2-04`).
    unsafe fn sample_rak4631_vbat_mv() -> Option<u16> {
        const SAADC_TASKS_START: *mut u32 = 0x4000_7000 as *mut u32;
        const SAADC_TASKS_SAMPLE: *mut u32 = 0x4000_7004 as *mut u32;
        const SAADC_TASKS_STOP: *mut u32 = 0x4000_7008 as *mut u32;
        const SAADC_EVENTS_STARTED: *mut u32 = 0x4000_7100 as *mut u32;
        const SAADC_EVENTS_END: *mut u32 = 0x4000_7104 as *mut u32;
        const SAADC_EVENTS_STOPPED: *mut u32 = 0x4000_7114 as *mut u32;
        const SAADC_ENABLE: *mut u32 = 0x4000_7500 as *mut u32;
        const SAADC_CH0_PSELP: *mut u32 = 0x4000_7510 as *mut u32;
        const SAADC_CH0_PSELN: *mut u32 = 0x4000_7514 as *mut u32;
        const SAADC_CH0_CONFIG: *mut u32 = 0x4000_7518 as *mut u32;
        const SAADC_RESOLUTION: *mut u32 = 0x4000_75F0 as *mut u32;
        const SAADC_RESULT_PTR: *mut u32 = 0x4000_762C as *mut u32;
        const SAADC_RESULT_MAXCNT: *mut u32 = 0x4000_7630 as *mut u32;

        let mut raw_sample: i16 = 0;
        ptr::write_volatile(SAADC_ENABLE, 1);
        ptr::write_volatile(SAADC_RESOLUTION, 2); // 12-bit (0..4095)
        ptr::write_volatile(SAADC_CH0_PSELP, 4); // AnalogInput3 = P0.05
        ptr::write_volatile(SAADC_CH0_PSELN, 0);
        ptr::write_volatile(SAADC_CH0_CONFIG, (1 << 8) | (5 << 16));
        ptr::write_volatile(SAADC_RESULT_PTR, (&mut raw_sample as *mut i16) as u32);
        ptr::write_volatile(SAADC_RESULT_MAXCNT, 1);

        // EasyDMA host-to-peripheral memory barrier before `TASKS_START` (`M-plus`).
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        ptr::write_volatile(SAADC_EVENTS_STARTED, 0);
        ptr::write_volatile(SAADC_EVENTS_END, 0);
        ptr::write_volatile(SAADC_TASKS_START, 1);
        let mut g1 = 0u32;
        while ptr::read_volatile(SAADC_EVENTS_STARTED) == 0 && g1 < 50_000 {
            g1 = g1.wrapping_add(1);
            core::arch::asm!("nop");
        }
        let started = ptr::read_volatile(SAADC_EVENTS_STARTED) != 0;

        let mut valid = false;
        if started {
            ptr::write_volatile(SAADC_TASKS_SAMPLE, 1);
            let mut g2 = 0u32;
            while ptr::read_volatile(SAADC_EVENTS_END) == 0 && g2 < 100_000 {
                g2 = g2.wrapping_add(1);
                core::arch::asm!("nop");
            }
            valid = ptr::read_volatile(SAADC_EVENTS_END) != 0;
        }

        ptr::write_volatile(SAADC_EVENTS_STOPPED, 0);
        ptr::write_volatile(SAADC_TASKS_STOP, 1);
        let mut g3 = 0u32;
        while ptr::read_volatile(SAADC_EVENTS_STOPPED) == 0 && g3 < 50_000 {
            g3 = g3.wrapping_add(1);
            core::arch::asm!("nop");
        }
        ptr::write_volatile(SAADC_ENABLE, 0);
        // EasyDMA peripheral-to-host memory barrier before reading `raw_sample` (`M-plus`).
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let sample_val = ptr::read_volatile(&raw const raw_sample);

        if !valid || sample_val <= 0 {
            return None;
        }
        let mv = saadc_12bit_to_lifepo4_mv(sample_val as u16);
        if !(2000..=4450).contains(&mv) {
            return None;
        }
        Some(mv)
    }

    /// Enables nRF52840 `REG1` DC-DC buck regulator, starts the RAK4631 `32.768 kHz` external crystal (`LFXO`)
    /// with full stop-wait, start-check, and calibration fallback to internal `LFRC` (`L-06`, `P2-L3`),
    /// and configures `RTC0` (`1024 Hz`) + `GPIOTE.PORT` for `SEVONPEND` `WFE` sleep (`P2-41`).
    unsafe fn init_power_clocks_and_rtc0() {
        const POWER_DCDCEN: *mut u32 = 0x4000_0578 as *mut u32;
        const CLOCK_TASKS_HFCLKSTART: *mut u32 = 0x4000_0000 as *mut u32;
        const CLOCK_TASKS_LFCLKSTART: *mut u32 = 0x4000_0008 as *mut u32;
        const CLOCK_TASKS_LFCLKSTOP: *mut u32 = 0x4000_000C as *mut u32;
        const CLOCK_TASKS_CAL: *mut u32 = 0x4000_0010 as *mut u32;
        const CLOCK_EVENTS_HFCLKSTARTED: *mut u32 = 0x4000_0100 as *mut u32;
        const CLOCK_EVENTS_LFCLKSTARTED: *mut u32 = 0x4000_0104 as *mut u32;
        const CLOCK_EVENTS_LFCLKSTOPPED: *mut u32 = 0x4000_0108 as *mut u32;
        const CLOCK_EVENTS_DONE: *mut u32 = 0x4000_010C as *mut u32;
        const CLOCK_LFCLKSTAT: *const u32 = 0x4000_0418 as *const u32;
        const CLOCK_LFCLKSRC: *mut u32 = 0x4000_0518 as *mut u32;
        const GPIOTE_INTENSET: *mut u32 = 0x4000_6304 as *mut u32;
        const RTC0_TASKS_START: *mut u32 = 0x4000_B000 as *mut u32;
        const RTC0_INTENSET: *mut u32 = 0x4000_B304 as *mut u32;
        const RTC0_PRESCALER: *mut u32 = 0x4000_B508 as *mut u32;

        ptr::write_volatile(POWER_DCDCEN, 1);

        // L-06: Cleanly stop any running LFCLK and wait for `EVENTS_LFCLKSTOPPED` before mutating `LFCLKSRC`.
        if (ptr::read_volatile(CLOCK_LFCLKSTAT) & (1 << 16)) != 0 {
            ptr::write_volatile(CLOCK_EVENTS_LFCLKSTOPPED, 0);
            ptr::write_volatile(CLOCK_TASKS_LFCLKSTOP, 1);
            let mut stop_g = 0u32;
            while ptr::read_volatile(CLOCK_EVENTS_LFCLKSTOPPED) == 0 && stop_g < 200_000 {
                stop_g = stop_g.wrapping_add(1);
                core::arch::asm!("nop");
            }
        }

        ptr::write_volatile(CLOCK_EVENTS_LFCLKSTARTED, 0);
        ptr::write_volatile(CLOCK_LFCLKSRC, 1); // LFXO
        ptr::write_volatile(CLOCK_TASKS_LFCLKSTART, 1);
        let mut xtal_guard = 0u32;
        while ptr::read_volatile(CLOCK_EVENTS_LFCLKSTARTED) == 0 && xtal_guard < 2_500_000 {
            xtal_guard = xtal_guard.wrapping_add(1);
            core::arch::asm!("nop");
        }
        if ptr::read_volatile(CLOCK_EVENTS_LFCLKSTARTED) == 0 {
            // L-06: Full stop-wait -> LFRC start-check -> HFCLK-referenced LFRC calibration (`TASKS_CAL`).
            ptr::write_volatile(CLOCK_EVENTS_LFCLKSTOPPED, 0);
            ptr::write_volatile(CLOCK_TASKS_LFCLKSTOP, 1);
            let mut stop_g = 0u32;
            while ptr::read_volatile(CLOCK_EVENTS_LFCLKSTOPPED) == 0 && stop_g < 200_000 {
                stop_g = stop_g.wrapping_add(1);
                core::arch::asm!("nop");
            }
            ptr::write_volatile(CLOCK_EVENTS_LFCLKSTARTED, 0);
            ptr::write_volatile(CLOCK_LFCLKSRC, 0); // LFRC
            ptr::write_volatile(CLOCK_TASKS_LFCLKSTART, 1);
            let mut rc_guard = 0u32;
            while ptr::read_volatile(CLOCK_EVENTS_LFCLKSTARTED) == 0 && rc_guard < 200_000 {
                rc_guard = rc_guard.wrapping_add(1);
                core::arch::asm!("nop");
            }
            if ptr::read_volatile(CLOCK_EVENTS_LFCLKSTARTED) == 0 {
                HardFaultHandler();
            }
            ptr::write_volatile(CLOCK_EVENTS_HFCLKSTARTED, 0);
            ptr::write_volatile(CLOCK_TASKS_HFCLKSTART, 1);
            let mut hf_g = 0u32;
            while ptr::read_volatile(CLOCK_EVENTS_HFCLKSTARTED) == 0 && hf_g < 200_000 {
                hf_g = hf_g.wrapping_add(1);
                core::arch::asm!("nop");
            }
            if ptr::read_volatile(CLOCK_EVENTS_HFCLKSTARTED) != 0 {
                ptr::write_volatile(CLOCK_EVENTS_DONE, 0);
                ptr::write_volatile(CLOCK_TASKS_CAL, 1);
                let mut cal_g = 0u32;
                while ptr::read_volatile(CLOCK_EVENTS_DONE) == 0 && cal_g < 400_000 {
                    cal_g = cal_g.wrapping_add(1);
                    core::arch::asm!("nop");
                }
            }
        }

        ptr::write_volatile(GPIOTE_INTENSET, 1 << 31);
        ptr::write_volatile(RTC0_PRESCALER, 31); // 32768 / 32 = 1024 Hz
        ptr::write_volatile(RTC0_INTENSET, 1 << 16); // COMPARE0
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
        core::arch::asm!("cpsid i", options(nostack, preserves_flags));

        // 0. M-plus (`§5` LiFePO4 cold-boot safety): Drive `P1.02` (`WB_IO2_3V3_S_EN`) output LOW
        // in the VERY FIRST microseconds of `Reset` BEFORE `.data`/`.bss`/clock bring-up so the external
        // LiFePO4 MPPT charge-enable gate never floats during the ~0.3s MCU boot window!
        const P1_OUTCLR: *mut u32 = (0x5000_0300 + 0x50C) as *mut u32;
        const P1_PIN_CNF2: *mut u32 = (0x5000_0300 + 0x700 + 2 * 4) as *mut u32;
        ptr::write_volatile(P1_OUTCLR, 1u32 << 2);
        ptr::write_volatile(P1_PIN_CNF2, 0x0000_0003);

        const NVIC_ICER0: *mut u32 = 0xE000_E180 as *mut u32;
        const NVIC_ICER1: *mut u32 = 0xE000_E184 as *mut u32;
        const NVIC_ICPR0: *mut u32 = 0xE000_E280 as *mut u32;
        const NVIC_ICPR1: *mut u32 = 0xE000_E284 as *mut u32;
        ptr::write_volatile(NVIC_ICER0, 0xFFFF_FFFF);
        ptr::write_volatile(NVIC_ICER1, 0xFFFF_FFFF);
        ptr::write_volatile(NVIC_ICPR0, 0xFFFF_FFFF);
        ptr::write_volatile(NVIC_ICPR1, 0xFFFF_FFFF);

        const SCB_SCR: *mut u32 = 0xE000_ED10 as *mut u32;
        ptr::write_volatile(SCB_SCR, ptr::read_volatile(SCB_SCR) | (1 << 4)); // SEVONPEND = 1

        const SCB_CPACR: *mut u32 = 0xE000_ED88 as *mut u32;
        ptr::write_volatile(SCB_CPACR, ptr::read_volatile(SCB_CPACR) | (0xF << 20));
        core::arch::asm!("dsb", "isb", options(nostack, preserves_flags));

        // 2. Copy `.data` from Flash (`_sidata`) to SRAM (`_sdata.._edata`), zero `.bss` (`_sbss.._ebss`),
        // and plant the 64-bit stack-limit guard canary at `_ebss` (`L-14`).
        let mut src = &raw const _sidata;
        let mut dst = &raw mut _sdata;
        let edata = &raw mut _edata;
        while dst < edata {
            ptr::write_volatile(dst, ptr::read_volatile(src));
            dst = dst.add(1);
            src = src.add(1);
        }
        let mut bss = &raw mut _sbss;
        let ebss = &raw mut _ebss;
        while bss < ebss {
            ptr::write_volatile(bss, 0);
            bss = bss.add(1);
        }
        ptr::write_volatile((&raw mut _ebss as usize) as *mut u64, STACK_CANARY_MAGIC);
        RADIO_WDT_HEALTHY.store(true, core::sync::atomic::Ordering::Relaxed);

        // 3. Bring up DC-DC buck, LFXO/LFRC 32.768 kHz clock, RTC0 + GPIOTE WFE wake latches, and 15s Hardware WDT
        init_power_clocks_and_rtc0();
        init_wdt_15s();

        // 4. Configure RAK4631 power rails (`P1.05` SKY13373 RF switch + `P1.02` fail-closed LiFePO4 MPPT gate)
        let ant_sw = NrfGpioPin::new_output(pins::LORA_ANT_SW_PWR);
        let mut chg_gate = NrfGpioPin::new_output(pins::WB_IO2_3V3_S_EN);
        let mut led_green = NrfGpioPin::new_output(pins::LED_GREEN);
        ant_sw.configure_output();
        let _ = chg_gate.set_low();
        chg_gate.configure_output();
        led_green.configure_output();

        let mut rails = Rak4631PowerRails::new(ant_sw, chg_gate);
        let _ = rails.enable_rf_switch();

        // 5. Configure SX1262 SPI + control GPIOs (`NRST=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`)
        let spi = Rak4631Sx1262Spi::init();
        let nrst = NrfGpioPin::new_output(pins::LORA_NRST);
        let busy = NrfGpioPin::new_input(pins::LORA_BUSY);
        let dio1 = NrfGpioPin::new_input(pins::LORA_DIO1);
        nrst.configure_output();
        busy.configure_input();
        dio1.configure_input();

        let (mut hw_seed, boot_epoch) = load_or_provision_seed_and_advance_epoch();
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
        use zeroize::Zeroize;
        hw_seed.zeroize();
        daemon
            .router
            .set_announce_seq_floor(boot_epoch.saturating_mul(4096));

        // 6. Mount non-volatile `QspiDtnRing` over `0x000E_3000..0x000E_B000` NVMC NOR flash (`N-7`) and restore
        // surviving, un-released (`N-6` tombstones) `P0Sos` / `P1Verified` custody across brownouts or WDT resets
        // (`M-16`, `P2-31`, `NEW-FW-12`), passing `0` (`< CALIBRATED_EPOCH_FLOOR_S`) so uncalibrated hardware skips
        // wall-clock flash expiry across resets while aligning SRAM custody `stored_at_s = 0` with monotonic `RTC0` uptime.
        let mut nvmc_dtn_ring =
            node_nrf52_solar::board_rak4631::QspiDtnRing::mount(NvmcDtnFlash);
        let _ = daemon.recover_dtn_from_flash(&nvmc_dtn_ring, 0);

        if block_on(daemon.boot(0)).is_err() {
            RADIO_WDT_HEALTHY.store(false, core::sync::atomic::Ordering::Relaxed);
        } else {
            let _ = led_green.set_high();
        }

        let mut rtc_wraps = 0u64;
        let mut rtc_prev = 0u32;
        loop {
            assert_stack_guard_intact();
            RADIO_WDT_HEALTHY.store(
                daemon.radio_healthy(),
                core::sync::atomic::Ordering::Relaxed,
            );
            feed_wdt_if_healthy();
            let now_ms = sample_monotonic_ms(&mut rtc_wraps, &mut rtc_prev);
            let telemetry = SolarTelemetry {
                lifepo4_mv: sample_rak4631_vbat_mv(),
                solar_input_mv: 5000,
                temp_celsius: sample_nrf52840_die_temp_c(),
            };
            let _ = rails.apply_solar_charge_policy(telemetry);
            let _ = block_on(daemon.step_lora_cycle_with_flash(
                now_ms,
                telemetry,
                &mut nvmc_dtn_ring,
            ));
            RADIO_WDT_HEALTHY.store(
                daemon.radio_healthy(),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        unsafe { HardFaultHandler() };
        loop {}
    }
}
