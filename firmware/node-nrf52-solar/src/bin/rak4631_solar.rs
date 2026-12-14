#![cfg_attr(target_arch = "arm", no_std)]
#![cfg_attr(target_arch = "arm", no_main)]

/// Coalescing 8-byte-aligned free-list block allocator usable in both bare-metal Cortex-M4F SRAM
/// and host unit tests so long-running solar repeaters never leak heap across `Vec`/`BTreeMap` churn.
pub mod freelist_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};

    /// 96 KiB SRAM heap (`12,288 x 8-byte` words, `<< 232 KiB` nRF52840 app RAM) — supports `16 KiB`
    /// SRAM DTN + `32 KiB` transient Balloon KDF + `MeshRouter` tables with generous headroom.
    pub const HEAP_WORDS: usize = (96 * 1024) / 8;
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
                    // Payload must start at an address aligned to `align`, with an 8B back-offset / block header.
                    // For align == 8, payload_off = off + 8. For align > 8, split a front padding block (>= 16B) if needed.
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
                            // Carve front free block of size `front_pad` (>= 8B, multiple of 8B)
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

    #[test]
    fn coalescing_freelist_survives_5000_churn_cycles_without_fragmentation_leak() {
        static TEST_HEAP: CoalescingHeap = CoalescingHeap::new();
        unsafe {
            // Simulate 5,000 cycles of LoRa packet buffers + 32 KiB Balloon KDF scratch allocations
            for i in 0..5_000usize {
                let l_pkt = Layout::from_size_align(256 + (i % 512), 8).unwrap();
                let l_tree = Layout::from_size_align(64, 16).unwrap();
                let p1 = TEST_HEAP.alloc(l_pkt);
                let p2 = TEST_HEAP.alloc(l_tree);
                assert!(!p1.is_null() && !p2.is_null());
                assert_eq!((p2 as usize) % 16, 0);

                if i % 50 == 0 {
                    let l_balloon = Layout::from_size_align(32 * 1024, 8).unwrap();
                    let pb = TEST_HEAP.alloc(l_balloon);
                    assert!(!pb.is_null(), "32 KiB Balloon KDF block must allocate cleanly");
                    TEST_HEAP.dealloc(pb, l_balloon);
                }

                TEST_HEAP.dealloc(p1, l_pkt);
                TEST_HEAP.dealloc(p2, l_tree);
            }

            // Full coalescing check: after freeing everything, a single (HEAP_WORDS*8 - 16) block must still succeed!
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
    use node_nrf52_solar::board_rak4631::{pins, saadc_12bit_to_lifepo4_mv, Rak4631PowerRails};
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

    #[no_mangle]
    pub unsafe extern "C" fn DefaultExceptionHandler() {
        loop {
            core::arch::asm!("wfe");
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn HardFaultHandler() {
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

    /// Conservative 64 MHz Cortex-M4F busy-delay (`>= 64 cycles / us`) for SX1262 `>= 200 us` NRESET pulse.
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

    /// Reads the full 256-bit factory-programmed silicon secret (`FICR.IR[0..3] || FICR.ER[0..3]`,
    /// Nordic nRF52840 PS §4.4.1) so repeater identity is unique, non-public, and stable across reboots.
    unsafe fn read_nrf52840_hardware_seed() -> [u8; 32] {
        const FICR_IR_BASE: *const u32 = 0x1000_0080 as *const u32;
        const FICR_ER_BASE: *const u32 = 0x1000_0090 as *const u32;
        let mut seed = [0u8; 32];
        for i in 0..4 {
            let ir_w = ptr::read_volatile(FICR_IR_BASE.add(i));
            seed[i * 4..i * 4 + 4].copy_from_slice(&ir_w.to_le_bytes());
            let er_w = ptr::read_volatile(FICR_ER_BASE.add(i));
            seed[16 + i * 4..20 + i * 4].copy_from_slice(&er_w.to_le_bytes());
        }
        seed
    }

    /// Samples Nordic nRF52840 on-die temperature sensor (`TEMP` peripheral `0x4000_C000`, `0.25°C` units)
    /// for real-time `LiFePO4` cold-charge Schmitt-trigger cutoff (`< +1°C` inhibit, `>= +3°C` re-enable).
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
            // Fail-safe cold assumption (`0°C` -> inhibits charging) if TEMP peripheral ever times out!
            return 0;
        }
        let quarter_deg = ptr::read_volatile(TEMP_VALUE);
        ptr::write_volatile(TEMP_EVENTS_DATARDY, 0);
        ptr::write_volatile(TEMP_TASKS_STOP, 1);
        (quarter_deg / 4).clamp(-55, 125) as i8
    }

    /// Samples `RAK19007` / `RAK4631` `VBAT` divider on `P0.05` (`AIN3`, `PSELP = 4`) via 12-bit `SAADC` (`0x4000_7000`).
    unsafe fn sample_rak4631_vbat_mv() -> u16 {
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
        ptr::write_volatile(SAADC_CH0_PSELP, 4); // AnalogInput3 = P0.05 (RAK19007 VBAT_AIN)
        ptr::write_volatile(SAADC_CH0_PSELN, 0); // NC (single-ended)
        // GAIN = 1/5 (bits 8..10 = 1 -> 0.6V * 5 = 3.0V full-scale matches saadc_12bit_to_lifepo4_mv),
        // REFSEL = Internal 0.6V (bit 12 = 0), TACQ = 10 us (bits 16..18 = 2)
        ptr::write_volatile(SAADC_CH0_CONFIG, (1 << 8) | (2 << 16));
        ptr::write_volatile(SAADC_RESULT_PTR, (&mut raw_sample as *mut i16) as u32);
        ptr::write_volatile(SAADC_RESULT_MAXCNT, 1);

        ptr::write_volatile(SAADC_EVENTS_STARTED, 0);
        ptr::write_volatile(SAADC_EVENTS_END, 0);
        ptr::write_volatile(SAADC_TASKS_START, 1);
        let mut g1 = 0u32;
        while ptr::read_volatile(SAADC_EVENTS_STARTED) == 0 && g1 < 50_000 {
            g1 = g1.wrapping_add(1);
            core::arch::asm!("nop");
        }

        ptr::write_volatile(SAADC_TASKS_SAMPLE, 1);
        let mut g2 = 0u32;
        while ptr::read_volatile(SAADC_EVENTS_END) == 0 && g2 < 100_000 {
            g2 = g2.wrapping_add(1);
            core::arch::asm!("nop");
        }
        let valid = ptr::read_volatile(SAADC_EVENTS_END) != 0;

        ptr::write_volatile(SAADC_EVENTS_STOPPED, 0);
        ptr::write_volatile(SAADC_TASKS_STOP, 1);
        let mut g3 = 0u32;
        while ptr::read_volatile(SAADC_EVENTS_STOPPED) == 0 && g3 < 50_000 {
            g3 = g3.wrapping_add(1);
            core::arch::asm!("nop");
        }
        ptr::write_volatile(SAADC_ENABLE, 0);

        if !valid {
            return 3200;
        }
        saadc_12bit_to_lifepo4_mv(raw_sample.max(0) as u16)
    }

    unsafe fn init_rtc0_32khz() {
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
                lifepo4_mv: sample_rak4631_vbat_mv(),
                solar_input_mv: 5000,
                temp_celsius: sample_nrf52840_die_temp_c(),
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
