#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use hal_sx1262::{RadioError, RfRegion, Sx1262Radio};
use mesh_core::airtime::LoRaModulation;
use mesh_core::crypto::{AnnouncePayload, IdentityKeypair};
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{Millis, QoSClass, WireFrame, LORA_MAX_FRAME_LEN};
use mesh_core::TransportClass;

pub const IFACE_LORA_SUBGHZ: InterfaceId = InterfaceId(0);
pub const IFACE_BLE_NUS: InterfaceId = InterfaceId(1);

/// Bounded in-SRAM DTN mailbox footprint (`16 KiB` << `232 KiB` nRF52840 app SRAM, `D-03`, `P2-17`).
pub const NRF52_SRAM_DTN_BUDGET_BYTES: usize = 16 * 1024;
/// Exact nRF52840 route-table capacity (`256` routes, matching `FIRMWARE_NRF52_MAX_ROUTES` in `mesh-sim`, `P2-03`, `EV-3`, `E6`).
pub const NRF52_MAX_ROUTES: usize = 256;
/// Maximum queued LoRa egress frames awaiting `delay_ms` contention timers or CAD backoff (`P2-21`).
pub const MAX_SCHEDULED_LORA_TX: usize = 24;
/// Periodic repeater route-announcement interval (`15 minutes`, well within 2.0% LoRa announce cap, `B-02`).
pub const REPEATER_ANNOUNCE_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Bounded RX slice timeout (`2,500 ms`) so `poll_timers`, WDT feed, and `originate_announce` always run (`B-02`).
pub const LORA_RX_SLICE_TIMEOUT_MS: u32 = 2_500;

/// Battery & solar telemetry sampled from nRF52840 SAADC + die/NTC sensor (`P2-08`).
#[derive(Debug, Clone, Copy)]
pub struct SolarTelemetry {
    /// Measured LiFePO4 battery millivolts, or `None` if `SAADC` timed out / battery is disconnected (`< 2000 mV`).
    pub lifepo4_mv: Option<u16>,
    pub solar_input_mv: u16,
    pub temp_celsius: i8,
}

impl SolarTelemetry {
    /// Fail-closed JEITA LiFePO4 cold-start charge threshold (`+3..=+40°C` and `2500..3600 mV`; `None` inhibits charging!).
    pub const fn allow_charging(&self) -> bool {
        match self.lifepo4_mv {
            Some(mv) => {
                mv >= 2500
                    && mv < 3600
                    && self.temp_celsius >= 3
                    && self.temp_celsius <= 40
            }
            None => false,
        }
    }

    /// Low-voltage load-shedding threshold (preserve deep-reserve for P0 SOS only when a connected cell drops `< 3.05 V`).
    /// USB-powered bench nodes without an attached cell (`lifepo4_mv == None`) inhibit charging without shedding traffic (`P2-08`).
    pub const fn critical_reserve_mode(&self) -> bool {
        matches!(self.lifepo4_mv, Some(mv) if mv < 3050)
    }
}

#[derive(Debug, Clone)]
struct ScheduledLoRaTx {
    due_ms: u64,
    qos: QoSClass,
    cad_retries: u8,
    raw: Vec<u8>,
}

/// Maximum consecutive SX1262 `DeviceFault` / SPI / PLL-lock errors before starving hardware WDT (`M-15`).
pub const MAX_CONSECUTIVE_RADIO_FAULTS: u8 = 5;

/// Hardware-independent async repeater & bounded `16 KiB` SRAM + `32 KiB` NOR-flash DTN mailbox task for `RAK4631 (nRF52840 + SX1262)`.
pub struct SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, DELAY> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY>,
    pub router: MeshRouter,
    pub spilled_dtn_evictions: usize,
    tx_queue: Vec<ScheduledLoRaTx>,
    next_announce_due_ms: u64,
    prng_state: u64,
    consecutive_radio_faults: u8,
    persisted_dtn_keys: Vec<(mesh_core::wire::DestinationId, u32)>,
}

impl<SPI, NRST, BUSY, DIO1, DELAY, SpiE, PinE>
    SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, DELAY>
where
    SPI: SpiDevice<Error = SpiE>,
    NRST: OutputPin<Error = PinE>,
    BUSY: Wait<Error = PinE>,
    DIO1: Wait<Error = PinE>,
    DELAY: DelayNs,
{
    /// Constructs a `16 KiB` SRAM + `QspiDtnRing`-capable DTN solar repeater synchronized on FCC Part 15.247 `500 kHz` DTS
    /// (`DTS_SF9_500K` on US915/AU915, `URBAN_SF9_250K` with `10%` ETSI `g3` duty cap on EU868).
    pub fn new_with_delay(
        mut device_hw_seed: [u8; 32],
        alias: &str,
        spi: SPI,
        nrst: NRST,
        busy: BUSY,
        dio1: DIO1,
        delay: DELAY,
        region: RfRegion,
    ) -> Self {
        use zeroize::Zeroize;
        // L-15 / L-09: Derive a domain-separated PRNG subkey instead of reusing raw identity seed bytes,
        // and zeroize all stack copies of secret seed material after constructing `IdentityKeypair`!
        let mut prng_key = blake3::derive_key("cellfall.nrf52840.prng.v2", &device_hw_seed);
        let id = IdentityKeypair::from_seed(device_hw_seed);
        device_hw_seed.zeroize();

        let caps = AnnouncePayload::CAP_REPEATER | AnnouncePayload::CAP_DTN_MAILBOX;
        let mut router = MeshRouter::new(
            id,
            alias,
            caps,
            NRF52_SRAM_DTN_BUDGET_BYTES,
            NRF52_MAX_ROUTES,
        );
        router.add_interface(IFACE_LORA_SUBGHZ, TransportClass::SubGhzNarrow);
        router.add_interface(IFACE_BLE_NUS, TransportClass::LocalPersonal);

        let modulation = match region {
            RfRegion::Us915 | RfRegion::Au915 => LoRaModulation::DTS_SF9_500K,
            RfRegion::Eu868 => LoRaModulation::URBAN_SF9_250K,
        };
        router.airtime.modulation = modulation;
        router.airtime.region = region.regulatory_region();

        let mut seed_u64 = u64::from_le_bytes([
            prng_key[0],
            prng_key[1],
            prng_key[2],
            prng_key[3],
            prng_key[4],
            prng_key[5],
            prng_key[6],
            prng_key[7],
        ]);
        prng_key.zeroize();
        if seed_u64 == 0 {
            seed_u64 = 0xA5A5_5A5A_F00D_CAFE;
        }
        // Per-node deterministic boot announce jitter (`500..=8,500 ms`, `P2-L6`) avoids post-blackout synchronize storms.
        let boot_jitter_ms = 500 + (xorshift64(&mut seed_u64) % 8_001);

        let radio = Sx1262Radio::new_with_delay(spi, nrst, busy, dio1, delay, region, modulation);
        Self {
            radio,
            router,
            spilled_dtn_evictions: 0,
            tx_queue: Vec::with_capacity(8),
            next_announce_due_ms: boot_jitter_ms,
            prng_state: seed_u64,
            consecutive_radio_faults: 0,
            persisted_dtn_keys: Vec::with_capacity(32),
        }
    }

    pub async fn boot(&mut self, default_channel_slot: u8) -> Result<(), RadioError<SpiE, PinE>> {
        match self.radio.init(default_channel_slot).await {
            Ok(()) => {
                self.consecutive_radio_faults = 0;
                Ok(())
            }
            Err(e) => {
                self.consecutive_radio_faults = MAX_CONSECUTIVE_RADIO_FAULTS;
                Err(e)
            }
        }
    }

    /// Returns `true` while the SX1262 transceiver has fewer than `MAX_CONSECUTIVE_RADIO_FAULTS`
    /// consecutive `OpError` / SPI / timeout lockups (`M-15`: `rak4631_solar` starves WDT when `false`!).
    pub const fn radio_healthy(&self) -> bool {
        self.consecutive_radio_faults < MAX_CONSECUTIVE_RADIO_FAULTS
    }

    pub const fn consecutive_radio_faults(&self) -> u8 {
        self.consecutive_radio_faults
    }

    /// Polls SX1262 `GetDeviceErrors` (`0x17`) for fatal `XOSC_START_ERR` (`1<<5`), `PLL_LOCK_ERR` (`1<<6`),
    /// or `PA_RAMP_ERR` (`1<<8`), recording a fault if any persists so WDT can reset a wedged transceiver (`M-15`).
    pub async fn poll_radio_health(&mut self) -> bool {
        const FATAL_ERR_MASK: u16 = (1 << 5) | (1 << 6) | (1 << 8);
        match self.radio.get_device_errors().await {
            Ok(flags) if (flags & FATAL_ERR_MASK) == 0 => {
                self.consecutive_radio_faults = 0;
                true
            }
            Ok(_bad_flags) => {
                let _ = self.radio.clear_device_errors().await;
                self.consecutive_radio_faults = self.consecutive_radio_faults.saturating_add(1);
                self.radio_healthy()
            }
            Err(_) => {
                self.consecutive_radio_faults = self.consecutive_radio_faults.saturating_add(1);
                self.radio_healthy()
            }
        }
    }

    /// Restores `CRC-32C`-verified DTN custody frames from non-volatile NOR flash (`QspiDtnRing`) into
    /// `self.router.dtn` in ascending `generation` order after a watchdog reset or brownout (`M-16`, `P2-31`).
    pub fn recover_dtn_from_flash<B: board_rak4631::NorFlashBackend>(
        &mut self,
        ring: &board_rak4631::QspiDtnRing<B>,
        now_s: u64,
    ) -> usize {
        let mut restored = 0usize;
        for (_gen, _qos, raw) in ring.recover_valid_frames(now_s as u32) {
            if let Ok(frame) = WireFrame::decode(&raw) {
                let key = (frame.header.source, frame.header.packet_id);
                if self
                    .router
                    .dtn
                    .store(frame, now_s, mesh_core::dtn::DEFAULT_TTL_SECONDS)
                {
                    if !self.persisted_dtn_keys.contains(&key) && self.persisted_dtn_keys.len() < 128
                    {
                        self.persisted_dtn_keys.push(key);
                    }
                    restored += 1;
                }
            }
        }
        restored
    }

    /// Flushes `qspi_spill_queue` evictions AND newly stored `P0Sos`/`P1Verified` custody frames
    /// into non-volatile `QspiDtnRing` flash so life-safety packets survive resets/brownouts (`M-16`, `P2-31`).
    pub fn sync_dtn_to_flash<B: board_rak4631::NorFlashBackend>(
        &mut self,
        ring: &mut board_rak4631::QspiDtnRing<B>,
        now_s: u64,
    ) -> usize {
        let mut written = 0usize;
        let expires_s = (now_s.saturating_add(mesh_core::dtn::DEFAULT_TTL_SECONDS))
            .min(u32::MAX as u64) as u32;

        while let Some(spilled) = self.router.qspi_spill_queue.pop_front() {
            self.spilled_dtn_evictions = self.spilled_dtn_evictions.saturating_add(1);
            if let Ok(raw) = spilled.encode() {
                if ring.append_frame(spilled.header.qos as u8, expires_s, &raw) {
                    written += 1;
                }
            }
        }

        let pull_all = mesh_core::dtn::CustodySyncRequest::local_for_destination(
            mesh_core::wire::DestinationId::BROADCAST,
        );
        let _ = pull_all;
        for entry_frame in self.router.dtn.snapshot_priority_frames(32) {
            let key = (entry_frame.header.source, entry_frame.header.packet_id);
            if self.persisted_dtn_keys.contains(&key) {
                continue;
            }
            if let Ok(raw) = entry_frame.encode() {
                if ring.append_frame(entry_frame.header.qos as u8, expires_s, &raw) {
                    if self.persisted_dtn_keys.len() >= 128 {
                        self.persisted_dtn_keys.remove(0);
                    }
                    self.persisted_dtn_keys.push(key);
                    written += 1;
                }
            }
        }
        written
    }

    pub fn pending_lora_tx_count(&self) -> usize {
        self.tx_queue.len()
    }

    /// Computes the next RX/sleep slice duration (`<= 2,500 ms`), waking early if a `delay_ms`
    /// contention timer or CAD backoff retry is due sooner (`P2-21`, `P2-41`).
    pub fn next_rx_slice_ms(&self, now_ms: u64) -> u32 {
        let mut earliest = LORA_RX_SLICE_TIMEOUT_MS as u64;
        for item in &self.tx_queue {
            let rem = item.due_ms.saturating_sub(now_ms).max(15);
            if rem < earliest {
                earliest = rem;
            }
        }
        earliest.min(LORA_RX_SLICE_TIMEOUT_MS as u64) as u32
    }

    fn enqueue_lora_tx(&mut self, due_ms: u64, qos: QoSClass, raw: Vec<u8>) {
        if self.tx_queue.len() >= MAX_SCHEDULED_LORA_TX {
            // Evict lowest-priority (highest numeric QoS) frame only if incoming frame has higher urgency.
            if let Some((worst_idx, worst)) = self
                .tx_queue
                .iter()
                .enumerate()
                .max_by_key(|(_, item)| (item.qos as u8, item.due_ms))
            {
                if (qos as u8) < (worst.qos as u8) {
                    self.tx_queue.swap_remove(worst_idx);
                } else {
                    return;
                }
            }
        }
        self.tx_queue.push(ScheduledLoRaTx {
            due_ms,
            qos,
            cad_retries: 0,
            raw,
        });
    }

    /// Transmits all queued LoRa frames whose `due_ms <= now_ms`, applying random `50..=400 ms`
    /// backoff on `ChannelBusyCadDetected` (`5x` for `P0Sos`, `3x` for `P1..P3`, `P2-21`).
    pub async fn flush_due_lora_tx(&mut self, now_ms: u64) -> Result<usize, RadioError<SpiE, PinE>> {
        // Dispatch highest-urgency (`P0Sos` first), earliest-due frames first.
        self.tx_queue
            .sort_by(|a, b| (a.qos as u8, a.due_ms).cmp(&(b.qos as u8, b.due_ms)));

        let mut sent = 0usize;
        let mut remaining = Vec::with_capacity(self.tx_queue.len());
        let drained: Vec<ScheduledLoRaTx> = self.tx_queue.drain(..).collect();

        for mut item in drained {
            if item.due_ms > now_ms {
                remaining.push(item);
                continue;
            }
            match self.radio.transmit_frame(&item.raw).await {
                Ok(()) => {
                    self.consecutive_radio_faults = 0;
                    sent += 1;
                }
                Err(RadioError::ChannelBusyCadDetected) => {
                    let max_retries = if item.qos == QoSClass::P0Sos { 5 } else { 3 };
                    if item.cad_retries < max_retries {
                        item.cad_retries += 1;
                        let backoff_ms = 50 + (xorshift64(&mut self.prng_state) % 351);
                        item.due_ms = now_ms.saturating_add(backoff_ms);
                        remaining.push(item);
                    }
                }
                Err(RadioError::FrameTooLarge) | Err(RadioError::CrcError) => {}
                Err(RadioError::Timeout) => {
                    self.consecutive_radio_faults = self.consecutive_radio_faults.saturating_add(1);
                }
                Err(e) => {
                    self.consecutive_radio_faults = self.consecutive_radio_faults.saturating_add(1);
                    self.tx_queue = remaining;
                    return Err(e);
                }
            }
        }
        self.tx_queue = remaining;
        Ok(sent)
    }

    /// Services opportunistic fallback timers (`poll_timers`), periodic jittered `originate_announce` beacons (`B-02`, `P2-L6`),
    /// and due scheduled LoRa transmissions (`P2-21`).
    pub async fn service_timers_and_announce(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
        ble_egress: &mut Vec<WireFrame>,
    ) -> Result<(), RadioError<SpiE, PinE>> {
        let now_s = now_ms / 1000;
        let timer_actions = self.router.poll_timers(Millis::from_ms(now_ms));
        self.stage_actions(now_ms, timer_actions, ble_egress);

        if !telemetry.critical_reserve_mode() && now_ms >= self.next_announce_due_ms {
            let jitter_ms = xorshift64(&mut self.prng_state) % 15_000;
            self.next_announce_due_ms = now_ms
                .saturating_add(REPEATER_ANNOUNCE_INTERVAL_MS)
                .saturating_add(jitter_ms);
            let ann_actions = self.router.originate_announce(now_s);
            self.stage_actions(now_ms, ann_actions, ble_egress);
        }

        let _ = self.flush_due_lora_tx(now_ms).await?;
        Ok(())
    }

    fn stage_actions(
        &mut self,
        now_ms: u64,
        actions: Vec<RouterAction>,
        ble_egress: &mut Vec<WireFrame>,
    ) {
        for act in actions {
            if let RouterAction::Transmit {
                interface_id,
                delay_ms,
                frame: out_f,
            } = act
            {
                if interface_id == IFACE_LORA_SUBGHZ {
                    if let Ok(raw) = out_f.encode() {
                        let due_ms = now_ms.saturating_add(delay_ms as u64);
                        self.enqueue_lora_tx(due_ms, out_f.header.qos, raw);
                    }
                } else if interface_id == IFACE_BLE_NUS {
                    ble_egress.push(out_f);
                }
            }
        }
    }

    /// Processes one low-power LoRa receive + timer/announce tick (`B-02`, `D-08`, `P2-21`, `P2-41`, `M-15`):
    /// - Uses Semtech AN1200.36 `receive_duty_cycle` (`6 ms RX / 6 ms Sleep`) when no delayed TX is pending,
    ///   paired with `RTC0`/`DIO1`-woken MCU `WFE` sleep on `nRF52840`.
    /// - Uses `receive_bounded(next_rx_slice_ms)` when a contention-delayed TX or CAD retry is queued.
    pub async fn step_lora_cycle(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
    ) -> Result<Vec<WireFrame>, RadioError<SpiE, PinE>> {
        let mut ble_egress = Vec::new();
        self.service_timers_and_announce(now_ms, telemetry, &mut ble_egress)
            .await?;

        let mut rx_buf = [0u8; LORA_MAX_FRAME_LEN];
        let rx_res = if self.tx_queue.is_empty() {
            self.radio.receive_duty_cycle(&mut rx_buf).await
        } else {
            let slice_ms = self.next_rx_slice_ms(now_ms);
            self.radio.receive_bounded(slice_ms, &mut rx_buf).await
        };

        match rx_res {
            Ok(meta) => {
                self.consecutive_radio_faults = 0;
                if let Ok(frame) = WireFrame::decode(&rx_buf[..meta.len]) {
                    if !(telemetry.critical_reserve_mode()
                        && frame.header.qos != QoSClass::P0Sos)
                    {
                        let actions = self.router.handle_incoming(
                            IFACE_LORA_SUBGHZ,
                            None,
                            meta.snr_db,
                            frame,
                            Millis::from_ms(now_ms),
                        );
                        self.stage_actions(now_ms, actions, &mut ble_egress);
                        let _ = self.flush_due_lora_tx(now_ms).await?;
                    }
                }
                Ok(ble_egress)
            }
            Err(RadioError::Timeout) | Err(RadioError::CrcError) => {
                let _ = self.poll_radio_health().await;
                Ok(ble_egress)
            }
            Err(e) => {
                self.consecutive_radio_faults = self.consecutive_radio_faults.saturating_add(1);
                Err(e)
            }
        }
    }

    /// Runs `step_lora_cycle` and immediately journals any new `P0Sos`/`P1Verified` custody or
    /// `qspi_spill_queue` evictions into non-volatile `QspiDtnRing` flash (`M-16`, `P2-31`).
    pub async fn step_lora_cycle_with_flash<B: board_rak4631::NorFlashBackend>(
        &mut self,
        now_ms: u64,
        telemetry: SolarTelemetry,
        ring: &mut board_rak4631::QspiDtnRing<B>,
    ) -> Result<Vec<WireFrame>, RadioError<SpiE, PinE>> {
        let res = self.step_lora_cycle(now_ms, telemetry).await;
        let _ = self.sync_dtn_to_flash(ring, now_ms / 1000);
        res
    }
}

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

pub mod board_rak4631;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::board_rak4631::*;
    use core::convert::Infallible;
    use embedded_hal_async::spi::Operation;
    use hal_sx1262::{opcodes, IRQ_CAD_DETECTED, IRQ_CAD_DONE, IRQ_TX_DONE};
    use mesh_core::wire::{FrameFlags, FrameType};

    #[derive(Default, Clone, Copy)]
    struct MockDelay;
    impl DelayNs for MockDelay {
        fn delay_ns(&mut self, _ns: u32) {}
    }

    #[derive(Default)]
    struct MockPin {
        high: bool,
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

    struct CadMockSpi {
        cad_busy_calls_remaining: usize,
        last_cmd: u8,
        tx_sent: usize,
        device_errors: u16,
    }
    impl embedded_hal_async::spi::ErrorType for CadMockSpi {
        type Error = Infallible;
    }
    impl SpiDevice for CadMockSpi {
        async fn transaction(
            &mut self,
            operations: &mut [Operation<'_, u8>],
        ) -> Result<(), Infallible> {
            for op in operations {
                match op {
                    Operation::Write(w) => {
                        if let Some(&cmd) = w.first() {
                            self.last_cmd = cmd;
                            if cmd == opcodes::SET_TX {
                                self.tx_sent += 1;
                            }
                        }
                    }
                    Operation::TransferInPlace(buf) => {
                        if buf.first().copied() == Some(opcodes::GET_DEVICE_ERRORS)
                            && buf.len() >= 4
                        {
                            let b = self.device_errors.to_be_bytes();
                            buf[2] = b[0];
                            buf[3] = b[1];
                        }
                        if buf.first().copied() == Some(opcodes::GET_IRQ_STATUS) && buf.len() >= 4 {
                            let irq = if self.last_cmd == opcodes::SET_CAD {
                                if self.cad_busy_calls_remaining > 0 {
                                    self.cad_busy_calls_remaining -= 1;
                                    IRQ_CAD_DONE | IRQ_CAD_DETECTED
                                } else {
                                    IRQ_CAD_DONE
                                }
                            } else if self.last_cmd == opcodes::SET_TX {
                                IRQ_TX_DONE
                            } else {
                                0
                            };
                            let b = irq.to_be_bytes();
                            buf[2] = b[0];
                            buf[3] = b[1];
                        }
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }

    struct MockNorFlash {
        bytes: Vec<u8>,
    }
    impl MockNorFlash {
        fn new(sectors: usize) -> Self {
            Self {
                bytes: alloc::vec![0xFFu8; sectors * QspiDtnSlot::SECTOR_BYTES],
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
        fn program_slot(
            &mut self,
            slot_idx: usize,
            data: &[u8; QspiDtnSlot::SLOT_BYTES],
        ) -> bool {
            let off = slot_idx * QspiDtnSlot::SLOT_BYTES;
            if off + QspiDtnSlot::SLOT_BYTES > self.bytes.len() {
                return false;
            }
            // Real NOR flash physics: programming can ONLY clear bits (`&= data[i]`)!
            for i in 0..QspiDtnSlot::SLOT_BYTES {
                self.bytes[off + i] &= data[i];
            }
            true
        }
    }

    #[test]
    fn rak4631_fail_closed_jeita_charger_upper_45c_cutoff_qspi_pins_and_uf2_work() {
        // L-12: Verify WisCore_RAK4631_Board QSPI IO-slot pins match official schematic (`P0.03/26/30/29/28/02`),
        // NOT Nordic nRF52840-DK pins (`P0.19/17/20..23`)!
        assert_eq!(pins::QSPI_SCK, 3);
        assert_eq!(pins::QSPI_CSN, 26);
        assert_eq!(pins::QSPI_IO0, 30);
        assert_eq!(pins::QSPI_IO1, 29);
        assert_eq!(pins::QSPI_IO2, 28);
        assert_eq!(pins::QSPI_IO3, 2);

        let mut rails = Rak4631PowerRails::new(MockPin::default(), MockPin::default());
        rails.enable_rf_switch().unwrap();
        assert!(rails.ant_sw_pwr.high);

        let faulted = SolarTelemetry {
            lifepo4_mv: None,
            solar_input_mv: 5100,
            temp_celsius: 22,
        };
        assert!(!faulted.allow_charging());
        assert!(!faulted.critical_reserve_mode());
        assert!(!rails.apply_solar_charge_policy(faulted).unwrap());
        assert!(!rails.charge_enable_gate.high);

        let chilly = SolarTelemetry {
            lifepo4_mv: Some(3300),
            solar_input_mv: 5100,
            temp_celsius: 2,
        };
        assert!(!rails.apply_solar_charge_policy(chilly).unwrap());
        assert!(!rails.charge_enable_gate.high);

        let hot_start = SolarTelemetry {
            lifepo4_mv: Some(3300),
            solar_input_mv: 5100,
            temp_celsius: 42,
        };
        assert!(!rails.apply_solar_charge_policy(hot_start).unwrap());

        let warm_enough = SolarTelemetry {
            lifepo4_mv: Some(3320),
            solar_input_mv: 5100,
            temp_celsius: 4,
        };
        assert!(rails.apply_solar_charge_policy(warm_enough).unwrap());
        assert!(rails.charge_enable_gate.high);

        assert!(rails.apply_solar_charge_policy(chilly).unwrap());
        let warm_hold = SolarTelemetry {
            lifepo4_mv: Some(3350),
            solar_input_mv: 5100,
            temp_celsius: 44,
        };
        assert!(rails.apply_solar_charge_policy(warm_hold).unwrap());
        let overtemp = SolarTelemetry {
            lifepo4_mv: Some(3350),
            solar_input_mv: 5100,
            temp_celsius: 46,
        };
        assert!(!rails.apply_solar_charge_policy(overtemp).unwrap());
        assert!(!rails.charge_enable_gate.high);

        let mv = saadc_12bit_to_lifepo4_mv(2635);
        assert!((3320..=3360).contains(&mv));

        let mut slot = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        assert!(QspiDtnSlot::encode_slot(0, 1_900_000_000, &[0x42; 72], &mut slot));
        let (qos, exp, body) = QspiDtnSlot::decode_slot(&slot).unwrap();
        assert_eq!((qos, exp, body.len()), (0, 1_900_000_000, 72));
        // Metadata tamper (`expires_epoch_s` byte 9) MUST also fail CRC-32C (`M-16`, `P2-31`)!
        slot[9] ^= 0x01;
        assert!(QspiDtnSlot::decode_slot(&slot).is_none());

        let mut uf2_blk = [0u8; 512];
        uf2::encode_uf2_block(uf2::RAK4631_APP_FLASH_BASE, 0, 1, b"CELLFALL", &mut uf2_blk);
        assert_eq!(&uf2_blk[0..4], &0x0A32_4655u32.to_le_bytes());
        assert_eq!(&uf2_blk[28..32], &0xADA5_2840u32.to_le_bytes());
        assert_eq!(&uf2_blk[508..512], &0x0AB1_6F30u32.to_le_bytes());
    }

    #[test]
    fn scheduled_tx_queue_non_vacuous_counter_radio_wdt_health_and_qspi_dtn_brownout_recovery() {
        fn block_on_sync<F: core::future::Future>(fut: F) -> F::Output {
            let waker = core::task::Waker::noop();
            let mut ctx = core::task::Context::from_waker(waker);
            let mut pinned = core::pin::pin!(fut);
            match pinned.as_mut().poll(&mut ctx) {
                core::task::Poll::Ready(v) => v,
                core::task::Poll::Pending => panic!("mock future must resolve synchronously"),
            }
        }

        let spi = CadMockSpi {
            cad_busy_calls_remaining: 2,
            last_cmd: 0,
            tx_sent: 0,
            device_errors: 0,
        };
        let mut daemon = SolarRepeaterDaemon::new_with_delay(
            [0x33; 32],
            "SOLAR-TEST",
            spi,
            MockPin::default(),
            MockPin::default(),
            MockPin::default(),
            MockDelay,
            RfRegion::Eu868,
        );
        // Verify non-vacuous `radio_tx_count_for_test` starts at 0 even when `tx_queue` IS empty!
        assert_eq!(daemon.radio_tx_count_for_test(), 0);
        assert_eq!(
            daemon.router.airtime.region,
            mesh_core::airtime::RegulatoryRegion::Eu868EtsiG3
        );
        assert!((500..=8_500).contains(&daemon.next_announce_due_ms));

        daemon.enqueue_lora_tx(180, QoSClass::P0Sos, alloc::vec![0xAA; 64]);
        assert_eq!(block_on_sync(daemon.flush_due_lora_tx(100)).unwrap(), 0);
        assert_eq!(daemon.radio_tx_count_for_test(), 0);

        assert_eq!(block_on_sync(daemon.flush_due_lora_tx(180)).unwrap(), 0);
        assert_eq!(daemon.pending_lora_tx_count(), 1);
        assert_eq!(daemon.radio_tx_count_for_test(), 0);

        assert_eq!(block_on_sync(daemon.flush_due_lora_tx(650)).unwrap(), 0);
        assert_eq!(daemon.pending_lora_tx_count(), 1);

        assert_eq!(block_on_sync(daemon.flush_due_lora_tx(1_200)).unwrap(), 1);
        assert_eq!(daemon.pending_lora_tx_count(), 0);
        assert_eq!(daemon.radio_tx_count_for_test(), 1);

        // M-15: Simulate wedged SX1262 PLL (`PLL_LOCK_ERR = 1 << 6`) -> after 5 polls, `radio_healthy()` turns FALSE so WDT resets!
        assert!(daemon.radio_healthy());
        let mut wedged_daemon = SolarRepeaterDaemon::new_with_delay(
            [0x44; 32],
            "WEDGED-TEST",
            CadMockSpi {
                cad_busy_calls_remaining: 0,
                last_cmd: 0,
                tx_sent: 0,
                device_errors: 1 << 6, // Persistent PLL_LOCK_ERR
            },
            MockPin::default(),
            MockPin::default(),
            MockPin::default(),
            MockDelay,
            RfRegion::Us915,
        );
        for step in 0..MAX_CONSECUTIVE_RADIO_FAULTS {
            let healthy = block_on_sync(wedged_daemon.poll_radio_health());
            if step + 1 < MAX_CONSECUTIVE_RADIO_FAULTS {
                assert!(healthy);
            } else {
                assert!(!healthy, "M-15: 5th consecutive SX1262 DeviceFault must mark radio unhealthy to starve WDT");
            }
        }
        assert!(!wedged_daemon.radio_healthy());

        // M-16 / P2-31: Store P0Sos custody frame, journal to QspiDtnRing NOR flash, simulate torn power-loss write
        // in the next slot, reboot a fresh SolarRepeaterDaemon from empty SRAM, and prove P0Sos is recovered intact!
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(2)); // 2 x 4KiB sectors = 32 slots
        let dst = IdentityKeypair::from_seed([0x77; 32]).destination_id();
        let _ = daemon.router.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst,
            b"BROWNOUT SURVIVING P0 SOS".to_vec(),
            1_800_000_000,
        );
        assert_eq!(daemon.sync_dtn_to_flash(&mut ring, 1_800_000_000), 1);

        // Simulate brownout mid-write on slot 1 (corrupted partial bytes)
        let mut torn = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        torn[0..6].copy_from_slice(&[0xCF, 0xD8, 40, 0, 0, 0]);
        assert!(ring.backend.program_slot(1, &torn));

        // Simulate MCU reset: remount flash ring & boot brand-new repeater with empty SRAM DTN mailbox!
        let remounted_ring = QspiDtnRing::mount(ring.backend);
        assert_eq!(remounted_ring.next_generation(), 2);
        let mut rebooted = SolarRepeaterDaemon::new_with_delay(
            [0x33; 32],
            "SOLAR-TEST",
            CadMockSpi {
                cad_busy_calls_remaining: 0,
                last_cmd: 0,
                tx_sent: 0,
                device_errors: 0,
            },
            MockPin::default(),
            MockPin::default(),
            MockPin::default(),
            MockDelay,
            RfRegion::Us915,
        );
        assert_eq!(rebooted.router.dtn.len(), 0);
        let restored = rebooted.recover_dtn_from_flash(&remounted_ring, 1_800_000_120);
        assert_eq!(restored, 1, "M-16: P0Sos custody must survive MCU brownout/reset via QspiDtnRing");
        assert_eq!(rebooted.router.dtn.len(), 1);
    }

    impl<DELAY: DelayNs> SolarRepeaterDaemon<CadMockSpi, MockPin, MockPin, MockPin, DELAY> {
        fn radio_tx_count_for_test(&self) -> usize {
            self.radio.spi().tx_sent
        }
    }
}
