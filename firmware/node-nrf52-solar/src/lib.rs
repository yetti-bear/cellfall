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
use mesh_core::dtn::DEFAULT_TTL_SECONDS;
use mesh_core::router::{InterfaceId, MeshRouter, RouterAction};
use mesh_core::wire::{DestinationId, Millis, QoSClass, WireFrame, LORA_MAX_FRAME_LEN};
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
    /// Fail-closed cold-start charge predicate (`M+d`, `N-16`): `true` when a freshly reset
    /// `board_rak4631::LiFePO4ChargePolicy` would enable the MPPT gate for this sample (`+3..=+40°C` and
    /// `2,000..=3,450 mV`, trickle pre-charge below `2,500 mV`; `None` or an open lead inhibits charging).
    pub const fn allow_charging(&self) -> bool {
        board_rak4631::LiFePO4ChargePolicy::new()
            .next(self.lifepo4_mv, self.temp_celsius)
            .1
            .gate_enabled()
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
    frame: Option<WireFrame>,
    raw: Vec<u8>,
}

/// Maximum consecutive SX1262 `DeviceFault` / SPI / PLL-lock errors before starving hardware WDT (`M-15`).
pub const MAX_CONSECUTIVE_RADIO_FAULTS: u8 = 5;

/// Upper bound on tracked journaled custody records (`N-6`); each tracked entry owns one distinct ring slot.
pub const MAX_JOURNALED_DTN_CUSTODY: usize = 256;

/// One `P0Sos` / `P1Verified` custody frame journaled into `QspiDtnRing` and not yet released (`N-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JournaledCustody {
    source: DestinationId,
    packet_id: u32,
    location: board_rak4631::DtnRecordLocation,
}

/// Hardware-independent async repeater & bounded `16 KiB` SRAM + `32 KiB` NOR-flash DTN mailbox task for `RAK4631 (nRF52840 + SX1262)`.
pub struct SolarRepeaterDaemon<SPI, NRST, BUSY, DIO1, DELAY> {
    pub radio: Sx1262Radio<SPI, NRST, BUSY, DIO1, DELAY>,
    pub router: MeshRouter,
    pub spilled_dtn_evictions: usize,
    tx_queue: Vec<ScheduledLoRaTx>,
    next_announce_due_ms: u64,
    prng_state: u64,
    consecutive_radio_faults: u8,
    /// Custody records released from flash with a verified tombstone (`N-6`).
    pub released_dtn_custody: usize,
    journaled_custody: Vec<JournaledCustody>,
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
        // pass the seed by reference to `from_seed_ref`, and zeroize all stack copies immediately!
        let mut prng_key = blake3::derive_key("cellfall.nrf52840.prng.v2", &device_hw_seed);
        let id = IdentityKeypair::from_seed_ref(&device_hw_seed);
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
            released_dtn_custody: 0,
            journaled_custody: Vec::with_capacity(32),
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

    /// Number of journaled custody records currently tracked for release (`N-6`).
    pub fn journaled_custody_count(&self) -> usize {
        self.journaled_custody.len()
    }

    fn is_journaled(&self, source: DestinationId, packet_id: u32) -> bool {
        self.journaled_custody
            .iter()
            .any(|j| j.source == source && j.packet_id == packet_id)
    }

    fn track_journaled(
        &mut self,
        source: DestinationId,
        packet_id: u32,
        location: board_rak4631::DtnRecordLocation,
    ) {
        self.journaled_custody
            .retain(|j| j.location.slot != location.slot);
        if self.journaled_custody.len() < MAX_JOURNALED_DTN_CUSTODY {
            self.journaled_custody.push(JournaledCustody {
                source,
                packet_id,
                location,
            });
        }
    }

    /// Stops tracking `(source, packet_id)` WITHOUT a tombstone: its flash copy stays restorable (`N-6`).
    fn untrack_journaled(&mut self, source: DestinationId, packet_id: u32) {
        self.journaled_custody
            .retain(|j| !(j.source == source && j.packet_id == packet_id));
    }

    /// Drops tracking for records that lived in a sector the ring just erased, so frames still in
    /// custody are journaled again on the next pass (`N-6`).
    fn forget_erased_sector(&mut self, erased_sector: Option<usize>) {
        if let Some(sector) = erased_sector {
            self.journaled_custody
                .retain(|j| j.location.sector() != sector);
        }
    }

    /// Restores un-released `CRC-32C`-verified DTN custody frames from non-volatile NOR flash (`QspiDtnRing`) into
    /// `self.router.dtn` in ascending `generation` order after a watchdog reset or brownout (`M-16`, `P2-31`, `NEW-FW-12`).
    /// Release-tombstoned slots are skipped (`N-6`). When `now_epoch_or_uptime_s < CALIBRATED_EPOCH_FLOOR_S` (e.g., `0`
    /// at uncalibrated MCU reset), the ring skips wall-clock flash expiry across resets (relying on 128-slot ring
    /// rotation + `N-6` `DeliveryAckReceipt` release tombstones) and stamps restored SRAM custody with `now_epoch_or_uptime_s`
    /// so continuous-uptime `72 h` SRAM TTL (`poll_timers`) remains aligned with the monotonic `RTC0` clock.
    pub fn recover_dtn_from_flash<B: board_rak4631::NorFlashBackend>(
        &mut self,
        ring: &board_rak4631::QspiDtnRing<B>,
        now_epoch_or_uptime_s: u64,
    ) -> usize {
        let mut restored = 0usize;
        for record in ring.recover_live_records(now_epoch_or_uptime_s) {
            let Ok(frame) = WireFrame::decode(&record.wire_frame) else {
                continue;
            };
            let (source, packet_id) = (frame.header.source, frame.header.packet_id);
            let (stored, evicted) = self.router.dtn.store_with_evicted(
                frame,
                now_epoch_or_uptime_s,
                DEFAULT_TTL_SECONDS,
            );
            for ev in &evicted {
                // An evicted frame keeps its own flash slot as the overflow copy; it is no longer released here.
                self.untrack_journaled(ev.header.source, ev.header.packet_id);
            }
            if stored {
                self.track_journaled(source, packet_id, record.location);
                restored += 1;
            }
        }
        restored
    }

    /// Keeps `QspiDtnRing` flash in step with SRAM custody (`M-16`, `P2-31`, `N-6`, `NEW-FW-12`):
    /// 1. `qspi_spill_queue` evictions are journaled as overflow copies (never tombstoned by this daemon).
    /// 2. Journaled `P0Sos` / `P1Verified` custody that is no longer in `router.dtn` (verified `DeliveryAck`
    ///    receipt or TTL expiry, checked with `DtnMailbox::get(packet_id)`) gets a release tombstone so it is
    ///    never reloaded after a reset. A `packet_id` still held for any source keeps its record (fail-safe).
    /// 3. Newly stored `P0Sos` / `P1Verified` custody frames are journaled and tracked by slot + generation.
    ///    When `now_s < CALIBRATED_EPOCH_FLOOR_S` (uncalibrated MCU clock), `expires_epoch_s` is recorded as `0`
    ///    so flash recovery explicitly skips wall-clock expiry until calibrated (`NEW-FW-12`).
    pub fn sync_dtn_to_flash<B: board_rak4631::NorFlashBackend>(
        &mut self,
        ring: &mut board_rak4631::QspiDtnRing<B>,
        now_s: u64,
    ) -> usize {
        let mut written = 0usize;
        let expires_s = if now_s >= mesh_core::wire::CALIBRATED_EPOCH_FLOOR_S {
            (now_s.saturating_add(DEFAULT_TTL_SECONDS)).min(u32::MAX as u64) as u32
        } else {
            0
        };

        while let Some(spilled) = self.router.qspi_spill_queue.pop_front() {
            self.spilled_dtn_evictions = self.spilled_dtn_evictions.saturating_add(1);
            let (source, packet_id) = (spilled.header.source, spilled.header.packet_id);
            if self.is_journaled(source, packet_id) {
                // Already in flash: its record becomes the overflow copy and stays restorable.
                self.untrack_journaled(source, packet_id);
                continue;
            }
            if let Ok(raw) = spilled.encode() {
                let outcome = ring.append_record(spilled.header.qos as u8, expires_s, &raw);
                self.forget_erased_sector(outcome.erased_sector);
                if outcome.record.is_some() {
                    written += 1;
                }
            }
        }

        let mut idx = 0usize;
        while idx < self.journaled_custody.len() {
            let entry = self.journaled_custody[idx];
            if self.router.dtn.get(entry.packet_id).is_some() {
                idx += 1;
                continue;
            }
            // `Failed` leaves the record restorable (fail-safe); it is untracked so the release is not retried forever.
            if ring.release_slot(entry.location) == board_rak4631::DtnReleaseOutcome::Released {
                self.released_dtn_custody = self.released_dtn_custody.saturating_add(1);
            }
            self.journaled_custody.swap_remove(idx);
        }

        for entry_frame in self.router.dtn.snapshot_priority_frames(32) {
            let (source, packet_id) = (entry_frame.header.source, entry_frame.header.packet_id);
            if self.is_journaled(source, packet_id) {
                continue;
            }
            if self.journaled_custody.len() >= MAX_JOURNALED_DTN_CUSTODY {
                break;
            }
            if let Ok(raw) = entry_frame.encode() {
                let outcome = ring.append_record(entry_frame.header.qos as u8, expires_s, &raw);
                self.forget_erased_sector(outcome.erased_sector);
                if let Some(location) = outcome.record {
                    self.track_journaled(source, packet_id, location);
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

    #[cfg(test)]
    fn enqueue_lora_tx(&mut self, due_ms: u64, qos: QoSClass, raw: Vec<u8>) {
        let parsed = WireFrame::decode(&raw).ok();
        self.enqueue_lora_tx_with_frame(due_ms, qos, parsed, raw);
    }

    fn enqueue_lora_tx_with_frame(
        &mut self,
        due_ms: u64,
        qos: QoSClass,
        frame: Option<WireFrame>,
        raw: Vec<u8>,
    ) {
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
            frame,
            raw,
        });
    }

    /// Transmits all queued LoRa frames whose `due_ms <= now_ms`, applying random `50..=400 ms`
    /// backoff on `ChannelBusyCadDetected` (`5x` for `P0Sos`, `3x` for `P1..P3`, `P2-21`), and notifies
    /// `self.router.notify_tx_done` at physical `IRQ_TX_DONE` completion (`C-1`).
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
                    if let Some(ref tx_frame) = item.frame {
                        let toa_ms = (self
                            .router
                            .airtime
                            .modulation
                            .time_on_air_us(item.raw.len())
                            + 999)
                            / 1000;
                        self.router.notify_tx_done(
                            tx_frame,
                            Millis::from_ms(now_ms.saturating_add(toa_ms)),
                        );
                    }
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
                        let qos = out_f.header.qos;
                        self.enqueue_lora_tx_with_frame(due_ms, qos, Some(out_f), raw);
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
    use crate::board_rak4631::test_support::{MockNorFlash, MockPin};
    use crate::board_rak4631::*;
    use core::convert::Infallible;
    use embedded_hal_async::spi::Operation;
    use hal_sx1262::{opcodes, IRQ_CAD_DETECTED, IRQ_CAD_DONE, IRQ_TX_DONE};
    use mesh_core::dtn::DeliveryAckReceipt;
    use mesh_core::wire::{FrameFlags, FrameType};

    /// Calibrated wall-clock origination time used by the custody tests (`M-16`, `N-6`).
    const CUSTODY_T0_S: u64 = 1_800_000_000;
    /// Seed of the custody frame's destination identity (signs the `DeliveryAck` receipt, `B-03`).
    const CUSTODY_DEST_SEED: [u8; 32] = [0x77; 32];

    #[derive(Default, Clone, Copy)]
    struct MockDelay;
    impl DelayNs for MockDelay {
        fn delay_ns(&mut self, _ns: u32) {}
    }

    struct CadMockSpi {
        cad_busy_calls_remaining: usize,
        last_cmd: u8,
        tx_sent: usize,
        device_errors: u16,
        last_tx_payload: Vec<u8>,
    }
    impl embedded_hal_async::spi::ErrorType for CadMockSpi {
        type Error = Infallible;
    }
    impl SpiDevice for CadMockSpi {
        async fn transaction(
            &mut self,
            operations: &mut [Operation<'_, u8>],
        ) -> Result<(), Infallible> {
            let mut capture_next_write_buf = false;
            for op in operations {
                match op {
                    Operation::Write(w) => {
                        if capture_next_write_buf {
                            self.last_tx_payload = w.to_vec();
                            capture_next_write_buf = false;
                        } else if let Some(&cmd) = w.first() {
                            self.last_cmd = cmd;
                            if cmd == opcodes::SET_TX {
                                self.tx_sent += 1;
                            } else if cmd == opcodes::WRITE_BUFFER {
                                if w.len() > 2 {
                                    self.last_tx_payload = w[2..].to_vec();
                                } else {
                                    capture_next_write_buf = true;
                                }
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

    type TestDaemon = SolarRepeaterDaemon<CadMockSpi, MockPin, MockPin, MockPin, MockDelay>;

    fn block_on_sync<F: core::future::Future>(fut: F) -> F::Output {
        let waker = core::task::Waker::noop();
        let mut ctx = core::task::Context::from_waker(waker);
        let mut pinned = core::pin::pin!(fut);
        match pinned.as_mut().poll(&mut ctx) {
            core::task::Poll::Ready(v) => v,
            core::task::Poll::Pending => panic!("mock future must resolve synchronously"),
        }
    }

    fn test_daemon(
        seed: [u8; 32],
        alias: &str,
        cad_busy_calls: usize,
        device_errors: u16,
        region: RfRegion,
    ) -> TestDaemon {
        SolarRepeaterDaemon::new_with_delay(
            seed,
            alias,
            CadMockSpi {
                cad_busy_calls_remaining: cad_busy_calls,
                last_cmd: 0,
                tx_sent: 0,
                device_errors,
                last_tx_payload: Vec::new(),
            },
            MockPin::default(),
            MockPin::default(),
            MockPin::default(),
            MockDelay,
            region,
        )
    }

    /// EU868 repeater whose first two CAD probes report a busy channel (`P2-21`).
    fn eu868_cad_busy_daemon() -> TestDaemon {
        test_daemon([0x33; 32], "SOLAR-TEST", 2, 0, RfRegion::Eu868)
    }

    /// Repeater with a persistent SX1262 `PLL_LOCK_ERR` (`1 << 6`, `M-15`).
    fn wedged_pll_daemon() -> TestDaemon {
        test_daemon([0x44; 32], "WEDGED-TEST", 0, 1 << 6, RfRegion::Us915)
    }

    /// Fresh repeater after an MCU reset: empty SRAM DTN mailbox (`M-16`).
    fn rebooted_daemon() -> TestDaemon {
        test_daemon([0x33; 32], "SOLAR-TEST", 0, 0, RfRegion::Us915)
    }

    /// Queues one `P0Sos` frame due at `180 ms` and flushes at each of `flush_times_ms`, returning the last result.
    fn flush_p0_frame_due_at_180ms(daemon: &mut TestDaemon, flush_times_ms: &[u64]) -> usize {
        daemon.enqueue_lora_tx(180, QoSClass::P0Sos, alloc::vec![0xAA; 64]);
        let mut sent = 0;
        for &t in flush_times_ms {
            sent = block_on_sync(daemon.flush_due_lora_tx(t)).unwrap();
        }
        sent
    }

    /// Polls radio health `polls` times and returns the last verdict.
    fn poll_health_times(daemon: &mut TestDaemon, polls: u8) -> bool {
        let mut healthy = daemon.radio_healthy();
        for _ in 0..polls {
            healthy = block_on_sync(daemon.poll_radio_health());
        }
        healthy
    }

    /// Originates one `P0Sos` `REQ_ACK` unicast into DTN custody (`M-16`).
    fn originate_p0_custody(daemon: &mut TestDaemon) {
        let dst = IdentityKeypair::from_seed(CUSTODY_DEST_SEED).destination_id();
        let _ = daemon.router.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst,
            b"BROWNOUT SURVIVING P0 SOS".to_vec(),
            CUSTODY_T0_S,
        );
    }

    /// Daemon holding one `P0Sos` custody frame that is already journaled into a 2-sector ring.
    fn journaled_custody() -> (TestDaemon, QspiDtnRing<MockNorFlash>) {
        let mut daemon = eu868_cad_busy_daemon();
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(2)); // 2 x 4 KiB sectors = 32 slots
        originate_p0_custody(&mut daemon);
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S);
        (daemon, ring)
    }

    /// Releases the journaled custody frame with a destination-signed `DeliveryAck` receipt (`B-03`).
    fn acknowledge_custody(daemon: &mut TestDaemon) {
        let stored = daemon.router.dtn.snapshot_priority_frames(1);
        let receipt = DeliveryAckReceipt::sign_for_frame(
            &IdentityKeypair::from_seed(CUSTODY_DEST_SEED),
            &stored[0],
        );
        assert!(daemon.router.dtn.acknowledge_verified(&receipt));
    }

    /// Simulated brownout mid-write on slot 1 (corrupted partial header bytes).
    fn tear_slot_one(ring: &mut QspiDtnRing<MockNorFlash>) {
        let mut torn = [0xFFu8; QspiDtnSlot::SLOT_BYTES];
        torn[0..6].copy_from_slice(&[0xCF, 0xD8, 40, 0, 0, 0]);
        assert!(ring.backend.program_slot(1, &torn));
    }

    /// MCU reset model: remount the ring and recover into a brand-new daemon.
    fn reboot_and_recover(
        ring: QspiDtnRing<MockNorFlash>,
        boot_epoch_s: u64,
    ) -> (TestDaemon, usize) {
        let remounted = QspiDtnRing::mount(ring.backend);
        let mut rebooted = rebooted_daemon();
        let restored = rebooted.recover_dtn_from_flash(&remounted, boot_epoch_s);
        (rebooted, restored)
    }

    // ---- P2-08 telemetry predicates ----

    #[test]
    fn missing_vbat_reading_inhibits_cold_start_charging() {
        let faulted = SolarTelemetry {
            lifepo4_mv: None,
            solar_input_mv: 5100,
            temp_celsius: 22,
        };
        assert!(!faulted.allow_charging());
    }

    #[test]
    fn missing_vbat_reading_does_not_shed_traffic() {
        let faulted = SolarTelemetry {
            lifepo4_mv: None,
            solar_input_mv: 5100,
            temp_celsius: 22,
        };
        assert!(!faulted.critical_reserve_mode());
    }

    #[test]
    fn cold_start_charging_allowed_at_resume_threshold() {
        let at_resume = SolarTelemetry {
            lifepo4_mv: Some(LIFEPO4_CHARGE_RESUME_MV),
            solar_input_mv: 5100,
            temp_celsius: 22,
        };
        assert!(at_resume.allow_charging());
    }

    #[test]
    fn cold_start_charging_inhibited_inside_hysteresis_band() {
        let in_band = SolarTelemetry {
            lifepo4_mv: Some(LIFEPO4_CHARGE_RESUME_MV + 1),
            solar_input_mv: 5100,
            temp_celsius: 22,
        };
        assert!(!in_band.allow_charging());
    }

    // ---- P2-21 scheduled LoRa TX queue and CAD backoff ----

    #[test]
    fn radio_tx_counter_starts_at_zero_with_empty_queue() {
        // Verify non-vacuous `radio_tx_count_for_test` starts at 0 even when `tx_queue` IS empty!
        assert_eq!(eu868_cad_busy_daemon().radio_tx_count_for_test(), 0);
    }

    #[test]
    fn eu868_daemon_uses_etsi_g3_airtime_region() {
        assert_eq!(
            eu868_cad_busy_daemon().router.airtime.region,
            mesh_core::airtime::RegulatoryRegion::Eu868EtsiG3
        );
    }

    #[test]
    fn boot_announce_jitter_within_500_to_8500_ms() {
        assert!((500..=8_500).contains(&eu868_cad_busy_daemon().next_announce_due_ms));
    }

    #[test]
    fn frame_not_yet_due_is_not_transmitted() {
        let mut daemon = eu868_cad_busy_daemon();
        assert_eq!(flush_p0_frame_due_at_180ms(&mut daemon, &[100]), 0);
        assert_eq!(daemon.radio_tx_count_for_test(), 0);
    }

    #[test]
    fn busy_cad_defers_due_frame_without_transmitting() {
        let mut daemon = eu868_cad_busy_daemon();
        assert_eq!(flush_p0_frame_due_at_180ms(&mut daemon, &[100, 180]), 0);
        assert_eq!(daemon.pending_lora_tx_count(), 1);
        assert_eq!(daemon.radio_tx_count_for_test(), 0);
    }

    #[test]
    fn second_busy_cad_keeps_frame_queued() {
        let mut daemon = eu868_cad_busy_daemon();
        assert_eq!(
            flush_p0_frame_due_at_180ms(&mut daemon, &[100, 180, 650]),
            0
        );
        assert_eq!(daemon.pending_lora_tx_count(), 1);
    }

    #[test]
    fn frame_transmits_once_cad_reports_clear_channel() {
        let mut daemon = eu868_cad_busy_daemon();
        assert_eq!(
            flush_p0_frame_due_at_180ms(&mut daemon, &[100, 180, 650, 1_200]),
            1
        );
        assert_eq!(daemon.pending_lora_tx_count(), 0);
        assert_eq!(daemon.radio_tx_count_for_test(), 1);
    }

    // ---- M-15 radio health / WDT starvation ----

    #[test]
    fn fresh_daemon_reports_radio_healthy() {
        assert!(eu868_cad_busy_daemon().radio_healthy());
    }

    #[test]
    fn wedged_pll_stays_healthy_through_fourth_consecutive_fault() {
        let mut daemon = wedged_pll_daemon();
        for _ in 0..MAX_CONSECUTIVE_RADIO_FAULTS - 1 {
            assert!(block_on_sync(daemon.poll_radio_health()));
        }
    }

    #[test]
    fn wedged_pll_marks_radio_unhealthy_on_fifth_consecutive_fault() {
        let mut daemon = wedged_pll_daemon();
        assert!(
            !poll_health_times(&mut daemon, MAX_CONSECUTIVE_RADIO_FAULTS),
            "M-15: 5th consecutive SX1262 DeviceFault must mark radio unhealthy to starve WDT"
        );
    }

    #[test]
    fn wedged_pll_radio_healthy_stays_false_after_threshold() {
        let mut daemon = wedged_pll_daemon();
        let _ = poll_health_times(&mut daemon, MAX_CONSECUTIVE_RADIO_FAULTS);
        assert!(!daemon.radio_healthy());
    }

    // ---- M-16 / P2-31 QspiDtnRing brownout recovery ----

    #[test]
    fn p0_custody_journals_one_record_to_flash() {
        let mut daemon = eu868_cad_busy_daemon();
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(2));
        originate_p0_custody(&mut daemon);
        assert_eq!(daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S), 1);
    }

    #[test]
    fn torn_slot_after_custody_record_does_not_advance_generation() {
        let (_daemon, mut ring) = journaled_custody();
        tear_slot_one(&mut ring);
        assert_eq!(QspiDtnRing::mount(ring.backend).next_generation(), 2);
    }

    #[test]
    fn rebooted_daemon_starts_with_empty_mailbox() {
        assert_eq!(rebooted_daemon().router.dtn.len(), 0);
    }

    #[test]
    fn p0_custody_survives_brownout_via_qspi_ring() {
        let (_daemon, mut ring) = journaled_custody();
        tear_slot_one(&mut ring);
        let (_rebooted, restored) = reboot_and_recover(ring, CUSTODY_T0_S + 120);
        assert_eq!(restored, 1, "M-16: P0Sos custody must survive MCU brownout/reset via QspiDtnRing");
    }

    #[test]
    fn recovered_custody_lands_in_sram_mailbox() {
        let (_daemon, mut ring) = journaled_custody();
        tear_slot_one(&mut ring);
        let (rebooted, _) = reboot_and_recover(ring, CUSTODY_T0_S + 120);
        assert_eq!(rebooted.router.dtn.len(), 1);
    }

    // ---- N-6 release tombstones ----

    #[test]
    fn verified_receipt_release_tombstones_journaled_custody() {
        let (mut daemon, mut ring) = journaled_custody();
        acknowledge_custody(&mut daemon);
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S + 30);
        assert_eq!(daemon.released_dtn_custody, 1);
    }

    #[test]
    fn released_custody_does_not_reload_after_remount() {
        let (mut daemon, mut ring) = journaled_custody();
        acknowledge_custody(&mut daemon);
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S + 30);
        let (rebooted, restored) = reboot_and_recover(ring, 7);
        assert_eq!((restored, rebooted.router.dtn.len()), (0, 0));
    }

    #[test]
    fn unreleased_custody_still_reloads_after_remount() {
        let (mut daemon, mut ring) = journaled_custody();
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S + 30);
        let (rebooted, restored) = reboot_and_recover(ring, 7);
        assert_eq!((restored, rebooted.router.dtn.len()), (1, 1));
    }

    #[test]
    fn custody_expired_out_of_mailbox_is_tombstoned() {
        let (mut daemon, mut ring) = journaled_custody();
        let after_ttl = CUSTODY_T0_S + DEFAULT_TTL_SECONDS + 1;
        daemon.router.dtn.prune_expired(after_ttl);
        let _ = daemon.sync_dtn_to_flash(&mut ring, after_ttl);
        let (_rebooted, restored) = reboot_and_recover(ring, 7);
        assert_eq!(restored, 0);
    }

    #[test]
    fn release_survives_torn_tombstone_program_via_spare_region() {
        let (mut daemon, mut ring) = journaled_custody();
        acknowledge_custody(&mut daemon);
        ring.backend.torn_program_byte_limit = Some(QspiDtnSlot::TOMBSTONE_REGION_OFFSETS[0] + 3);
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S + 30);
        let (_rebooted, restored) = reboot_and_recover(ring, 7);
        assert_eq!(restored, 0);
    }

    #[test]
    fn released_custody_is_no_longer_tracked() {
        let (mut daemon, mut ring) = journaled_custody();
        assert_eq!(daemon.journaled_custody_count(), 1);
        acknowledge_custody(&mut daemon);
        let _ = daemon.sync_dtn_to_flash(&mut ring, CUSTODY_T0_S + 30);
        assert_eq!(daemon.journaled_custody_count(), 0);
    }

    #[test]
    fn recovered_custody_is_tracked_for_later_release() {
        let (_daemon, ring) = journaled_custody();
        let (rebooted, _) = reboot_and_recover(ring, 7);
        assert_eq!(rebooted.journaled_custody_count(), 1);
    }

    #[test]
    fn custody_released_after_reboot_does_not_reload_again() {
        let (_daemon, ring) = journaled_custody();
        let remounted = QspiDtnRing::mount(ring.backend);
        let mut rebooted = rebooted_daemon();
        let _ = rebooted.recover_dtn_from_flash(&remounted, 0);
        let mut ring = remounted;
        acknowledge_custody(&mut rebooted);
        let _ = rebooted.sync_dtn_to_flash(&mut ring, 60);
        let (_second_boot, restored) = reboot_and_recover(ring, 0);
        assert_eq!(restored, 0);
    }

    #[test]
    fn new_fw12_uncalibrated_clock_stamps_zero_flash_expiry_and_preserves_uptime_ttl() {
        let mut daemon = rebooted_daemon();
        let mut ring = QspiDtnRing::mount(MockNorFlash::new(2));
        let dst = IdentityKeypair::from_seed(CUSTODY_DEST_SEED).destination_id();
        let _ = daemon.router.originate_frame(
            QoSClass::P0Sos,
            FrameType::UnicastData,
            FrameFlags(FrameFlags::REQ_ACK),
            dst,
            b"UNCALIBRATED CLOCK P0 SOS".to_vec(),
            42, // Uncalibrated MCU uptime (< 1_700_000_000)
        );
        assert_eq!(daemon.sync_dtn_to_flash(&mut ring, 42), 1);
        let live = ring.recover_live_records(0);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].expires_epoch_s, 0);

        let (mut rebooted, restored) = reboot_and_recover(ring, 0);
        assert_eq!(restored, 1);
        // Continuous-uptime SRAM TTL expires cleanly after `DEFAULT_TTL_SECONDS + 1` of monotonic RTC0 uptime.
        rebooted.router.dtn.prune_expired(DEFAULT_TTL_SECONDS + 1);
        assert_eq!(rebooted.router.dtn.len(), 0);
    }

    #[test]
    fn c1_tx_done_notification_anchors_neighbor_challenge_rtt_window() {
        let run_with_response_at = |resp_time_ms: u64| -> bool {
            let mut daemon = rebooted_daemon();
            let peer_kp = IdentityKeypair::from_seed([0x61; 32]);
            let peer_ann_payload =
                AnnouncePayload::sign_new(&peer_kp, AnnouncePayload::CAP_REPEATER, 1, 0, "PEER");
            let mut peer_ann = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::Announce,
                8,
                FrameFlags::NONE,
                0,
                DestinationId::BROADCAST,
                peer_kp.destination_id(),
                7,
                peer_ann_payload.encode(),
            )
            .unwrap();
            peer_ann
                .attach_micro_pow(daemon.router.pow_difficulty_bits)
                .unwrap();

            let mut ble_egress = Vec::new();
            let actions = daemon.router.handle_incoming(
                IFACE_LORA_SUBGHZ,
                None,
                8,
                peer_ann,
                Millis::from_ms(1_000),
            );
            daemon.stage_actions(1_000, actions, &mut ble_egress);
            assert_eq!(daemon.pending_lora_tx_count(), 1);

            // Flush scheduled NeighborChallenge at t = 15_000 ms -> TX_DONE (~15_265 ms) tightens window to 373 ms!
            let sent = block_on_sync(daemon.flush_due_lora_tx(15_000)).unwrap();
            assert_eq!(sent, 1);

            let chal_frame = WireFrame::decode(&daemon.radio.spi().last_tx_payload)
                .expect("captured SX1262 NeighborChallenge frame");
            let chal = mesh_core::crypto::NeighborChallengePayload::decode(
                chal_frame.payload_without_pow(),
            )
            .expect("valid NeighborChallengePayload");
            let resp_payload = mesh_core::crypto::NeighborResponsePayload::sign_new(
                &peer_kp,
                &chal.nonce,
                daemon.router.local_id(),
                0,
            );
            let resp = WireFrame::new(
                QoSClass::P1Verified,
                FrameType::NeighborResponse,
                1,
                FrameFlags::NONE,
                0,
                daemon.router.local_id(),
                peer_kp.destination_id(),
                9,
                resp_payload.encode(),
            )
            .unwrap();
            let _ = daemon.router.handle_incoming(
                IFACE_LORA_SUBGHZ,
                None,
                8,
                resp,
                Millis::from_ms(resp_time_ms),
            );
            daemon
                .router
                .lookup_route(&peer_kp.destination_id(), resp_time_ms / 1000)
                .is_some()
        };

        // Honest 1-hop response ~300 ms after TX_DONE (`15_565 ms <= 15_265 + 373`) installs the verified 1-hop route:
        assert!(run_with_response_at(15_565));
        // Relayedwormhole response ~900 ms after TX_DONE (`16_165 ms`, inside old 1,400 ms grace, outside 373 ms C-1 grace) is rejected:
        assert!(!run_with_response_at(16_165));
    }

    impl<DELAY: DelayNs> SolarRepeaterDaemon<CadMockSpi, MockPin, MockPin, MockPin, DELAY> {
        fn radio_tx_count_for_test(&self) -> usize {
            self.radio.spi().tx_sent
        }
    }
}
