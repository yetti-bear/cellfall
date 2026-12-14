use alloc::collections::BTreeMap;

use crate::wire::{DestinationId, QoSClass};
use crate::TransportClass;

/// Notice check: look closely at `EMERGENCY_WORDLIST` above - all entries must be lowercase!
/// (We'll verify in unit tests too.)

/// Standard US915 / sub-GHz LoRa radio presets for Semtech SX1262.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoRaModulation {
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    pub coding_rate_denom: u8, // 5 = CR 4/5 .. 8 = CR 4/8
    pub preamble_symbols: u16,
    pub low_data_rate_opt: bool,
}

impl LoRaModulation {
    /// Urban high-density preset (`250 kHz`, `SF9`, `CR 4/5`, ~3.5 kbps, ~95ms per 120B frame).
    pub const URBAN_SF9_250K: Self = Self {
        bandwidth_hz: 250_000,
        spreading_factor: 9,
        coding_rate_denom: 5,
        preamble_symbols: 8,
        low_data_rate_opt: false,
    };

    /// Sparse/long-range preset (`250 kHz`, `SF11`, `CR 4/5`, ~1.07 kbps, ~315ms per 120B frame).
    pub const LONGRANGE_SF11_250K: Self = Self {
        bandwidth_hz: 250_000,
        spreading_factor: 11,
        coding_rate_denom: 5,
        preamble_symbols: 12,
        low_data_rate_opt: false,
    };

    /// FCC Part 15.247 wide-channel DTS preset (`500 kHz`, `SF9`, `CR 4/5`, ~7.0 kbps, 16-sym preamble for RX duty-cycle lock).
    pub const DTS_SF9_500K: Self = Self {
        bandwidth_hz: 500_000,
        spreading_factor: 9,
        coding_rate_denom: 5,
        preamble_symbols: 16,
        low_data_rate_opt: false,
    };

    /// Exact integer Semtech SX1262 Time-on-Air (`ToA`) calculation in microseconds.
    pub const fn time_on_air_us(&self, payload_bytes: usize) -> u64 {
        let sf = self.spreading_factor as u64;
        let bw = self.bandwidth_hz as u64;
        if bw == 0 || sf < 5 || sf > 12 {
            return 0;
        }
        // Symbol duration in microseconds: (2^SF * 1_000_000) / BW
        let t_sym_us = ((1u64 << sf) * 1_000_000) / bw;

        // Preamble duration: (N_preamble + 4.25) * T_sym
        let t_preamble_us =
            (self.preamble_symbols as u64 * t_sym_us) + ((425 * t_sym_us) / 100);

        // Semtech SX1262 datasheet Eq 6.1.4 (Explicit Header H=0, CRC=1):
        // num = 8*PL - 4*SF + 28 + 16
        let de = if self.low_data_rate_opt || t_sym_us >= 16_384 {
            1i64
        } else {
            0i64
        };
        let num = (8 * payload_bytes as i64) - (4 * sf as i64) + 28 + 16;
        let denom = 4 * (sf as i64 - 2 * de);
        let payload_blocks = if num <= 0 || denom <= 0 {
            0u64
        } else {
            ((num + denom - 1) / denom) as u64
        };
        let n_payload_symbols = 8 + payload_blocks * (self.coding_rate_denom as u64);
        t_preamble_us + (n_payload_symbols * t_sym_us)
    }
}

/// Recommends `URBAN_SF9_250K` vs `LONGRANGE_SF11_250K` with hysteresis so dense cities
/// gain 3.4x airtime capacity while sparse rural/edge nodes automatically stretch range.
pub fn recommend_lora_profile(
    current: LoRaModulation,
    active_neighbors: usize,
    median_snr_db: i8,
) -> LoRaModulation {
    if active_neighbors >= 5 && median_snr_db >= -8 {
        LoRaModulation::URBAN_SF9_250K
    } else if active_neighbors <= 2 || median_snr_db <= -13 {
        LoRaModulation::LONGRANGE_SF11_250K
    } else {
        current
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AirtimeDecision {
    Admitted { toa_us: u64 },
    DroppedDiscoveryCapExceeded,
    DroppedQoSCongestion { util_pct: u8 },
    DroppedOriginRateLimit,
}

/// Sliding 60-second rolling channel utilization estimator & 4-tier Emergency QoS token-bucket gate.
#[derive(Debug, Clone)]
pub struct AirtimeController {
    pub modulation: LoRaModulation,
    /// 60 x 1-second buckets recording total RX + TX busy microseconds on the RF channel.
    buckets_us: [u64; 60],
    bucket_epochs: [u64; 60],
    /// Token bucket for `ANNOUNCE` discovery frames (hard-capped at 2% = 20,000 us/s).
    announce_tokens_us: u64,
    last_announce_refill_s: u64,
    /// Per-SourceId TX airtime spent in the current 10-second fairness window.
    origin_window_s: u64,
    origin_spent_us: BTreeMap<DestinationId, u64>,
}

impl AirtimeController {
    pub const ANNOUNCE_RATE_US_PER_SEC: u64 = 20_000; // Strict 2.0% long-term average (20ms/s)
    pub const ANNOUNCE_MAX_BURST_US: u64 = 1_600_000; // Holds ~3 SF9 announces or 1 SF11 announce
    /// Single origin cannot consume more than 1.8s of LoRa TX every 10s (18% cap per sender).
    pub const MAX_ORIGIN_US_PER_10S: u64 = 1_800_000;

    pub fn new(modulation: LoRaModulation) -> Self {
        Self {
            modulation,
            buckets_us: [0; 60],
            bucket_epochs: [u64::MAX; 60],
            announce_tokens_us: Self::ANNOUNCE_MAX_BURST_US,
            last_announce_refill_s: 0,
            origin_window_s: 0,
            origin_spent_us: BTreeMap::new(),
        }
    }

    /// Record observed RF RX airtime from neighbors so local QoS responds to true shared channel load.
    pub fn record_rx_bytes(&mut self, wire_bytes: usize, now_s: u64) {
        let toa = self.modulation.time_on_air_us(wire_bytes);
        self.add_busy_us(toa, now_s);
    }

    fn add_busy_us(&mut self, us: u64, now_s: u64) {
        let idx = (now_s % 60) as usize;
        if self.bucket_epochs[idx] != now_s {
            self.bucket_epochs[idx] = now_s;
            self.buckets_us[idx] = 0;
        }
        self.buckets_us[idx] = self.buckets_us[idx].saturating_add(us);
    }

    /// Rolling 60-second channel utilization percentage (`0..=100`).
    pub fn channel_utilization_pct(&self, now_s: u64) -> u8 {
        let mut total_us = 0u64;
        for i in 0..60 {
            if self.bucket_epochs[i] != u64::MAX && now_s.saturating_sub(self.bucket_epochs[i]) < 60
            {
                total_us = total_us.saturating_add(self.buckets_us[i]);
            }
        }
        let pct = (total_us * 100) / 60_000_000;
        pct.min(100) as u8
    }

    fn refill_announce_tokens(&mut self, now_s: u64) {
        if now_s > self.last_announce_refill_s {
            let elapsed = now_s - self.last_announce_refill_s;
            let added = elapsed.saturating_mul(Self::ANNOUNCE_RATE_US_PER_SEC);
            self.announce_tokens_us =
                (self.announce_tokens_us.saturating_add(added)).min(Self::ANNOUNCE_MAX_BURST_US);
            self.last_announce_refill_s = now_s;
        }
    }

    /// Gate `ANNOUNCE` discovery frames strictly under the 2% airtime token bucket.
    pub fn try_admit_announce(&mut self, wire_bytes: usize, now_s: u64) -> AirtimeDecision {
        self.refill_announce_tokens(now_s);
        let toa_us = self.modulation.time_on_air_us(wire_bytes);
        let util_pct = self.channel_utilization_pct(now_s);
        if util_pct >= 25 {
            return AirtimeDecision::DroppedQoSCongestion { util_pct };
        }
        if self.announce_tokens_us < toa_us {
            return AirtimeDecision::DroppedDiscoveryCapExceeded;
        }
        self.announce_tokens_us -= toa_us;
        self.add_busy_us(toa_us, now_s);
        AirtimeDecision::Admitted { toa_us }
    }

    /// Gate data/SOS/voice transmissions according to TransportClass, QoSClass, and per-origin fairness.
    pub fn try_admit_tx(
        &mut self,
        transport: TransportClass,
        qos: QoSClass,
        origin: DestinationId,
        wire_bytes: usize,
        now_s: u64,
    ) -> AirtimeDecision {
        if transport != TransportClass::SubGhzNarrow {
            // BLE, Wi-Fi P2P, HaLow, and Wormhole links do not consume shared 915 MHz LoRa airtime.
            return AirtimeDecision::Admitted { toa_us: 500 };
        }

        let util_pct = self.channel_utilization_pct(now_s);
        let ceiling_pct = match qos {
            QoSClass::P0Sos => 35,
            QoSClass::P1Verified => 25,
            QoSClass::P2Public => 18,
            QoSClass::P3Bulk => 10,
        };
        if util_pct >= ceiling_pct {
            return AirtimeDecision::DroppedQoSCongestion { util_pct };
        }

        // Per-origin 10-second fairness window (exempting P0 life-safety SOS).
        let win = now_s / 10;
        if win != self.origin_window_s {
            self.origin_window_s = win;
            self.origin_spent_us.clear();
        }
        let toa_us = self.modulation.time_on_air_us(wire_bytes);
        if qos != QoSClass::P0Sos {
            let spent = self.origin_spent_us.get(&origin).copied().unwrap_or(0);
            if spent.saturating_add(toa_us) > Self::MAX_ORIGIN_US_PER_10S {
                return AirtimeDecision::DroppedOriginRateLimit;
            }
            self.origin_spent_us.insert(origin, spent + toa_us);
        }

        self.add_busy_us(toa_us, now_s);
        AirtimeDecision::Admitted { toa_us }
    }
}
