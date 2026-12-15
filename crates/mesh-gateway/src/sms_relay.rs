use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};

use mesh_core::crypto::{
    compute_destination_id, normalize_e164_phone, DEFAULT_SMS_POW_BITS, SMS_POW_DOMAIN,
};
use mesh_core::wire::DestinationId;
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const MAX_SMS_PER_HOUR: usize = 3;
pub const MAX_SMS_PER_CONN_PER_HOUR: usize = 3;
pub const MAX_PER_PHONE_PER_HOUR: usize = 4;
pub const MAX_GLOBAL_SMS_PER_HOUR: usize = 60;
/// BLAKE3 Micro-PoW difficulty required on every `tx_sms_relay` request: `18` bits over the
/// `"cellfall.sms.pow.v1"` transcript (`H-3`, `P-16`). The frame-level public PoW stays at `16` bits.
pub const SMS_RELAY_POW_BITS: u8 = DEFAULT_SMS_POW_BITS;
/// Hourly SMS cap per client network — IPv4 `/32`, IPv6 `/64` — counting dispatched and in-flight
/// requests, checked before any quota is recorded (`H-3`).
pub const MAX_SMS_PER_IP_PER_HOUR: usize = 4;
/// Hard cap on client networks tracked for `MAX_SMS_PER_IP_PER_HOUR`; a new network fails closed
/// while the map is full of live entries (`H-3`).
pub const MAX_TRACKED_SMS_CLIENT_NETS: usize = 4096;
/// Lifetime of the per-network reservation taken when a request is prepared and released or
/// committed after carrier dispatch; longer than the `8 s` carrier timeout (`H-3`).
pub const SMS_CLIENT_NET_RESERVATION_TTL_SECONDS: u64 = 60;
/// IPv6 prefix length that keys every per-client limit (`H-3`, `H-5`); IPv4 is keyed per `/32`.
pub const CLIENT_IPV6_PREFIX_BITS: u32 = 64;
pub const MAX_GSM7_SEPTETS: usize = 160;
pub const MAX_UCS2_CODE_UNITS: usize = 70;
pub const REPLY_CODE_TTL_SECONDS: u64 = 24 * 3600;
pub const REPLAY_CACHE_TTL_SECONDS: u64 = 600;
pub const NEW_IDENTITY_MATURITY_SECONDS: u64 = 600;
/// Hard cap on tracked verified identities so remote callers can NEVER grow RSS unboundedly (`H-4`).
pub const MAX_TRACKED_IDENTITIES: usize = 4096;
const MAX_OUTBOX_LOG_ENTRIES: usize = 512;
const MAX_REPLAY_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmsEncoding {
    Gsm7 { septets: usize },
    Ucs2 { code_units: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundSmsRecord {
    pub reply_code: u32,
    pub from_node: String,
    pub to_phone: String,
    pub formatted_sms: String,
    pub gsm7_septets: usize,
    pub encoding: SmsEncoding,
    pub timestamp_s: u64,
}

#[derive(Debug, Clone)]
struct ReplyRouteEntry {
    destination: DestinationId,
    expected_phone_digits: String,
    expires_at_s: u64,
}

/// Normalizes a client address to the key used by every per-client limit (`H-3`, `H-5`):
/// IPv4 stays `/32`, an IPv4-mapped IPv6 address is keyed as its IPv4 `/32`, and any other IPv6
/// address is truncated to its `/64` prefix so one subnet cannot rotate interface identifiers.
pub fn client_net_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let prefix_mask = u128::MAX << (128 - CLIENT_IPV6_PREFIX_BITS);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & prefix_mask))
        }
    }
}

/// Dispatched and in-flight SMS timestamps for one client network (`H-3`).
#[derive(Debug, Clone, Default)]
struct ClientNetSmsUsage {
    dispatched_s: Vec<u64>,
    reserved_s: Vec<u64>,
}

impl ClientNetSmsUsage {
    fn prune(&mut self, now_s: u64) {
        self.dispatched_s
            .retain(|&ts| now_s.saturating_sub(ts) < 3600);
        self.reserved_s
            .retain(|&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
    }

    fn in_use(&self) -> usize {
        self.dispatched_s.len() + self.reserved_s.len()
    }

    fn is_empty(&self) -> bool {
        self.dispatched_s.is_empty() && self.reserved_s.is_empty()
    }

    /// Drops the reservation taken at `reserved_at_s`; an already-expired reservation no longer counts.
    fn take_reservation(&mut self, reserved_at_s: u64) {
        if let Some(pos) = self.reserved_s.iter().position(|&ts| ts == reserved_at_s) {
            self.reserved_s.remove(pos);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsRelayError {
    QuotaExceeded { remaining: usize },
    ConnectionQuotaExceeded,
    ClientNetworkQuotaExceeded,
    ClientNetworkTrackingSaturated,
    NewIdentityGlobalReserveActive,
    GlobalGatewayQuotaExceeded,
    RecipientPhoneRateLimited,
    BodyEmptyOrTooLong,
    BlockedRawUrlOrProxyTraffic,
    InvalidPhoneNumber,
    InvalidSenderSignature,
    MissingOrInvalidPow,
    ReplayedRequest,
    ReplayWindowSaturated,
    StaleTimestamp,
    MissingSenderPhone,
    UnknownReplyCode,
}

/// Computes exact GSM 03.38 7-bit septet count (`None` if any char requires UCS-2 UTF-16 encoding, `P2-43`).
pub fn gsm7_septet_len(text: &str) -> Option<usize> {
    let mut septets = 0usize;
    for ch in text.chars() {
        if ch == '`' {
            return None;
        }
        match ch {
            '^' | '{' | '}' | '\\' | '[' | '~' | ']' | '|' | '€' => septets += 2,
            c if (' '..='~').contains(&c) || c == '\n' || c == '\r' => septets += 1,
            '£' | '¥' | 'è' | 'é' | 'ù' | 'ì' | 'ò' | 'Ç' | 'Ø' | 'ø' | 'Å' | 'å' | 'Ä' | 'Ö'
            | 'Ñ' | 'Ü' | '§' | '¿' | 'ä' | 'ö' | 'ñ' | 'ü' | 'à' => septets += 1,
            _ => return None,
        }
    }
    Some(septets)
}

/// Classifies `formatted_sms` as single-segment `160`-septet GSM-7 or `70`-unit UCS-2 (`P2-43`).
pub fn classify_single_segment_sms(text: &str) -> Result<SmsEncoding, SmsRelayError> {
    if let Some(septets) = gsm7_septet_len(text) {
        if septets <= MAX_GSM7_SEPTETS {
            return Ok(SmsEncoding::Gsm7 { septets });
        }
        return Err(SmsRelayError::BodyEmptyOrTooLong);
    }
    let ucs2_units = text.encode_utf16().count();
    if ucs2_units <= MAX_UCS2_CODE_UNITS {
        Ok(SmsEncoding::Ucs2 {
            code_units: ucs2_units,
        })
    } else {
        Err(SmsRelayError::BodyEmptyOrTooLong)
    }
}

/// Canonical length-prefixed SMS signing transcript (`cellfall.sms.v3`, `P2-L9`) immune to `:` delimiter injection.
pub fn canonical_sms_transcript(
    claimed_sender: DestinationId,
    to_phone: &str,
    body: &str,
    req_timestamp_s: u64,
) -> String {
    let clean_phone = to_phone.trim();
    let clean_body = body.trim();
    format!(
        "cellfall.sms.v3:{}:{}:{}:{}:{}:{}",
        claimed_sender.to_hex(),
        req_timestamp_s,
        clean_phone.len(),
        clean_phone,
        clean_body.len(),
        clean_body
    )
}

/// Computes the 32-byte BLAKE3 digest of a canonical SMS transcript (`H-3` replay key).
pub fn sms_transcript_digest(transcript: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("cellfall.sms.replay.v2");
    h.update(transcript.as_bytes());
    *h.finalize().as_bytes()
}

/// Mines a header/transcript-bound BLAKE3 Micro-PoW nonce for `tx_sms_relay` (`P2-19`). Clients mine; the
/// gateway only verifies, so this is test-only here.
#[cfg(test)]
pub fn mine_sms_pow(transcript: &str, difficulty_bits: u8) -> u32 {
    if difficulty_bits == 0 {
        return 0;
    }
    for nonce in 0..=u32::MAX {
        if verify_sms_pow(transcript, nonce, difficulty_bits) {
            return nonce;
        }
    }
    0
}

pub fn verify_sms_pow(transcript: &str, pow_nonce: u32, difficulty_bits: u8) -> bool {
    if difficulty_bits == 0 {
        return true;
    }
    let mut hasher = blake3::Hasher::new_derive_key(SMS_POW_DOMAIN);
    hasher.update(transcript.as_bytes());
    hasher.update(&pow_nonce.to_le_bytes());
    let digest = hasher.finalize();
    leading_zero_bits(digest.as_bytes()) >= difficulty_bits as u32
}

fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut total = 0u32;
    for &b in bytes {
        if b == 0 {
            total += 8;
        } else {
            total += b.leading_zeros();
            break;
        }
    }
    total
}

/// Detects raw URLs, proxy tunnels, and bare domain links (`example.com`, `bit.ly/x`) while allowing normal punctuation (`P2-43`).
pub fn contains_url_or_proxy_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    for scheme in [
        "http://",
        "https://",
        "socks5://",
        "socks4://",
        "ws://",
        "wss://",
        "ftp://",
        "www.",
    ] {
        if lower.contains(scheme) {
            return true;
        }
    }
    const BLOCKED_TLDS: &[&str] = &[
        "com", "net", "org", "io", "gov", "edu", "app", "dev", "xyz", "ly", "me", "co", "info",
        "biz", "onion", "ru", "cn", "uk", "de", "link", "click",
    ];
    for raw_tok in lower.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | ',' | ';' | '!' | '?'
            )
        });
        let host_part = tok.split('/').next().unwrap_or(tok);
        if let Some((left, right)) = host_part.rsplit_once('.') {
            if !left.is_empty()
                && left
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
                && (BLOCKED_TLDS.contains(&right)
                    || (tok.contains('/')
                        && right.len() >= 2
                        && right.chars().all(|c| c.is_ascii_alphabetic())))
            {
                return true;
            }
        }
    }
    false
}

/// Verifies an Ed25519-authenticated + `SMS_RELAY_POW_BITS` (18-bit) Micro-PoW `tx_sms_relay` request
/// (`C-01`, `H-3`, `P2-19`, `P2-L9`) and returns its 32-byte BLAKE3 transcript hash for non-evictable
/// replay protection (`H-3`).
#[allow(clippy::too_many_arguments)]
pub fn verify_signed_sms_request(
    claimed_sender: DestinationId,
    sender_ed25519_pub: &[u8; 32],
    sender_x25519_pub: &[u8; 32],
    to_phone: &str,
    body: &str,
    req_timestamp_s: u64,
    pow_nonce: u32,
    now_s: u64,
    signature: &[u8; 64],
) -> Result<[u8; 32], SmsRelayError> {
    use ed25519_dalek::{Signature, VerifyingKey};

    if now_s.abs_diff(req_timestamp_s) > 300 {
        return Err(SmsRelayError::StaleTimestamp);
    }
    if compute_destination_id(sender_ed25519_pub, sender_x25519_pub) != claimed_sender {
        return Err(SmsRelayError::InvalidSenderSignature);
    }
    let transcript = canonical_sms_transcript(claimed_sender, to_phone, body, req_timestamp_s);
    // H-3: SMS requests carry the raised 18-bit PoW (`DEFAULT_SMS_POW_BITS`), not the 16-bit frame PoW.
    if !verify_sms_pow(&transcript, pow_nonce, SMS_RELAY_POW_BITS) {
        return Err(SmsRelayError::MissingOrInvalidPow);
    }
    let vk = VerifyingKey::from_bytes(sender_ed25519_pub)
        .map_err(|_| SmsRelayError::InvalidSenderSignature)?;
    vk.verify_strict(transcript.as_bytes(), &Signature::from_bytes(signature))
        .map_err(|_| SmsRelayError::InvalidSenderSignature)?;
    Ok(sms_transcript_digest(&transcript))
}

fn pad_phone_24(digits: &[u8]) -> [u8; 24] {
    let mut out = [0u8; 24];
    let n = digits.len().min(23);
    out[0] = n as u8;
    out[1..1 + n].copy_from_slice(&digits[..n]);
    out
}

fn remove_one_reservation_ts(slots: &mut Vec<u64>, expected_ts: u64) {
    if let Some(pos) = slots.iter().position(|&ts| ts == expected_ts) {
        slots.remove(pos);
    } else if !slots.is_empty() {
        slots.remove(0);
    }
}

/// Rate-limited, replay-protected, GSM-7 / UCS-2 2-way family check-in SMS relay (`H-2`..`H-4`, `L-21`, `P2-19`, `P2-30`).
pub struct SmsCheckInRelay {
    hourly_limit: usize,
    global_hourly_limit: usize,
    sent_timestamps: HashMap<DestinationId, Vec<u64>>,
    reserved_sender: HashMap<DestinationId, Vec<u64>>,
    conn_timestamps: HashMap<u64, Vec<u64>>,
    reserved_conn: HashMap<u64, Vec<u64>>,
    client_net_usage: HashMap<IpAddr, ClientNetSmsUsage>,
    phone_timestamps: HashMap<String, Vec<u64>>,
    reserved_phone: HashMap<String, Vec<u64>>,
    identity_first_seen_s: HashMap<DestinationId, u64>,
    seen_transcripts: VecDeque<([u8; 32], u64)>,
    reserved_transcripts: Vec<([u8; 32], u64)>,
    global_timestamps: VecDeque<u64>,
    reserved_global: Vec<u64>,
    reply_routes: HashMap<u32, ReplyRouteEntry>,
    pub outbox_log: VecDeque<OutboundSmsRecord>,
}

impl SmsCheckInRelay {
    pub fn new(hourly_limit: usize) -> Self {
        Self {
            hourly_limit: hourly_limit.max(1),
            global_hourly_limit: MAX_GLOBAL_SMS_PER_HOUR,
            sent_timestamps: HashMap::new(),
            reserved_sender: HashMap::new(),
            conn_timestamps: HashMap::new(),
            reserved_conn: HashMap::new(),
            client_net_usage: HashMap::new(),
            phone_timestamps: HashMap::new(),
            reserved_phone: HashMap::new(),
            identity_first_seen_s: HashMap::new(),
            seen_transcripts: VecDeque::new(),
            reserved_transcripts: Vec::new(),
            global_timestamps: VecDeque::new(),
            reserved_global: Vec::new(),
            reply_routes: HashMap::new(),
            outbox_log: VecDeque::new(),
        }
    }

    #[cfg(test)]
    pub fn tracked_identity_count(&self) -> usize {
        self.identity_first_seen_s.len()
    }

    /// Credits first-seen timestamp ONLY after cryptographic verification (`PoW + Ed25519` Announce or signed SMS, `H-3`),
    /// strictly bounded to `MAX_TRACKED_IDENTITIES` (`4,096`) and failing closed (unknown stays immature) when full (`H-4`)!
    pub fn note_verified_identity_seen(&mut self, id: DestinationId, now_s: u64) {
        if self.identity_first_seen_s.contains_key(&id) {
            return;
        }
        if self.identity_first_seen_s.len() >= MAX_TRACKED_IDENTITIES {
            self.identity_first_seen_s
                .retain(|_, &mut ts| now_s.saturating_sub(ts) < 86_400);
        }
        if self.identity_first_seen_s.len() < MAX_TRACKED_IDENTITIES {
            self.identity_first_seen_s.insert(id, now_s);
        }
    }

    pub fn quota_remaining(&self, sender: &DestinationId, now_s: u64) -> usize {
        let committed = self
            .sent_timestamps
            .get(sender)
            .map(|v| v.iter().filter(|&&ts| now_s.saturating_sub(ts) < 3600).count())
            .unwrap_or(0);
        let reserved = self
            .reserved_sender
            .get(sender)
            .map(|v| {
                v.iter()
                    .filter(|&&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS)
                    .count()
            })
            .unwrap_or(0);
        self.hourly_limit.saturating_sub(committed.saturating_add(reserved))
    }

    fn prune_replay_cache(&mut self, now_s: u64) {
        while let Some(&(_, ts)) = self.seen_transcripts.front() {
            if now_s.saturating_sub(ts) > REPLAY_CACHE_TTL_SECONDS {
                self.seen_transcripts.pop_front();
            } else {
                break;
            }
        }
        self.reserved_transcripts
            .retain(|&(_, ts)| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
    }

    /// Replay pre-check (`H-3`): rejects both committed and in-flight reserved transcripts and refuses to
    /// evict any live entry inside the `600s` (`2 * 300s` freshness) window!
    pub fn check_transcript_fresh(&mut self, digest: &[u8; 32], now_s: u64) -> Result<(), SmsRelayError> {
        self.prune_replay_cache(now_s);
        if self
            .seen_transcripts
            .iter()
            .any(|(seen, _)| bool::from(seen.ct_eq(digest)))
            || self
                .reserved_transcripts
                .iter()
                .any(|(reserved, _)| bool::from(reserved.ct_eq(digest)))
        {
            return Err(SmsRelayError::ReplayedRequest);
        }
        if self
            .seen_transcripts
            .len()
            .saturating_add(self.reserved_transcripts.len())
            >= MAX_REPLAY_CACHE_ENTRIES
        {
            // H-3: NEVER evict an entry inside the freshness window!
            return Err(SmsRelayError::ReplayWindowSaturated);
        }
        Ok(())
    }

    /// Records a transcript digest in the non-evictable freshness window (`H-3`).
    pub fn check_and_record_transcript(
        &mut self,
        digest: &[u8; 32],
        now_s: u64,
    ) -> Result<(), SmsRelayError> {
        self.check_transcript_fresh(digest, now_s)?;
        self.seen_transcripts.push_back((*digest, now_s));
        Ok(())
    }

    fn release_reserved_transcript(&mut self, digest: &[u8; 32]) {
        if let Some(pos) = self
            .reserved_transcripts
            .iter()
            .position(|(d, _)| bool::from(d.ct_eq(digest)))
        {
            self.reserved_transcripts.remove(pos);
        }
    }

    /// Per-client-network hourly cap check (`H-3`): counts dispatched plus in-flight requests of the
    /// `/32` or `/64` and refuses a new network while the tracking map is full of live entries.
    fn check_client_net_quota(
        &mut self,
        client_net: IpAddr,
        now_s: u64,
    ) -> Result<(), SmsRelayError> {
        let key = client_net_key(client_net);
        if let Some(usage) = self.client_net_usage.get_mut(&key) {
            usage.prune(now_s);
            if usage.in_use() >= MAX_SMS_PER_IP_PER_HOUR {
                return Err(SmsRelayError::ClientNetworkQuotaExceeded);
            }
            return Ok(());
        }
        if self.client_net_usage.len() >= MAX_TRACKED_SMS_CLIENT_NETS {
            self.client_net_usage.retain(|_, usage| {
                usage.prune(now_s);
                !usage.is_empty()
            });
            if self.client_net_usage.len() >= MAX_TRACKED_SMS_CLIENT_NETS {
                // H-3: fail closed rather than evict a live per-network history.
                return Err(SmsRelayError::ClientNetworkTrackingSaturated);
            }
        }
        Ok(())
    }

    /// Releases EVERY in-flight reservation (`transcript`, `global`, `per-conn`, `per-phone`, `per-sender`,
    /// and `per-client-network`) of a prepared request whose carrier dispatch failed (`H-2`, `H-3`).
    pub fn release_prepared_outbound(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        client_net: Option<IpAddr>,
        transcript_digest: Option<[u8; 32]>,
        rec: &OutboundSmsRecord,
        now_s: u64,
    ) {
        if let Some(ref digest) = transcript_digest {
            self.release_reserved_transcript(digest);
        }
        remove_one_reservation_ts(&mut self.reserved_global, rec.timestamp_s);
        if let Some(cid) = conn_id {
            if let Some(slots) = self.reserved_conn.get_mut(&cid) {
                remove_one_reservation_ts(slots, rec.timestamp_s);
                if slots.is_empty() {
                    self.reserved_conn.remove(&cid);
                }
            }
        }
        if let Some(slots) = self.reserved_phone.get_mut(&rec.to_phone) {
            remove_one_reservation_ts(slots, rec.timestamp_s);
            if slots.is_empty() {
                self.reserved_phone.remove(&rec.to_phone);
            }
        }
        if let Some(slots) = self.reserved_sender.get_mut(&sender) {
            remove_one_reservation_ts(slots, rec.timestamp_s);
            if slots.is_empty() {
                self.reserved_sender.remove(&sender);
            }
        }
        if let Some(ip) = client_net {
            let key = client_net_key(ip);
            if let Some(usage) = self.client_net_usage.get_mut(&key) {
                usage.take_reservation(rec.timestamp_s);
                usage.prune(now_s);
                if usage.is_empty() {
                    self.client_net_usage.remove(&key);
                }
            }
        }
    }

    fn prune_state(&mut self, now_s: u64) {
        self.prune_replay_cache(now_s);
        while let Some(&front) = self.global_timestamps.front() {
            if now_s.saturating_sub(front) >= 3600 {
                self.global_timestamps.pop_front();
            } else {
                break;
            }
        }
        self.reserved_global
            .retain(|&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
        self.reply_routes
            .retain(|_, entry| now_s < entry.expires_at_s);
        self.sent_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        self.reserved_sender.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
            !v.is_empty()
        });
        self.conn_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        self.reserved_conn.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
            !v.is_empty()
        });
        self.phone_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        self.reserved_phone.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < SMS_CLIENT_NET_RESERVATION_TTL_SECONDS);
            !v.is_empty()
        });
        if self.identity_first_seen_s.len() >= MAX_TRACKED_IDENTITIES {
            self.identity_first_seen_s
                .retain(|_, &mut ts| now_s.saturating_sub(ts) < 86_400);
        }
    }

    /// Validates AND atomically reserves all quotas (`transcript`, `global`, `50% mature reserve`,
    /// `per-conn`, `per-phone`, `per-sender`, `per-client-network`) under one lock before releasing the
    /// mutex for async HTTP carrier dispatch (`H-2`, `H-3`). `commit_dispatched_outbound` converts all
    /// reservations on HTTP `2xx`; `release_prepared_outbound` returns all reservations on failure.
    pub fn prepare_outbound_with_conn(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        client_net: Option<IpAddr>,
        transcript_digest: Option<[u8; 32]>,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<OutboundSmsRecord, SmsRelayError> {
        self.prune_state(now_s);

        if let Some(ref digest) = transcript_digest {
            self.check_transcript_fresh(digest, now_s)?;
        }

        let trimmed = body.trim().replace('`', "'");
        if trimmed.is_empty() {
            return Err(SmsRelayError::BodyEmptyOrTooLong);
        }
        if contains_url_or_proxy_pattern(&trimmed) {
            return Err(SmsRelayError::BlockedRawUrlOrProxyTraffic);
        }
        let Some(phone_norm_bytes) = normalize_e164_phone(to_phone) else {
            return Err(SmsRelayError::InvalidPhoneNumber);
        };
        let normalized_phone = String::from_utf8_lossy(&phone_norm_bytes).into_owned();

        // 1. Global gateway hourly cap + 50% mature-identity reserve (`H-3`, `H-4`), counting in-flight reservations:
        let global_in_use = self
            .global_timestamps
            .len()
            .saturating_add(self.reserved_global.len());
        if global_in_use >= self.global_hourly_limit {
            return Err(SmsRelayError::GlobalGatewayQuotaExceeded);
        }
        let is_mature = self
            .identity_first_seen_s
            .get(&sender)
            .map_or(false, |&first_seen| {
                now_s.saturating_sub(first_seen) >= NEW_IDENTITY_MATURITY_SECONDS
            });
        if !is_mature && global_in_use >= (self.global_hourly_limit / 2) {
            return Err(SmsRelayError::NewIdentityGlobalReserveActive);
        }

        // 2. Per-WebSocket connection cap (`3/hr`), counting in-flight reservations
        if let Some(cid) = conn_id {
            let used = self.conn_timestamps.get(&cid).map(|v| v.len()).unwrap_or(0)
                + self.reserved_conn.get(&cid).map(|v| v.len()).unwrap_or(0);
            if used >= MAX_SMS_PER_CONN_PER_HOUR {
                return Err(SmsRelayError::ConnectionQuotaExceeded);
            }
        }

        // 3. Per-recipient E.164 phone hourly cap (`4/hr`), counting in-flight reservations
        let phone_used = self
            .phone_timestamps
            .get(&normalized_phone)
            .map(|v| v.len())
            .unwrap_or(0)
            + self
                .reserved_phone
                .get(&normalized_phone)
                .map(|v| v.len())
                .unwrap_or(0);
        if phone_used >= MAX_PER_PHONE_PER_HOUR {
            return Err(SmsRelayError::RecipientPhoneRateLimited);
        }

        // 4. Per-sender `DestinationId` hourly cap (`3/hr`), counting in-flight reservations
        let sender_used = self
            .sent_timestamps
            .get(&sender)
            .map(|v| v.len())
            .unwrap_or(0)
            + self
                .reserved_sender
                .get(&sender)
                .map(|v| v.len())
                .unwrap_or(0);
        if sender_used >= self.hourly_limit {
            return Err(SmsRelayError::QuotaExceeded { remaining: 0 });
        }

        // 5. Per-client-network (IPv4 `/32`, IPv6 `/64`) hourly cap (`4/hr`, `H-3`)
        if let Some(ip) = client_net {
            self.check_client_net_quota(ip, now_s)?;
        }

        // 6. Generate unpredictable 6-digit 24h one-time reply code (`100_000..=999_999`)
        let mut rng = rand::thread_rng();
        let mut reply_code = rng.gen_range(100_000u32..=999_999u32);
        for _ in 0..16 {
            if !self.reply_routes.contains_key(&reply_code) {
                break;
            }
            reply_code = rng.gen_range(100_000u32..=999_999u32);
        }

        let formatted_sms = format!(
            "({} Off-Grid #{reply_code}) {trimmed}",
            mesh_core::BRAND_SMS_ASCII
        );
        let encoding = classify_single_segment_sms(&formatted_sms)?;
        let gsm7_septets = match encoding {
            SmsEncoding::Gsm7 { septets } => septets,
            SmsEncoding::Ucs2 { code_units } => code_units,
        };

        // H-3: Atomically reserve the transcript digest and every cap slot under this single `&mut self` lock
        // so concurrent in-flight requests can never replay a transcript or exceed any quota!
        if let Some(digest) = transcript_digest {
            self.reserved_transcripts.push((digest, now_s));
        }
        self.reserved_global.push(now_s);
        if let Some(cid) = conn_id {
            self.reserved_conn.entry(cid).or_default().push(now_s);
        }
        self.reserved_phone
            .entry(normalized_phone.clone())
            .or_default()
            .push(now_s);
        self.reserved_sender.entry(sender).or_default().push(now_s);
        if let Some(ip) = client_net {
            self.client_net_usage
                .entry(client_net_key(ip))
                .or_default()
                .reserved_s
                .push(now_s);
        }

        Ok(OutboundSmsRecord {
            reply_code,
            from_node: sender.to_hex(),
            to_phone: normalized_phone,
            formatted_sms,
            gsm7_septets,
            encoding,
            timestamp_s: now_s,
        })
    }

    /// Commits all reserved quotas, replay digest, verified identity maturity seed, and 24h reply route AFTER
    /// carrier HTTP `2xx` (or demo dispatch) succeeds (`H-2`, `H-3`, `H-4`).
    pub fn commit_dispatched_outbound(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        client_net: Option<IpAddr>,
        transcript_digest: Option<[u8; 32]>,
        rec: OutboundSmsRecord,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        remove_one_reservation_ts(&mut self.reserved_global, rec.timestamp_s);
        if let Some(cid) = conn_id {
            if let Some(slots) = self.reserved_conn.get_mut(&cid) {
                remove_one_reservation_ts(slots, rec.timestamp_s);
                if slots.is_empty() {
                    self.reserved_conn.remove(&cid);
                }
            }
        }
        if let Some(slots) = self.reserved_phone.get_mut(&rec.to_phone) {
            remove_one_reservation_ts(slots, rec.timestamp_s);
            if slots.is_empty() {
                self.reserved_phone.remove(&rec.to_phone);
            }
        }
        if let Some(slots) = self.reserved_sender.get_mut(&sender) {
            remove_one_reservation_ts(slots, rec.timestamp_s);
            if slots.is_empty() {
                self.reserved_sender.remove(&sender);
            }
        }
        if let Some(ip) = client_net {
            let usage = self.client_net_usage.entry(client_net_key(ip)).or_default();
            usage.take_reservation(rec.timestamp_s);
            usage.dispatched_s.push(now_s);
        }
        if let Some(ref digest) = transcript_digest {
            self.release_reserved_transcript(digest);
            self.check_and_record_transcript(digest, now_s)?;
        }
        self.note_verified_identity_seen(sender, now_s);

        self.global_timestamps.push_back(now_s);
        if let Some(cid) = conn_id {
            self.conn_timestamps.entry(cid).or_default().push(now_s);
        }
        self.phone_timestamps
            .entry(rec.to_phone.clone())
            .or_default()
            .push(now_s);
        self.sent_timestamps.entry(sender).or_default().push(now_s);
        let remaining = self.quota_remaining(&sender, now_s);

        self.reply_routes.insert(
            rec.reply_code,
            ReplyRouteEntry {
                destination: sender,
                expected_phone_digits: rec.to_phone.clone(),
                expires_at_s: now_s.saturating_add(REPLY_CODE_TTL_SECONDS),
            },
        );
        if self.outbox_log.len() >= MAX_OUTBOX_LOG_ENTRIES {
            self.outbox_log.pop_front();
        }
        self.outbox_log.push_back(rec.clone());
        Ok((rec, remaining))
    }

    /// Test-only prepare + commit without a carrier round-trip.
    #[cfg(test)]
    pub fn relay_outbound(
        &mut self,
        sender: DestinationId,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        self.relay_outbound_with_conn(sender, None, None, None, to_phone, body, now_s)
    }

    /// Test-only prepare + commit without a carrier round-trip.
    #[cfg(test)]
    pub fn relay_outbound_with_conn(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        client_net: Option<IpAddr>,
        transcript_digest: Option<[u8; 32]>,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        let prepared = self.prepare_outbound_with_conn(
            sender,
            conn_id,
            client_net,
            transcript_digest,
            to_phone,
            body,
            now_s,
        )?;
        self.commit_dispatched_outbound(
            sender,
            conn_id,
            client_net,
            transcript_digest,
            prepared,
            now_s,
        )
    }

    /// Constant-time `(from_e164, reply_code)`-verified, **one-time** inbound SMS reply consumer (`L-21`, `C-02`, `P2-30`).
    pub fn resolve_inbound_reply(
        &mut self,
        inbound_text: &str,
        from_phone_opt: Option<&str>,
        now_s: u64,
    ) -> Result<(DestinationId, String), SmsRelayError> {
        let Some(raw_sender_phone) = from_phone_opt else {
            return Err(SmsRelayError::MissingSenderPhone);
        };
        if raw_sender_phone.trim().is_empty() {
            return Err(SmsRelayError::MissingSenderPhone);
        }
        let Some(norm_sender) = normalize_e164_phone(raw_sender_phone) else {
            return Err(SmsRelayError::UnknownReplyCode);
        };
        let sender_padded = pad_phone_24(&norm_sender);

        let trimmed = inbound_text.trim();
        let rest = trimmed.strip_prefix('#').unwrap_or(trimmed);
        let digit_len = rest
            .as_bytes()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if !(4..=8).contains(&digit_len) {
            return Err(SmsRelayError::UnknownReplyCode);
        }
        let code: u32 = rest[..digit_len]
            .parse()
            .map_err(|_| SmsRelayError::UnknownReplyCode)?;
        let code_be = code.to_be_bytes();

        // Purge expired routes first, then scan remaining active routes with constant-time comparisons (`L-21`)!
        self.reply_routes
            .retain(|_, entry| now_s < entry.expires_at_s);

        let mut matched_code: Option<u32> = None;
        let mut matched_dest = DestinationId::ZERO;
        for (&entry_code, route) in &self.reply_routes {
            let entry_code_be = entry_code.to_be_bytes();
            let entry_phone_padded = pad_phone_24(route.expected_phone_digits.as_bytes());
            let code_eq = code_be.ct_eq(&entry_code_be);
            let phone_eq = sender_padded.ct_eq(&entry_phone_padded);
            if bool::from(code_eq & phone_eq) {
                matched_code = Some(entry_code);
                matched_dest = route.destination;
            }
        }

        let Some(consumed_code) = matched_code else {
            return Err(SmsRelayError::UnknownReplyCode);
        };
        self.reply_routes.remove(&consumed_code);
        Ok((matched_dest, rest[digit_len..].trim().to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_core::crypto::IdentityKeypair;
    use std::net::Ipv4Addr;

    fn test_sender(tag: u8) -> DestinationId {
        DestinationId([tag; 16])
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("valid test IP literal")
    }

    #[test]
    fn h3_client_net_key_groups_ipv6_by_64_and_keeps_ipv4_32() {
        let a = ip("2001:db8:aa:bb::1");
        let b = ip("2001:db8:aa:bb:ffff:ffff:ffff:fffe");
        let other_64 = ip("2001:db8:aa:bc::1");
        assert_eq!(client_net_key(a), client_net_key(b));
        assert_ne!(client_net_key(a), client_net_key(other_64));
        assert_eq!(client_net_key(a), ip("2001:db8:aa:bb::"));
        assert_eq!(client_net_key(client_net_key(b)), client_net_key(a));

        let v4a = ip("198.51.100.7");
        let v4b = ip("198.51.100.8");
        assert_eq!(client_net_key(v4a), v4a);
        assert_ne!(client_net_key(v4a), client_net_key(v4b));
        // Dual-stack sockets report IPv4 peers as IPv4-mapped IPv6; they stay keyed per `/32`.
        assert_eq!(client_net_key(ip("::ffff:198.51.100.7")), v4a);
        assert_ne!(
            client_net_key(ip("::ffff:198.51.100.7")),
            client_net_key(ip("::ffff:198.51.100.8"))
        );
    }

    #[test]
    fn h3_fifth_sms_in_an_hour_from_one_ipv6_64_refused() {
        let mut relay = SmsCheckInRelay::new(MAX_SMS_PER_HOUR);
        let same_64_hosts = [
            "2001:db8:aa:bb::1",
            "2001:db8:aa:bb::2",
            "2001:db8:aa:bb:1:2:3:4",
            "2001:db8:aa:bb:ffff::9",
        ];
        assert_eq!(same_64_hosts.len(), MAX_SMS_PER_IP_PER_HOUR);
        for (i, host) in same_64_hosts.iter().enumerate() {
            relay
                .relay_outbound_with_conn(
                    test_sender(i as u8 + 1),
                    None,
                    Some(ip(host)),
                    None,
                    &format!("+1503555010{i}"),
                    "Safe at the shelter",
                    1000 + i as u64,
                )
                .expect("first four SMS from one /64 are within the hourly cap");
        }

        // Fifth SMS in the hour from a fresh identity and a fresh host inside the same /64 is refused.
        let fifth_sender = test_sender(9);
        let same_net = ip("2001:db8:aa:bb:dead:beef::1");
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    fifth_sender,
                    None,
                    Some(same_net),
                    None,
                    "+15035550109",
                    "Safe at the shelter",
                    1100,
                )
                .err(),
            Some(SmsRelayError::ClientNetworkQuotaExceeded)
        );
        // The refusal happens before any quota is recorded for the sender.
        assert_eq!(relay.quota_remaining(&fifth_sender, 1100), MAX_SMS_PER_HOUR);

        // A different /64 is unaffected.
        assert!(relay
            .relay_outbound_with_conn(
                fifth_sender,
                None,
                Some(ip("2001:db8:aa:bc::1")),
                None,
                "+15035550109",
                "Safe at the shelter",
                1100,
            )
            .is_ok());

        // The cap is hourly: once the first four leave the 3600 s window the /64 may send again.
        assert!(relay
            .relay_outbound_with_conn(
                test_sender(10),
                None,
                Some(same_net),
                None,
                "+15035550110",
                "Safe at the shelter",
                1000 + 3600 + 10,
            )
            .is_ok());
    }

    #[test]
    fn h3_in_flight_reservations_count_toward_ip_cap_and_release_on_failed_dispatch() {
        let mut relay = SmsCheckInRelay::new(MAX_SMS_PER_HOUR);
        let net = ip("203.0.113.9");
        let mut prepared = Vec::new();
        for i in 0..MAX_SMS_PER_IP_PER_HOUR {
            prepared.push(
                relay
                    .prepare_outbound_with_conn(
                        test_sender(20 + i as u8),
                        None,
                        Some(net),
                        None,
                        &format!("+1503555020{i}"),
                        "On my way",
                        2000,
                    )
                    .expect("in-flight request within the cap"),
            );
        }
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    test_sender(30),
                    None,
                    Some(net),
                    None,
                    "+15035550300",
                    "On my way",
                    2001,
                )
                .err(),
            Some(SmsRelayError::ClientNetworkQuotaExceeded)
        );

        // A failed carrier dispatch returns its reservation to the network.
        let failed = prepared.pop().expect("prepared request");
        relay.release_prepared_outbound(test_sender(23), None, Some(net), None, &failed, 2002);
        let retry = relay
            .prepare_outbound_with_conn(
                test_sender(30),
                None,
                Some(net),
                None,
                "+15035550300",
                "On my way",
                2003,
            )
            .expect("released reservation frees one slot");

        // A committed dispatch converts its reservation instead of double-counting it.
        relay
            .commit_dispatched_outbound(test_sender(30), None, Some(net), None, retry, 2004)
            .expect("commit after carrier success");
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    test_sender(31),
                    None,
                    Some(net),
                    None,
                    "+15035550301",
                    "On my way",
                    2005,
                )
                .err(),
            Some(SmsRelayError::ClientNetworkQuotaExceeded)
        );
    }

    #[test]
    fn h3_client_net_tracking_map_full_fails_closed() {
        let mut relay = SmsCheckInRelay::new(MAX_TRACKED_SMS_CLIENT_NETS + 8);
        relay.global_hourly_limit = MAX_TRACKED_SMS_CLIENT_NETS * 4;
        for i in 0..MAX_TRACKED_SMS_CLIENT_NETS {
            let net = IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32 + i as u32));
            let mut sid = [0u8; 16];
            sid[0..4].copy_from_slice(&(i as u32 + 1).to_be_bytes());
            let phone = format!("+1503{:07}", 1_000_000 + i);
            relay
                .prepare_outbound_with_conn(
                    DestinationId(sid),
                    None,
                    Some(net),
                    None,
                    &phone,
                    "Checking in",
                    5000,
                )
                .expect("tracking map has room");
        }

        // A new network is refused while every tracked entry is still live.
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    test_sender(0xFE),
                    None,
                    Some(ip("192.0.2.1")),
                    None,
                    "+15039990001",
                    "Checking in",
                    5001,
                )
                .err(),
            Some(SmsRelayError::ClientNetworkTrackingSaturated)
        );
        // An already-tracked network keeps working.
        assert!(relay
            .prepare_outbound_with_conn(
                test_sender(0xFD),
                None,
                Some(ip("10.0.0.0")),
                None,
                "+15039990002",
                "Checking in",
                5001,
            )
            .is_ok());

        // Once the in-flight reservations expire, the map is pruned and new networks are admitted.
        assert!(relay
            .prepare_outbound_with_conn(
                test_sender(0xFC),
                None,
                Some(ip("192.0.2.1")),
                None,
                "+15039990003",
                "Checking in",
                5001 + SMS_CLIENT_NET_RESERVATION_TTL_SECONDS,
            )
            .is_ok());
    }

    #[test]
    fn h3_concurrent_prepare_reserves_transcript_and_all_quotas_atomically() {
        let mut relay = SmsCheckInRelay::new(3);
        let sender = test_sender(0x88);
        let net1 = ip("198.51.100.21");
        let net2 = ip("198.51.100.22");
        let digest = [0xC3; 32];

        // 1. First prepare reserves `digest`, sender slot 1/3, conn #7 slot 1/3, phone slot 1/4, and global slot 1.
        let p1 = relay
            .prepare_outbound_with_conn(
                sender,
                Some(7),
                Some(net1),
                Some(digest),
                "+15035550901",
                "Concurrent SMS #1",
                3000,
            )
            .expect("first prepare succeeds");
        assert_eq!(relay.quota_remaining(&sender, 3000), 2);

        // 2. Concurrent second prepare with the SAME transcript digest BEFORE commit MUST fail with ReplayedRequest!
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    sender,
                    Some(8),
                    Some(net2),
                    Some(digest),
                    "+15035550902",
                    "Concurrent SMS #1",
                    3000,
                )
                .err(),
            Some(SmsRelayError::ReplayedRequest)
        );

        // 3. Two more distinct in-flight prepares saturate sender (3/3) and conn #7 (3/3) BEFORE any commit!
        let d2 = [0xC4; 32];
        let d3 = [0xC5; 32];
        let _p2 = relay
            .prepare_outbound_with_conn(
                sender,
                Some(7),
                Some(net1),
                Some(d2),
                "+15035550902",
                "Concurrent SMS #2",
                3001,
            )
            .expect("second prepare");
        let _p3 = relay
            .prepare_outbound_with_conn(
                sender,
                Some(7),
                Some(net1),
                Some(d3),
                "+15035550903",
                "Concurrent SMS #3",
                3002,
            )
            .expect("third prepare");
        assert_eq!(relay.quota_remaining(&sender, 3002), 0);

        // Fourth concurrent prepare on conn #7 (even with different sender/phone/net) fails at ConnectionQuotaExceeded,
        // and fourth concurrent prepare by `sender` (on conn #99) fails at QuotaExceeded!
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    test_sender(0x89),
                    Some(7),
                    Some(net2),
                    Some([0xC6; 32]),
                    "+15035550904",
                    "Over conn cap",
                    3003,
                )
                .err(),
            Some(SmsRelayError::ConnectionQuotaExceeded)
        );
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    sender,
                    Some(99),
                    Some(net2),
                    Some([0xC7; 32]),
                    "+15035550904",
                    "Over sender cap",
                    3003,
                )
                .err(),
            Some(SmsRelayError::QuotaExceeded { remaining: 0 })
        );

        // 4. Simulated HTTP carrier failure releases p1's transcript + sender + conn + phone + net reservations!
        relay.release_prepared_outbound(sender, Some(7), Some(net1), Some(digest), &p1, 3004);
        assert_eq!(relay.quota_remaining(&sender, 3004), 1);

        // Now retrying the exact failed request succeeds and commits cleanly, after which replay is permanently blocked!
        let retried = relay
            .prepare_outbound_with_conn(
                sender,
                Some(7),
                Some(net1),
                Some(digest),
                "+15035550901",
                "Concurrent SMS #1",
                3005,
            )
            .expect("retry after release succeeds");
        relay
            .commit_dispatched_outbound(
                sender,
                Some(7),
                Some(net1),
                Some(digest),
                retried,
                3006,
            )
            .expect("commit succeeds");
        assert_eq!(
            relay
                .prepare_outbound_with_conn(
                    test_sender(0x90),
                    Some(100),
                    Some(net2),
                    Some(digest),
                    "+15035550909",
                    "Concurrent SMS #1",
                    3007,
                )
                .err(),
            Some(SmsRelayError::ReplayedRequest)
        );
    }

    #[test]
    fn h3_seventeen_bit_sms_pow_refused_at_eighteen_bits() {
        assert_eq!(SMS_RELAY_POW_BITS, 18);
        let kp = IdentityKeypair::from_seed([0x5A; 32]);
        let sender = kp.destination_id();
        let ts = 1_765_750_000u64;
        let transcript =
            canonical_sms_transcript(sender, "+15035550142", "Safe at Lincoln High", ts);
        // Deterministic search for a nonce that meets exactly 17 leading zero bits.
        let nonce_17 = (0..=u32::MAX)
            .find(|&n| {
                verify_sms_pow(&transcript, n, 17)
                    && !verify_sms_pow(&transcript, n, SMS_RELAY_POW_BITS)
            })
            .expect("a nonce with exactly 17 leading zero bits exists");
        let sig = kp.sign(transcript.as_bytes());
        assert_eq!(
            verify_signed_sms_request(
                sender,
                &kp.ed25519_public_bytes(),
                &kp.x25519_public_bytes(),
                "+15035550142",
                "Safe at Lincoln High",
                ts,
                nonce_17,
                ts + 5,
                &sig,
            ),
            Err(SmsRelayError::MissingOrInvalidPow)
        );
    }
}
