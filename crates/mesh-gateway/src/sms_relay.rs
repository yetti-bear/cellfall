use std::collections::{HashMap, VecDeque};

use mesh_core::crypto::{compute_destination_id, normalize_e164_phone, DEFAULT_PUBLIC_POW_BITS};
use mesh_core::wire::DestinationId;
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub const MAX_SMS_PER_HOUR: usize = 3;
pub const MAX_SMS_PER_CONN_PER_HOUR: usize = 3;
pub const MAX_PER_PHONE_PER_HOUR: usize = 4;
pub const MAX_GLOBAL_SMS_PER_HOUR: usize = 60;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsRelayError {
    QuotaExceeded { remaining: usize },
    ConnectionQuotaExceeded,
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

/// Mines a header/transcript-bound BLAKE3 Micro-PoW nonce for `tx_sms_relay` (`P2-19`).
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
    let mut hasher = blake3::Hasher::new_derive_key("cellfall.sms.pow.v1");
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

/// Verifies an Ed25519-authenticated + 16-bit Micro-PoW `tx_sms_relay` request (`C-01`, `P2-19`, `P2-L9`)
/// and returns its 32-byte BLAKE3 transcript hash for non-evictable replay protection (`H-3`).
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
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    if now_s.abs_diff(req_timestamp_s) > 300 {
        return Err(SmsRelayError::StaleTimestamp);
    }
    if compute_destination_id(sender_ed25519_pub, sender_x25519_pub) != claimed_sender {
        return Err(SmsRelayError::InvalidSenderSignature);
    }
    let transcript = canonical_sms_transcript(claimed_sender, to_phone, body, req_timestamp_s);
    if !verify_sms_pow(&transcript, pow_nonce, DEFAULT_PUBLIC_POW_BITS) {
        return Err(SmsRelayError::MissingOrInvalidPow);
    }
    let vk = VerifyingKey::from_bytes(sender_ed25519_pub)
        .map_err(|_| SmsRelayError::InvalidSenderSignature)?;
    vk.verify(transcript.as_bytes(), &Signature::from_bytes(signature))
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

/// Rate-limited, replay-protected, GSM-7 / UCS-2 2-way family check-in SMS relay (`H-2`..`H-4`, `L-21`, `P2-19`, `P2-30`).
pub struct SmsCheckInRelay {
    hourly_limit: usize,
    global_hourly_limit: usize,
    sent_timestamps: HashMap<DestinationId, Vec<u64>>,
    conn_timestamps: HashMap<u64, Vec<u64>>,
    phone_timestamps: HashMap<String, Vec<u64>>,
    identity_first_seen_s: HashMap<DestinationId, u64>,
    seen_transcripts: VecDeque<([u8; 32], u64)>,
    global_timestamps: VecDeque<u64>,
    reply_routes: HashMap<u32, ReplyRouteEntry>,
    pub outbox_log: VecDeque<OutboundSmsRecord>,
}

impl SmsCheckInRelay {
    pub fn new(hourly_limit: usize) -> Self {
        Self {
            hourly_limit: hourly_limit.max(1),
            global_hourly_limit: MAX_GLOBAL_SMS_PER_HOUR,
            sent_timestamps: HashMap::new(),
            conn_timestamps: HashMap::new(),
            phone_timestamps: HashMap::new(),
            identity_first_seen_s: HashMap::new(),
            seen_transcripts: VecDeque::new(),
            global_timestamps: VecDeque::new(),
            reply_routes: HashMap::new(),
            outbox_log: VecDeque::new(),
        }
    }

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
        let used = self
            .sent_timestamps
            .get(sender)
            .map(|v| v.iter().filter(|&&ts| now_s.saturating_sub(ts) < 3600).count())
            .unwrap_or(0);
        self.hourly_limit.saturating_sub(used)
    }

    fn prune_replay_cache(&mut self, now_s: u64) {
        while let Some(&(_, ts)) = self.seen_transcripts.front() {
            if now_s.saturating_sub(ts) > REPLAY_CACHE_TTL_SECONDS {
                self.seen_transcripts.pop_front();
            } else {
                break;
            }
        }
    }

    /// Read-only replay pre-check (`H-3`): rejects replayed transcripts and refuses to evict any live
    /// entry inside the `600s` (`2 * 300s` freshness) window!
    pub fn check_transcript_fresh(&mut self, digest: &[u8; 32], now_s: u64) -> Result<(), SmsRelayError> {
        self.prune_replay_cache(now_s);
        if self
            .seen_transcripts
            .iter()
            .any(|(seen, _)| bool::from(seen.ct_eq(digest)))
        {
            return Err(SmsRelayError::ReplayedRequest);
        }
        if self.seen_transcripts.len() >= MAX_REPLAY_CACHE_ENTRIES {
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

    fn prune_state(&mut self, now_s: u64) {
        self.prune_replay_cache(now_s);
        while let Some(&front) = self.global_timestamps.front() {
            if now_s.saturating_sub(front) >= 3600 {
                self.global_timestamps.pop_front();
            } else {
                break;
            }
        }
        self.reply_routes
            .retain(|_, entry| now_s < entry.expires_at_s);
        self.sent_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        self.conn_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        self.phone_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
        if self.identity_first_seen_s.len() >= MAX_TRACKED_IDENTITIES {
            self.identity_first_seen_s
                .retain(|_, &mut ts| now_s.saturating_sub(ts) < 86_400);
        }
    }

    /// Validates all quotas (`global`, `50% mature reserve`, `per-conn`, `per-phone`, `per-sender`)
    /// and prepares an `OutboundSmsRecord` WITHOUT committing quota until HTTP carrier dispatch succeeds (`H-2`, `H-3`)!
    pub fn prepare_outbound_with_conn(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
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

        // 1. Global gateway hourly cap + 50% mature-identity reserve (`H-3`, `H-4`):
        // Unknown identities fail closed as immature (`is_mature = false`) when tracking map is full!
        if self.global_timestamps.len() >= self.global_hourly_limit {
            return Err(SmsRelayError::GlobalGatewayQuotaExceeded);
        }
        let is_mature = self
            .identity_first_seen_s
            .get(&sender)
            .map_or(false, |&first_seen| {
                now_s.saturating_sub(first_seen) >= NEW_IDENTITY_MATURITY_SECONDS
            });
        if !is_mature && self.global_timestamps.len() >= (self.global_hourly_limit / 2) {
            return Err(SmsRelayError::NewIdentityGlobalReserveActive);
        }

        // 2. Per-WebSocket connection cap (`3/hr`)
        if let Some(cid) = conn_id {
            let used = self.conn_timestamps.get(&cid).map(|v| v.len()).unwrap_or(0);
            if used >= MAX_SMS_PER_CONN_PER_HOUR {
                return Err(SmsRelayError::ConnectionQuotaExceeded);
            }
        }

        // 3. Per-recipient E.164 phone hourly cap (`4/hr`)
        if self
            .phone_timestamps
            .get(&normalized_phone)
            .map(|v| v.len())
            .unwrap_or(0)
            >= MAX_PER_PHONE_PER_HOUR
        {
            return Err(SmsRelayError::RecipientPhoneRateLimited);
        }

        // 4. Per-sender `DestinationId` hourly cap (`3/hr`)
        let sender_used = self
            .sent_timestamps
            .get(&sender)
            .map(|v| v.len())
            .unwrap_or(0);
        if sender_used >= self.hourly_limit {
            return Err(SmsRelayError::QuotaExceeded { remaining: 0 });
        }

        // 5. Generate unpredictable 6-digit 24h one-time reply code (`100_000..=999_999`)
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

    /// Commits quota, replay digest, verified identity maturity seed, and 24h reply route AFTER
    /// carrier HTTP `2xx` (or demo dispatch) succeeds (`H-2`, `H-3`, `H-4`).
    pub fn commit_dispatched_outbound(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        transcript_digest: Option<[u8; 32]>,
        rec: OutboundSmsRecord,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        if let Some(ref digest) = transcript_digest {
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
        let hist = self.sent_timestamps.entry(sender).or_default();
        hist.push(now_s);
        let remaining = self.hourly_limit.saturating_sub(hist.len());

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

    pub fn relay_outbound(
        &mut self,
        sender: DestinationId,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        self.relay_outbound_with_conn(sender, None, None, to_phone, body, now_s)
    }

    pub fn relay_outbound_with_conn(
        &mut self,
        sender: DestinationId,
        conn_id: Option<u64>,
        transcript_digest: Option<[u8; 32]>,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        let prepared =
            self.prepare_outbound_with_conn(sender, conn_id, transcript_digest, to_phone, body, now_s)?;
        self.commit_dispatched_outbound(sender, conn_id, transcript_digest, prepared, now_s)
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
