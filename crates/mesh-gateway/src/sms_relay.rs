use std::collections::{HashMap, VecDeque};

use mesh_core::crypto::{compute_destination_id, normalize_e164_phone};
use mesh_core::wire::DestinationId;
use rand::Rng;
use serde::{Deserialize, Serialize};

pub const MAX_SMS_PER_HOUR: usize = 3;
pub const MAX_PER_PHONE_PER_HOUR: usize = 4;
pub const MAX_GLOBAL_SMS_PER_HOUR: usize = 60;
pub const MAX_GSM7_SEPTETS: usize = 160;
pub const REPLY_CODE_TTL_SECONDS: u64 = 24 * 3600;
const MAX_OUTBOX_LOG_ENTRIES: usize = 512;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundSmsRecord {
    pub reply_code: u32,
    pub from_node: String,
    pub to_phone: String,
    pub formatted_sms: String,
    pub gsm7_septets: usize,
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
    GlobalGatewayQuotaExceeded,
    RecipientPhoneRateLimited,
    BodyEmptyOrTooLong,
    NonGsm7Characters,
    BlockedRawUrlOrProxyTraffic,
    InvalidPhoneNumber,
    InvalidSenderSignature,
    StaleTimestamp,
    UnknownReplyCode,
}

/// Computes exact GSM 03.38 7-bit septet count for an ASCII string (`None` if any char is outside GSM-7).
/// Basic GSM-7 ASCII characters cost `1` septet; GSM-7 extension-table ASCII (`^ { } \ [ ~ ] |`) cost `2` septets (`0x1B` escape + code).
pub fn gsm7_septet_len(text: &str) -> Option<usize> {
    let mut septets = 0usize;
    for ch in text.chars() {
        if !ch.is_ascii() || ch == '`' {
            // Backtick (0x60) is NOT in GSM 03.38 and forces 70-char UCS-2 carrier encoding!
            return None;
        }
        match ch {
            '^' | '{' | '}' | '\\' | '[' | '~' | ']' | '|' => septets += 2,
            c if (' '..='~').contains(&c) || c == '\n' || c == '\r' => septets += 1,
            _ => return None,
        }
    }
    Some(septets)
}

/// Verifies an Ed25519-authenticated `tx_sms_relay` request (`C-01`) so unauthenticated WebSocket
/// peers cannot spoof another citizen's `DestinationId` or exhaust gateway SMS quotas.
pub fn verify_signed_sms_request(
    claimed_sender: DestinationId,
    sender_ed25519_pub: &[u8; 32],
    sender_x25519_pub: &[u8; 32],
    to_phone: &str,
    body: &str,
    req_timestamp_s: u64,
    now_s: u64,
    signature: &[u8; 64],
) -> Result<(), SmsRelayError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    if now_s.abs_diff(req_timestamp_s) > 300 {
        return Err(SmsRelayError::StaleTimestamp);
    }
    if compute_destination_id(sender_ed25519_pub, sender_x25519_pub) != claimed_sender {
        return Err(SmsRelayError::InvalidSenderSignature);
    }
    let vk = VerifyingKey::from_bytes(sender_ed25519_pub)
        .map_err(|_| SmsRelayError::InvalidSenderSignature)?;
    let transcript = format!(
        "cellfall.sms.v2:{}:{}:{}:{}",
        claimed_sender.to_hex(),
        to_phone.trim(),
        req_timestamp_s,
        body.trim()
    );
    vk.verify(transcript.as_bytes(), &Signature::from_bytes(signature))
        .map_err(|_| SmsRelayError::InvalidSenderSignature)
}

/// Rate-limited, UTF-8-safe, GSM-7-validated 2-way family check-in SMS relay (`C-01`–`C-05`).
pub struct SmsCheckInRelay {
    hourly_limit: usize,
    global_hourly_limit: usize,
    sent_timestamps: HashMap<DestinationId, Vec<u64>>,
    phone_timestamps: HashMap<String, Vec<u64>>,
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
            phone_timestamps: HashMap::new(),
            global_timestamps: VecDeque::new(),
            reply_routes: HashMap::new(),
            outbox_log: VecDeque::new(),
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

    fn prune_state(&mut self, now_s: u64) {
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
        self.phone_timestamps.retain(|_, v| {
            v.retain(|&ts| now_s.saturating_sub(ts) < 3600);
            !v.is_empty()
        });
    }

    pub fn relay_outbound(
        &mut self,
        sender: DestinationId,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        self.prune_state(now_s);

        let trimmed = body.trim().replace('`', "'");
        if trimmed.is_empty() {
            return Err(SmsRelayError::BodyEmptyOrTooLong);
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("http://")
            || lower.contains("https://")
            || lower.contains("socks5://")
            || lower.contains("ws://")
            || lower.contains("wss://")
        {
            return Err(SmsRelayError::BlockedRawUrlOrProxyTraffic);
        }

        let Some(phone_norm_bytes) = normalize_e164_phone(to_phone) else {
            return Err(SmsRelayError::InvalidPhoneNumber);
        };
        let normalized_phone =
            String::from_utf8_lossy(&phone_norm_bytes).into_owned();

        // 1. Global gateway hourly cap (anti-Sybil wallet protection, `C-01`)
        if self.global_timestamps.len() >= self.global_hourly_limit {
            return Err(SmsRelayError::GlobalGatewayQuotaExceeded);
        }

        // 2. Per-recipient E.164 phone hourly cap (prevents multi-Sybil harassment of one phone number)
        let phone_hist = self
            .phone_timestamps
            .entry(normalized_phone.clone())
            .or_default();
        if phone_hist.len() >= MAX_PER_PHONE_PER_HOUR {
            return Err(SmsRelayError::RecipientPhoneRateLimited);
        }

        // 3. Per-sender `DestinationId` hourly cap (`3/hr`)
        let sender_used = self
            .sent_timestamps
            .get(&sender)
            .map(|v| v.len())
            .unwrap_or(0);
        if sender_used >= self.hourly_limit {
            return Err(SmsRelayError::QuotaExceeded { remaining: 0 });
        }

        // 4. Generate unpredictable 6-digit 24h reply code (`100_000..=999_999`, `C-03`)
        let mut rng = rand::thread_rng();
        let mut reply_code = rng.gen_range(100_000u32..=999_999u32);
        for _ in 0..16 {
            if !self.reply_routes.contains_key(&reply_code) {
                break;
            }
            reply_code = rng.gen_range(100_000u32..=999_999u32);
        }

        // Use basic GSM-7 parentheses `(...)` instead of 2-septet `[` / `]` extension chars (`C-05`)!
        let formatted_sms = format!(
            "({} Off-Grid #{reply_code}) {trimmed}",
            mesh_core::BRAND_SMS_ASCII
        );
        let Some(gsm7_septets) = gsm7_septet_len(&formatted_sms) else {
            return Err(SmsRelayError::NonGsm7Characters);
        };
        if gsm7_septets > MAX_GSM7_SEPTETS {
            return Err(SmsRelayError::BodyEmptyOrTooLong);
        }

        // Commit quotas only after all payload validations pass
        self.global_timestamps.push_back(now_s);
        self.phone_timestamps
            .entry(normalized_phone.clone())
            .or_default()
            .push(now_s);
        let hist = self.sent_timestamps.entry(sender).or_default();
        hist.push(now_s);
        let remaining = self.hourly_limit.saturating_sub(hist.len());

        self.reply_routes.insert(
            reply_code,
            ReplyRouteEntry {
                destination: sender,
                expected_phone_digits: normalized_phone,
                expires_at_s: now_s.saturating_add(REPLY_CODE_TTL_SECONDS),
            },
        );

        let rec = OutboundSmsRecord {
            reply_code,
            from_node: sender.to_hex(),
            to_phone: to_phone.trim().to_string(),
            formatted_sms,
            gsm7_septets,
            timestamp_s: now_s,
        };
        if self.outbox_log.len() >= MAX_OUTBOX_LOG_ENTRIES {
            self.outbox_log.pop_front();
        }
        self.outbox_log.push_back(rec.clone());
        Ok((rec, remaining))
    }

    /// UTF-8-safe inbound SMS reply parser (`"#410123 We are safe"`, `C-02` & `C-03`).
    /// Never slices multi-byte UTF-8 characters mid-codepoint (`"#12€"` returns `Err(UnknownReplyCode)` cleanly).
    pub fn resolve_inbound_reply(
        &self,
        inbound_text: &str,
        from_phone_opt: Option<&str>,
        now_s: u64,
    ) -> Result<(DestinationId, String), SmsRelayError> {
        let trimmed = inbound_text.trim();
        let rest = trimmed.strip_prefix('#').unwrap_or(trimmed);
        // Count leading ASCII digits (`0x30..=0x39` are 1-byte UTF-8, so `digit_len` is ALWAYS a valid char boundary!).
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
        let route = self
            .reply_routes
            .get(&code)
            .ok_or(SmsRelayError::UnknownReplyCode)?;
        if now_s >= route.expires_at_s {
            return Err(SmsRelayError::UnknownReplyCode);
        }
        if let Some(raw_sender_phone) = from_phone_opt {
            if !raw_sender_phone.trim().is_empty() {
                let Some(norm_sender) = normalize_e164_phone(raw_sender_phone) else {
                    return Err(SmsRelayError::UnknownReplyCode);
                };
                if norm_sender.as_slice() != route.expected_phone_digits.as_bytes() {
                    return Err(SmsRelayError::UnknownReplyCode);
                }
            }
        }
        Ok((route.destination, rest[digit_len..].trim().to_string()))
    }
}
