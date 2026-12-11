use std::collections::HashMap;
use mesh_core::wire::DestinationId;
use serde::{Deserialize, Serialize};

pub const MAX_SMS_PER_HOUR: usize = 3;
pub const MAX_SMS_BODY_CHARS: usize = 140;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundSmsRecord {
    pub reply_code: u16,
    pub from_node: String,
    pub to_phone: String,
    pub formatted_sms: String,
    pub timestamp_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmsRelayError {
    QuotaExceeded { remaining: usize },
    BodyEmptyOrTooLong,
    BlockedRawUrlOrProxyTraffic,
    InvalidPhoneNumber,
    UnknownReplyCode,
}

/// Rate-limited 2-way family check-in SMS relay preventing Starlink gateway quota abuse.
pub struct SmsCheckInRelay {
    hourly_limit: usize,
    sent_timestamps: HashMap<DestinationId, Vec<u64>>,
    reply_routes: HashMap<u16, DestinationId>,
    next_code: u16,
    pub outbox_log: Vec<OutboundSmsRecord>,
}

#[allow(non_snake_case)]
impl SmsCheckInRelay {
    pub fn new(hourly_limit: usize) -> Self {
        Self {
            hourly_limit: hourly_limit.max(1),
            sent_timestamps: HashMap::new(),
            reply_routes: HashMap::new(),
            next_code: 4100,
            outbox_log: Vec::new(),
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

    pub fn relay_outbound(
        &mut self,
        sender: DestinationId,
        to_phone: &str,
        body: &str,
        now_s: u64,
    ) -> Result<(OutboundSmsRecord, usize), SmsRelayError> {
        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.chars().count() > MAX_SMS_BODY_CHARS {
            return Err(SmsRelayError::BodyEmptyOrTooLong);
        }
        // Strictly block HTTP/IP proxy tunneling attempts disguised as SMS payloads.
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("http://") || lower.contains("https://") || lower.contains("socks5://") {
            return Err(SmsRelayError::BlockedRawUrlOrProxyTraffic);
        }
        if mesh_core::crypto::normalize_and_hash_phone(to_phone).is_none() {
            return Err(SmsRelayError::InvalidPhoneNumber);
        }

        let hist = self.sent_timestamps.entry(sender).or_default();
        hist.retain(|&ts| now_s.saturating_sub(ts) < 3600);
        if hist.len() >= self.hourly_limit {
            return Err(SmsRelayError::QuotaExceeded { remaining: 0 });
        }
        hist.push(now_s);
        let remaining = self.hourly_limit - hist.len();

        self.next_code = if self.next_code >= 9990 {
            4100
        } else {
            self.next_code + 1
        };
        let reply_code = self.next_code;
        self.reply_routes.insert(reply_code, sender);

        let rec = OutboundSmsRecord {
            reply_code,
            from_node: sender.to_hex(),
            to_phone: to_phone.trim().to_string(),
            formatted_sms: format!(
                "[{} Off-Grid #{reply_code}] {trimmed}",
                mesh_core::BRAND_SMS_ASCII
            ),
            timestamp_s: now_s,
        };
        self.outbox_log.push(rec.clone());
        Ok((rec, remaining))
    }

    /// Parses an inbound off-mesh family SMS reply (`"#4101 We are safe at Aunt Sarah's"`)
    /// and resolves the target mesh `DestinationId`.
    pub fn resolve_inbound_reply(&self, inbound_text: &str) -> Result<(DestinationId, String), SmsRelayError> {
        let trimmed = inbound_text.trim();
        let rest = trimmed.strip_prefix('#').unwrap_or(trimmed);
        if rest.len() < 4 {
            return Err(SmsRelayError::UnknownReplyCode);
        }
        let code: u16 = rest[..4]
            .parse()
            .map_err(|_| SmsRelayError::UnknownReplyCode)?;
        let dest = self
            .reply_routes
            .get(&code)
            .copied()
            .ok_or(SmsRelayError::UnknownReplyCode)?;
        Ok((dest, rest[4..].trim().to_string()))
    }
}
