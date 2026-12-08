use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const SCHEMA_VERSION: u32 = 2;
pub const MAX_BPS: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeSource {
    OauthApi,
    CliRpc,
    GatewayApi,
    SessionLogCache,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticCode {
    CredentialsExpired,
    KeychainLocked,
    MissingProfileScope,
    RateLimited,
    GatewayUnreachable,
    ProbeTimeout,
    UnsupportedTier,
    ParseFailed,
    AccessDenied,
    ReadFailed,
    InvalidValue,
    CacheError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderDiagnostic {
    pub agent: String,
    pub code: DiagnosticCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaAmount {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_micros: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_micros: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_micros: Option<i64>,
    pub currency: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaLane {
    pub observed_at_ms: i64,
    pub source: ProbeSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_interval: Option<String>,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used_bps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resets_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub already_reset: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount: Option<QuotaAmount>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

impl QuotaLane {
    #[must_use]
    pub fn projected_at(&self, now_ms: i64) -> Self {
        let mut next = self.clone();
        if next.id.is_empty()
            || next.id.len() > 32
            || !next
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":_-.".contains(&b))
        {
            let digest = Sha256::digest(next.id.as_bytes());
            next.id = format!("lane:{}", hex(&digest[..12]));
        }
        if let Some(reset_ms) = self.resets_at_ms
            && reset_ms <= now_ms
        {
            next.already_reset = true;
            next.used_bps = None;
            next.amount = None;
        }
        next
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountQuota {
    pub agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_scope: Option<String>,
    pub observed_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    pub source: ProbeSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bottleneck_used_bps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_credits: Option<u32>,
    pub lanes: Vec<QuotaLane>,
}

impl AccountQuota {
    #[must_use]
    pub fn finalize(mut self, now_ms: i64) -> Self {
        self.lanes = self
            .lanes
            .into_iter()
            .map(|lane| lane.projected_at(now_ms))
            .collect();
        self.bottleneck_used_bps = self
            .lanes
            .iter()
            .filter(|lane| !lane.already_reset)
            .filter_map(|lane| lane.used_bps)
            .max();

        let exhausted_reset = self
            .lanes
            .iter()
            .filter(|lane| !lane.already_reset && lane.used_bps.unwrap_or(0) >= MAX_BPS)
            .filter_map(|lane| lane.resets_at_ms)
            .filter(|&reset| reset > now_ms)
            .min();

        self.next_reset_at_ms = exhausted_reset.or_else(|| {
            self.lanes
                .iter()
                .filter(|lane| !lane.already_reset && lane.used_bps.is_some())
                .max_by_key(|lane| lane.used_bps.unwrap_or(0))
                .and_then(|lane| lane.resets_at_ms)
                .filter(|&reset| reset > now_ms)
        });
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LimitsReport {
    pub schema_version: u32,
    pub sampled_at_ms: i64,
    pub accounts: Vec<AccountQuota>,
    pub outcomes: Vec<AgentOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ProviderDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentOutcome {
    pub agent: String,
    pub status: ProbeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Ok,
    Failed,
    Absent,
    UnsupportedGateway,
}

impl LimitsReport {
    #[must_use]
    pub fn new(
        sampled_at_ms: i64,
        outcomes: Vec<AgentOutcome>,
        accounts: Vec<AccountQuota>,
        diagnostics: Vec<ProviderDiagnostic>,
    ) -> Self {
        let mut report = Self {
            schema_version: SCHEMA_VERSION,
            sampled_at_ms,
            outcomes,
            accounts,
            diagnostics,
        };
        report.normalize_at(sampled_at_ms);
        report
    }

    pub fn normalize_at(&mut self, now_ms: i64) {
        self.accounts = std::mem::take(&mut self.accounts)
            .into_iter()
            .filter(|acc| !acc.lanes.is_empty() || acc.reset_credits.is_some())
            .map(|acc| acc.finalize(now_ms))
            .collect();
        self.accounts.sort_by(|a, b| {
            b.bottleneck_used_bps
                .unwrap_or(0)
                .cmp(&a.bottleneck_used_bps.unwrap_or(0))
                .then_with(|| a.agent.cmp(&b.agent))
                .then_with(|| a.account_scope.cmp(&b.account_scope))
        });
        self.diagnostics.sort_by(|a, b| {
            a.agent
                .cmp(&b.agent)
                .then_with(|| (a.code as u8).cmp(&(b.code as u8)))
        });
        self.diagnostics.dedup();
    }

    #[must_use]
    pub fn projected_at(&self, now_ms: i64) -> Self {
        let mut copy = self.clone();
        copy.normalize_at(now_ms);
        copy
    }
}

#[must_use]
pub fn account_scope_hash(agent: &str, identity: &str, salt: Option<&[u8]>) -> Option<String> {
    use hmac::{Hmac, KeyInit, Mac};
    if identity.trim().is_empty() {
        return None;
    }
    let input = format!(
        "frog-token-limits:scope:v1:{}:{}",
        agent.trim().to_ascii_lowercase(),
        identity.trim()
    );
    let digest = if let Some(key) = salt {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).ok()?;
        mac.update(input.as_bytes());
        mac.finalize().into_bytes()
    } else {
        Sha256::digest(input.as_bytes())
    };
    Some(hex(&digest[..16]))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn percent_to_bps(percent: f64) -> Option<u32> {
    if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
        return None;
    }
    Some((percent * 100.0).round() as u32)
}

#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn fraction_to_bps(fraction: f64) -> Option<u32> {
    if !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return None;
    }
    Some((fraction * 10_000.0).round() as u32)
}

#[must_use]
pub fn remaining_fraction_to_used_bps(remaining: f64) -> Option<u32> {
    if !(0.0..=1.0).contains(&remaining) {
        return None;
    }
    fraction_to_bps(1.0 - remaining)
}

#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn dollars_to_micros(dollars: f64) -> Option<i64> {
    if !dollars.is_finite() || !(-9_000_000_000_000.0..=9_000_000_000_000.0).contains(&dollars) {
        return None;
    }
    Some((dollars * 1_000_000.0).round() as i64)
}

#[must_use]
pub fn parse_timestamp_ms(value: &serde_json::Value) -> Option<i64> {
    match value {
        serde_json::Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                if i <= 0 {
                    return None;
                }
                if i > 100_000_000_000 {
                    Some(i)
                } else {
                    i.checked_mul(1_000)
                }
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() || f <= 0.0 || f >= 9_223_372_036_854_775_808.0 {
                    return None;
                }
                #[allow(clippy::cast_possible_truncation)]
                if f > 100_000_000_000.0 {
                    Some(f.round() as i64)
                } else {
                    Some((f * 1_000.0).round() as i64)
                }
            } else {
                None
            }
        }
        serde_json::Value::String(raw) => parse_timestamp_str_ms(raw),
        _ => None,
    }
}

#[must_use]
pub fn parse_timestamp_str_ms(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(num) = trimmed.parse::<i64>() {
        if num <= 0 {
            return None;
        }
        return if num > 100_000_000_000 {
            Some(num)
        } else {
            num.checked_mul(1_000)
        };
    }
    let ts: Timestamp = trimmed.parse().ok()?;
    let ms = ts.as_millisecond();
    (ms > 0).then_some(ms)
}

#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

impl ProviderDiagnostic {
    pub(crate) fn new(agent: &str, code: DiagnosticCode) -> Self {
        Self {
            agent: agent.to_owned(),
            code,
            retry_after_ms: None,
        }
    }
}

pub(crate) fn calendar_month_seconds(now_ms: i64) -> Option<u64> {
    let date = Timestamp::from_millisecond(now_ms)
        .ok()?
        .to_zoned(jiff::tz::TimeZone::UTC)
        .date();
    Some(u64::try_from(date.days_in_month()).ok()? * 86_400)
}

pub(crate) fn provider_scope(agent: &str, id: &str, salt: Option<&[u8]>) -> Option<String> {
    if id.contains(['@', '/', '\\']) || id.chars().any(char::is_control) {
        return None;
    }
    account_scope_hash(agent, id, salt)
}
