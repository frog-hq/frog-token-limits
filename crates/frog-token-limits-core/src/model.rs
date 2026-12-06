use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

pub const SCHEMA_VERSION: u32 = 1;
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
        if let Some(reset_ms) = self.resets_at_ms
            && reset_ms <= now_ms
        {
            next.already_reset = true;
            if next.used_bps.is_some() {
                next.used_bps = Some(0);
            }
        }
        next
    }

    #[must_use]
    pub fn pace_bps(&self, now_ms: i64) -> Option<u32> {
        let used = self.used_bps?;
        let window_sec = self.window_seconds?;
        let reset_ms = self.resets_at_ms?;
        if window_sec == 0 || reset_ms <= now_ms {
            return Some(0);
        }
        let window_ms = i64::try_from(window_sec).ok()?.checked_mul(1_000)?;
        if window_ms <= 0 {
            return None;
        }
        let remaining_ms = reset_ms.saturating_sub(now_ms).min(window_ms);
        let elapsed_ms = window_ms.saturating_sub(remaining_ms);
        let elapsed_bps = u32::try_from(elapsed_ms.saturating_mul(10_000) / window_ms).ok()?;
        if elapsed_bps == 0 {
            return Some(used);
        }
        u32::try_from(u64::from(used).saturating_mul(10_000) / u64::from(elapsed_bps)).ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountQuota {
    pub agent: String,
    pub account_scope: String,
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
            .max()
            .or_else(|| self.lanes.iter().filter_map(|lane| lane.used_bps).max());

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<ProviderDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchCandidate {
    pub agent: String,
    pub account_scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    pub remaining_bps: u32,
    pub bottleneck_used_bps: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pace_bps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_reset_at_ms: Option<i64>,
    pub exhausted: bool,
}

impl LimitsReport {
    #[must_use]
    pub fn new(
        sampled_at_ms: i64,
        accounts: Vec<AccountQuota>,
        diagnostics: Vec<ProviderDiagnostic>,
    ) -> Self {
        let mut report = Self {
            schema_version: SCHEMA_VERSION,
            sampled_at_ms,
            accounts,
            diagnostics,
        };
        report.normalize_at(sampled_at_ms);
        report
    }

    pub fn normalize_at(&mut self, now_ms: i64) {
        self.accounts = std::mem::take(&mut self.accounts)
            .into_iter()
            .filter(|acc| !acc.lanes.is_empty() || acc.reset_credits.unwrap_or(0) > 0)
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

    #[must_use]
    pub fn dispatch_candidates(&self, now_ms: i64) -> Vec<DispatchCandidate> {
        let projected = self.projected_at(now_ms);
        let mut out: Vec<DispatchCandidate> = projected
            .accounts
            .into_iter()
            .filter_map(|acc| {
                let used = acc.bottleneck_used_bps?;
                let remaining = MAX_BPS.saturating_sub(used);
                let pace = acc
                    .lanes
                    .iter()
                    .filter_map(|lane| lane.pace_bps(now_ms))
                    .max();
                Some(DispatchCandidate {
                    agent: acc.agent,
                    account_scope: acc.account_scope,
                    plan: acc.plan,
                    via: acc.via,
                    remaining_bps: remaining,
                    bottleneck_used_bps: used,
                    pace_bps: pace,
                    next_reset_at_ms: acc.next_reset_at_ms,
                    exhausted: used >= MAX_BPS,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            a.exhausted
                .cmp(&b.exhausted)
                .then_with(|| b.remaining_bps.cmp(&a.remaining_bps))
                .then_with(|| a.agent.cmp(&b.agent))
        });
        out
    }
}

#[must_use]
pub fn account_scope_hash(agent: &str, identity: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"frog-token-limits:scope:v1:");
    hasher.update(agent.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b":");
    hasher.update(identity.trim().as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(12);
    for byte in &digest[..6] {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn percent_to_bps(percent: f64) -> Option<u32> {
    if !percent.is_finite() || percent < 0.0 {
        return None;
    }
    let clamped = percent.clamp(0.0, 100.0);
    Some((clamped * 100.0).round() as u32)
}

#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn fraction_to_bps(fraction: f64) -> Option<u32> {
    if !fraction.is_finite() || fraction < 0.0 {
        return None;
    }
    let clamped = fraction.clamp(0.0, 1.0);
    Some((clamped * 10_000.0).round() as u32)
}

#[must_use]
pub fn remaining_fraction_to_used_bps(remaining: f64) -> Option<u32> {
    if !remaining.is_finite() {
        return None;
    }
    let clamped = remaining.clamp(0.0, 1.0);
    fraction_to_bps(1.0 - clamped)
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
                if !f.is_finite() || f <= 0.0 {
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
