pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod gateway;
pub mod gemini;

use std::time::Duration;

use crate::{
    ProbeEnv,
    http::HttpTransport,
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaLane,
        account_scope_hash, parse_timestamp_ms, percent_to_bps,
    },
    providers::gateway::{GatewayTarget, probe_gateway},
};

pub const KNOWN_AGENTS: [&str; 7] = [
    "claude", "codex", "agy", "gemini", "opencode", "dsh", "sub2api",
];

#[must_use]
pub fn probe_optional_gateways(
    env: &ProbeEnv,
    agent_filter: Option<&str>,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let mut accounts = Vec::new();
    let mut diagnostics = Vec::new();

    if agent_filter.is_none_or(|f| f == "sub2api")
        && let (Some(base), Some(key)) = (env.var("SUB2API_BASE_URL"), env.var("SUB2API_API_KEY"))
        && !base.trim().is_empty()
        && !key.trim().is_empty()
    {
        match probe_gateway(
            &GatewayTarget {
                agent: "sub2api".to_owned(),
                base_url: base,
                token: key,
            },
            transport,
            now_ms,
            timeout,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        }
    }

    if agent_filter.is_none_or(|f| f == "dsh")
        && let Some(key) = env
            .var("DEEPSEEK_API_KEY")
            .or_else(|| env.var("DEEPSEEK_KEY"))
        && !key.trim().is_empty()
    {
        match probe_gateway(
            &GatewayTarget {
                agent: "dsh".to_owned(),
                base_url: "https://api.deepseek.com".to_owned(),
                token: key,
            },
            transport,
            now_ms,
            timeout,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        }
    }

    if agent_filter.is_none_or(|f| f == "opencode")
        && let Some(key) = env.var("OPENCODE_API_KEY")
        && !key.trim().is_empty()
    {
        match probe_opencode_go(&key, transport, now_ms, timeout) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        }
    }

    (accounts, diagnostics)
}

fn probe_opencode_go(
    api_key: &str,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let resp = transport
        .send(&crate::http::HttpRequest {
            method: "GET".to_owned(),
            url: "https://opencode.ai/zen/go/v1/usage".to_owned(),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", api_key.trim()),
                ),
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            timeout,
        })
        .map_err(|_| ProviderDiagnostic {
            agent: "opencode".to_owned(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        })?;
    if resp.status != 200 {
        return Err(ProviderDiagnostic {
            agent: "opencode".to_owned(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        });
    }
    let json: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|_| ProviderDiagnostic {
            agent: "opencode".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        })?;
    let usage = json.get("usage").unwrap_or(&json);
    let mut lanes = Vec::new();
    for (key, id, sec) in [
        ("rollingUsage", "5h", 18_000_u64),
        ("rolling", "5h", 18_000_u64),
        ("weeklyUsage", "7d", 604_800_u64),
        ("weekly", "7d", 604_800_u64),
        ("monthlyUsage", "30d", 2_592_000_u64),
        ("monthly", "30d", 2_592_000_u64),
    ] {
        if lanes.iter().any(|l: &QuotaLane| l.id == id) {
            continue;
        }
        let Some(w) = usage.get(key).and_then(serde_json::Value::as_object) else {
            continue;
        };
        let pct = w
            .get("usagePercent")
            .or_else(|| w.get("percent"))
            .and_then(serde_json::Value::as_f64);
        let Some(used_bps) = pct.and_then(percent_to_bps) else {
            continue;
        };
        let resets_at_ms = w
            .get("resetInSec")
            .and_then(serde_json::Value::as_i64)
            .filter(|&s| s > 0)
            .map(|s| now_ms + s * 1_000)
            .or_else(|| w.get("resetsAt").and_then(parse_timestamp_ms));
        lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
            id: id.to_owned(),
            scope: None,
            window_seconds: Some(sec),
            used_bps: Some(used_bps),
            resets_at_ms,
            already_reset: false,
            amount: None,
        });
    }
    if lanes.is_empty() {
        return Err(ProviderDiagnostic {
            agent: "opencode".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        });
    }
    Ok(AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
        agent: "opencode".to_owned(),
        account_scope: account_scope_hash("opencode", api_key),
        plan: Some("Go".to_owned()),
        via: None,
        source: ProbeSource::OauthApi,
        bottleneck_used_bps: None,
        next_reset_at_ms: None,
        reset_credits: None,
        lanes,
    }
    .finalize(now_ms))
}
