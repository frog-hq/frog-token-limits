use std::time::Duration;

use serde_json::Value;
use url::Url;

use crate::{
    http::{HttpError, HttpRequest, HttpTransport, is_allowed_url},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaAmount, QuotaLane,
        account_scope_hash, dollars_to_micros, parse_timestamp_ms, percent_to_bps, slugify,
    },
};

#[derive(Debug, Clone)]
pub struct GatewayTarget {
    pub agent: String,
    pub base_url: String,
    pub token: String,
}

#[must_use]
pub fn is_official_provider_host(base_url: &str) -> bool {
    let Ok(parsed) = Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower == "api.anthropic.com"
        || lower.ends_with(".anthropic.com")
        || lower == "api.openai.com"
        || lower.ends_with(".openai.com")
        || lower == "chatgpt.com"
        || lower.ends_with(".chatgpt.com")
        || lower.ends_with(".googleapis.com")
}

pub fn probe_gateway(
    target: &GatewayTarget,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let trimmed_base = target.base_url.trim().trim_end_matches('/');
    let Ok(parsed_base) = Url::parse(trimmed_base) else {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        });
    };
    if !is_allowed_url(&parsed_base) {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        });
    }

    let host_lower = parsed_base
        .host_str()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if host_lower.contains("openrouter.ai") {
        return probe_openrouter(target, trimmed_base, transport, now_ms, timeout);
    }
    if host_lower.contains("api.deepseek.com") {
        return probe_deepseek_balance(target, trimmed_base, transport, now_ms, timeout);
    }

    let root = trimmed_base.strip_suffix("/v1").unwrap_or(trimmed_base);
    let sub2api_url = format!("{root}/v1/usage?days=30&timezone=UTC");
    let headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", target.token.trim()),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    match transport.send(&HttpRequest {
        method: "GET".to_owned(),
        url: sub2api_url,
        headers: headers.clone(),
        body: None,
        timeout,
    }) {
        Ok(resp) if resp.status == 200 => {
            if let Some(quota) =
                parse_sub2api_response(&target.agent, root, &target.token, &resp.body, now_ms)
            {
                return Ok(quota);
            }
        }
        Ok(resp) if resp.status == 401 || resp.status == 403 => {
            return Err(ProviderDiagnostic {
                agent: target.agent.clone(),
                code: DiagnosticCode::CredentialsExpired,
                retry_after_ms: None,
            });
        }
        Ok(resp) if resp.status == 429 => {
            return Err(ProviderDiagnostic {
                agent: target.agent.clone(),
                code: DiagnosticCode::RateLimited,
                retry_after_ms: resp
                    .retry_after_seconds
                    .and_then(|s| i64::try_from(s).ok())
                    .map(|s| now_ms + s * 1_000),
            });
        }
        Err(HttpError::Timeout) => {
            return Err(ProviderDiagnostic {
                agent: target.agent.clone(),
                code: DiagnosticCode::ProbeTimeout,
                retry_after_ms: None,
            });
        }
        _ => {}
    }

    // Fallback to LLM-API-Key-Proxy `/v1/quota-stats`
    let proxy_url = format!("{root}/v1/quota-stats");
    match transport.send(&HttpRequest {
        method: "GET".to_owned(),
        url: proxy_url,
        headers,
        body: None,
        timeout,
    }) {
        Ok(resp) if resp.status == 200 => {
            parse_llm_proxy_response(&target.agent, root, &target.token, &resp.body, now_ms)
                .ok_or_else(|| ProviderDiagnostic {
                    agent: target.agent.clone(),
                    code: DiagnosticCode::ParseFailed,
                    retry_after_ms: None,
                })
        }
        Err(HttpError::Timeout) => Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::ProbeTimeout,
            retry_after_ms: None,
        }),
        _ => Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        }),
    }
}

#[must_use]
pub fn parse_sub2api_response(
    agent: &str,
    origin: &str,
    token: &str,
    body: &[u8],
    now_ms: i64,
) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;
    let mut lanes = Vec::new();

    if let Some(rate_limits) = obj.get("rate_limits").and_then(Value::as_array) {
        for entry in rate_limits {
            let Some(item) = entry.as_object() else {
                continue;
            };
            let window_label = item
                .get("window")
                .and_then(Value::as_str)
                .unwrap_or("window");
            let window_seconds = parse_window_seconds(window_label);
            let used = item.get("used").and_then(Value::as_f64);
            let limit = item.get("limit").and_then(Value::as_f64);
            let pct = item
                .get("used_percent")
                .and_then(Value::as_f64)
                .or_else(|| match (used, limit) {
                    (Some(u), Some(l)) if l > 0.0 => Some((u / l) * 100.0),
                    _ => None,
                });
            let Some(used_bps) = pct.and_then(percent_to_bps) else {
                continue;
            };
            let resets_at_ms = item
                .get("reset_at")
                .or_else(|| item.get("resets_at"))
                .and_then(parse_timestamp_ms);
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
                id: format!("sub2api:{}", slugify(window_label)),
                scope: None,
                window_seconds,
                used_bps: Some(used_bps),
                resets_at_ms,
                already_reset: false,
                amount: None,
            });
        }
    }

    if let Some(quota) = obj.get("quota").and_then(Value::as_object) {
        let limit = quota.get("limit").and_then(Value::as_f64);
        let used = quota.get("used").and_then(Value::as_f64);
        let remaining = quota.get("remaining").and_then(Value::as_f64);
        let unit = quota
            .get("unit")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .to_owned();
        if let (Some(u), Some(l)) = (used, limit)
            && l > 0.0
        {
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
                id: "sub2api:quota".to_owned(),
                scope: None,
                window_seconds: None,
                used_bps: percent_to_bps((u / l) * 100.0),
                resets_at_ms: obj.get("expires_at").and_then(parse_timestamp_ms),
                already_reset: false,
                amount: Some(QuotaAmount {
                    used_micros: dollars_to_micros(u),
                    limit_micros: dollars_to_micros(l),
                    remaining_micros: remaining.and_then(dollars_to_micros),
                    currency: unit,
                }),
            });
        }
    }

    if let Some(sub) = obj.get("subscription").and_then(Value::as_object) {
        let expires_ms = sub.get("expires_at").and_then(parse_timestamp_ms);
        for (id, sec, used_k, limit_k) in [
            ("1d", 86_400_u64, "daily_usage_usd", "daily_limit_usd"),
            ("7d", 604_800_u64, "weekly_usage_usd", "weekly_limit_usd"),
            (
                "30d",
                2_592_000_u64,
                "monthly_usage_usd",
                "monthly_limit_usd",
            ),
        ] {
            let used = sub.get(used_k).and_then(Value::as_f64);
            let limit = sub.get(limit_k).and_then(Value::as_f64);
            if let (Some(u), Some(l)) = (used, limit)
                && l > 0.0
            {
                lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
                    id: format!("sub2api:{id}"),
                    scope: None,
                    window_seconds: Some(sec),
                    used_bps: percent_to_bps((u / l) * 100.0),
                    resets_at_ms: if id == "30d" { expires_ms } else { None },
                    already_reset: false,
                    amount: Some(QuotaAmount {
                        used_micros: dollars_to_micros(u),
                        limit_micros: dollars_to_micros(l),
                        remaining_micros: dollars_to_micros((l - u).max(0.0)),
                        currency: "USD".to_owned(),
                    }),
                });
            }
        }
    }

    if lanes.is_empty()
        && let Some(bal) = obj
            .get("balance")
            .or_else(|| obj.get("remaining"))
            .and_then(Value::as_f64)
    {
        let unit = obj
            .get("unit")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .to_owned();
        lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
            id: "sub2api:balance".to_owned(),
            scope: None,
            window_seconds: None,
            used_bps: None,
            resets_at_ms: None,
            already_reset: false,
            amount: Some(QuotaAmount {
                used_micros: None,
                limit_micros: None,
                remaining_micros: dollars_to_micros(bal),
                currency: unit,
            }),
        });
    }

    if lanes.is_empty() {
        return None;
    }

    let plan = obj
        .get("planName")
        .or_else(|| obj.get("plan_name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: agent.to_owned(),
            account_scope: account_scope_hash(agent, &format!("sub2api:{origin}:{token}")),
            plan,
            via: Some("sub2api".to_owned()),
            source: ProbeSource::GatewayApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}

#[must_use]
pub fn parse_llm_proxy_response(
    agent: &str,
    origin: &str,
    token: &str,
    body: &[u8],
    now_ms: i64,
) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let groups = json.get("quota_groups")?;
    let mut lanes = Vec::new();
    let mut push_group = |name: &str, entry: &Value| {
        let Some(obj) = entry.as_object() else {
            return;
        };
        let used_pct = obj.get("used_percent").and_then(Value::as_f64).or_else(|| {
            obj.get("remaining_percent")
                .and_then(Value::as_f64)
                .map(|rem| 100.0 - rem)
        });
        let Some(used_bps) = used_pct.and_then(percent_to_bps) else {
            return;
        };
        lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
            id: format!("proxy:{}", slugify(name)),
            scope: Some(name.to_owned()),
            window_seconds: obj.get("window_seconds").and_then(Value::as_u64),
            used_bps: Some(used_bps),
            resets_at_ms: obj
                .get("reset_at")
                .or_else(|| obj.get("resets_at"))
                .and_then(parse_timestamp_ms),
            already_reset: false,
            amount: None,
        });
    };

    if let Some(arr) = groups.as_array() {
        for item in arr {
            let label = item
                .get("name")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("pool");
            push_group(label, item);
        }
    } else if let Some(map) = groups.as_object() {
        for (key, val) in map {
            push_group(key, val);
        }
    }

    if lanes.is_empty() {
        return None;
    }

    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: agent.to_owned(),
            account_scope: account_scope_hash(agent, &format!("llm-proxy:{origin}:{token}")),
            plan: None,
            via: Some("llm-proxy".to_owned()),
            source: ProbeSource::GatewayApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}

fn probe_openrouter(
    target: &GatewayTarget,
    base: &str,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let root = base
        .strip_suffix("/v1")
        .unwrap_or(base)
        .strip_suffix("/api")
        .unwrap_or(base);
    let url = format!("{root}/api/v1/key");
    let resp = transport
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url,
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", target.token.trim()),
                ),
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            timeout,
        })
        .map_err(|_| ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        })?;
    if resp.status != 200 {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: if resp.status == 401 || resp.status == 403 {
                DiagnosticCode::CredentialsExpired
            } else {
                DiagnosticCode::GatewayUnreachable
            },
            retry_after_ms: None,
        });
    }
    let json: Value = serde_json::from_slice(&resp.body).map_err(|_| ProviderDiagnostic {
        agent: target.agent.clone(),
        code: DiagnosticCode::ParseFailed,
        retry_after_ms: None,
    })?;
    let data = json.get("data").unwrap_or(&json);
    let usage = data.get("usage").and_then(Value::as_f64).unwrap_or(0.0);
    let limit = data.get("limit").and_then(Value::as_f64);
    let Some(lim) = limit.filter(|&l| l > 0.0) else {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::UnsupportedTier,
            retry_after_ms: None,
        });
    };
    let lane = QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
        id: "openrouter:limit".to_owned(),
        scope: None,
        window_seconds: None,
        used_bps: percent_to_bps((usage / lim) * 100.0),
        resets_at_ms: None,
        already_reset: false,
        amount: Some(QuotaAmount {
            used_micros: dollars_to_micros(usage),
            limit_micros: dollars_to_micros(lim),
            remaining_micros: dollars_to_micros((lim - usage).max(0.0)),
            currency: "USD".to_owned(),
        }),
    };
    Ok(AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
        agent: target.agent.clone(),
        account_scope: account_scope_hash(&target.agent, &format!("openrouter:{}", target.token)),
        plan: None,
        via: Some("openrouter".to_owned()),
        source: ProbeSource::GatewayApi,
        bottleneck_used_bps: None,
        next_reset_at_ms: None,
        reset_credits: None,
        lanes: vec![lane],
    }
    .finalize(now_ms))
}

fn probe_deepseek_balance(
    target: &GatewayTarget,
    base: &str,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let root = base.strip_suffix("/v1").unwrap_or(base);
    let url = format!("{root}/user/balance");
    let resp = transport
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url,
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", target.token.trim()),
                ),
                ("Accept".to_owned(), "application/json".to_owned()),
            ],
            body: None,
            timeout,
        })
        .map_err(|_| ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        })?;
    if resp.status != 200 {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        });
    }
    let json: Value = serde_json::from_slice(&resp.body).map_err(|_| ProviderDiagnostic {
        agent: target.agent.clone(),
        code: DiagnosticCode::ParseFailed,
        retry_after_ms: None,
    })?;
    let infos = json.get("balance_infos").and_then(Value::as_array);
    let picked = infos.and_then(|arr| {
        arr.iter()
            .find(|i| i.get("currency").and_then(Value::as_str) == Some("USD"))
            .or_else(|| arr.first())
    });
    let Some(info) = picked else {
        return Err(ProviderDiagnostic {
            agent: target.agent.clone(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        });
    };
    let total_str = info
        .get("total_balance")
        .and_then(Value::as_str)
        .unwrap_or("0");
    let total = total_str.parse::<f64>().unwrap_or(0.0);
    let currency = info
        .get("currency")
        .and_then(Value::as_str)
        .unwrap_or("CNY")
        .to_owned();
    Ok(AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
        agent: target.agent.clone(),
        account_scope: account_scope_hash(&target.agent, &format!("deepseek:{}", target.token)),
        plan: None,
        via: None,
        source: ProbeSource::GatewayApi,
        bottleneck_used_bps: None,
        next_reset_at_ms: None,
        reset_credits: None,
        lanes: vec![QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
            id: "balance".to_owned(),
            scope: None,
            window_seconds: None,
            used_bps: None,
            resets_at_ms: None,
            already_reset: false,
            amount: Some(QuotaAmount {
                used_micros: None,
                limit_micros: None,
                remaining_micros: dollars_to_micros(total),
                currency,
            }),
        }],
    }
    .finalize(now_ms))
}

fn parse_window_seconds(raw: &str) -> Option<u64> {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(num) = lower.strip_suffix('h').and_then(|s| s.parse::<u64>().ok()) {
        return num.checked_mul(3_600);
    }
    if let Some(num) = lower.strip_suffix('d').and_then(|s| s.parse::<u64>().ok()) {
        return num.checked_mul(86_400);
    }
    if let Some(num) = lower.strip_suffix('m').and_then(|s| s.parse::<u64>().ok()) {
        return num.checked_mul(60);
    }
    None
}
