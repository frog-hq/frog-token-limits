use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::{QuotaAmount, slugify};
pub(super) const ADAPTER: Adapter = Adapter {
    host: None,
    endpoint: "/v1/usage?days=30&timezone=UTC",
    parse,
    reports_no_limits,
};

const UNLIMITED_REMAINING: f64 = -1.0;

fn reports_no_limits(json: &Value) -> bool {
    let unlimited_subscription = json.get("balance").is_none()
        && json
            .get("remaining")
            .and_then(Value::as_f64)
            .is_some_and(|v| (v - UNLIMITED_REMAINING).abs() < f64::EPSILON);
    let uncapped_key = json.get("mode").and_then(Value::as_str) == Some("quota_limited")
        && json.get("quota").is_none()
        && json.get("rate_limits").is_none();
    unlimited_subscription || uncapped_key
}

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;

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
            let used = item.get("used").and_then(|v| sample.number(v));
            let limit = item.get("limit").and_then(|v| sample.number(v));
            let pct = item
                .get("used_percent")
                .and_then(|v| sample.number(v))
                .or_else(|| match (used, limit) {
                    (Some(u), Some(l)) if l > 0.0 => Some((u / l) * 100.0),
                    _ => None,
                });
            let used_bps = pct.and_then(|v| sample.percent(v));
            let resets_at_ms = item
                .get("reset_at")
                .or_else(|| item.get("resets_at"))
                .and_then(|v| sample.timestamp(v));
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
                id: format!("sub2api:{}", slugify(window_label)),
                scope: None,
                window_seconds,
                used_bps,
                resets_at_ms,
                already_reset: false,
                amount: None,
            });
        }
    }

    if let Some(quota) = obj.get("quota").and_then(Value::as_object) {
        let limit = quota.get("limit").and_then(|v| sample.number(v));
        let used = quota.get("used").and_then(|v| sample.number(v));
        let remaining = quota.get("remaining").and_then(|v| sample.number(v));
        let unit = quota
            .get("unit")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .to_owned();
        if let (Some(u), Some(l)) = (used, limit)
            && sample.checked((l > 0.0).then_some(())).is_some()
        {
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::GatewayApi,
                reset_interval: None,
                id: "sub2api:quota".to_owned(),
                scope: None,
                window_seconds: None,
                used_bps: sample.percent((u / l) * 100.0),
                resets_at_ms: None,
                already_reset: false,
                amount: Some(QuotaAmount {
                    used_micros: sample.micros(u),
                    limit_micros: sample.micros(l),
                    remaining_micros: remaining.and_then(|v| sample.micros(v)),
                    currency: unit,
                }),
            });
        }
    }

    if let Some(sub) = obj.get("subscription").and_then(Value::as_object) {
        for (id, sec, used_k, limit_k) in [
            ("1d", 86_400_u64, "daily_usage_usd", "daily_limit_usd"),
            ("7d", 604_800_u64, "weekly_usage_usd", "weekly_limit_usd"),
            (
                "month",
                2_592_000_u64,
                "monthly_usage_usd",
                "monthly_limit_usd",
            ),
        ] {
            let used = sub.get(used_k).and_then(|v| sample.number(v));
            let limit = sub.get(limit_k).and_then(|v| sample.number(v));
            if let (Some(u), Some(l)) = (used, limit)
                && sample.checked((l > 0.0).then_some(())).is_some()
            {
                lanes.push(QuotaLane {
                    observed_at_ms: now_ms,
                    source: ProbeSource::GatewayApi,
                    reset_interval: None,
                    id: format!("sub2api:{id}"),
                    scope: None,
                    window_seconds: if id == "month" {
                        crate::model::calendar_month_seconds(now_ms)
                    } else {
                        Some(sec)
                    },
                    used_bps: sample.percent((u / l) * 100.0),
                    resets_at_ms: None,
                    already_reset: false,
                    amount: Some(QuotaAmount {
                        used_micros: sample.micros(u),
                        limit_micros: sample.micros(l),
                        remaining_micros: sample.micros(l - u),
                        currency: "USD".to_owned(),
                    }),
                });
            }
        }
    }

    if lanes.is_empty()
        && !reports_no_limits(json)
        && let Some(bal) = obj
            .get("balance")
            .or_else(|| obj.get("remaining"))
            .and_then(|v| sample.number(v))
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
                remaining_micros: sample.micros(bal),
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
            expires_at_ms: json
                .pointer("/subscription/expires_at")
                .or_else(|| obj.get("expires_at"))
                .and_then(|v| sample.timestamp(v)),
            agent: agent.to_owned(),
            account_scope: None,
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
