use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::{parse_timestamp_ms, percent_to_bps};
pub(super) const ADAPTER: Adapter = Adapter {
    host: Some("opencode.ai"),
    endpoint: "/zen/go/v1/usage",
    parse,
};

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let usage = json.get("usage").unwrap_or(json);
    let mut lanes = Vec::new();
    for (key, id, sec) in [
        ("rollingUsage", "5h", 18_000_u64),
        ("rolling", "5h", 18_000_u64),
        ("weeklyUsage", "7d", 604_800_u64),
        ("weekly", "7d", 604_800_u64),
        ("monthlyUsage", "month", 2_592_000_u64),
        ("monthly", "month", 2_592_000_u64),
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
            .and_then(|s| s.checked_mul(1000)?.checked_add(now_ms))
            .or_else(|| w.get("resetsAt").and_then(parse_timestamp_ms));
        lanes.push(QuotaLane {
            observed_at_ms: now_ms,
            source: ProbeSource::GatewayApi,
            reset_interval: None,
            id: id.to_owned(),
            scope: None,
            window_seconds: if id == "month" {
                crate::model::calendar_month_seconds(now_ms)
            } else {
                Some(sec)
            },
            used_bps: Some(used_bps),
            resets_at_ms,
            already_reset: false,
            amount: None,
        });
    }
    if lanes.is_empty() {
        return None;
    }
    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: agent.to_owned(),
            account_scope: None,
            plan: Some("Go".to_owned()),
            via: None,
            source: ProbeSource::GatewayApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}
