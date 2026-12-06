use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::slugify;
pub(super) const ADAPTER: Adapter = Adapter {
    host: None,
    endpoint: "/v1/quota-stats",
    parse,
    reports_no_limits: super::limits_always_expected,
};

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;

    let groups = json.get("quota_groups")?;
    let mut lanes = Vec::new();
    let mut push_group = |name: &str, entry: &Value| {
        let Some(obj) = entry.as_object() else {
            return;
        };
        let used_pct = obj
            .get("used_percent")
            .and_then(|v| sample.number(v))
            .or_else(|| {
                obj.get("remaining_percent")
                    .and_then(|v| sample.number(v))
                    .map(|rem| 100.0 - rem)
            });
        let used_bps = used_pct.and_then(|v| sample.percent(v));
        lanes.push(QuotaLane {
            observed_at_ms: now_ms,
            source: ProbeSource::GatewayApi,
            reset_interval: None,
            id: format!("proxy:{}", slugify(name)),
            scope: Some(name.to_owned()),
            window_seconds: obj.get("window_seconds").and_then(|v| sample.seconds(v)),
            used_bps,
            resets_at_ms: obj
                .get("reset_at")
                .or_else(|| obj.get("resets_at"))
                .and_then(|v| sample.timestamp(v)),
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
            account_scope: None,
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
