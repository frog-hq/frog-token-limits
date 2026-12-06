use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::{parse_timestamp_ms, percent_to_bps, slugify};
pub(super) const ADAPTER: Adapter = Adapter {
    host: None,
    endpoint: "/v1/quota-stats",
    parse,
};

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;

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
