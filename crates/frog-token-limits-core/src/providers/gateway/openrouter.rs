use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::QuotaAmount;
pub(super) const ADAPTER: Adapter = Adapter {
    host: Some("openrouter.ai"),
    endpoint: "/api/v1/key",
    parse,
    reports_no_limits: super::limits_always_expected,
};

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let data = json.get("data")?.as_object()?;
    let limit = data.get("limit").and_then(|v| sample.number(v));
    let remaining = data.get("limit_remaining").and_then(|v| sample.number(v));
    if !data.contains_key("limit") && !data.contains_key("limit_remaining") {
        return None;
    }
    let used = limit
        .zip(remaining)
        .and_then(|(l, r)| sample.checked((l >= r && r >= 0.0).then_some(l - r)));
    let interval = data.get("limit_reset").and_then(Value::as_str);
    let lane = QuotaLane {
        observed_at_ms: now_ms,
        source: ProbeSource::GatewayApi,
        id: "openrouter:limit".into(),
        scope: None,
        reset_interval: interval.map(str::to_owned),
        window_seconds: match interval {
            Some("daily") => Some(86_400),
            Some("weekly") => Some(604_800),
            Some("monthly") => crate::model::calendar_month_seconds(now_ms),
            _ => None,
        },
        used_bps: used
            .zip(limit)
            .and_then(|(u, l)| sample.percent(100.0 * u / l)),
        resets_at_ms: data
            .get("resets_at")
            .or_else(|| data.get("limit_reset_at"))
            .and_then(|v| sample.timestamp(v)),
        already_reset: false,
        amount: Some(QuotaAmount {
            used_micros: used.and_then(|v| sample.micros(v)),
            limit_micros: limit.filter(|l| *l >= 0.0).and_then(|v| sample.micros(v)),
            remaining_micros: remaining
                .filter(|r| *r >= 0.0)
                .and_then(|v| sample.micros(v)),
            currency: "USD".into(),
        }),
    };
    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: agent.to_owned(),
            account_scope: None,
            plan: None,
            via: Some("openrouter".to_owned()),
            source: ProbeSource::GatewayApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes: vec![lane],
        }
        .finalize(now_ms),
    )
}
