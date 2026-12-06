use super::{AccountQuota, Adapter, ProbeSource, QuotaLane, Value};
use crate::model::QuotaAmount;
pub(super) const ADAPTER: Adapter = Adapter {
    host: Some("api.deepseek.com"),
    endpoint: "/user/balance",
    parse,
    reports_no_limits: super::limits_always_expected,
};

fn parse(agent: &str, json: &Value, sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let mut lanes = Vec::new();
    for info in json.get("balance_infos")?.as_array()? {
        let Some(currency) = info.get("currency").and_then(Value::as_str) else {
            continue;
        };
        let balance = info
            .get("total_balance")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .and_then(|v| sample.micros(v));
        lanes.push(QuotaLane {
            observed_at_ms: now_ms,
            source: ProbeSource::GatewayApi,
            reset_interval: None,
            id: format!("balance:{currency}"),
            scope: None,
            window_seconds: None,
            used_bps: None,
            resets_at_ms: None,
            already_reset: false,
            amount: Some(QuotaAmount {
                used_micros: None,
                limit_micros: None,
                remaining_micros: balance,
                currency: currency.to_owned(),
            }),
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
            plan: None,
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
