use std::{collections::BTreeMap, fs, time::Duration};

use serde_json::Value;

use crate::{
    ProbeEnv,
    http::{HttpError, HttpRequest, HttpTransport, decode_jwt_claims},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaLane,
        account_scope_hash, parse_timestamp_ms, remaining_fraction_to_used_bps,
    },
};

const QUOTA_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota";
const LOAD_ASSIST_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist";

#[must_use]
pub fn probe(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let creds_path = env.home_dir.join(".gemini/oauth_creds.json");
    let Ok(raw) = fs::read_to_string(creds_path) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return (Vec::new(), Vec::new());
    };
    let Some(access_token) = json
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (Vec::new(), Vec::new());
    };

    if let Some(exp_ms) = json.get("expiry_date").and_then(parse_timestamp_ms)
        && exp_ms <= now_ms
    {
        return (
            Vec::new(),
            vec![ProviderDiagnostic {
                agent: "gemini".to_owned(),
                code: DiagnosticCode::CredentialsExpired,
                retry_after_ms: None,
            }],
        );
    }

    let claims = json
        .get("id_token")
        .and_then(Value::as_str)
        .and_then(decode_jwt_claims);
    let identity_seed = claims
        .as_ref()
        .and_then(|c| c.get("sub").or_else(|| c.get("email")))
        .and_then(Value::as_str)
        .unwrap_or(access_token);

    let headers = vec![
        ("Authorization".to_owned(), format!("Bearer {access_token}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    let assist_body = br#"{"metadata":{"ideType":"GEMINI_CLI","pluginType":"GEMINI"}}"#;
    let mut project_id: Option<String> = None;
    let mut plan_label: Option<String> = None;

    if let Ok(assist_resp) = transport.send(&HttpRequest {
        method: "POST".to_owned(),
        url: LOAD_ASSIST_URL.to_owned(),
        headers: headers.clone(),
        body: Some(assist_body.to_vec()),
        timeout: timeout.min(Duration::from_secs(2)),
    }) && assist_resp.status == 200
        && let Ok(assist_json) = serde_json::from_slice::<Value>(&assist_resp.body)
    {
        if has_unsupported_consumer_tier(&assist_json) {
            return (
                Vec::new(),
                vec![ProviderDiagnostic {
                    agent: "gemini".to_owned(),
                    code: DiagnosticCode::UnsupportedTier,
                    retry_after_ms: None,
                }],
            );
        }
        project_id = assist_json
            .get("cloudaicompanionProject")
            .and_then(Value::as_str)
            .map(str::to_owned);
        plan_label = assist_json
            .get("paidTier")
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
    }

    let req_body = match project_id {
        Some(proj) => serde_json::json!({ "project": proj })
            .to_string()
            .into_bytes(),
        None => b"{}".to_vec(),
    };

    let resp = match transport.send(&HttpRequest {
        method: "POST".to_owned(),
        url: QUOTA_URL.to_owned(),
        headers,
        body: Some(req_body),
        timeout,
    }) {
        Ok(r) => r,
        Err(err) => {
            return (
                Vec::new(),
                vec![ProviderDiagnostic {
                    agent: "gemini".to_owned(),
                    code: match err {
                        HttpError::Timeout => DiagnosticCode::ProbeTimeout,
                        _ => DiagnosticCode::GatewayUnreachable,
                    },
                    retry_after_ms: None,
                }],
            );
        }
    };

    match resp.status {
        200 => match parse_retrieve_quota_response(
            &resp.body,
            identity_seed,
            plan_label.as_deref(),
            now_ms,
        ) {
            Some(acc) => (vec![acc], Vec::new()),
            None => (Vec::new(), Vec::new()),
        },
        401 => (
            Vec::new(),
            vec![ProviderDiagnostic {
                agent: "gemini".to_owned(),
                code: DiagnosticCode::CredentialsExpired,
                retry_after_ms: None,
            }],
        ),
        _ => (Vec::new(), Vec::new()),
    }
}

fn has_unsupported_consumer_tier(json: &Value) -> bool {
    if json.get("currentTier").is_some_and(|v| !v.is_null()) {
        return false;
    }
    if json
        .get("paidTier")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    json.get("ineligibleTiers")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                item.get("reasonCode").and_then(Value::as_str) == Some("UNSUPPORTED_CLIENT")
            })
        })
}

#[must_use]
pub fn parse_retrieve_quota_response(
    body: &[u8],
    identity_seed: &str,
    plan_label: Option<&str>,
    now_ms: i64,
) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let buckets = json.get("buckets")?.as_array()?;
    let mut tier_best: BTreeMap<&'static str, (u32, Option<i64>)> = BTreeMap::new();

    for entry in buckets {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let model_id = obj
            .get("modelId")
            .or_else(|| obj.get("model_id"))
            .and_then(Value::as_str)
            .unwrap_or("pro")
            .to_ascii_lowercase();
        let rem = obj
            .get("remainingFraction")
            .or_else(|| obj.get("remaining_fraction"))
            .and_then(Value::as_f64)?;
        let Some(used_bps) = remaining_fraction_to_used_bps(rem) else {
            continue;
        };
        let reset_ms = obj
            .get("resetTime")
            .or_else(|| obj.get("reset_time"))
            .and_then(parse_timestamp_ms);
        let tier = if model_id.contains("flash-lite") || model_id.contains("lite") {
            "Flash Lite"
        } else if model_id.contains("flash") {
            "Flash"
        } else {
            "Pro"
        };
        let current = tier_best.entry(tier).or_insert((used_bps, reset_ms));
        if used_bps > current.0 {
            *current = (used_bps, reset_ms);
        }
    }

    let mut lanes = Vec::new();
    for tier in ["Pro", "Flash", "Flash Lite"] {
        if let Some(&(used_bps, resets_at_ms)) = tier_best.get(tier) {
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
                id: format!("gemini:{}", tier.to_ascii_lowercase().replace(' ', "-")),
                scope: Some(tier.to_owned()),
                window_seconds: Some(86_400),
                used_bps: Some(used_bps),
                resets_at_ms,
                already_reset: false,
                amount: None,
            });
        }
    }

    if lanes.is_empty() {
        return None;
    }

    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: "gemini".to_owned(),
            account_scope: account_scope_hash("gemini", identity_seed),
            plan: plan_label.map(str::to_owned),
            via: None,
            source: ProbeSource::OauthApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}
