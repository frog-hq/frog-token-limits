use serde_json::Value;

use crate::{
    ProbeEnv, ProbeStatus,
    http::{HttpRequest, HttpTransport, decode_jwt_claims},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaLane,
        parse_timestamp_ms, provider_scope, remaining_fraction_to_used_bps,
    },
    providers::gateway::Gateway,
};

const QUOTA_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota";
const LOAD_ASSIST_URL: &str = "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist";

pub(crate) fn probe_selected(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<crate::Readings, ProbeStatus> {
    match selected_route(env) {
        Ok(Gateway::Official) => Ok(probe(env, transport, sample, deadline)),
        Ok(Gateway::Absent) => Err(ProbeStatus::Absent),
        Ok(Gateway::Unsupported) => Err(ProbeStatus::UnsupportedGateway),
        Ok(Gateway::Supported(target)) => Ok(
            match super::gateway::probe_gateway(&target, transport, sample, deadline) {
                Ok(account) => (vec![account], vec![]),
                Err(diagnostic) => (vec![], vec![diagnostic]),
            },
        ),
        Err(diagnostic) => Ok((vec![], vec![diagnostic])),
    }
}

fn selected_route(env: &ProbeEnv) -> Result<Gateway, ProviderDiagnostic> {
    let path = env.home_dir.join(".gemini/settings.json");
    let settings = crate::read_optional(&path, "gemini")?
        .map(|raw| serde_json::from_str::<Value>(&raw))
        .transpose()
        .map_err(|_| ProviderDiagnostic::new("gemini", DiagnosticCode::ParseFailed))?;
    let selected = settings
        .as_ref()
        .and_then(|json| json.pointer("/security/auth/selectedType"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| {
            if env.var("GOOGLE_GENAI_USE_GCA").as_deref() == Some("true") {
                "oauth-personal"
            } else if env.var("GOOGLE_GENAI_USE_VERTEXAI").as_deref() == Some("true") {
                "vertex-ai"
            } else if env.nonblank_var("GEMINI_API_KEY").is_some()
                || env.nonblank_var("GOOGLE_GEMINI_BASE_URL").is_some()
            {
                "gemini-api-key"
            } else {
                "oauth-personal"
            }
        });
    let (base_key, token) = match selected {
        "gemini-api-key" | "gateway" => {
            ("GOOGLE_GEMINI_BASE_URL", env.nonblank_var("GEMINI_API_KEY"))
        }
        "vertex-ai" => ("GOOGLE_VERTEX_BASE_URL", env.nonblank_var("GOOGLE_API_KEY")),
        "oauth-personal" => ("CODE_ASSIST_ENDPOINT", None),
        _ => return Ok(Gateway::Absent),
    };
    let route = env
        .nonblank_var(base_key)
        .map_or(Ok(Gateway::Official), |base| {
            Gateway::classify("gemini", &base, token)
        })?;
    if selected != "oauth-personal" && matches!(route, Gateway::Official) {
        return Ok(Gateway::Absent);
    }
    Ok(route)
}

#[must_use]
pub fn probe(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let now_ms = sample.at_ms;
    let creds_path = env.home_dir.join(crate::GEMINI_OAUTH_CREDENTIALS);
    let raw = match crate::read_optional(&creds_path, "gemini") {
        Ok(Some(raw)) => raw,
        Ok(None) => return (vec![], vec![]),
        Err(d) => return (vec![], vec![d]),
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return (
            vec![],
            vec![ProviderDiagnostic::new(
                "gemini",
                DiagnosticCode::ParseFailed,
            )],
        );
    };
    let Some(access_token) = json
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (
            vec![],
            vec![ProviderDiagnostic::new(
                "gemini",
                DiagnosticCode::ParseFailed,
            )],
        );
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
        .and_then(|c| c.get("sub"))
        .and_then(Value::as_str)
        .unwrap_or_default();

    let headers = vec![
        ("Authorization".to_owned(), format!("Bearer {access_token}")),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];

    let assist_body = br#"{"metadata":{"ideType":"GEMINI_CLI","pluginType":"GEMINI"}}"#;
    let mut project_id: Option<String> = None;
    let mut plan_label: Option<String> = None;

    let assist_resp = match transport.send(&HttpRequest {
        method: "POST".to_owned(),
        url: LOAD_ASSIST_URL.to_owned(),
        headers: headers.clone(),
        body: Some(assist_body.to_vec()),
        timeout: deadline.remaining(),
    }) {
        Ok(resp) if resp.status == 200 => resp,
        Ok(resp) => return (vec![], vec![resp.diagnostic("gemini", now_ms)]),
        Err(e) => return (vec![], vec![e.diagnostic("gemini")]),
    };
    if let Ok(assist_json) = serde_json::from_slice::<Value>(&assist_resp.body) {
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
        timeout: deadline.remaining(),
    }) {
        Ok(r) => r,
        Err(err) => return (vec![], vec![err.diagnostic("gemini")]),
    };

    match resp.status {
        200 => match parse_retrieve_quota_response(
            &resp.body,
            identity_seed,
            plan_label.as_deref(),
            sample.observed(),
        ) {
            Some(acc) => (vec![acc], Vec::new()),
            None => (vec![], vec![resp.diagnostic("gemini", now_ms)]),
        },
        _ => (vec![], vec![resp.diagnostic("gemini", now_ms)]),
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
    sample: crate::Sample<'_>,
) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let json: Value = serde_json::from_slice(body).ok()?;
    let buckets = json.get("buckets")?.as_array()?;
    let mut lanes = Vec::new();
    for bucket in buckets {
        let Some(model) = bucket
            .get("modelId")
            .or_else(|| bucket.get("model_id"))
            .and_then(Value::as_str)
        else {
            continue;
        };
        let used_bps = bucket
            .get("remainingFraction")
            .or_else(|| bucket.get("remaining_fraction"))
            .and_then(|v| sample.number(v))
            .and_then(|v| sample.checked(remaining_fraction_to_used_bps(v)));
        let resets_at_ms = bucket
            .get("resetTime")
            .or_else(|| bucket.get("reset_time"))
            .and_then(|v| sample.timestamp(v));
        let unit = bucket.get("tokenType").and_then(Value::as_str);
        lanes.push(QuotaLane {
            observed_at_ms: now_ms,
            source: ProbeSource::OauthApi,
            reset_interval: None,
            id: unit.map_or_else(
                || format!("gemini:{model}"),
                |u| format!("gemini:{model}:{u}"),
            ),
            scope: Some(model.to_owned()),
            window_seconds: bucket
                .get("windowSeconds")
                .or_else(|| bucket.get("window_seconds"))
                .and_then(|v| sample.seconds(v)),
            used_bps,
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
            agent: "gemini".to_owned(),
            account_scope: provider_scope("gemini", identity_seed, sample.salt),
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
