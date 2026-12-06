use std::{collections::BTreeSet, fs, path::Path, time::Duration};

use serde_json::Value;

use crate::{
    ProbeEnv,
    http::{HttpError, HttpRequest, HttpTransport},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaAmount, QuotaLane,
        account_scope_hash, dollars_to_micros, parse_timestamp_ms, percent_to_bps, slugify,
    },
    providers::gateway::{GatewayTarget, is_official_provider_host, probe_gateway},
};

const OAUTH_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const OAUTH_BETA_HEADER: &str = "oauth-2025-04-20";
const FALLBACK_CLI_VERSION: &str = "2.1.0";
const FIVE_HOUR_SECONDS: u64 = 5 * 3_600;
const SEVEN_DAY_SECONDS: u64 = 7 * 86_400;
const MAX_RESET_GRANTS: usize = 200;
const MAX_AVAILABLE_RESETS: u32 = 50;

#[derive(Debug, Clone)]
pub struct ClaudeCred {
    access_token: String,
    expires_at_ms: Option<i64>,
    subscription_type: Option<String>,
    rate_limit_tier: Option<String>,
    scopes: Vec<String>,
    identity_seed: String,
}

#[must_use]
pub fn probe(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let mut accounts = Vec::new();
    let mut diagnostics = Vec::new();

    let claude_dir = env
        .var("CLAUDE_CONFIG_DIR")
        .map_or_else(|| env.home_dir.join(".claude"), std::path::PathBuf::from);

    if let Some(gw) = detect_settings_gateway(&claude_dir, env) {
        match probe_gateway(&gw, transport, now_ms, timeout) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        }
    }

    match load_claude_credentials(&claude_dir, now_ms) {
        Ok(Some(cred)) => match fetch_oauth_usage(&cred, transport, now_ms, timeout) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        },
        Ok(None) => {}
        Err(diag) => diagnostics.push(diag),
    }

    (accounts, diagnostics)
}

fn detect_settings_gateway(claude_dir: &Path, env: &ProbeEnv) -> Option<GatewayTarget> {
    if let (Some(base), Some(tok)) = (
        env.var("ANTHROPIC_BASE_URL"),
        env.var("ANTHROPIC_AUTH_TOKEN")
            .or_else(|| env.var("ANTHROPIC_API_KEY")),
    ) && !base.trim().is_empty()
        && !tok.trim().is_empty()
        && !is_official_provider_host(&base)
    {
        return Some(GatewayTarget {
            agent: "claude".to_owned(),
            base_url: base,
            token: tok,
        });
    }

    let raw = fs::read_to_string(claude_dir.join("settings.json")).ok()?;
    let json: Value = serde_json::from_str(&raw).ok()?;
    let env_obj = json.get("env")?.as_object()?;
    let base = env_obj.get("ANTHROPIC_BASE_URL")?.as_str()?.trim();
    if base.is_empty() || is_official_provider_host(base) {
        return None;
    }
    let token = env_obj
        .get("ANTHROPIC_AUTH_TOKEN")
        .or_else(|| env_obj.get("ANTHROPIC_API_KEY"))
        .and_then(Value::as_str)?
        .trim();
    if token.is_empty() {
        return None;
    }
    Some(GatewayTarget {
        agent: "claude".to_owned(),
        base_url: base.to_owned(),
        token: token.to_owned(),
    })
}

fn load_claude_credentials(
    claude_dir: &Path,
    now_ms: i64,
) -> Result<Option<ClaudeCred>, ProviderDiagnostic> {
    let cred_path = claude_dir.join(".credentials.json");
    if let Ok(raw) = fs::read_to_string(&cred_path) {
        return parse_credentials_json(&raw, now_ms);
    }

    #[cfg(target_os = "macos")]
    {
        let security_bin = Path::new("/usr/bin/security");
        if security_bin.exists() {
            let out = crate::subprocess::run_bounded(
                security_bin,
                &[
                    "find-generic-password",
                    "-s",
                    "Claude Code-credentials",
                    "-w",
                ],
                &[],
                None,
                None,
                Duration::from_millis(1_500),
            );
            if let Ok(res) = out {
                if res.exit_code == Some(0) {
                    if let Ok(raw) = String::from_utf8(res.stdout) {
                        return parse_credentials_json(raw.trim(), now_ms);
                    }
                } else if res.exit_code == Some(36) {
                    return Err(ProviderDiagnostic {
                        agent: "claude".to_owned(),
                        code: DiagnosticCode::KeychainLocked,
                        retry_after_ms: None,
                    });
                }
            }
        }
    }

    let _ = now_ms;
    Ok(None)
}

pub fn parse_credentials_json(
    raw: &str,
    now_ms: i64,
) -> Result<Option<ClaudeCred>, ProviderDiagnostic> {
    let Ok(json) = serde_json::from_str::<Value>(raw) else {
        return Ok(None);
    };
    let Some(oauth) = json.get("claudeAiOauth").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(access_token) = oauth
        .get("accessToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    let expires_at_ms = oauth.get("expiresAt").and_then(parse_timestamp_ms);
    if let Some(exp) = expires_at_ms
        && exp <= now_ms
    {
        return Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        });
    }

    let scopes: Vec<String> = oauth
        .get("scopes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    if !scopes.is_empty() && !scopes.iter().any(|s| s == "user:profile") {
        return Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::MissingProfileScope,
            retry_after_ms: None,
        });
    }

    let subscription_type = oauth
        .get("subscriptionType")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let rate_limit_tier = oauth
        .get("rateLimitTier")
        .or_else(|| oauth.get("rate_limit_tier"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let identity_seed = oauth
        .get("accountUuid")
        .or_else(|| oauth.get("organizationUuid"))
        .or_else(|| oauth.get("refreshToken"))
        .and_then(Value::as_str)
        .unwrap_or(access_token)
        .to_owned();

    Ok(Some(ClaudeCred {
        access_token: access_token.to_owned(),
        expires_at_ms,
        subscription_type,
        rate_limit_tier,
        scopes,
        identity_seed,
    }))
}

fn fetch_oauth_usage(
    cred: &ClaudeCred,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let _ = (cred.expires_at_ms, &cred.scopes);
    let mut headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", cred.access_token),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("anthropic-beta".to_owned(), OAUTH_BETA_HEADER.to_owned()),
        (
            "User-Agent".to_owned(),
            format!("claude-cli/{FALLBACK_CLI_VERSION} (external, cli)"),
        ),
    ];

    let first = transport.send(&HttpRequest {
        method: "GET".to_owned(),
        url: format!("{OAUTH_USAGE_URL}?cedar_ember=1"),
        headers: headers.clone(),
        body: None,
        timeout,
    });

    let resp = match first {
        Ok(r) if r.status == 400 || (r.status == 403 && !body_mentions_profile_scope(&r.body)) => {
            if let Some((_, ua)) = headers.iter_mut().find(|(k, _)| k == "User-Agent") {
                *ua = format!("claude-code/{FALLBACK_CLI_VERSION}");
            }
            transport
                .send(&HttpRequest {
                    method: "GET".to_owned(),
                    url: OAUTH_USAGE_URL.to_owned(),
                    headers,
                    body: None,
                    timeout,
                })
                .map_err(|err| map_http_err(&err))?
        }
        Ok(r) => r,
        Err(err) => return Err(map_http_err(&err)),
    };

    match resp.status {
        200 => parse_oauth_usage_response(
            &resp.body,
            &cred.identity_seed,
            cred.subscription_type.as_deref(),
            cred.rate_limit_tier.as_deref(),
            now_ms,
        )
        .ok_or(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        }),
        401 => Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        }),
        403 if body_mentions_profile_scope(&resp.body) => Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::MissingProfileScope,
            retry_after_ms: None,
        }),
        429 => Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::RateLimited,
            retry_after_ms: resp
                .retry_after_seconds
                .and_then(|s| i64::try_from(s).ok())
                .map(|s| now_ms + s * 1_000),
        }),
        _ => Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        }),
    }
}

fn body_mentions_profile_scope(body: &[u8]) -> bool {
    std::str::from_utf8(body).is_ok_and(|s| s.contains("user:profile"))
}

fn map_http_err(err: &HttpError) -> ProviderDiagnostic {
    ProviderDiagnostic {
        agent: "claude".to_owned(),
        code: match err {
            HttpError::Timeout => DiagnosticCode::ProbeTimeout,
            _ => DiagnosticCode::GatewayUnreachable,
        },
        retry_after_ms: None,
    }
}

#[must_use]
pub fn parse_oauth_usage_response(
    body: &[u8],
    identity_seed: &str,
    subscription_type: Option<&str>,
    rate_limit_tier: Option<&str>,
    now_ms: i64,
) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;

    let mut lanes = Vec::new();
    if let Some(lane) = decode_flat_window(obj.get("five_hour"), "5h", None, FIVE_HOUR_SECONDS) {
        lanes.push(lane);
    }
    if let Some(lane) = decode_flat_window(
        obj.get("seven_day")
            .or_else(|| obj.get("seven_day_oauth_apps")),
        "7d",
        None,
        SEVEN_DAY_SECONDS,
    ) {
        lanes.push(lane);
    }

    let mut seen_scoped_slugs = BTreeSet::new();
    if let Some(limits) = obj.get("limits").and_then(Value::as_array) {
        for item in limits {
            let Some(entry) = item.as_object() else {
                continue;
            };
            let group = entry.get("group").and_then(Value::as_str);
            let kind = entry.get("kind").and_then(Value::as_str);
            if group != Some("weekly") || kind != Some("weekly_scoped") {
                continue;
            }
            let pct = entry
                .get("percent")
                .or_else(|| entry.get("utilization"))
                .and_then(Value::as_f64);
            let Some(used_bps) = pct.and_then(percent_to_bps) else {
                continue;
            };
            let model_obj = entry
                .get("scope")
                .and_then(Value::as_object)
                .and_then(|s| s.get("model"))
                .and_then(Value::as_object);
            let Some(display_name) = model_obj
                .and_then(|m| m.get("display_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let model_id = model_obj
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let slug = slugify(model_id.unwrap_or(display_name));
            if slug.is_empty()
                || slug == "all-models"
                || slug.ends_with("-all-models")
                || slugify(display_name) == "all-models"
            {
                continue;
            }
            if !seen_scoped_slugs.insert(slug.clone()) {
                continue;
            }
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
                id: format!("scoped:{slug}"),
                scope: Some(display_name.to_owned()),
                window_seconds: Some(SEVEN_DAY_SECONDS),
                used_bps: Some(used_bps),
                resets_at_ms: entry.get("resets_at").and_then(parse_timestamp_ms),
                already_reset: false,
                amount: None,
            });
        }
    }

    // Legacy model-specific weekly windows if not already emitted via `limits[]`
    for (key, slug, label) in [
        ("seven_day_sonnet", "sonnet", "Sonnet"),
        ("seven_day_opus", "opus", "Opus"),
    ] {
        if !seen_scoped_slugs.contains(slug)
            && let Some(lane) = decode_flat_window(
                obj.get(key),
                &format!("scoped:{slug}"),
                Some(label),
                SEVEN_DAY_SECONDS,
            )
        {
            lanes.push(lane);
        }
    }

    for routine_key in [
        "seven_day_routines",
        "seven_day_claude_routines",
        "claude_routines",
        "seven_day_cowork",
    ] {
        if let Some(lane) = decode_flat_window(
            obj.get(routine_key),
            "scoped:routines",
            Some("Routines"),
            SEVEN_DAY_SECONDS,
        ) {
            lanes.push(lane);
            break;
        }
    }

    if let Some(extra) = obj.get("extra_usage").and_then(Value::as_object)
        && extra.get("is_enabled").and_then(Value::as_bool) == Some(true)
    {
        let limit_cents = extra.get("monthly_limit").and_then(Value::as_f64);
        let used_cents = extra.get("used_credits").and_then(Value::as_f64);
        let util_bps = extra
            .get("utilization")
            .and_then(Value::as_f64)
            .and_then(percent_to_bps);
        let currency = extra
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .to_ascii_uppercase();
        if let (Some(u_cents), Some(l_cents)) = (used_cents, limit_cents)
            && l_cents > 0.0
        {
            let u_usd = u_cents / 100.0;
            let l_usd = l_cents / 100.0;
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
                id: "extra_usage".to_owned(),
                scope: Some("Extra".to_owned()),
                window_seconds: Some(30 * 86_400),
                used_bps: util_bps.or_else(|| percent_to_bps((u_usd / l_usd) * 100.0)),
                resets_at_ms: None,
                already_reset: false,
                amount: Some(QuotaAmount {
                    used_micros: dollars_to_micros(u_usd),
                    limit_micros: dollars_to_micros(l_usd),
                    remaining_micros: dollars_to_micros((l_usd - u_usd).max(0.0)),
                    currency,
                }),
            });
        }
    }

    let reset_credits = parse_cedar_ember_resets(obj.get("cedar_ember"), now_ms);
    if lanes.is_empty() && reset_credits.is_none() {
        return None;
    }

    let plan = infer_claude_plan(subscription_type, rate_limit_tier);
    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: "claude".to_owned(),
            account_scope: account_scope_hash("claude", identity_seed),
            plan,
            via: None,
            source: ProbeSource::OauthApi,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits,
            lanes,
        }
        .finalize(now_ms),
    )
}

fn decode_flat_window(
    val: Option<&Value>,
    id: &str,
    scope: Option<&str>,
    window_seconds: u64,
) -> Option<QuotaLane> {
    let obj = val?.as_object()?;
    let utilization = obj.get("utilization")?.as_f64()?;
    let used_bps = percent_to_bps(utilization)?;
    let resets_at_ms = obj.get("resets_at").and_then(parse_timestamp_ms);
    Some(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
        id: id.to_owned(),
        scope: scope.map(str::to_owned),
        window_seconds: Some(window_seconds),
        used_bps: Some(used_bps),
        resets_at_ms,
        already_reset: false,
        amount: None,
    })
}

fn parse_cedar_ember_resets(val: Option<&Value>, now_ms: i64) -> Option<u32> {
    let obj = val?.as_object()?;
    if obj.get("eligible").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let grants = obj.get("grants")?.as_array()?;
    if grants.len() > MAX_RESET_GRANTS {
        return None;
    }
    let mut total: u32 = 0;
    for item in grants {
        let Some(grant) = item.as_object() else {
            continue;
        };
        let Some(paused) = grant.get("paused").and_then(Value::as_bool) else {
            continue;
        };
        if paused {
            continue;
        }
        let Some(left) = grant
            .get("resets_left")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
        else {
            continue;
        };
        if left == 0 {
            continue;
        }
        if let Some(starts) = grant.get("starts_at").and_then(parse_timestamp_ms)
            && starts > now_ms
        {
            continue;
        }
        if let Some(ends) = grant.get("ends_at").and_then(parse_timestamp_ms)
            && ends <= now_ms
        {
            continue;
        }
        total = total.saturating_add(left);
        if total > MAX_AVAILABLE_RESETS {
            return None;
        }
    }
    (total > 0).then_some(total)
}

fn infer_claude_plan(
    subscription_type: Option<&str>,
    rate_limit_tier: Option<&str>,
) -> Option<String> {
    let tier_lower = rate_limit_tier.unwrap_or_default().to_ascii_lowercase();
    if tier_lower.contains("max_20x") {
        return Some("Max 20x".to_owned());
    }
    if tier_lower.contains("max_5x") {
        return Some("Max 5x".to_owned());
    }
    if let Some(sub) = subscription_type.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = sub.to_ascii_lowercase();
        return Some(match lower.as_str() {
            "max" => "Max".to_owned(),
            "pro" => "Pro".to_owned(),
            "team" => "Team".to_owned(),
            "enterprise" => "Enterprise".to_owned(),
            _ => sub.to_owned(),
        });
    }
    if tier_lower.contains("max") {
        Some("Max".to_owned())
    } else if tier_lower.contains("pro") {
        Some("Pro".to_owned())
    } else if tier_lower.contains("team") {
        Some("Team".to_owned())
    } else if tier_lower.contains("enterprise") {
        Some("Enterprise".to_owned())
    } else {
        None
    }
}
