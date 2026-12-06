use std::{collections::BTreeSet, path::Path};

use serde_json::Value;

use crate::{
    ProbeEnv,
    http::{HttpRequest, HttpTransport},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaAmount, QuotaLane,
        parse_timestamp_ms, provider_scope, slugify,
    },
    providers::gateway::{GatewayTarget, is_official_provider_host, probe_gateway},
};

const OAUTH_USAGE_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const OAUTH_BETA_HEADER: &str = "oauth-2025-04-20";
const FIVE_HOUR_SECONDS: u64 = 5 * 3_600;
const SEVEN_DAY_SECONDS: u64 = 7 * 86_400;
const MAX_RESET_GRANTS: usize = 200;

redacted_debug!(ClaudeCred);
#[derive(Clone)]
pub struct ClaudeCred {
    access_token: String,

    subscription_type: Option<String>,
    rate_limit_tier: Option<String>,

    identity_seed: String,
}

#[must_use]
pub fn probe(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let now_ms = sample.at_ms;
    let mut accounts = Vec::new();
    let mut diagnostics = Vec::new();

    let claude_dir = env
        .var("CLAUDE_CONFIG_DIR")
        .map_or_else(|| env.home_dir.join(".claude"), std::path::PathBuf::from);

    match detect_settings_gateway(&claude_dir, env) {
        Ok(Some(gw)) => match probe_gateway(&gw, transport, sample, deadline) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        },
        Ok(None) => {}
        Err(diag) => diagnostics.push(diag),
    }
    match load_claude_credentials(&claude_dir, env, now_ms, deadline) {
        Ok(Some(cred)) => match fetch_oauth_usage(&cred, transport, sample, deadline) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        },
        Ok(None) => {}
        Err(diag) => diagnostics.push(diag),
    }

    (accounts, diagnostics)
}

pub(super) fn detect_settings_gateway(
    claude_dir: &Path,
    env: &ProbeEnv,
) -> Result<Option<GatewayTarget>, ProviderDiagnostic> {
    let invalid = || ProviderDiagnostic::new("claude", DiagnosticCode::ParseFailed);
    let env_base = env.var("ANTHROPIC_BASE_URL");
    let configured = if let Some(base) = env_base {
        Some((
            base,
            env.var("ANTHROPIC_AUTH_TOKEN")
                .or_else(|| env.var("ANTHROPIC_API_KEY")),
        ))
    } else {
        let Some(raw) = crate::read_optional(&claude_dir.join("settings.json"), "claude")? else {
            return Ok(None);
        };
        let json: Value = serde_json::from_str(&raw).map_err(|_| invalid())?;
        json.pointer("/env/ANTHROPIC_BASE_URL")
            .and_then(Value::as_str)
            .map(|base| {
                (
                    base.to_owned(),
                    json.pointer("/env/ANTHROPIC_AUTH_TOKEN")
                        .or_else(|| json.pointer("/env/ANTHROPIC_API_KEY"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                )
            })
    };
    let Some((base_url, token)) = configured else {
        return Ok(None);
    };
    if is_official_provider_host(&base_url) {
        return Ok(None);
    }
    let token = token.filter(|t| !t.trim().is_empty()).ok_or_else(invalid)?;
    Ok(Some(GatewayTarget {
        agent: "claude".into(),
        base_url,
        token,
    }))
}

fn load_claude_credentials(
    claude_dir: &Path,
    env: &ProbeEnv,
    now_ms: i64,
    deadline: crate::Deadline,
) -> Result<Option<ClaudeCred>, ProviderDiagnostic> {
    let cred_path = claude_dir.join(".credentials.json");
    if let Some(raw) = crate::read_optional(&cred_path, "claude")? {
        parse_credentials_json(&raw, now_ms)
    } else {
        #[cfg(target_os = "macos")]
        if env.allow_cli_subprocess {
            return read_keychain(env, now_ms, deadline);
        }
        let _ = (env, deadline);
        Ok(None)
    }
}

pub fn parse_credentials_json(
    raw: &str,
    now_ms: i64,
) -> Result<Option<ClaudeCred>, ProviderDiagnostic> {
    let Ok(json) = serde_json::from_str::<Value>(raw) else {
        return Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::ParseFailed,
        ));
    };
    let Some(oauth) = json.get("claudeAiOauth").and_then(Value::as_object) else {
        return Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::ParseFailed,
        ));
    };
    let Some(access_token) = oauth
        .get("accessToken")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::ParseFailed,
        ));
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
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    Ok(Some(ClaudeCred {
        access_token: access_token.to_owned(),

        subscription_type,
        rate_limit_tier,

        identity_seed,
    }))
}

fn fetch_oauth_usage(
    cred: &ClaudeCred,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let now_ms = sample.at_ms;

    let headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", cred.access_token),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
        ("anthropic-beta".to_owned(), OAUTH_BETA_HEADER.to_owned()),
        (
            "User-Agent".to_owned(),
            concat!("frog-token-limits/", env!("CARGO_PKG_VERSION")).to_owned(),
        ),
    ];

    let resp = transport
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url: format!("{OAUTH_USAGE_URL}?cedar_ember=1"),
            headers,
            body: None,
            timeout: deadline.remaining(),
        })
        .map_err(|err| err.diagnostic("claude"))?;
    match resp.status {
        200 => parse_oauth_usage_response(
            &resp.body,
            &cred.identity_seed,
            cred.subscription_type.as_deref(),
            cred.rate_limit_tier.as_deref(),
            sample.observed(),
        )
        .ok_or(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        }),
        403 if body_mentions_profile_scope(&resp.body) => Err(ProviderDiagnostic {
            agent: "claude".to_owned(),
            code: DiagnosticCode::MissingProfileScope,
            retry_after_ms: None,
        }),
        _ => Err(resp.diagnostic("claude", now_ms)),
    }
}

fn body_mentions_profile_scope(body: &[u8]) -> bool {
    std::str::from_utf8(body).is_ok_and(|s| s.contains("user:profile"))
}

#[must_use]
pub fn parse_oauth_usage_response(
    body: &[u8],
    identity_seed: &str,
    subscription_type: Option<&str>,
    rate_limit_tier: Option<&str>,
    sample: crate::Sample<'_>,
) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;

    let mut lanes = Vec::new();
    if let Some(lane) =
        decode_flat_window(sample, obj.get("five_hour"), "5h", None, FIVE_HOUR_SECONDS)
    {
        lanes.push(lane);
    }
    if let Some(lane) = decode_flat_window(
        sample,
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
                .and_then(|v| sample.number(v));
            let used_bps = pct.and_then(|v| sample.percent(v));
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
                used_bps,
                resets_at_ms: entry.get("resets_at").and_then(|v| sample.timestamp(v)),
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
                sample,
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
            sample,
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
        let limit_cents = extra.get("monthly_limit").and_then(|v| sample.number(v));
        let used_cents = extra.get("used_credits").and_then(|v| sample.number(v));
        let util_bps = extra
            .get("utilization")
            .and_then(|v| sample.number(v))
            .and_then(|v| sample.percent(v));
        let currency = extra
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .to_ascii_uppercase();
        if let (Some(u_cents), Some(l_cents)) = (used_cents, limit_cents)
            && sample.checked((l_cents > 0.0).then_some(())).is_some()
        {
            let u_usd = u_cents / 100.0;
            let l_usd = l_cents / 100.0;
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
                id: "extra_usage".to_owned(),
                scope: Some("Extra".to_owned()),
                window_seconds: crate::model::calendar_month_seconds(now_ms),
                used_bps: if extra.contains_key("utilization") {
                    util_bps
                } else {
                    sample.percent((u_usd / l_usd) * 100.0)
                },
                resets_at_ms: None,
                already_reset: false,
                amount: Some(QuotaAmount {
                    used_micros: sample.micros(u_usd),
                    limit_micros: sample.micros(l_usd),
                    remaining_micros: sample.micros(l_usd - u_usd),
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
            account_scope: provider_scope("claude", identity_seed, sample.salt),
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
    sample: crate::Sample<'_>,
    val: Option<&Value>,
    id: &str,
    scope: Option<&str>,
    window_seconds: u64,
) -> Option<QuotaLane> {
    let now_ms = sample.at_ms;
    let obj = val?.as_object()?;
    let used_bps = obj
        .get("utilization")
        .and_then(|v| sample.number(v))
        .and_then(|v| sample.percent(v));
    let resets_at_ms = obj.get("resets_at").and_then(|v| sample.timestamp(v));
    Some(QuotaLane {
        observed_at_ms: now_ms,
        source: ProbeSource::OauthApi,
        reset_interval: None,
        id: id.to_owned(),
        scope: scope.map(str::to_owned),
        window_seconds: Some(window_seconds),
        used_bps,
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
        total = total.checked_add(left)?;
    }
    Some(total)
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

#[cfg(target_os = "macos")]
fn read_keychain(
    env: &ProbeEnv,
    now_ms: i64,
    deadline: crate::Deadline,
) -> Result<Option<ClaudeCred>, ProviderDiagnostic> {
    // Apply the process-wide Security.framework UI switch only inside this short-lived child.
    const SCRIPT: &str = r"
        ObjC.import('Security');
        ObjC.import('stdlib');
        if ($.SecKeychainSetUserInteractionAllowed(false) !== 0) $.exit(2);
        var query = $.NSMutableDictionary.alloc.init;
        query.setObjectForKey($.kSecClassGenericPassword, $.kSecClass);
        query.setObjectForKey($('Claude Code-credentials'), $.kSecAttrService);
        query.setObjectForKey($.NSNumber.numberWithBool(true), $.kSecReturnData);
        var result = Ref();
        var status = $.SecItemCopyMatching(query, result);
        if (status === -25300) $.exit(44);
        if (status === -25308 || status === -25293) $.exit(36);
        if (status !== 0) $.exit(2);
        ObjC.unwrap($.NSString.alloc.initWithDataEncoding(result[0], $.NSUTF8StringEncoding));
    ";
    let out = crate::subprocess::run_bounded(
        Path::new("/usr/bin/osascript"),
        &["-l", "JavaScript", "-e", SCRIPT],
        &[("HOME", env.home_dir.as_os_str())],
        None,
        None,
        deadline.remaining(),
    )
    .map_err(|_| ProviderDiagnostic::new("claude", DiagnosticCode::ReadFailed))?;
    match (out.timed_out, out.exit_code) {
        (true, _) => Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::ProbeTimeout,
        )),
        (_, Some(0)) => parse_credentials_json(
            std::str::from_utf8(&out.stdout)
                .map_err(|_| ProviderDiagnostic::new("claude", DiagnosticCode::ParseFailed))?,
            now_ms,
        ),
        (_, Some(44)) => Ok(None),
        (_, Some(36)) => Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::KeychainLocked,
        )),
        _ => Err(ProviderDiagnostic::new(
            "claude",
            DiagnosticCode::ReadFailed,
        )),
    }
}
