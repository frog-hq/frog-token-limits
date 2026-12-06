use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::Value;

use crate::{
    ProbeEnv,
    http::{HttpError, HttpRequest, HttpTransport, decode_jwt_claims},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaAmount, QuotaLane,
        account_scope_hash, dollars_to_micros, parse_timestamp_ms, percent_to_bps, slugify,
    },
    providers::gateway::{GatewayTarget, is_official_provider_host, probe_gateway},
    subprocess::{find_in_path, run_bounded},
};

const DEFAULT_WHAM_BASE: &str = "https://chatgpt.com/backend-api";
const EIGHT_DAYS_MS: i64 = 8 * 86_400_000;
const TAIL_BYTES: u64 = 131_072;

#[derive(Debug, Clone)]
pub struct CodexAuth {
    access_token: String,
    account_id: Option<String>,
    plan_hint: Option<String>,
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

    let codex_home = env
        .var("CODEX_HOME")
        .map_or_else(|| env.home_dir.join(".codex"), PathBuf::from);

    if let (Some(base), Some(tok)) = (env.var("OPENAI_BASE_URL"), env.var("OPENAI_API_KEY"))
        && !base.trim().is_empty()
        && !tok.trim().is_empty()
        && !is_official_provider_host(&base)
    {
        match probe_gateway(
            &GatewayTarget {
                agent: "codex".to_owned(),
                base_url: base,
                token: tok,
            },
            transport,
            now_ms,
            timeout,
        ) {
            Ok(acc) => accounts.push(acc),
            Err(diag) => diagnostics.push(diag),
        }
    }

    let wham_base =
        read_chatgpt_base_url(&codex_home).unwrap_or_else(|| DEFAULT_WHAM_BASE.to_owned());

    let mut live_quota: Option<AccountQuota> = None;
    let mut auth_diag: Option<ProviderDiagnostic> = None;

    match load_codex_auth(&codex_home, now_ms) {
        Ok(Some(auth)) => match fetch_wham_usage(&auth, &wham_base, transport, now_ms, timeout) {
            Ok(acc) => live_quota = Some(acc),
            Err(diag) => auth_diag = Some(diag),
        },
        Ok(None) => {}
        Err(diag) => auth_diag = Some(diag),
    }

    if live_quota.is_none()
        && env.allow_cli_subprocess
        && let Some(bin) = find_in_path("codex", env.path_os())
    {
        let rpc_timeout = timeout.min(Duration::from_millis(3_500));
        if let Some(acc) = probe_app_server_rpc(&bin, &codex_home, env, now_ms, rpc_timeout) {
            live_quota = Some(acc);
            auth_diag = None;
        }
    }

    if let Some(acc) = live_quota {
        accounts.push(acc);
    } else if let Some(cached) = read_latest_session_rate_limits(&codex_home, now_ms) {
        accounts.push(cached);
    } else if let Some(diag) = auth_diag {
        diagnostics.push(diag);
    }

    (accounts, diagnostics)
}

fn read_chatgpt_base_url(codex_home: &Path) -> Option<String> {
    let raw = fs::read_to_string(codex_home.join("config.toml")).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            continue;
        }
        let without_comment = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let Some((key, val)) = without_comment.split_once('=') else {
            continue;
        };
        if key.trim() == "chatgpt_base_url" {
            let unquoted = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim_end_matches('/');
            if !unquoted.is_empty() {
                return Some(unquoted.to_owned());
            }
        }
    }
    None
}

fn load_codex_auth(
    codex_home: &Path,
    now_ms: i64,
) -> Result<Option<CodexAuth>, ProviderDiagnostic> {
    let Ok(raw) = fs::read_to_string(codex_home.join("auth.json")) else {
        return Ok(None);
    };
    parse_codex_auth_json(&raw, now_ms)
}

pub fn parse_codex_auth_json(
    raw: &str,
    now_ms: i64,
) -> Result<Option<CodexAuth>, ProviderDiagnostic> {
    let Ok(json) = serde_json::from_str::<Value>(raw) else {
        return Ok(None);
    };
    let tokens = json.get("tokens").and_then(Value::as_object);
    let access_token = tokens
        .and_then(|t| t.get("access_token").or_else(|| t.get("accessToken")))
        .or_else(|| json.get("access_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = access_token else {
        return Ok(None);
    };

    let claims = decode_jwt_claims(token);
    if let Some(exp_ms) = claims
        .as_ref()
        .and_then(|c| c.get("exp"))
        .and_then(parse_timestamp_ms)
    {
        if exp_ms <= now_ms + 60_000 {
            return Err(ProviderDiagnostic {
                agent: "codex".to_owned(),
                code: DiagnosticCode::CredentialsExpired,
                retry_after_ms: None,
            });
        }
    } else if let Some(last_refresh_ms) = json.get("last_refresh").and_then(parse_timestamp_ms)
        && now_ms.saturating_sub(last_refresh_ms) > EIGHT_DAYS_MS
    {
        return Err(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        });
    }

    let account_id = tokens
        .and_then(|t| t.get("account_id").or_else(|| t.get("accountId")))
        .or_else(|| json.get("account_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let auth_claim = claims
        .as_ref()
        .and_then(|c| c.get("https://api.openai.com/auth"));
    let plan_hint = auth_claim
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(Value::as_str)
        .map(normalize_codex_plan);
    let sub_seed = account_id
        .clone()
        .or_else(|| {
            claims
                .as_ref()
                .and_then(|c| c.get("sub"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| token.to_owned());

    Ok(Some(CodexAuth {
        access_token: token.to_owned(),
        account_id,
        plan_hint,
        identity_seed: sub_seed,
    }))
}

fn fetch_wham_usage(
    auth: &CodexAuth,
    wham_base: &str,
    transport: &dyn HttpTransport,
    now_ms: i64,
    timeout: Duration,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let url = format!("{}/wham/usage", wham_base.trim_end_matches('/'));
    let mut headers = vec![
        (
            "Authorization".to_owned(),
            format!("Bearer {}", auth.access_token),
        ),
        ("Accept".to_owned(), "application/json".to_owned()),
    ];
    if let Some(acc_id) = &auth.account_id {
        headers.push(("ChatGPT-Account-Id".to_owned(), acc_id.clone()));
    }

    let resp = transport
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url,
            headers,
            body: None,
            timeout,
        })
        .map_err(|err| ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: match err {
                HttpError::Timeout => DiagnosticCode::ProbeTimeout,
                _ => DiagnosticCode::GatewayUnreachable,
            },
            retry_after_ms: None,
        })?;

    match resp.status {
        200 => parse_wham_usage_response(
            &resp.body,
            &auth.identity_seed,
            auth.plan_hint.as_deref(),
            ProbeSource::OauthApi,
            now_ms,
        )
        .ok_or(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        }),
        401 | 403 => Err(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::CredentialsExpired,
            retry_after_ms: None,
        }),
        429 => Err(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::RateLimited,
            retry_after_ms: resp
                .retry_after_seconds
                .and_then(|s| i64::try_from(s).ok())
                .map(|s| now_ms + s * 1_000),
        }),
        _ => Err(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::GatewayUnreachable,
            retry_after_ms: None,
        }),
    }
}

#[must_use]
pub fn parse_wham_usage_response(
    body: &[u8],
    fallback_identity: &str,
    fallback_plan: Option<&str>,
    source: ProbeSource,
    now_ms: i64,
) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;

    let identity = obj
        .get("account_id")
        .or_else(|| obj.get("accountId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_identity);

    let plan = obj
        .get("plan_type")
        .or_else(|| obj.get("planType"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(normalize_codex_plan)
        .or_else(|| fallback_plan.map(str::to_owned));

    let mut lanes = Vec::new();
    if let Some(rl) = obj.get("rate_limit").and_then(Value::as_object) {
        if let Some(lane) = decode_wham_window(rl.get("primary_window"), "primary", None) {
            lanes.push(lane);
        }
        if let Some(lane) = decode_wham_window(rl.get("secondary_window"), "secondary", None) {
            lanes.push(lane);
        }
    }

    if let Some(extras) = obj.get("additional_rate_limits").and_then(Value::as_array) {
        for entry in extras {
            let Some(item) = entry.as_object() else {
                continue;
            };
            let raw_name = item
                .get("limit_name")
                .or_else(|| item.get("limitName"))
                .or_else(|| item.get("metered_feature"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Spark");
            let scope_label = clean_codex_scope_label(raw_name);
            let slug = slugify(&scope_label);
            let nested = item
                .get("rate_limit")
                .and_then(Value::as_object)
                .unwrap_or(item);
            if let Some(lane) = decode_wham_window(
                nested.get("primary_window"),
                &format!("extra:{slug}-primary"),
                Some(&scope_label),
            ) {
                lanes.push(lane);
            }
            if let Some(lane) = decode_wham_window(
                nested.get("secondary_window"),
                &format!("extra:{slug}-secondary"),
                Some(&scope_label),
            ) {
                lanes.push(lane);
            }
        }
    }

    if let Some(credits) = obj.get("credits").and_then(Value::as_object)
        && credits.get("has_credits").and_then(Value::as_bool) == Some(true)
        && credits.get("unlimited").and_then(Value::as_bool) != Some(true)
    {
        let bal = credits.get("balance").and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        });
        if let Some(b) = bal
            && b > 0.0
        {
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
                id: "credits".to_owned(),
                scope: Some("Credits".to_owned()),
                window_seconds: None,
                used_bps: None,
                resets_at_ms: None,
                already_reset: false,
                amount: Some(QuotaAmount {
                    used_micros: None,
                    limit_micros: None,
                    remaining_micros: dollars_to_micros(b),
                    currency: "CREDITS".to_owned(),
                }),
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
            agent: "codex".to_owned(),
            account_scope: account_scope_hash("codex", identity),
            plan,
            via: None,
            source,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}

fn decode_wham_window(
    val: Option<&Value>,
    fallback_id: &str,
    scope: Option<&str>,
) -> Option<QuotaLane> {
    let obj = val?.as_object()?;
    let pct = obj
        .get("used_percent")
        .or_else(|| obj.get("usedPercent"))
        .and_then(Value::as_f64)?;
    let used_bps = percent_to_bps(pct)?;
    let window_seconds = obj
        .get("limit_window_seconds")
        .or_else(|| obj.get("limitWindowSeconds"))
        .and_then(Value::as_u64)
        .or_else(|| {
            obj.get("window_minutes")
                .or_else(|| obj.get("windowDurationMins"))
                .and_then(Value::as_u64)
                .and_then(|m| m.checked_mul(60))
        });
    let resets_at_ms = obj
        .get("reset_at")
        .or_else(|| obj.get("resets_at"))
        .or_else(|| obj.get("resetsAt"))
        .and_then(parse_timestamp_ms);
    let id = if scope.is_none() {
        canonical_window_id(window_seconds)
            .unwrap_or(fallback_id)
            .to_owned()
    } else {
        fallback_id.to_owned()
    };
    Some(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::OauthApi,
                reset_interval: None,
        id,
        scope: scope.map(str::to_owned),
        window_seconds,
        used_bps: Some(used_bps),
        resets_at_ms,
        already_reset: false,
        amount: None,
    })
}

fn probe_app_server_rpc(
    codex_bin: &Path,
    codex_home: &Path,
    env: &ProbeEnv,
    now_ms: i64,
    timeout: Duration,
) -> Option<AccountQuota> {
    let rpc_input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"frog-token-limits","version":"0.1.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"account/read","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"account/rateLimits/read","params":{}}"#,
        "\n"
    );
    let mut child_envs: Vec<(&str, &std::ffi::OsStr)> =
        vec![("CODEX_HOME", codex_home.as_os_str())];
    if let Some(p) = env.path_os() {
        child_envs.push(("PATH", p));
    }
    let out = run_bounded(
        codex_bin,
        &["-s", "read-only", "-a", "never", "app-server"],
        &child_envs,
        None,
        Some(rpc_input.as_bytes()),
        timeout,
    )
    .ok()?;
    parse_app_server_stdout(&out.stdout, now_ms)
}

#[must_use]
pub fn parse_app_server_stdout(stdout: &[u8], now_ms: i64) -> Option<AccountQuota> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut account_email: Option<String> = None;
    let mut account_plan: Option<String> = None;
    let mut rate_result: Option<Value> = None;

    for line in text.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let id = msg.get("id").and_then(Value::as_i64);
        if id == Some(2)
            && let Some(acc) = msg
                .get("result")
                .and_then(|r| r.get("account").or(Some(r)))
                .and_then(Value::as_object)
        {
            account_email = acc.get("email").and_then(Value::as_str).map(str::to_owned);
            account_plan = acc
                .get("planType")
                .or_else(|| acc.get("plan_type"))
                .and_then(Value::as_str)
                .map(normalize_codex_plan);
        } else if id == Some(3)
            && let Some(res) = msg.get("result")
        {
            rate_result = Some(res.clone());
        }
    }

    let res = rate_result?;
    let rl = res.get("rateLimits").unwrap_or(&res);
    parse_codex_rate_limits_object(
        rl,
        account_email.as_deref().unwrap_or("local-codex"),
        account_plan.as_deref(),
        ProbeSource::CliRpc,
        now_ms,
    )
}

#[must_use]
pub fn read_latest_session_rate_limits(codex_home: &Path, now_ms: i64) -> Option<AccountQuota> {
    let sessions_dir = codex_home.join("sessions");
    let newest = find_newest_jsonl(&sessions_dir, 4)?;
    let mut file = fs::File::open(&newest).ok()?;
    let len = file.metadata().ok()?.len();
    let offset = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    for line in text.lines().rev() {
        if !line.contains("rate_limits") {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(rl) = val.get("payload").and_then(|p| p.get("rate_limits")) else {
            continue;
        };
        if let Some(quota) = parse_codex_rate_limits_object(
            rl,
            &codex_home.to_string_lossy(),
            None,
            ProbeSource::SessionLogCache,
            now_ms,
        ) {
            return Some(quota);
        }
    }
    None
}

pub fn parse_codex_rate_limits_object(
    rl: &Value,
    identity: &str,
    fallback_plan: Option<&str>,
    source: ProbeSource,
    now_ms: i64,
) -> Option<AccountQuota> {
    let obj = rl.as_object()?;
    let mut lanes = Vec::new();
    if let Some(lane) = decode_wham_window(obj.get("primary"), "primary", None) {
        lanes.push(lane);
    }
    if let Some(lane) = decode_wham_window(obj.get("secondary"), "secondary", None) {
        lanes.push(lane);
    }
    if lanes.is_empty() {
        return None;
    }
    let plan = obj
        .get("plan_type")
        .or_else(|| obj.get("planType"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(normalize_codex_plan)
        .or_else(|| fallback_plan.map(str::to_owned));

    Some(
        AccountQuota {
            observed_at_ms: now_ms,
            expires_at_ms: None,
            agent: "codex".to_owned(),
            account_scope: account_scope_hash("codex", identity),
            plan,
            via: None,
            source,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}

fn find_newest_jsonl(dir: &Path, max_depth: u8) -> Option<PathBuf> {
    if max_depth == 0 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            if let Some(sub_path) = find_newest_jsonl(&path, max_depth - 1)
                && let Ok(sub_meta) = fs::metadata(&sub_path)
                && let Ok(mtime) = sub_meta.modified()
                && best.as_ref().is_none_or(|(b_time, _)| mtime > *b_time)
            {
                best = Some((mtime, sub_path));
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("jsonl")
            && let Ok(mtime) = meta.modified()
            && best.as_ref().is_none_or(|(b_time, _)| mtime > *b_time)
        {
            best = Some((mtime, path));
        }
    }
    best.map(|(_, p)| p)
}

fn canonical_window_id(window_seconds: Option<u64>) -> Option<&'static str> {
    match window_seconds {
        Some(18_000) => Some("5h"),
        Some(86_400) => Some("1d"),
        Some(604_800) => Some("7d"),
        Some(2_592_000) => Some("30d"),
        _ => None,
    }
}

fn clean_codex_scope_label(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("spark") {
        "Codex Spark".to_owned()
    } else {
        raw.to_owned()
    }
}

fn normalize_codex_plan(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "pro" => "Pro".to_owned(),
        "prolite" | "pro_lite" => "Pro Lite".to_owned(),
        "plus" => "Plus".to_owned(),
        "team" => "Team".to_owned(),
        "free" => "Free".to_owned(),
        "enterprise" => "Enterprise".to_owned(),
        _ => trimmed.to_owned(),
    }
}
