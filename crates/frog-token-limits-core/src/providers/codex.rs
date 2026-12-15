use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom},
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::{
    ProbeEnv,
    http::{HttpRequest, HttpTransport, decode_jwt_claims},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaAmount, QuotaLane,
        parse_timestamp_ms, provider_scope, slugify,
    },
    providers::gateway::Gateway,
    subprocess::{find_in_path, run_bounded},
};

const DEFAULT_WHAM_BASE: &str = "https://chatgpt.com/backend-api";

const TAIL_BYTES: u64 = 131_072;

redacted_debug!(CodexAuth);
#[derive(Clone)]
pub struct CodexAuth {
    access_token: String,
    account_id: Option<String>,
    plan_hint: Option<String>,
}

#[must_use]
pub(crate) fn probe(
    base: Result<String, ProviderDiagnostic>,
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let now_ms = sample.at_ms;
    let mut accounts = Vec::new();
    let mut diagnostics = Vec::new();

    let codex_home = env
        .var("CODEX_HOME")
        .map_or_else(|| env.home_dir.join(".codex"), PathBuf::from);

    let auth = load_codex_auth(&codex_home, now_ms);
    let mut live = None;
    let rpc_base = base.as_ref().ok().cloned();
    let mut allow_rpc = true;
    match (auth, base) {
        (Ok(Some(auth)), Ok(base)) => {
            match fetch_wham_usage(&auth, &base, transport, sample, deadline) {
                Ok(acc) => live = Some(acc),
                Err(diag) => {
                    allow_rpc = diag.retry_after_ms.is_none();
                    diagnostics.push(diag);
                }
            }
        }
        (Err(diag), _) | (_, Err(diag)) => diagnostics.push(diag),
        _ => {}
    }
    if live.is_none()
        && allow_rpc
        && let Some(base) = rpc_base
        && env.allow_cli_subprocess
        && !deadline.remaining().is_zero()
        && let Some(bin) = find_in_path("codex", env.path_os())
    {
        match probe_app_server_rpc(&bin, &codex_home, &base, env, sample, deadline) {
            Ok(Some(acc)) => live = Some(acc),
            Ok(None) => {}
            Err(diag) => diagnostics.push(diag),
        }
    }
    if live.is_none() && !deadline.remaining().is_zero() {
        live = read_latest_session_rate_limits(&codex_home, sample, deadline);
    }
    accounts.extend(live);
    (accounts, diagnostics)
}

pub(crate) struct Config(toml::Table);

impl Config {
    pub(crate) fn read(env: &ProbeEnv) -> Result<Self, ProviderDiagnostic> {
        let home = env
            .var("CODEX_HOME")
            .map_or_else(|| env.home_dir.join(".codex"), PathBuf::from);
        let raw = crate::read_optional(&home.join("config.toml"), "codex")?.unwrap_or_default();
        toml::from_str(&raw).map(Self).map_err(|_| Self::invalid())
    }

    fn invalid() -> ProviderDiagnostic {
        ProviderDiagnostic::new("codex", DiagnosticCode::ParseFailed)
    }

    fn setting(&self, key: &str) -> Result<Option<&str>, ProviderDiagnostic> {
        let profile = self
            .0
            .get("profile")
            .map(|p| p.as_str().ok_or_else(Self::invalid))
            .transpose()?;
        let active = profile
            .map(|name| self.0.get("profiles")?.get(name)?.as_table())
            .map(|p| p.ok_or_else(Self::invalid))
            .transpose()?;
        active
            .and_then(|p| p.get(key))
            .or_else(|| self.0.get(key))
            .map(|v| v.as_str().ok_or_else(Self::invalid))
            .transpose()
    }

    fn provider(&self) -> Result<Option<&toml::Value>, ProviderDiagnostic> {
        Ok(self
            .setting("model_provider")?
            .and_then(|name| self.0.get("model_providers")?.get(name)))
    }

    pub(crate) fn env_key(&self) -> Option<&str> {
        self.provider().ok()??.get("env_key")?.as_str()
    }

    pub(crate) fn gateway(&self, env: &ProbeEnv) -> Result<Gateway, ProviderDiagnostic> {
        if let Some(provider) = self.provider()?
            && let Some(value) = provider.get("base_url")
            && let base = value.as_str().ok_or_else(Self::invalid)?
            && !base.trim().is_empty()
        {
            let key = provider
                .get("env_key")
                .map(|k| k.as_str().ok_or_else(Self::invalid))
                .transpose()?
                .unwrap_or("OPENAI_API_KEY");
            return Gateway::classify("codex", base, env.var(key));
        }
        if let Some(base) = env.nonblank_var("OPENAI_BASE_URL") {
            return Gateway::classify("codex", &base, env.var("OPENAI_API_KEY"));
        }
        Ok(Gateway::Official)
    }

    pub(crate) fn chatgpt_base(&self) -> Result<String, ProviderDiagnostic> {
        let invalid = Self::invalid;
        let Some(value) = self
            .setting("chatgpt_base_url")?
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(DEFAULT_WHAM_BASE.to_owned());
        };
        let url = crate::http::validated_base(value)
            .filter(|u| u.scheme() == "https")
            .ok_or_else(invalid)?;
        Ok(url.as_str().trim_end_matches('/').to_owned())
    }
}

fn load_codex_auth(
    codex_home: &Path,
    now_ms: i64,
) -> Result<Option<CodexAuth>, ProviderDiagnostic> {
    let Some(raw) = crate::read_optional(&codex_home.join("auth.json"), "codex")? else {
        return Ok(None);
    };
    parse_codex_auth_json(&raw, now_ms)
}

pub fn parse_codex_auth_json(
    raw: &str,
    now_ms: i64,
) -> Result<Option<CodexAuth>, ProviderDiagnostic> {
    let Ok(json) = serde_json::from_str::<Value>(raw) else {
        return Err(ProviderDiagnostic::new(
            "codex",
            DiagnosticCode::ParseFailed,
        ));
    };
    let tokens = json.get("tokens").and_then(Value::as_object);
    let access_token = tokens
        .and_then(|t| t.get("access_token").or_else(|| t.get("accessToken")))
        .or_else(|| json.get("access_token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(token) = access_token else {
        return Err(ProviderDiagnostic::new(
            "codex",
            DiagnosticCode::ParseFailed,
        ));
    };

    let claims = decode_jwt_claims(token);
    if let Some(exp_ms) = claims
        .as_ref()
        .and_then(|c| c.get("exp"))
        .and_then(parse_timestamp_ms)
        && exp_ms <= now_ms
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
    let account_id = account_id.or_else(|| {
        auth_claim
            .and_then(|a| a.get("chatgpt_account_id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    let plan_hint = auth_claim
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(Value::as_str)
        .map(normalize_codex_plan);
    Ok(Some(CodexAuth {
        access_token: token.to_owned(),
        account_id,
        plan_hint,
    }))
}

fn fetch_wham_usage(
    auth: &CodexAuth,
    wham_base: &str,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let now_ms = sample.at_ms;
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
            timeout: deadline.remaining(),
        })
        .map_err(|err| err.diagnostic("codex"))?;

    match resp.status {
        200 => parse_wham_usage_response(
            &resp.body,
            auth.account_id.as_deref().unwrap_or_default(),
            auth.plan_hint.as_deref(),
            ProbeSource::OauthApi,
            sample.observed(),
        )
        .ok_or(ProviderDiagnostic {
            agent: "codex".to_owned(),
            code: DiagnosticCode::ParseFailed,
            retry_after_ms: None,
        }),
        _ => Err(resp.diagnostic("codex", now_ms)),
    }
}

#[must_use]
pub fn parse_wham_usage_response(
    body: &[u8],
    fallback_identity: &str,
    fallback_plan: Option<&str>,
    source: ProbeSource,
    sample: crate::Sample<'_>,
) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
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
        if let Some(lane) =
            decode_wham_window(sample, source, rl.get("primary_window"), "primary", None)
        {
            lanes.push(lane);
        }
        if let Some(lane) = decode_wham_window(
            sample,
            source,
            rl.get("secondary_window"),
            "secondary",
            None,
        ) {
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
                .unwrap_or("Additional limit");
            let scope_label = clean_codex_scope_label(raw_name);
            let slug = slugify(&scope_label);
            let nested = item
                .get("rate_limit")
                .and_then(Value::as_object)
                .unwrap_or(item);
            if let Some(lane) = decode_wham_window(
                sample,
                source,
                nested.get("primary_window"),
                &format!("extra:{slug}-primary"),
                Some(&scope_label),
            ) {
                lanes.push(lane);
            }
            if let Some(lane) = decode_wham_window(
                sample,
                source,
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
            && b >= 0.0
        {
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source,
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
                    remaining_micros: sample.micros(b),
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
            account_scope: provider_scope("codex", identity, sample.salt),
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
    sample: crate::Sample<'_>,
    source: ProbeSource,
    val: Option<&Value>,
    fallback_id: &str,
    scope: Option<&str>,
) -> Option<QuotaLane> {
    let now_ms = sample.at_ms;
    let obj = val?.as_object()?;
    let pct = obj
        .get("used_percent")
        .or_else(|| obj.get("usedPercent"))
        .and_then(|v| sample.number(v));
    let used_bps = pct.and_then(|v| sample.percent(v));
    let window_seconds = obj
        .get("limit_window_seconds")
        .or_else(|| obj.get("limitWindowSeconds"))
        .and_then(|v| sample.seconds(v))
        .or_else(|| {
            obj.get("window_minutes")
                .or_else(|| obj.get("windowDurationMins"))
                .and_then(|v| sample.seconds(v))
                .and_then(|m| m.checked_mul(60))
        });
    let resets_at_ms = obj
        .get("reset_at")
        .or_else(|| obj.get("resets_at"))
        .or_else(|| obj.get("resetsAt"))
        .and_then(|v| sample.timestamp(v));
    let id = if scope.is_none() {
        canonical_window_id(window_seconds)
            .unwrap_or(fallback_id)
            .to_owned()
    } else {
        fallback_id.to_owned()
    };
    Some(QuotaLane {
        observed_at_ms: now_ms,
        source,
        reset_interval: None,
        id,
        scope: scope.map(str::to_owned),
        window_seconds,
        used_bps,
        resets_at_ms,
        already_reset: false,
        amount: None,
    })
}

fn probe_app_server_rpc(
    codex_bin: &Path,
    codex_home: &Path,
    base: &str,
    env: &ProbeEnv,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<Option<AccountQuota>, ProviderDiagnostic> {
    let _origin_guard = if let Some(root) = sample.cache_dir {
        let gate = crate::cache::OriginGate::open(root, base, deadline)
            .map_err(|e| e.diagnostic("codex"))?;
        if let Some(until) = gate
            .retry_until(sample.observed().at_ms)
            .map_err(|e| e.diagnostic("codex"))?
        {
            return Err(ProviderDiagnostic {
                agent: "codex".into(),
                code: DiagnosticCode::RateLimited,
                retry_after_ms: Some(until),
            });
        }
        Some(gate)
    } else {
        None
    };
    let rpc_input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"frog-token-limits","version":"0.2.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"account/read","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"account/rateLimits/read","params":{}}"#,
        "\n"
    );
    let child_envs = [
        ("CODEX_HOME", codex_home.as_os_str()),
        ("HOME", env.home_dir.as_os_str()),
    ];
    let base_override = format!("chatgpt_base_url={}", toml::Value::String(base.to_owned()));
    let out = run_bounded(
        codex_bin,
        &[
            "-c",
            &base_override,
            "-s",
            "read-only",
            "-a",
            "never",
            "app-server",
        ],
        &child_envs,
        None,
        Some(rpc_input.as_bytes()),
        deadline.remaining(),
    )
    .map_err(|_| ProviderDiagnostic::new("codex", DiagnosticCode::ReadFailed))?;
    if out.timed_out {
        return Err(ProviderDiagnostic::new(
            "codex",
            DiagnosticCode::ProbeTimeout,
        ));
    }
    parse_app_server_rpc_outcome(&out.stdout, sample.observed())
}

fn parse_app_server_rpc_outcome(
    stdout: &[u8],
    sample: crate::Sample<'_>,
) -> Result<Option<AccountQuota>, ProviderDiagnostic> {
    if let Some(account) = parse_app_server_stdout(stdout, sample) {
        return Ok(Some(account));
    }
    if is_unauthenticated_app_server_stdout(stdout) {
        return Ok(None);
    }
    Err(ProviderDiagnostic::new(
        "codex",
        DiagnosticCode::ParseFailed,
    ))
}

fn is_unauthenticated_app_server_stdout(stdout: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(stdout) else {
        return false;
    };
    let mut saw_signed_out_account = false;
    let mut saw_signed_in_account = false;
    let mut saw_rate_error = false;
    for line in text.lines() {
        let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        match msg.get("id").and_then(Value::as_i64) {
            Some(2) => {
                if let Some(res) = msg.get("result") {
                    if res.get("account").is_some_and(Value::is_null)
                        || (res.get("requiresOpenaiAuth") == Some(&Value::Bool(true))
                            && !res.get("account").is_some_and(Value::is_object))
                    {
                        saw_signed_out_account = true;
                    } else if res
                        .get("account")
                        .and_then(Value::as_object)
                        .is_some_and(|a| !a.is_empty())
                    {
                        saw_signed_in_account = true;
                    }
                }
            }
            Some(3) if msg.get("error").is_some() => {
                saw_rate_error = true;
            }
            _ => {}
        }
    }
    !saw_signed_in_account && (saw_signed_out_account || saw_rate_error)
}

#[must_use]
pub fn parse_app_server_stdout(stdout: &[u8], sample: crate::Sample<'_>) -> Option<AccountQuota> {
    let text = std::str::from_utf8(stdout).ok()?;
    let mut account_id: Option<String> = None;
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
            account_id = acc
                .get("accountId")
                .and_then(Value::as_str)
                .map(str::to_owned);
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
    let id = account_id.as_deref().unwrap_or_default();
    let primary = res.get("rateLimits");
    let mut account = parse_codex_rate_limits_object(
        primary.unwrap_or(&res),
        id,
        account_plan.as_deref(),
        ProbeSource::CliRpc,
        sample,
    );
    if let Some(map) = res.get("rateLimitsByLimitId").and_then(Value::as_object) {
        for (limit_id, entry) in map {
            if Some(entry) == primary
                || primary
                    .and_then(|p| p.get("limitId"))
                    .and_then(Value::as_str)
                    == Some(limit_id)
            {
                continue;
            }
            if let Some(mut scoped) = parse_codex_rate_limits_object(
                entry,
                id,
                account_plan.as_deref(),
                ProbeSource::CliRpc,
                sample,
            ) {
                for lane in &mut scoped.lanes {
                    lane.id = format!("extra:{}:{}", slugify(limit_id), lane.id);
                    lane.scope = Some(
                        entry
                            .get("limitName")
                            .and_then(Value::as_str)
                            .unwrap_or(limit_id)
                            .to_owned(),
                    );
                }
                if let Some(main) = &mut account {
                    main.lanes.extend(scoped.lanes);
                } else {
                    account = Some(scoped);
                }
            }
        }
    }
    let credits = res
        .pointer("/rateLimitResetCredits/availableCount")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    if account.is_none() && credits.is_some() {
        account = Some(AccountQuota {
            agent: "codex".into(),
            account_scope: provider_scope("codex", id, sample.salt),
            plan: account_plan,
            via: None,
            observed_at_ms: sample.at_ms,
            expires_at_ms: None,
            source: ProbeSource::CliRpc,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: credits,
            lanes: Vec::new(),
        });
    }
    let mut account = account?;
    account.reset_credits = credits;
    Some(account.finalize(sample.at_ms))
}

#[must_use]
pub fn read_latest_session_rate_limits(
    codex_home: &Path,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Option<AccountQuota> {
    let sessions_dir = codex_home.join("sessions");
    let newest = find_newest_jsonl(&sessions_dir, 4, deadline)?;
    let mut open = fs::File::options();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open.custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        );
    }
    let mut file = open.open(&newest).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let len = file.metadata().ok()?.len();
    let offset = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);

    for line in text.lines().rev() {
        if !line.contains("rate_limits") {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val.get("type").and_then(Value::as_str) != Some("event_msg")
            || val.pointer("/payload/type").and_then(Value::as_str) != Some("token_count")
        {
            continue;
        }
        let Some(rl) = val.pointer("/payload/rate_limits") else {
            continue;
        };
        let Some(observed) = val
            .get("timestamp")
            .and_then(parse_timestamp_ms)
            .filter(|t| *t <= sample.at_ms)
        else {
            continue;
        };
        if let Some(quota) = parse_codex_rate_limits_object(
            rl,
            "",
            None,
            ProbeSource::SessionLogCache,
            crate::Sample {
                at_ms: observed,
                ..sample
            },
        ) {
            return Some(quota.finalize(sample.at_ms));
        }
    }
    None
}

pub fn parse_codex_rate_limits_object(
    rl: &Value,
    identity: &str,
    fallback_plan: Option<&str>,
    source: ProbeSource,
    sample: crate::Sample<'_>,
) -> Option<AccountQuota> {
    let now_ms = sample.at_ms;
    let obj = rl.as_object()?;
    let mut lanes = Vec::new();
    if let Some(lane) = decode_wham_window(sample, source, obj.get("primary"), "primary", None) {
        lanes.push(lane);
    }
    if let Some(lane) = decode_wham_window(sample, source, obj.get("secondary"), "secondary", None)
    {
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
            account_scope: provider_scope("codex", identity, sample.salt),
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

fn find_newest_jsonl(dir: &Path, max_depth: u8, deadline: crate::Deadline) -> Option<PathBuf> {
    if max_depth == 0 {
        return None;
    }
    let entries = fs::read_dir(dir).ok()?;
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in entries.flatten() {
        if deadline.remaining().is_zero() {
            return None;
        }
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if entry.file_type().ok()?.is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Some(sub_path) = find_newest_jsonl(&path, max_depth - 1, deadline)
                && let Ok(sub_meta) = fs::metadata(&sub_path)
                && let Ok(mtime) = sub_meta.modified()
                && best.as_ref().is_none_or(|(b_time, _)| mtime > *b_time)
            {
                best = Some((mtime, sub_path));
            }
        } else if meta.is_file()
            && path.extension().and_then(|s| s.to_str()) == Some("jsonl")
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
