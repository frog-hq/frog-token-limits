#![allow(clippy::expect_used)]
use super::*;
use serde_json::{Value, json};
use std::{fs, sync::Mutex};
use tempfile::TempDir;

const NOW: i64 = 1_800_000_000_000;
fn sample() -> Sample<'static> {
    Sample {
        invalid: None,
        at_ms: NOW,
        salt: None,
        cache_dir: None,
        started: SystemTime::now(),
        live_clock: false,
    }
}
struct Fixture {
    dir: TempDir,
    env: ProbeEnv,
}
impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("private fixture home");
        let env = ProbeEnv {
            home_dir: dir.path().into(),
            vars: BTreeMap::new(),
            allow_cli_subprocess: false,
        };
        Self { dir, env }
    }
    fn put(&self, name: &str, value: &str) {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("fixture directory");
        fs::write(path, value).expect("synthetic file");
    }
    fn set(&mut self, name: &str, value: &str) {
        self.env.vars.insert(name.into(), value.into());
    }
    fn probe(&self, agent: &str, http: &dyn HttpTransport) -> LimitsReport {
        probe_live(&self.env, http, Some(agent), NOW, DEFAULT_PROBE_TIMEOUT)
    }
}
struct Recording {
    requests: Mutex<Vec<HttpRequest>>,
    respond: fn(&HttpRequest) -> HttpResponse,
}
impl Recording {
    fn new(respond: fn(&HttpRequest) -> HttpResponse) -> Self {
        Self {
            requests: Mutex::new(vec![]),
            respond,
        }
    }
    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("recording lock").clone()
    }
}
impl HttpTransport for Recording {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        self.requests
            .lock()
            .expect("recording lock")
            .push(request.clone());
        Ok((self.respond)(request))
    }
}
fn response(status: u16, body: &Value) -> HttpResponse {
    HttpResponse {
        status,
        retry_after_seconds: None,
        body: serde_json::to_vec(body).expect("json"),
    }
}

#[test]
fn credentials_reach_only_their_configured_origin_and_path() {
    let mut fixture = Fixture::new();
    fixture.put(
        ".claude/.credentials.json",
        r#"{"claudeAiOauth":{"accessToken":"claude-oauth"}}"#,
    );
    fixture.put(".claude/settings.json",r#"{"env":{"ANTHROPIC_BASE_URL":"https://openrouter.ai/team/v1","ANTHROPIC_API_KEY":"claude-key"}}"#);
    fixture.put(
        ".codex/auth.json",
        r#"{"tokens":{"access_token":"codex-oauth","account_id":"synthetic-id"}}"#,
    );
    fixture.put(
        ".codex/config.toml",
        "[profiles.inactive]\nchatgpt_base_url='https://inactive.invalid'",
    );
    fixture.put(
        ".gemini/oauth_creds.json",
        r#"{"access_token":"google-oauth"}"#,
    );
    for (key, value) in [
        (
            "OPENAI_BASE_URL",
            "https://api.deepseek.com:9443/anthropic/v1",
        ),
        ("OPENAI_API_KEY", "codex-key"),
        ("OPENROUTER_API_KEY", "router-key"),
        ("DEEPSEEK_KEY", "deep-key"),
        ("OPENCODE_API_KEY", "go-key"),
    ] {
        fixture.set(key, value);
    }
    let http = Recording::new(|_| response(200, &json!({})));
    let report = probe_live(&fixture.env, &http, None, NOW, DEFAULT_PROBE_TIMEOUT);
    assert_eq!(report.outcomes.len(), KNOWN_AGENTS.len());
    let mut actual: Vec<_> = http
        .requests()
        .into_iter()
        .map(|r| {
            let auth = r
                .headers
                .iter()
                .find(|(k, _)| k == "Authorization")
                .expect("auth")
                .1
                .clone();
            let id = r
                .headers
                .iter()
                .find(|(k, _)| k == "ChatGPT-Account-Id")
                .map(|(_, v)| v.as_str());
            assert_eq!(id, (auth == "Bearer codex-oauth").then_some("synthetic-id"));
            (r.url, auth)
        })
        .collect();
    let mut expected: Vec<_> = [
        (
            "https://api.anthropic.com/api/oauth/usage?cedar_ember=1",
            "claude-oauth",
        ),
        ("https://openrouter.ai/team/api/v1/key", "claude-key"),
        ("https://chatgpt.com/backend-api/wham/usage", "codex-oauth"),
        ("https://api.deepseek.com:9443/user/balance", "codex-key"),
        (
            "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
            "google-oauth",
        ),
        (
            "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota",
            "google-oauth",
        ),
        ("https://openrouter.ai/api/v1/key", "router-key"),
        ("https://api.deepseek.com/user/balance", "deep-key"),
        ("https://opencode.ai/zen/go/v1/usage", "go-key"),
    ]
    .into_iter()
    .map(|(url, key)| (url.to_owned(), format!("Bearer {key}")))
    .collect();
    actual.sort();
    expected.sort();
    assert_eq!(actual, expected);
}

#[test]
fn active_toml_profile_overrides_root_and_rejects_cleartext() {
    let fixture = Fixture::new();
    fixture.put(
        ".codex/auth.json",
        r#"{"tokens":{"access_token":"synthetic"}}"#,
    );
    let config = |url: &str| {
        format!(
            "profile='active'\nchatgpt_base_url='https://root.invalid'\n[profiles.inactive]\nchatgpt_base_url='https://unused.invalid'\n[profiles.active]\nchatgpt_base_url='{url}'"
        )
    };
    fixture.put(
        ".codex/config.toml",
        &config("https://selected.invalid:4433/backend-api"),
    );
    let http = Recording::new(|_| response(401, &Value::Null));
    fixture.probe("codex", &http);
    assert_eq!(
        http.requests()[0].url,
        "https://selected.invalid:4433/backend-api/wham/usage"
    );
    for raw in [
        config("http://127.0.0.1/backend-api"),
        config("https://bad@host.invalid"),
        config("https://origin.invalid/?url=x"),
        "[bad".into(),
    ] {
        fixture.put(".codex/config.toml", &raw);
        assert_eq!(
            fixture.probe("codex", &http).outcomes[0].status,
            ProbeStatus::Failed
        );
    }
    assert_eq!(http.requests().len(), 1);
    for url in [
        "http://192.168.0.1",
        "http://[fe80::1]",
        "http://relay.local",
        "https://user:pass@example.invalid",
    ] {
        assert!(http::validated_base(url).is_none());
    }
}
#[test]
fn absent_parse_failure_and_http_statuses_are_distinct() {
    let fixture = Fixture::new();
    let http = Recording::new(|_| response(401, &Value::Null));
    let empty = probe_live(&fixture.env, &http, None, NOW, DEFAULT_PROBE_TIMEOUT);
    assert!(
        empty
            .outcomes
            .iter()
            .all(|o| o.status == ProbeStatus::Absent)
    );
    assert_eq!(empty.outcomes.len(), KNOWN_AGENTS.len());
    fixture.put(".gemini/antigravity-cli/settings.json", "{}");
    assert_eq!(
        fixture.probe("gemini", &http).outcomes[0].status,
        ProbeStatus::Absent,
        "an Antigravity-only ~/.gemini is not a Gemini CLI sign-in"
    );
    fixture.put(".gemini/oauth_creds.json", "{");
    assert_eq!(
        fixture.probe("gemini", &http).diagnostics[0].code,
        DiagnosticCode::ParseFailed
    );
    fixture.put(
        ".gemini/oauth_creds.json",
        r#"{"access_token":"synthetic"}"#,
    );
    let report = fixture.probe("gemini", &http);
    assert_eq!(report.outcomes[0].status, ProbeStatus::Failed);
    assert_eq!(
        report.diagnostics[0].code,
        DiagnosticCode::CredentialsExpired
    );
    let http = Recording::new(|_| response(403, &Value::Null));
    assert_eq!(
        fixture.probe("gemini", &http).diagnostics[0].code,
        DiagnosticCode::AccessDenied
    );
    assert_eq!(http.requests().len(), 1);
}

#[test]
fn an_agent_installed_but_not_signed_in_is_absent() {
    let mut fixture = Fixture::new();
    let http = Recording::new(|_| response(500, &Value::Null));
    fixture.put(".claude/settings.json", "{}");
    fixture.put(".claude/projects/demo/s1.jsonl", "{}");
    fixture.put(".codex/config.toml", "");
    fixture.put(".gemini/settings.json", "{}");
    fixture.put(".gemini/antigravity/installation_id", "0");
    fixture.set(
        "CLAUDE_CONFIG_DIR",
        &fixture.dir.path().join(".claude").display().to_string(),
    );
    fixture.set(
        "CODEX_HOME",
        &fixture.dir.path().join(".codex").display().to_string(),
    );
    let no_tools = fixture.dir.path().join("bin");
    fs::create_dir_all(&no_tools).expect("empty PATH directory");
    fixture.set("PATH", &no_tools.display().to_string());
    for allow_subprocesses in [false, true] {
        fixture.env.allow_cli_subprocess = allow_subprocesses;
        let report = probe_live(&fixture.env, &http, None, NOW, DEFAULT_PROBE_TIMEOUT);
        for outcome in &report.outcomes {
            assert_eq!(
                outcome.status,
                ProbeStatus::Absent,
                "{} has files here and no sign-in (subprocesses={allow_subprocesses})",
                outcome.agent
            );
        }
        assert!(report.diagnostics.is_empty());
        assert!(http.requests().is_empty());
    }
}

#[test]
fn only_an_account_read_that_names_no_account_reads_as_signed_out_codex() {
    let outcome = |stdout: &str| {
        providers::codex::parse_app_server_rpc_outcome(stdout.as_bytes(), sample())
            .map(|account| account.is_some())
            .map_err(|diagnostic| diagnostic.code)
    };
    let signed_out = r#"{"id":1,"result":{"userAgent":"frog-token-limits/0.177.4","codexHome":"/home/u/.codex","platformFamily":"unix","platformOs":"linux"}}
{"method":"remoteControl/status/changed","params":{"status":"disabled"},"emittedAtMs":1797406913628}
{"id":2,"result":{"account":null,"userId":null,"requiresOpenaiAuth":true,"workspaceRouting":null}}
{"error":{"code":-32600,"message":"codex account authentication required to read rate limits"},"id":3}
"#;
    assert_eq!(
        outcome(signed_out),
        Ok(false),
        "codex 0.177.4 with an empty CODEX_HOME"
    );
    for (case, stdout) in [
        (
            "both reads failed",
            r#"{"id":2,"error":{"code":-32603,"message":"Read failed"}}
{"id":3,"error":{"code":-32603,"message":"Internal error"}}
"#,
        ),
        (
            "no account reply",
            r#"{"id":3,"error":{"code":-32603,"message":"Internal error"}}
"#,
        ),
        (
            "signed in, rate limits failed",
            r#"{"id":2,"result":{"account":{"type":"chatgpt","planType":"pro"},"requiresOpenaiAuth":true}}
{"id":3,"error":{"code":-32603,"message":"Internal error"}}
"#,
        ),
        ("nothing", ""),
    ] {
        assert_eq!(outcome(stdout), Err(DiagnosticCode::ParseFailed), "{case}");
    }
}

#[test]
fn an_antigravity_path_that_cannot_run_is_a_failure_and_leftover_files_are_not() {
    let mut fixture = Fixture::new();
    let http = Recording::new(|_| response(500, &Value::Null));
    fixture.put(".gemini/antigravity/installation_id", "0");
    let no_tools = fixture.dir.path().join("bin");
    fs::create_dir_all(&no_tools).expect("empty PATH directory");
    fixture.set("PATH", &no_tools.display().to_string());
    assert_eq!(
        fixture.probe("agy", &http).outcomes[0].status,
        ProbeStatus::Absent
    );
    fixture.set(
        "ANTIGRAVITY_CLI_PATH",
        &no_tools.join("agy").display().to_string(),
    );
    let report = fixture.probe("agy", &http);
    assert_eq!(report.outcomes[0].status, ProbeStatus::Failed);
    assert_eq!(
        report
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect::<Vec<_>>(),
        [DiagnosticCode::ReadFailed]
    );
}

#[test]
fn historical_log_observation_survives_projection_and_has_local_scope() {
    let fixture = Fixture::new();
    fixture.put(".codex/sessions/day/session.jsonl",r#"{"timestamp":"2025-01-02T02:00:00+02:00","type":"event_msg","payload":{"type":"token_count","rate_limits":{"primary":{"used_percent":100,"window_minutes":300,"resets_at":"2025-01-02T06:00:00Z"}}}}"#);
    let http = Recording::new(|_| response(500, &Value::Null));
    let report = fixture.probe("codex", &http);
    let at = model::parse_timestamp_str_ms("2025-01-02T00:00:00Z").expect("timestamp");
    assert_eq!(report.outcomes[0].observed_at_ms, Some(at));
    let account = &report.accounts[0];
    assert_eq!(account.account_scope, None);
    assert_eq!(account.observed_at_ms, at);
    let lane = &account.lanes[0];
    assert_eq!(
        (lane.source, lane.observed_at_ms),
        (ProbeSource::SessionLogCache, at)
    );
    assert_eq!(lane.window_seconds, Some(18_000));
    assert!(lane.already_reset);
    assert_eq!(lane.used_bps, None);
    assert!(http.requests().is_empty());
}
#[test]
fn rpc_map_and_credit_count_are_independent() {
    let acc=providers::codex::parse_app_server_stdout(br#"{"id":2,"result":{"account":{"email":"private@example.invalid"}}}
{"id":3,"result":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":3}},"rateLimitsByLimitId":{"codex":{"limitId":"codex","primary":{"usedPercent":3}},"spark":{"primary":{"usedPercent":75,"windowDurationMins":300}}},"rateLimitResetCredits":{"availableCount":2}}}"#, sample()).expect("RPC result");
    assert_eq!(acc.account_scope, None);
    assert_eq!(acc.lanes.len(), 2);
    assert_eq!(acc.lanes[1].scope.as_deref(), Some("spark"));
    assert_eq!(acc.lanes[1].used_bps, Some(7500));
    assert_eq!(acc.reset_credits, Some(2));
}
#[test]
fn gemini_preserves_unknown_models_and_partial_buckets() {
    let fixture = Fixture::new();
    fixture.put(
        ".gemini/oauth_creds.json",
        r#"{"access_token":"synthetic"}"#,
    );
    let http = Recording::new(|_| {
        response(
            200,
            &json!({"buckets":[{"modelId":"A"},{"modelId":"B","remainingFraction":0.75,"windowSeconds":600},{"modelId":"C","remainingFraction":2.0}]}),
        )
    });
    let report = fixture.probe("gemini", &http);
    let lanes = &report.accounts[0].lanes;
    assert_eq!(lanes.len(), 3);
    assert_eq!(lanes[0].window_seconds, None);
    assert_eq!(lanes[1].scope.as_deref(), Some("B"));
    assert_eq!(
        (lanes[1].used_bps, lanes[1].window_seconds),
        (Some(2500), Some(600))
    );
    assert_eq!(lanes[2].used_bps, None);
    assert_eq!(report.diagnostics[0].code, DiagnosticCode::InvalidValue);
}
#[test]
fn gateway_amounts_preserve_currency_and_interval() {
    let mut fixture = Fixture::new();
    fixture.set("DEEPSEEK_KEY", "synthetic");
    fixture.set("OPENROUTER_API_KEY", "synthetic");
    let http = Recording::new(|r| {
        if r.url.contains("deepseek") {
            response(
                200,
                &json!({"balance_infos":[{"currency":"USD","total_balance":"oops"},{"currency":"CNY","total_balance":"1.234"}]}),
            )
        } else {
            response(
                200,
                &json!({"data":{"limit":40,"usage":999,"limit_remaining":10,"limit_reset":"monthly"}}),
            )
        }
    });
    let deep = fixture.probe("dsh", &http);
    let lanes = &deep.accounts[0].lanes;
    assert_eq!(lanes.len(), 2);
    assert_eq!(
        lanes[0].amount.as_ref().expect("USD").remaining_micros,
        None
    );
    assert_eq!(
        lanes[1].amount.as_ref().expect("CNY").remaining_micros,
        Some(1_234_000)
    );
    assert_eq!(deep.diagnostics[0].code, DiagnosticCode::InvalidValue);
    let router = fixture.probe("openrouter", &http);
    assert_eq!(router.accounts[0].lanes[0].used_bps, Some(7500));
    assert_eq!(
        router.accounts[0].lanes[0].reset_interval.as_deref(),
        Some("monthly")
    );
    let feb = model::parse_timestamp_str_ms("2024-02-04T00:00:00Z").expect("leap year");
    assert_eq!(model::calendar_month_seconds(feb), Some(29 * 86_400));
    let http = Recording::new(|_| response(200, &json!({"data":{"limit":40}})));
    let router = fixture.probe("openrouter", &http);
    assert!(router.accounts[0].lanes[0].used_bps.is_none());
}

#[test]
fn failed_refresh_retains_last_sample_and_fresh_respects_origin_backoff() {
    let mut fixture = Fixture::new();
    fixture.set("DEEPSEEK_KEY", "synthetic");
    let mut options = ProbeOptions {
        agent_filter: Some("dsh".into()),
        cache_dir: Some(fixture.dir.path().join("cache")),
        now_ms: Some(NOW),
        fresh: true,
        ..ProbeOptions::default()
    };
    let ok = Recording::new(|_| {
        response(
            200,
            &json!({"balance_infos":[{"currency":"USD","total_balance":"1"}]}),
        )
    });
    let first = probe_with_options(&fixture.env, &ok, &options);
    options.now_ms = Some(NOW + 1000);
    let limited = Recording::new(|_| HttpResponse {
        status: 429,
        retry_after_seconds: Some(8),
        body: vec![],
    });
    let failed = probe_with_options(&fixture.env, &limited, &options);
    assert_eq!(failed.outcomes[0].status, ProbeStatus::Failed);
    assert_eq!(failed.accounts, first.accounts);
    assert_eq!(failed.diagnostics[0].retry_after_ms, Some(NOW + 9000));
    options.scope_salt = Some(vec![1, 2, 3]);
    let blocked = probe_with_options(&fixture.env, &limited, &options);
    assert!(blocked.accounts.is_empty());
    assert_eq!(blocked.diagnostics[0].code, DiagnosticCode::RateLimited);
    assert_eq!(limited.requests().len(), 1);
    options.now_ms = Some(NOW + 9000);
    let after = probe_with_options(&fixture.env, &ok, &options);
    assert_eq!(after.outcomes[0].status, ProbeStatus::Ok);
    assert_ne!(
        after.accounts[0].account_scope,
        first.accounts[0].account_scope
    );
}
#[test]
fn a_plan_that_reports_no_limits_replaces_the_retained_sample() {
    let fixture = Fixture::new();
    fixture.put(
        ".gemini/oauth_creds.json",
        r#"{"access_token":"synthetic"}"#,
    );
    let options = ProbeOptions {
        agent_filter: Some("gemini".into()),
        cache_dir: Some(fixture.dir.path().join("cache")),
        now_ms: Some(NOW),
        fresh: true,
        ..ProbeOptions::default()
    };
    let capped = Recording::new(|_| {
        response(
            200,
            &json!({"buckets":[{"modelId":"A","remainingFraction":0.75}]}),
        )
    });
    let initial = probe_with_options(&fixture.env, &capped, &options);
    assert_eq!(initial.outcomes[0].status, ProbeStatus::Ok);
    let unlimited = Recording::new(|_| {
        response(
            200,
            &json!({"ineligibleTiers":[{"reasonCode":"UNSUPPORTED_CLIENT"}]}),
        )
    });
    let report = probe_with_options(&fixture.env, &unlimited, &options);
    assert_eq!(report.diagnostics[0].code, DiagnosticCode::UnsupportedTier);
    assert!(report.accounts.is_empty());
}

#[test]
fn unsupported_gateways_skip_credentials_and_clear_cached_accounts() {
    let mut fixture = Fixture::new();
    fixture.set("ANTHROPIC_BASE_URL", "https://openrouter.ai");
    fixture.set("ANTHROPIC_API_KEY", "synthetic");
    let options = ProbeOptions {
        agent_filter: Some("claude".into()),
        cache_dir: Some(fixture.dir.path().join("cache")),
        now_ms: Some(NOW),
        fresh: true,
        ..ProbeOptions::default()
    };
    let http = Recording::new(|_| response(200, &json!({"data":{"limit":40,"limit_remaining":2}})));
    assert_eq!(
        probe_with_options(&fixture.env, &http, &options)
            .accounts
            .len(),
        1
    );
    fixture.put(
        ".claude/.credentials.json",
        r#"{"claudeAiOauth":{"accessToken":"synthetic"}}"#,
    );
    fixture.set("ANTHROPIC_BASE_URL", "https://openrouter.ai.example/v1");
    let report = probe_with_options(&fixture.env, &http, &options);
    assert_eq!(report.outcomes[0].status, ProbeStatus::UnsupportedGateway);
    assert!(report.accounts.is_empty());
    assert!(report.diagnostics.is_empty());
    assert_eq!(http.requests().len(), 1);
    assert_eq!(
        probe_cached_only(options.cache_dir.as_ref().expect("cache"), NOW),
        Some(report)
    );

    fixture.env.vars.clear();
    fixture.put(
        ".claude/settings.json",
        r#"{"env":{"ANTHROPIC_BASE_URL":"http://localhost:8080/v1"}}"#,
    );
    fixture.put(
        ".codex/auth.json",
        r#"{"tokens":{"access_token":"synthetic"}}"#,
    );
    fixture.set("OPENAI_BASE_URL", "https://custom.invalid/v1");
    for agent in ["claude", "codex"] {
        assert_eq!(
            fixture.probe(agent, &http).outcomes[0].status,
            ProbeStatus::UnsupportedGateway
        );
    }
    assert_eq!(http.requests().len(), 1);
}

#[test]
fn codex_uses_the_selected_model_provider_and_its_key() {
    let mut fixture = Fixture::new();
    fixture.set("OPENAI_BASE_URL", "https://unused.invalid");
    fixture.set("GO_KEY", "synthetic-go");
    let config = "model_provider='custom'\n[model_providers.custom]\nbase_url='https://custom.invalid'\n[model_providers.go]\nbase_url='https://opencode.ai/zen/go/v1'\nenv_key='GO_KEY'\n[profiles.work]\nmodel_provider='go'";
    fixture.put(".codex/config.toml", config);
    let http = Recording::new(|_| {
        response(
            200,
            &json!({"usage":{"rolling":{"percent":12},"weeklyUsage":{"usagePercent":34},"monthly":{"percent":56}}}),
        )
    });
    assert_eq!(
        fixture.probe("codex", &http).outcomes[0].status,
        ProbeStatus::UnsupportedGateway
    );
    assert!(http.requests().is_empty());
    fixture.put(".codex/config.toml", &format!("profile='work'\n{config}"));
    let report = fixture.probe("codex", &http);
    let account = &report.accounts[0];
    assert_eq!(account.plan.as_deref(), Some("Go"));
    let windows: Vec<_> = account
        .lanes
        .iter()
        .map(|l| (l.id.as_str(), l.used_bps, l.window_seconds))
        .collect();
    assert_eq!(
        windows,
        [
            ("5h", Some(1200), Some(18_000)),
            ("7d", Some(3400), Some(604_800)),
            ("month", Some(5600), model::calendar_month_seconds(NOW))
        ]
    );
    assert!(account.lanes.iter().all(|l| l.amount.is_none()));
    let requests = http.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].url, "https://opencode.ai/zen/go/v1/usage");
    assert!(
        requests[0]
            .headers
            .contains(&("Authorization".into(), "Bearer synthetic-go".into()))
    );
}

#[test]
fn debug_is_redacted_and_scopes_do_not_depend_on_oauth_tokens() {
    let secret = "never-print-this";
    let claude = providers::claude::parse_credentials_json(
        &json!({"claudeAiOauth":{"accessToken":secret,"refreshToken":secret}}).to_string(),
        NOW,
    )
    .expect("parse")
    .expect("credential");
    let codex = providers::codex::parse_codex_auth_json(
        &json!({"tokens":{"access_token":secret}}).to_string(),
        NOW,
    )
    .expect("parse")
    .expect("credential");
    let target = providers::gateway::GatewayTarget {
        agent: "test".into(),
        base_url: "https://relay.invalid".into(),
        token: secret.into(),
    };
    let req = HttpRequest {
        method: "GET".into(),
        url: "https://host.invalid".into(),
        headers: vec![("Authorization".into(), secret.into())],
        body: Some(secret.as_bytes().to_vec()),
        timeout: DEFAULT_PROBE_TIMEOUT,
    };
    let mut fixture = Fixture::new();
    fixture.set("OPENAI_API_KEY", secret);
    let env = &fixture.env;
    let opts = ProbeOptions {
        scope_salt: Some(secret.as_bytes().to_vec()),
        ..ProbeOptions::default()
    };
    let resp = response(200, &json!({"token":secret}));
    let debug = format!("{claude:?}{codex:?}{env:?}{opts:?}{target:?}{req:?}{resp:?}");
    assert!(!debug.contains(secret));
    assert!(!debug.contains("110, 101, 118"));
    let id = account_scope_hash("claude", "opaque", Some(b"123")).expect("id");
    assert_eq!(id.len(), 32);
    assert_ne!(
        Some(id),
        account_scope_hash("claude", "opaque", Some(b"456"))
    );
    assert_eq!(account_scope_hash("claude", "", Some(b"123")), None);
}

#[cfg(unix)]
#[test]
fn a_descendant_holding_stdout_cannot_extend_the_deadline() {
    use std::time::Instant;
    let start = Instant::now();
    let out = crate::subprocess::run_bounded(
        Path::new("/bin/sh"),
        &["-c", "sleep 10 & exit 0"],
        &[],
        None,
        None,
        Duration::from_millis(100),
    )
    .expect("trusted shell");
    assert!(out.timed_out);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn one_budget_covers_sequential_requests() {
    struct Slow {
        budgets: Mutex<Vec<Duration>>,
    }
    impl HttpTransport for Slow {
        fn send(&self, req: &HttpRequest) -> Result<HttpResponse, HttpError> {
            let mut times = self.budgets.lock().expect("times");
            times.push(req.timeout);
            if times.len() == 1 {
                std::thread::sleep(Duration::from_millis(60));
            }
            Ok(response(200, &json!({})))
        }
    }
    let f = Fixture::new();
    f.put(
        ".gemini/oauth_creds.json",
        r#"{"access_token":"synthetic"}"#,
    );
    let slow = Slow {
        budgets: Mutex::default(),
    };
    let _report = probe_live(&f.env, &slow, Some("gemini"), NOW, Duration::from_secs(1));
    let budgets = slow.budgets.lock().expect("times");
    assert_eq!(budgets.len(), 2);
    assert!(budgets[0].saturating_sub(budgets[1]) >= Duration::from_millis(50));
}

#[test]
fn report_fixture_round_trips_and_projects_at_the_boundary() {
    let wire: Value = serde_json::from_str(include_str!("../../../fixtures/report-v2.json"))
        .expect("wire fixture");
    let report: LimitsReport = serde_json::from_value(wire.clone()).expect("schema 2");
    assert_eq!(
        serde_json::to_value(report.projected_at(NOW)).expect("serialize"),
        wire
    );
    let next = report.projected_at(NOW + 600_000);
    assert_eq!(next.accounts[0].bottleneck_used_bps, None);
    assert!(
        next.accounts[0]
            .lanes
            .iter()
            .all(|l| l.already_reset && l.used_bps.is_none())
    );
}

#[test]
fn long_lane_ids_are_stable_and_distinct() {
    let account = providers::gemini::parse_retrieve_quota_response(
        &serde_json::to_vec(
            &json!({"buckets":[{"modelId":"新".repeat(40)},{"modelId":"新".repeat(41)}]}),
        )
        .expect("json"),
        "",
        None,
        sample(),
    )
    .expect("models");
    assert_ne!(account.lanes[0].id, account.lanes[1].id);
    assert!(
        account
            .lanes
            .iter()
            .all(|l| l.id.is_ascii() && l.id.len() <= 32)
    );
    assert_eq!(account.clone().finalize(NOW), account);
}

#[test]
fn gemini_only_probes_the_selected_auth_method() {
    let mut fixture = Fixture::new();
    fixture.set("GEMINI_API_KEY", "synthetic");
    fixture.set(
        "GOOGLE_GEMINI_BASE_URL",
        "https://generativelanguage.googleapis.com.example",
    );
    let http = Recording::new(|_| response(401, &Value::Null));
    for credentials in [None, Some("{")] {
        if let Some(raw) = credentials {
            fixture.put(".gemini/oauth_creds.json", raw);
        }
        let report = fixture.probe("gemini", &http);
        assert_eq!(report.outcomes[0].status, ProbeStatus::UnsupportedGateway);
        assert!(report.accounts.is_empty());
        assert!(report.diagnostics.is_empty());
    }
    for base in ["  ", "https://generativelanguage.googleapis.com"] {
        fixture.set("GOOGLE_GEMINI_BASE_URL", base);
        assert_eq!(
            fixture.probe("gemini", &http).outcomes[0].status,
            ProbeStatus::Absent
        );
    }
    fixture.put(
        ".gemini/settings.json",
        r#"{"security":{"auth":{"selectedType":"vertex-ai"}}}"#,
    );
    fixture.set("GOOGLE_VERTEX_BASE_URL", "https://vertex.example");
    assert_eq!(
        fixture.probe("gemini", &http).outcomes[0].status,
        ProbeStatus::UnsupportedGateway
    );
    fixture.set("GOOGLE_GEMINI_BASE_URL", "https://custom.example");
    fixture.put(
        ".gemini/settings.json",
        r#"{"security":{"auth":{"selectedType":"oauth-personal"}}}"#,
    );
    assert_eq!(
        fixture.probe("gemini", &http).diagnostics[0].code,
        DiagnosticCode::ParseFailed
    );
    assert!(http.requests().is_empty());
}

#[test]
fn blank_bases_fall_through_and_missing_gateway_keys_are_absent() {
    let mut fixture = Fixture::new();
    let http = Recording::new(|_| response(200, &json!({"data":{"limit":40,"limit_remaining":2}})));
    fixture.set("ANTHROPIC_BASE_URL", "  ");
    fixture.set("OPENAI_BASE_URL", "\t");
    for agent in ["claude", "codex"] {
        assert_eq!(
            fixture.probe(agent, &http).outcomes[0].status,
            ProbeStatus::Absent
        );
    }
    fixture.put(
        ".claude/settings.json",
        r#"{"env":{"ANTHROPIC_BASE_URL":"https://openrouter.ai","ANTHROPIC_AUTH_TOKEN":" "}}"#,
    );
    fixture.put(
        ".codex/config.toml",
        "model_provider='custom'\n[model_providers.custom]\nbase_url=' '\nenv_key='CUSTOM_KEY'",
    );
    fixture.set("OPENAI_BASE_URL", "https://custom.example");
    assert_eq!(
        fixture.probe("codex", &http).outcomes[0].status,
        ProbeStatus::UnsupportedGateway
    );
    fixture.put(".codex/config.toml", "model_provider='custom'\n[model_providers.custom]\nbase_url='https://api.deepseek.com'\nenv_key='CUSTOM_KEY'");
    for agent in ["claude", "codex"] {
        let report = fixture.probe(agent, &http);
        assert_eq!(report.outcomes[0].status, ProbeStatus::Absent);
        assert!(report.diagnostics.is_empty());
    }
    assert!(http.requests().is_empty());
    for key in ["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"] {
        fixture.set(key, key);
        let report = fixture.probe("claude", &http);
        assert_eq!(report.outcomes[0].status, ProbeStatus::Ok);
        assert!(
            http.requests()
                .last()
                .expect("gateway request")
                .headers
                .contains(&("Authorization".into(), format!("Bearer {key}")))
        );
    }
}
