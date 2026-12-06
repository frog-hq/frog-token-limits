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
    fixture.put(".claude/settings.json",r#"{"env":{"ANTHROPIC_BASE_URL":"https://relay.invalid/team/v1","ANTHROPIC_API_KEY":"claude-key"}}"#);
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
        ("OPENAI_BASE_URL", "https://proxy.invalid:9443/v1"),
        ("OPENAI_API_KEY", "codex-key"),
        ("SUB2API_BASE_URL", "http://127.0.0.1:8123/team"),
        ("SUB2API_API_KEY", "sub-key"),
        ("OPENROUTER_API_KEY", "router-key"),
        ("DEEPSEEK_KEY", "deep-key"),
        ("OPENCODE_API_KEY", "go-key"),
    ] {
        fixture.set(key, value);
    }
    let http = Recording::new(|req| {
        if req.url.starts_with("https://proxy.invalid:9443/v1/usage") {
            response(404, &Value::Null)
        } else {
            response(200, &json!({"quota":{"used":1,"limit":2}}))
        }
    });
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
        (
            "https://relay.invalid/team/v1/usage?days=30&timezone=UTC",
            "claude-key",
        ),
        ("https://chatgpt.com/backend-api/wham/usage", "codex-oauth"),
        (
            "https://proxy.invalid:9443/v1/usage?days=30&timezone=UTC",
            "codex-key",
        ),
        ("https://proxy.invalid:9443/v1/quota-stats", "codex-key"),
        (
            "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
            "google-oauth",
        ),
        (
            "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuota",
            "google-oauth",
        ),
        (
            "http://127.0.0.1:8123/team/v1/usage?days=30&timezone=UTC",
            "sub-key",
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
fn gateway_amounts_preserve_currency_unit_interval_and_expiry() {
    let mut fixture = Fixture::new();
    fixture.set("DEEPSEEK_KEY", "synthetic");
    fixture.set("OPENROUTER_API_KEY", "synthetic");
    fixture.set("SUB2API_BASE_URL", "https://relay.invalid");
    fixture.set("SUB2API_API_KEY", "synthetic");
    let http = Recording::new(|r| {
        if r.url.contains("deepseek") {
            response(
                200,
                &json!({"balance_infos":[{"currency":"USD","total_balance":"oops"},{"currency":"CNY","total_balance":"1.234"}]}),
            )
        } else if r.url.contains("openrouter") {
            response(
                200,
                &json!({"data":{"limit":40,"usage":999,"limit_remaining":10,"limit_reset":"monthly"}}),
            )
        } else {
            response(
                200,
                &json!({"subscription":{"expires_at":"2027-12-01T14:00:00Z","monthly_usage_usd":2,"monthly_limit_usd":10}}),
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
    let sub = fixture.probe("sub2api", &http);
    assert!(sub.accounts[0].expires_at_ms.is_some());
    assert_eq!(sub.accounts[0].lanes[0].resets_at_ms, None);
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
    let mut fixture = Fixture::new();
    fixture.set("SUB2API_BASE_URL", "https://relay.invalid");
    fixture.set("SUB2API_API_KEY", "synthetic");
    let mut options = ProbeOptions {
        agent_filter: Some("sub2api".into()),
        cache_dir: Some(fixture.dir.path().join("cache")),
        now_ms: Some(NOW),
        fresh: true,
        ..ProbeOptions::default()
    };
    let capped = Recording::new(|_| {
        response(
            200,
            &json!({"mode":"quota_limited","quota":{"limit":10,"used":4,"remaining":6,"unit":"USD"}}),
        )
    });
    let first = probe_with_options(&fixture.env, &capped, &options);
    assert_eq!(first.outcomes[0].status, ProbeStatus::Ok);
    assert_eq!(first.accounts.len(), 1);
    options.now_ms = Some(NOW + 1000);
    let unlimited = Recording::new(|_| {
        response(
            200,
            &json!({"mode":"unrestricted","planName":"Pool","remaining":-1,"unit":"USD","subscription":{"daily_limit_usd":null}}),
        )
    });
    let after = probe_with_options(&fixture.env, &unlimited, &options);
    assert!(after.accounts.is_empty(), "{after:?}");
    assert_eq!(after.diagnostics[0].code, DiagnosticCode::UnsupportedTier);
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
