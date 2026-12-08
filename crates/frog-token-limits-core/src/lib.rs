macro_rules! redacted_debug {
    ($t:ty) => {
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), " { <redacted> }"))
            }
        }
    };
}
pub mod cache;
pub mod http;
pub mod model;
mod providers;
pub use providers::KNOWN_AGENTS;
mod subprocess;

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use cache::DEFAULT_CACHE_TTL_MS;
pub use http::{HttpError, HttpRequest, HttpResponse, HttpTransport, UreqTransport};
pub use model::{
    AccountQuota, AgentOutcome, DiagnosticCode, LimitsReport, MAX_BPS, ProbeSource, ProbeStatus,
    ProviderDiagnostic, QuotaAmount, QuotaLane, SCHEMA_VERSION, account_scope_hash,
};

pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(5_000);

#[derive(Clone, Copy)]
struct Sample<'a> {
    invalid: Option<&'a std::sync::atomic::AtomicBool>,
    cache_dir: Option<&'a Path>,
    started: SystemTime,
    live_clock: bool,
    at_ms: i64,
    salt: Option<&'a [u8]>,
}

impl Sample<'_> {
    fn checked<T>(self, value: Option<T>) -> Option<T> {
        if value.is_none()
            && let Some(invalid) = self.invalid
        {
            invalid.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        value
    }
    fn number(self, v: &serde_json::Value) -> Option<f64> {
        if v.is_null() {
            None
        } else {
            self.checked(v.as_f64())
        }
    }
    fn seconds(self, v: &serde_json::Value) -> Option<u64> {
        if v.is_null() {
            None
        } else {
            self.checked(v.as_u64().filter(|n| *n > 0))
        }
    }
    fn timestamp(self, v: &serde_json::Value) -> Option<i64> {
        if v.is_null() {
            None
        } else {
            self.checked(model::parse_timestamp_ms(v))
        }
    }
    fn percent(self, p: f64) -> Option<u32> {
        self.checked(model::percent_to_bps(p))
    }
    fn micros(self, p: f64) -> Option<i64> {
        self.checked(model::dollars_to_micros(p))
    }

    fn observed(self) -> Self {
        Self {
            at_ms: if self.live_clock {
                current_unix_ms()
            } else {
                self.at_ms
            },
            ..self
        }
    }
}
#[derive(Clone, Copy)]
struct Deadline(std::time::Instant);
impl Deadline {
    fn remaining(self) -> Duration {
        self.0.saturating_duration_since(std::time::Instant::now())
    }
}

redacted_debug!(ProbeEnv);
#[derive(Clone)]
pub struct ProbeEnv {
    pub home_dir: PathBuf,
    pub vars: BTreeMap<String, OsString>,
    pub allow_cli_subprocess: bool,
}

impl ProbeEnv {
    #[must_use]
    pub fn from_process() -> Self {
        let mut vars = BTreeMap::new();
        for key in [
            "HOME",
            "USERPROFILE",
            "PATH",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "ANTIGRAVITY_CLI_PATH",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_AUTH_TOKEN",
            "ANTHROPIC_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_GEMINI_BASE_URL",
            "GOOGLE_API_KEY",
            "GOOGLE_VERTEX_BASE_URL",
            "GOOGLE_GENAI_USE_GCA",
            "GOOGLE_GENAI_USE_VERTEXAI",
            "CODE_ASSIST_ENDPOINT",
            "DEEPSEEK_API_KEY",
            "DEEPSEEK_KEY",
            "OPENROUTER_API_KEY",
            "OPENCODE_API_KEY",
        ] {
            if let Some(value) = std::env::var_os(key) {
                vars.insert(key.to_owned(), value);
            }
        }
        let home_dir = vars
            .get("HOME")
            .or_else(|| vars.get("USERPROFILE"))
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        let mut env = Self {
            home_dir,
            vars,
            allow_cli_subprocess: true,
        };
        if let Ok(config) = providers::codex::Config::read(&env)
            && let Some(key) = config.env_key()
            && !key.is_empty()
            && !key.contains(['=', '\0'])
            && let Some(value) = std::env::var_os(key)
        {
            env.vars.insert(key.to_owned(), value);
        }
        env
    }

    #[must_use]
    pub fn var(&self, key: &str) -> Option<String> {
        self.vars.get(key)?.to_str().map(str::to_owned)
    }

    fn nonblank_var(&self, key: &str) -> Option<String> {
        self.var(key).filter(|v| !v.trim().is_empty())
    }

    #[must_use]
    pub fn path_os(&self) -> Option<&OsStr> {
        self.vars.get("PATH").map(OsString::as_os_str)
    }
}

redacted_debug!(ProbeOptions);
#[derive(Clone)]
pub struct ProbeOptions {
    pub agent_filter: Option<String>,
    pub fresh: bool,
    pub scope_salt: Option<Vec<u8>>,
    pub cache_dir: Option<PathBuf>,
    pub cache_ttl_ms: i64,
    pub timeout: Duration,
    pub now_ms: Option<i64>,
}

impl Default for ProbeOptions {
    fn default() -> Self {
        Self {
            agent_filter: None,
            fresh: false,
            scope_salt: None,
            cache_dir: None,
            cache_ttl_ms: DEFAULT_CACHE_TTL_MS,
            timeout: DEFAULT_PROBE_TIMEOUT,
            now_ms: None,
        }
    }
}

#[must_use]
pub fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[must_use]
pub fn probe_with_options(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    options: &ProbeOptions,
) -> LimitsReport {
    let now_ms = options.now_ms.unwrap_or_else(current_unix_ms);

    let start = std::time::Instant::now();
    let deadline = Deadline(start.checked_add(options.timeout).unwrap_or(start));
    let transport = cache::TimedTransport {
        transport,
        dir: options.cache_dir.as_deref(),
        now: options.now_ms,
        deadline,
    };
    let sample = Sample {
        invalid: None,
        cache_dir: options.cache_dir.as_deref(),
        started: SystemTime::now(),
        live_clock: options.now_ms.is_none(),
        at_ms: now_ms,
        salt: options.scope_salt.as_deref(),
    };
    let reports = thread::scope(|scope| {
        let handles: Vec<_> = KNOWN_AGENTS
            .into_iter()
            .filter(|id| {
                options
                    .agent_filter
                    .as_deref()
                    .is_none_or(|f| f.eq_ignore_ascii_case(id))
            })
            .map(|agent| {
                let transport = &transport;
                (
                    agent,
                    scope.spawn(move || {
                        let live =
                            || probe_agent(agent, env, transport, sample, deadline, options.now_ms);
                        if let Some(dir) = &options.cache_dir {
                            cache::probe(dir, agent, options, now_ms, deadline, live)
                        } else {
                            live()
                        }
                    }),
                )
            })
            .collect();
        handles
            .into_iter()
            .map(|(agent, h)| {
                h.join()
                    .unwrap_or_else(|_| failed(agent, now_ms, DiagnosticCode::ReadFailed))
            })
            .collect()
    });
    combine(reports, options.now_ms.unwrap_or_else(current_unix_ms))
}

fn combine(reports: Vec<LimitsReport>, now: i64) -> LimitsReport {
    let mut outcomes = Vec::new();
    let mut accounts = Vec::new();
    let mut diagnostics = Vec::new();
    for report in reports {
        outcomes.extend(report.outcomes);
        accounts.extend(report.accounts);
        diagnostics.extend(report.diagnostics);
    }
    LimitsReport::new(now, outcomes, accounts, diagnostics)
}
fn failed(agent: &str, now: i64, code: DiagnosticCode) -> LimitsReport {
    LimitsReport::new(
        now,
        vec![AgentOutcome {
            agent: agent.into(),
            status: ProbeStatus::Failed,
            observed_at_ms: None,
        }],
        vec![],
        vec![ProviderDiagnostic::new(agent, code)],
    )
}
type Readings = (Vec<AccountQuota>, Vec<ProviderDiagnostic>);

fn probe_routed(
    route: Result<providers::gateway::Gateway, ProviderDiagnostic>,
    transport: &dyn HttpTransport,
    sample: Sample<'_>,
    deadline: Deadline,
    official: impl FnOnce() -> Readings,
) -> Result<Readings, ProbeStatus> {
    use providers::gateway::{Gateway, probe_gateway};
    let gateway = match route {
        Ok(Gateway::Unsupported) => return Err(ProbeStatus::UnsupportedGateway),
        Ok(Gateway::Absent) => return Err(ProbeStatus::Absent),
        Ok(Gateway::Official) => return Ok(official()),
        Ok(Gateway::Supported(target)) => probe_gateway(&target, transport, sample, deadline),
        Err(diagnostic) => Err(diagnostic),
    };
    let (mut accounts, mut diagnostics) = official();
    match gateway {
        Ok(account) => accounts.insert(0, account),
        Err(diagnostic) if !diagnostics.contains(&diagnostic) => diagnostics.insert(0, diagnostic),
        Err(_) => {}
    }
    Ok((accounts, diagnostics))
}

fn probe_agent(
    agent: &str,
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: Sample<'_>,
    deadline: Deadline,
    fixed_now: Option<i64>,
) -> LimitsReport {
    if deadline.remaining().is_zero() {
        return failed(agent, sample.at_ms, DiagnosticCode::ProbeTimeout);
    }
    let invalid = std::sync::atomic::AtomicBool::new(false);
    let sample = Sample {
        invalid: Some(&invalid),
        ..sample
    };
    let readings = match agent {
        "claude" => probe_routed(
            providers::claude::detect_settings_gateway(env),
            transport,
            sample,
            deadline,
            || providers::claude::probe(env, transport, sample, deadline),
        ),
        "codex" => {
            let config = providers::codex::Config::read(env);
            let gateway = config
                .as_ref()
                .map_err(Clone::clone)
                .and_then(|c| c.gateway(env));
            probe_routed(gateway, transport, sample, deadline, || {
                providers::codex::probe(
                    config.and_then(|c| c.chatgpt_base()),
                    env,
                    transport,
                    sample,
                    deadline,
                )
            })
        }
        "gemini" => providers::gemini::probe_selected(env, transport, sample, deadline),
        "agy" => Ok(providers::antigravity::probe(env, sample, deadline)),
        _ => Ok(providers::standalone(
            agent, env, transport, sample, deadline,
        )),
    };
    let (accounts, mut diagnostics) = match readings {
        Ok(readings) => readings,
        Err(status) => {
            return LimitsReport::new(
                sample.at_ms,
                vec![AgentOutcome {
                    agent: agent.into(),
                    status,
                    observed_at_ms: None,
                }],
                vec![],
                vec![],
            );
        }
    };
    let now = fixed_now.unwrap_or_else(current_unix_ms);
    if invalid.into_inner() {
        diagnostics.push(ProviderDiagnostic::new(agent, DiagnosticCode::InvalidValue));
    }
    for account in &accounts {
        if account.lanes.iter().any(|lane| {
            !lane.already_reset
                && lane.used_bps.is_none()
                && lane.amount.as_ref().is_none_or(|a| {
                    a.used_micros.is_none()
                        && a.limit_micros.is_none()
                        && a.remaining_micros.is_none()
                })
        }) {
            diagnostics.push(ProviderDiagnostic::new(agent, DiagnosticCode::InvalidValue));
        }
    }
    let observed_at_ms = accounts
        .iter()
        .filter(|a| {
            a.reset_credits.is_some()
                || a.lanes.iter().any(|l| {
                    l.already_reset
                        || l.resets_at_ms.is_some()
                        || l.used_bps.is_some()
                        || l.amount.as_ref().is_some_and(|v| {
                            v.used_micros.is_some()
                                || v.remaining_micros.is_some()
                                || v.limit_micros.is_some()
                        })
                })
        })
        .map(|a| a.observed_at_ms)
        .max();
    let status = if observed_at_ms.is_some() {
        ProbeStatus::Ok
    } else {
        if diagnostics.is_empty() && (deadline.remaining().is_zero() || present(agent, env)) {
            diagnostics.push(ProviderDiagnostic::new(
                agent,
                if deadline.remaining().is_zero() {
                    DiagnosticCode::ProbeTimeout
                } else {
                    DiagnosticCode::ReadFailed
                },
            ));
        }
        if diagnostics.is_empty() {
            ProbeStatus::Absent
        } else {
            ProbeStatus::Failed
        }
    };
    LimitsReport::new(
        now,
        vec![AgentOutcome {
            agent: agent.into(),
            status,
            observed_at_ms,
        }],
        accounts,
        diagnostics,
    )
}
const GEMINI_OAUTH_CREDENTIALS: &str = ".gemini/oauth_creds.json";

fn present(agent: &str, env: &ProbeEnv) -> bool {
    if agent == "gemini" {
        return env
            .home_dir
            .join(GEMINI_OAUTH_CREDENTIALS)
            .try_exists()
            .unwrap_or(true);
    }
    let (binary, dir, keys): (&str, &str, &[&str]) = match agent {
        "claude" => (
            "claude",
            ".claude",
            &[
                "CLAUDE_CONFIG_DIR",
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
            ],
        ),
        "codex" => (
            "codex",
            ".codex",
            &["CODEX_HOME", "OPENAI_BASE_URL", "OPENAI_API_KEY"],
        ),
        "agy" => ("agy", ".gemini/antigravity", &["ANTIGRAVITY_CLI_PATH"]),
        _ => return false,
    };
    keys.iter().any(|k| env.nonblank_var(k).is_some())
        || env.home_dir.join(dir).try_exists().unwrap_or(true)
        || subprocess::find_in_path(binary, env.path_os()).is_some()
}
fn read_optional(path: &Path, agent: &str) -> Result<Option<String>, ProviderDiagnostic> {
    use std::io::{self, Read as _};
    let fail = || ProviderDiagnostic::new(agent, DiagnosticCode::ReadFailed);
    let mut options = std::fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(fail()),
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err(fail());
    }
    let mut raw = String::new();
    file.take(4 * 1024 * 1024 + 1)
        .read_to_string(&mut raw)
        .map_err(|_| fail())?;
    if raw.len() > 4 * 1024 * 1024 {
        return Err(fail());
    }
    Ok(Some(raw))
}

#[must_use]
pub fn probe_cached_only(cache_dir: &Path, now_ms: i64) -> Option<LimitsReport> {
    cache::cached_only(cache_dir, now_ms, None)
}

#[must_use]
pub fn probe_cached_with_salt(cache_dir: &Path, now_ms: i64, salt: &[u8]) -> Option<LimitsReport> {
    cache::cached_only(cache_dir, now_ms, Some(salt))
}

#[must_use]
pub fn probe_live(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    agent_filter: Option<&str>,
    now_ms: i64,
    timeout: Duration,
) -> LimitsReport {
    probe_with_options(
        env,
        transport,
        &ProbeOptions {
            agent_filter: agent_filter.map(str::to_owned),
            now_ms: Some(now_ms),
            timeout,
            ..ProbeOptions::default()
        },
    )
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn claude_parses_fable5_scoped_weekly_and_cedar_ember_reset_credits() {
        let body = br#"{
            "five_hour": { "utilization": 82.4, "resets_at": "2026-12-06T21:00:00Z" },
            "seven_day": { "utilization": 44.0, "resets_at": "2026-12-11T18:00:00Z" },
            "seven_day_sonnet": { "utilization": 30.0, "resets_at": "2026-12-11T18:00:00Z" },
            "limits": [
                {
                    "group": "weekly",
                    "kind": "weekly_scoped",
                    "percent": 91.5,
                    "resets_at": "2026-12-08T18:00:00Z",
                    "scope": { "model": { "id": "claude-fable-5", "display_name": "Fable 5" } }
                },
                {
                    "group": "weekly",
                    "kind": "weekly_scoped",
                    "percent": 44.0,
                    "resets_at": "2026-12-11T18:00:00Z",
                    "scope": { "model": { "id": "all-models", "display_name": "All models" } }
                }
            ],
            "cedar_ember": {
                "eligible": true,
                "grants": [
                    { "resets_left": 2, "resets_total": 2, "paused": false, "starts_at": "2026-12-01T00:00:00Z", "ends_at": "2026-12-20T00:00:00Z" },
                    { "resets_left": 1, "resets_total": 1, "paused": true }
                ]
            },
            "extra_usage": {
                "is_enabled": true,
                "used_credits": 1240,
                "monthly_limit": 5000,
                "utilization": 24.8,
                "currency": "usd"
            }
        }"#;
        let now_ms = model::parse_timestamp_str_ms("2026-12-06T18:30:00Z").unwrap_or(0);
        let parsed = providers::claude::parse_oauth_usage_response(
            body,
            "org_abc_123",
            Some("max"),
            Some("default_claude_max_20x"),
            Sample {
                invalid: None,
                cache_dir: None,
                started: SystemTime::now(),
                live_clock: false,
                at_ms: now_ms,
                salt: None,
            },
        );
        assert!(parsed.is_some());
        let acc = parsed.expect("Claude usage fixture");
        assert_eq!(acc.plan.as_deref(), Some("Max 20x"));
        assert_eq!(acc.reset_credits, Some(2));
        assert_eq!(acc.bottleneck_used_bps, Some(9_150));
        assert!(acc.lanes.iter().any(|l| l.id == "scoped:claude-fable-5"
            && l.scope.as_deref() == Some("Fable 5")
            && l.used_bps == Some(9_150)));
        assert!(!acc.lanes.iter().any(|l| l.id.contains("all-models")));
        assert!(acc.lanes.iter().any(|l| l.id == "extra_usage"));
    }

    #[test]
    fn codex_parses_wham_spark_and_projects_expired_reset_window() {
        let body = br#"{
            "account_id": "acct_01",
            "plan_type": "pro",
            "rate_limit": {
                "primary_window": { "used_percent": 100.0, "limit_window_seconds": 18000, "reset_at": 1796582400 },
                "secondary_window": { "used_percent": 61.2, "limit_window_seconds": 604800, "reset_at": 1797000000 }
            },
            "additional_rate_limits": [
                {
                    "limit_name": "GPT-5.3-Codex-Spark",
                    "rate_limit": {
                        "primary_window": { "used_percent": 28.0, "limit_window_seconds": 18000, "reset_at": 1796586000 }
                    }
                }
            ]
        }"#;
        let before_reset = 1_796_580_000_000_i64;
        let acc = providers::codex::parse_wham_usage_response(
            body,
            "fallback",
            None,
            ProbeSource::OauthApi,
            Sample {
                invalid: None,
                cache_dir: None,
                started: SystemTime::now(),
                live_clock: false,
                at_ms: before_reset,
                salt: None,
            },
        )
        .expect("valid success fixture");
        assert_eq!(acc.bottleneck_used_bps, Some(10_000));
        assert_eq!(acc.next_reset_at_ms, Some(1_796_582_400_000));
        assert!(
            acc.lanes
                .iter()
                .any(|l| l.scope.as_deref() == Some("Codex Spark") && l.used_bps == Some(2_800))
        );

        let after_primary_reset = 1_796_583_000_000_i64;
        let report = LimitsReport::new(before_reset, vec![], vec![acc], Vec::new());
        let projected = report.projected_at(after_primary_reset);
        assert_eq!(projected.accounts[0].bottleneck_used_bps, Some(6_120));
        assert!(projected.accounts[0].lanes[0].already_reset);
        assert_eq!(projected.accounts[0].lanes[0].used_bps, None);
    }

    #[test]
    fn antigravity_parses_independent_windows() {
        let now_ms = model::parse_timestamp_str_ms("2026-12-06T18:00:00Z").unwrap_or(0);
        let agy_body = br#"{
            "status": "SUCCESS",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [
                        {
                            "display_name": "Gemini Models",
                            "buckets": [
                                { "bucket_id": "five_hour", "window": "5h", "remaining_fraction": 0.88, "reset_time": "2026-12-06T22:00:00Z" }
                            ]
                        },
                        {
                            "display_name": "Claude and GPT models",
                            "buckets": [
                                { "bucket_id": "five_hour", "window": "5h", "remaining_fraction": 0.05, "reset_time": "2026-12-06T19:00:00Z" }
                            ]
                        }
                    ]
                }
            }
        }"#;
        let agy_acc = providers::antigravity::parse_cli_usage_report(agy_body, now_ms)
            .expect("valid success fixture");
        assert_eq!(agy_acc.bottleneck_used_bps, Some(9_500));
        assert_eq!(model::parse_timestamp_str_ms("1970-01-01T00:00:00Z"), None);
    }
}

#[cfg(test)]
mod contract_tests;
