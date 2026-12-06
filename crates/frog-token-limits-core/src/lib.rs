pub mod cache;
pub mod http;
pub mod model;
pub mod providers;
pub mod subprocess;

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
    AccountQuota, DiagnosticCode, DispatchCandidate, LimitsReport, MAX_BPS, ProbeSource,
    ProviderDiagnostic, QuotaAmount, QuotaLane, SCHEMA_VERSION, account_scope_hash,
};

pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_millis(5_000);

#[derive(Debug, Clone)]
pub struct ProbeEnv {
    pub home_dir: PathBuf,
    pub vars: BTreeMap<String, OsString>,
    pub allow_cli_subprocess: bool,
}

impl ProbeEnv {
    #[must_use]
    pub fn from_process() -> Self {
        let mut vars = BTreeMap::new();
        for (k, v) in std::env::vars_os() {
            if let Ok(key) = k.into_string() {
                vars.insert(key, v);
            }
        }
        let home_dir = vars
            .get("HOME")
            .or_else(|| vars.get("USERPROFILE"))
            .map_or_else(|| PathBuf::from("."), PathBuf::from);
        Self {
            home_dir,
            vars,
            allow_cli_subprocess: true,
        }
    }

    #[must_use]
    pub fn var(&self, key: &str) -> Option<String> {
        self.vars.get(key)?.to_str().map(str::to_owned)
    }

    #[must_use]
    pub fn path_os(&self) -> Option<&OsStr> {
        self.vars.get("PATH").map(OsString::as_os_str)
    }
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    pub agent_filter: Option<String>,
    pub fresh: bool,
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

    if !options.fresh
        && options.agent_filter.is_none()
        && let Some(cache_dir) = options.cache_dir.as_deref()
        && let Some(cached) = cache::read_fresh(cache_dir, now_ms, options.cache_ttl_ms)
    {
        return cached;
    }

    let report = probe_live(
        env,
        transport,
        options.agent_filter.as_deref(),
        now_ms,
        options.timeout,
    );

    if options.agent_filter.is_none()
        && let Some(cache_dir) = options.cache_dir.as_deref()
    {
        let _ = cache::write_atomic(cache_dir, &report);
    }

    report
}

#[must_use]
pub fn probe_cached_only(cache_dir: &Path, now_ms: i64) -> Option<LimitsReport> {
    cache::read_any(cache_dir).map(|r| r.projected_at(now_ms))
}

#[must_use]
pub fn probe_live(
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    agent_filter: Option<&str>,
    now_ms: i64,
    timeout: Duration,
) -> LimitsReport {
    let want = |id: &str| agent_filter.is_none_or(|f| f.eq_ignore_ascii_case(id));

    let mut all_accounts = Vec::new();
    let mut all_diags = Vec::new();

    thread::scope(|s| {
        let mut handles = Vec::new();

        if want("claude") {
            handles.push(s.spawn(|| providers::claude::probe(env, transport, now_ms, timeout)));
        }
        if want("codex") {
            handles.push(s.spawn(|| providers::codex::probe(env, transport, now_ms, timeout)));
        }
        if want("agy") {
            handles.push(s.spawn(|| providers::antigravity::probe(env, now_ms, timeout)));
        }
        if want("gemini") {
            handles.push(s.spawn(|| providers::gemini::probe(env, transport, now_ms, timeout)));
        }
        handles.push(s.spawn(|| {
            providers::probe_optional_gateways(env, agent_filter, transport, now_ms, timeout)
        }));

        for handle in handles {
            if let Ok((accs, diags)) = handle.join() {
                all_accounts.extend(accs);
                all_diags.extend(diags);
            }
        }
    });

    LimitsReport::new(now_ms, all_accounts, all_diags)
}

#[cfg(test)]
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
            now_ms,
        );
        assert!(parsed.is_some());
        let Some(acc) = parsed else { return };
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
        let Some(acc) = providers::codex::parse_wham_usage_response(
            body,
            "fallback",
            None,
            ProbeSource::OauthApi,
            before_reset,
        ) else {
            return;
        };
        assert_eq!(acc.bottleneck_used_bps, Some(10_000));
        assert_eq!(acc.next_reset_at_ms, Some(1_796_582_400_000));
        assert!(
            acc.lanes
                .iter()
                .any(|l| l.scope.as_deref() == Some("Codex Spark") && l.used_bps == Some(2_800))
        );

        // After primary 5h window reset timestamp passes offline, 100% flips to already_reset=true / 0%
        let after_primary_reset = 1_796_583_000_000_i64;
        let report = LimitsReport::new(before_reset, vec![acc], Vec::new());
        let projected = report.projected_at(after_primary_reset);
        assert_eq!(projected.accounts[0].bottleneck_used_bps, Some(6_120));
        assert!(projected.accounts[0].lanes[0].already_reset);
    }

    #[test]
    fn sub2api_and_antigravity_parse_and_rank_for_agent_dispatch() {
        let now_ms = model::parse_timestamp_str_ms("2026-12-06T18:00:00Z").unwrap_or(0);
        let sub_body = br#"{
            "mode": "quota_limited",
            "status": "active",
            "quota": { "limit": 100, "used": 25, "remaining": 75, "unit": "USD" },
            "rate_limits": [
                { "window": "5h", "limit": 20, "used": 5, "remaining": 15, "reset_at": "2026-12-06T21:30:00Z" }
            ]
        }"#;
        let Some(sub_acc) = providers::gateway::parse_sub2api_response(
            "claude",
            "https://sub2api.example.com",
            "sk-group-1",
            sub_body,
            now_ms,
        ) else {
            return;
        };
        assert_eq!(sub_acc.via.as_deref(), Some("sub2api"));
        assert_eq!(sub_acc.bottleneck_used_bps, Some(2_500));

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
        let Some(agy_acc) =
            providers::antigravity::parse_cli_usage_report(agy_body, "host1", now_ms)
        else {
            return;
        };
        assert_eq!(agy_acc.bottleneck_used_bps, Some(9_500));
        assert_eq!(model::parse_timestamp_str_ms("1970-01-01T00:00:00Z"), None);

        let report = LimitsReport::new(now_ms, vec![sub_acc, agy_acc], Vec::new());
        let candidates = report.dispatch_candidates(now_ms);
        assert_eq!(candidates.len(), 2);
        // Healthiest pool (`claude` via sub2api at 25% used = 75% remaining) ranks first for Agent dispatch!
        assert_eq!(candidates[0].agent, "claude");
        assert_eq!(candidates[0].remaining_bps, 7_500);
    }
}
