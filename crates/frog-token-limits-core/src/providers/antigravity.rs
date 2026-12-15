use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::{
    ProbeEnv,
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaLane,
        parse_timestamp_ms, remaining_fraction_to_used_bps, slugify,
    },
    subprocess::{find_in_path, is_executable, run_bounded},
};

#[must_use]
pub fn probe(
    env: &ProbeEnv,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    let Some(binary) = resolve_agy_binary(env) else {
        return (Vec::new(), Vec::new());
    };
    let failed = |code| (Vec::new(), vec![ProviderDiagnostic::new("agy", code)]);
    if !env.allow_cli_subprocess {
        return (Vec::new(), Vec::new());
    }
    if !supports_usage_print(&binary, env, deadline) {
        return failed(if deadline.remaining().is_zero() {
            DiagnosticCode::ProbeTimeout
        } else {
            DiagnosticCode::UnsupportedTier
        });
    }

    let Ok(private_dir) = crate::subprocess::private_tempdir() else {
        return failed(DiagnosticCode::ReadFailed);
    };
    let guard_dir = private_dir.path();
    if setup_browser_guard_dir(guard_dir).is_err() {
        return failed(DiagnosticCode::ReadFailed);
    }
    let mut path_val = OsString::from(guard_dir);
    path_val.push(":/usr/bin:/bin");
    let browser_stub = guard_dir.join("open");
    let disable_update = OsString::from("true");

    let envs: [(&str, &std::ffi::OsStr); 4] = [
        ("AGY_CLI_DISABLE_AUTO_UPDATE", disable_update.as_os_str()),
        ("PATH", path_val.as_os_str()),
        ("HOME", env.home_dir.as_os_str()),
        ("BROWSER", browser_stub.as_os_str()),
    ];

    let result = run_bounded(
        &binary,
        &[
            "-p",
            "/usage",
            "--output-format",
            "json",
            "--print-timeout",
            "15s",
        ],
        &envs,
        Some(guard_dir),
        None,
        deadline.remaining(),
    );

    match result {
        Ok(out) if out.timed_out => (
            Vec::new(),
            vec![ProviderDiagnostic {
                agent: "agy".to_owned(),
                code: DiagnosticCode::ProbeTimeout,
                retry_after_ms: None,
            }],
        ),
        Ok(out) if out.exit_code == Some(0) => {
            if let Some(acc) = parse_cli_usage_report(&out.stdout, sample.observed().at_ms) {
                (vec![acc], Vec::new())
            } else if is_unauthenticated_cli_output(&out.stdout) {
                (Vec::new(), Vec::new())
            } else {
                failed(DiagnosticCode::ParseFailed)
            }
        }
        Ok(out) if is_unauthenticated_cli_output(&out.stdout) => (Vec::new(), Vec::new()),
        _ => failed(DiagnosticCode::ReadFailed),
    }
}

fn is_unauthenticated_cli_output(stdout: &[u8]) -> bool {
    const MARKERS: [&str; 7] = [
        "unauthenticated",
        "auth_required",
        "not logged in",
        "not signed in",
        "login required",
        "please sign in",
        "please log in",
    ];
    std::str::from_utf8(stdout)
        .ok()
        .map(str::to_ascii_lowercase)
        .is_some_and(|lower| MARKERS.iter().any(|marker| lower.contains(marker)))
}

fn resolve_agy_binary(env: &ProbeEnv) -> Option<PathBuf> {
    if let Some(explicit) = env.var("ANTIGRAVITY_CLI_PATH") {
        let p = PathBuf::from(explicit.trim());
        return if is_executable(&p) { Some(p) } else { None };
    }
    find_in_path("agy", env.path_os())
}

fn supports_usage_print(binary: &Path, env: &ProbeEnv, deadline: crate::Deadline) -> bool {
    let disable = OsString::from("true");
    let envs: Vec<(&str, &std::ffi::OsStr)> = vec![
        ("AGY_CLI_DISABLE_AUTO_UPDATE", disable.as_os_str()),
        ("HOME", env.home_dir.as_os_str()),
    ];
    let Ok(out) = run_bounded(
        binary,
        &["--version"],
        &envs,
        None,
        None,
        deadline.remaining(),
    ) else {
        return false;
    };
    if out.timed_out || out.exit_code != Some(0) {
        return false;
    }
    let Ok(text) = std::str::from_utf8(&out.stdout) else {
        return false;
    };
    parse_semver_at_least(text.trim(), (1, 1, 11))
}

#[must_use]
pub fn parse_semver_at_least(raw: &str, min: (u32, u32, u32)) -> bool {
    let token = raw
        .split_whitespace()
        .last()
        .unwrap_or(raw)
        .trim_start_matches('v');
    let mut parts = token.split('.');
    let Some(maj) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let patch_str = parts.next().unwrap_or("0");
    let patch_digits: String = patch_str.chars().take_while(char::is_ascii_digit).collect();
    let Ok(patch) = patch_digits.parse::<u32>() else {
        return false;
    };
    (maj, minor, patch) >= min
}

fn setup_browser_guard_dir(dir: &Path) -> std::io::Result<()> {
    use std::io::Write as _;
    for cmd in ["open", "xdg-open"] {
        let p = dir.join(cmd);
        let mut file = fs::File::create_new(&p)?;
        file.write_all(b"#!/bin/sh\nexit 1\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

#[must_use]
pub fn parse_cli_usage_report(body: &[u8], now_ms: i64) -> Option<AccountQuota> {
    let json: Value = serde_json::from_slice(body).ok()?;
    let obj = json.as_object()?;
    let payload = if obj.get("status").and_then(Value::as_str) == Some("SUCCESS") {
        let cmd = obj.get("command")?.as_object()?;
        if cmd.get("name").and_then(Value::as_str) != Some("usage") {
            return None;
        }
        cmd.get("data")?.as_object()?
    } else {
        obj.get("response")
            .or_else(|| obj.get("summary"))
            .and_then(Value::as_object)
            .unwrap_or(obj)
    };

    let groups = payload.get("groups")?.as_array()?;
    let mut lanes = Vec::new();
    for g_val in groups {
        let Some(group) = g_val.as_object() else {
            continue;
        };
        let group_name = group
            .get("display_name")
            .or_else(|| group.get("displayName"))
            .or_else(|| group.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Models");
        let short_group = shorten_agy_group(group_name);
        let Some(buckets) = group.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        for b_val in buckets {
            let Some(bucket) = b_val.as_object() else {
                continue;
            };
            if bucket.get("disabled").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let rem = bucket
                .get("remaining_fraction")
                .or_else(|| bucket.get("remainingFraction"))
                .and_then(Value::as_f64)
                .or_else(|| {
                    bucket
                        .get("remaining")
                        .and_then(Value::as_object)
                        .and_then(|r| {
                            r.get("remaining_fraction")
                                .or_else(|| r.get("remainingFraction"))
                        })
                        .and_then(Value::as_f64)
                });
            let used_bps = rem.and_then(remaining_fraction_to_used_bps);
            let bucket_id = bucket
                .get("bucket_id")
                .or_else(|| bucket.get("bucketId"))
                .or_else(|| bucket.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("quota");
            let window_raw = bucket
                .get("window")
                .or_else(|| bucket.get("display_name"))
                .or_else(|| bucket.get("displayName"))
                .and_then(Value::as_str)
                .unwrap_or(bucket_id);
            let window_seconds = infer_agy_window_seconds(window_raw, bucket_id);
            let resets_at_ms = bucket
                .get("reset_time")
                .or_else(|| bucket.get("resetTime"))
                .and_then(parse_timestamp_ms);
            lanes.push(QuotaLane {
                observed_at_ms: now_ms,
                source: ProbeSource::CliRpc,
                reset_interval: None,
                id: format!("agy:{}:{}", slugify(&short_group), slugify(bucket_id)),
                scope: Some(short_group.clone()),
                window_seconds,
                used_bps,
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
            agent: "agy".to_owned(),
            account_scope: None,
            plan: None,
            via: None,
            source: ProbeSource::CliRpc,
            bottleneck_used_bps: None,
            next_reset_at_ms: None,
            reset_credits: None,
            lanes,
        }
        .finalize(now_ms),
    )
}

fn shorten_agy_group(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("gemini") {
        "Gemini".to_owned()
    } else if lower.contains("claude") && lower.contains("gpt") {
        "Claude & GPT".to_owned()
    } else {
        raw.to_owned()
    }
}

fn infer_agy_window_seconds(window_raw: &str, bucket_id: &str) -> Option<u64> {
    let combined = format!(
        "{} {}",
        window_raw.to_ascii_lowercase(),
        bucket_id.to_ascii_lowercase()
    );
    if combined.contains("five")
        || combined.contains("5h")
        || combined.contains("5-hour")
        || combined.contains("5 hour")
    {
        Some(18_000)
    } else if combined.contains("week") || combined.contains("7d") || combined.contains("7-day") {
        Some(604_800)
    } else if combined.contains("day") || combined.contains("24h") {
        Some(86_400)
    } else {
        None
    }
}
