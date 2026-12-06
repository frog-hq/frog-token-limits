use std::{path::PathBuf, process::ExitCode, time::Duration};

use frog_token_limits_core::{
    DEFAULT_CACHE_TTL_MS, DEFAULT_PROBE_TIMEOUT, LimitsReport, ProbeEnv, ProbeOptions, QuotaLane,
    UreqTransport, current_unix_ms, probe_with_options,
};

const USAGE: &str =
    "Usage: frog-token-limits [--agent <id>] [--fresh] [--pick-best] [--timeout-ms <n>] [--json]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut agent_filter: Option<String> = None;
    let mut fresh = false;
    let mut pick_best = false;
    let mut json_out = false;
    let mut timeout = DEFAULT_PROBE_TIMEOUT;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--fresh" => fresh = true,
            "--pick-best" => pick_best = true,
            "--json" => json_out = true,
            "--agent" => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                agent_filter = Some(val.clone());
            }
            "--timeout-ms" => {
                idx += 1;
                let Some(Ok(ms)) = args.get(idx).map(|s| s.parse::<u64>()) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                timeout = Duration::from_millis(ms.clamp(200, 30_000));
            }
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        idx += 1;
    }

    let env = ProbeEnv::from_process();
    let cache_dir = default_cache_dir(&env.home_dir);
    let now_ms = current_unix_ms();
    let report = probe_with_options(
        &env,
        &UreqTransport,
        &ProbeOptions {
            agent_filter,
            fresh,
            cache_dir: Some(cache_dir),
            cache_ttl_ms: DEFAULT_CACHE_TTL_MS,
            timeout,
            now_ms: Some(now_ms),
        },
    );

    if pick_best {
        let candidates = report.dispatch_candidates(now_ms);
        if json_out {
            let Ok(text) = serde_json::to_string_pretty(&candidates) else {
                return ExitCode::FAILURE;
            };
            println!("{text}");
        } else if let Some(best) = candidates.first() {
            println!(
                "{}\tremaining={:.1}%\texhausted={}",
                best.agent,
                f64::from(best.remaining_bps) / 100.0,
                best.exhausted
            );
        } else {
            eprintln!("No quota pools detected.");
            return ExitCode::from(1);
        }
        return ExitCode::SUCCESS;
    }

    if json_out {
        let Ok(text) = serde_json::to_string_pretty(&report) else {
            return ExitCode::FAILURE;
        };
        println!("{text}");
        return ExitCode::SUCCESS;
    }

    print_human_report(&report, now_ms);
    ExitCode::SUCCESS
}

fn default_cache_dir(home: &std::path::Path) -> PathBuf {
    if let Ok(frog_home) = std::env::var("FROG_HOME")
        && !frog_home.trim().is_empty()
    {
        return PathBuf::from(frog_home).join("usage");
    }
    home.join(".frog").join("usage")
}

fn print_human_report(report: &LimitsReport, now_ms: i64) {
    if report.accounts.is_empty() {
        println!("No active subscription quota limits detected.");
        return;
    }
    println!(
        "{:<16} {:<10} {:<20} {:>8}   Resets",
        "Agent", "Plan", "Window", "Used"
    );
    for acc in &report.accounts {
        let agent_name = match (acc.agent.as_str(), acc.via.as_deref()) {
            (a, Some(v)) => format!("{a} ({v})"),
            ("claude", None) => "Claude Code".to_owned(),
            ("codex", None) => "Codex".to_owned(),
            ("agy", None) => "Antigravity".to_owned(),
            ("gemini", None) => "Gemini CLI".to_owned(),
            (a, None) => a.to_owned(),
        };
        let plan = acc.plan.as_deref().unwrap_or("—");
        for (i, lane) in acc.lanes.iter().enumerate() {
            let left_agent = if i == 0 { agent_name.as_str() } else { "" };
            let left_plan = if i == 0 { plan } else { "" };
            let win = format_lane_label(lane);
            let used = format_lane_used(lane);
            let resets = format_lane_reset(lane, now_ms);
            println!("{left_agent:<16} {left_plan:<10} {win:<20} {used:>8}   {resets}");
        }
        if let Some(resets) = acc.reset_credits {
            println!(
                "{:<16} {:<10} {:<20} {:>8}   —",
                "",
                "",
                "Reset credits",
                format!("{resets} left")
            );
        }
    }
}

fn format_lane_label(lane: &QuotaLane) -> String {
    let win = match lane.window_seconds {
        Some(18_000) => "5h".to_owned(),
        Some(86_400) => "1d".to_owned(),
        Some(604_800) => "7d".to_owned(),
        Some(2_592_000) => "30d".to_owned(),
        Some(s) if s >= 3_600 => format!("{}h", s / 3_600),
        _ => String::new(),
    };
    match (lane.scope.as_deref(), win.is_empty()) {
        (Some(scope), false) => format!("{scope} · {win}"),
        (Some(scope), true) => scope.to_owned(),
        (None, false) => win,
        (None, true) => lane.id.clone(),
    }
}

fn format_lane_used(lane: &QuotaLane) -> String {
    if lane.already_reset {
        return "0%".to_owned();
    }
    if let Some(bps) = lane.used_bps {
        return format!("{}.{}%", bps / 100, (bps % 100) / 10);
    }
    if let Some(amt) = &lane.amount
        && let Some(rem) = amt.remaining_micros
    {
        #[allow(clippy::cast_precision_loss)]
        return format!("{:.2} {}", (rem as f64) / 1_000_000.0, amt.currency);
    }
    "—".to_owned()
}

fn format_lane_reset(lane: &QuotaLane, now_ms: i64) -> String {
    if lane.already_reset {
        return "Reset".to_owned();
    }
    let Some(reset_ms) = lane.resets_at_ms else {
        return "—".to_owned();
    };
    let rem_ms = reset_ms.saturating_sub(now_ms);
    if rem_ms <= 0 {
        return "Reset".to_owned();
    }
    let mins = (rem_ms + 59_999) / 60_000;
    if mins < 60 {
        format!("in {mins} min")
    } else if mins < 48 * 60 {
        let hrs = (mins + 59) / 60;
        format!("in {hrs} hr")
    } else {
        let days = (mins + 1_439) / 1_440;
        format!("in {days} d")
    }
}
