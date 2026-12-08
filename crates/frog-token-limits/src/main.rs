use std::{path::PathBuf, process::ExitCode, time::Duration};

use frog_token_limits_core::{
    DEFAULT_CACHE_TTL_MS, DEFAULT_PROBE_TIMEOUT, LimitsReport, ProbeEnv, ProbeOptions, QuotaLane,
    UreqTransport, current_unix_ms, probe_with_options,
};

const USAGE: &str = "Usage: frog-token-limits [--agent <id>] [--fresh] [--timeout-ms <n>] [--json]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut agent_filter: Option<String> = None;
    let mut fresh = false;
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
            "--json" => json_out = true,
            "--agent" => {
                idx += 1;
                let Some(val) = args.get(idx) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                if !frog_token_limits_core::KNOWN_AGENTS
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case(val))
                {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
                agent_filter = Some(val.clone());
            }
            "--timeout-ms" => {
                idx += 1;
                let Some(Ok(ms)) = args.get(idx).map(|s| s.parse::<u64>()) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                if ms > 30_000 {
                    eprintln!("Timeout must be at most 30000 ms.");
                    return ExitCode::from(2);
                }
                timeout = Duration::from_millis(ms);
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

    let report = probe_with_options(
        &env,
        &UreqTransport,
        &ProbeOptions {
            agent_filter,
            fresh,
            cache_dir: Some(cache_dir),
            cache_ttl_ms: DEFAULT_CACHE_TTL_MS,
            timeout,
            now_ms: None,
            scope_salt: None,
        },
    );

    if json_out {
        let Ok(text) = serde_json::to_string_pretty(&report) else {
            return ExitCode::FAILURE;
        };
        println!("{}", terminal_json(&text));
        return ExitCode::SUCCESS;
    }

    print_human_report(&report, current_unix_ms());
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
    for diag in &report.diagnostics {
        eprintln!("{}: {:?}", terminal_safe(&diag.agent), diag.code);
    }
    let mut showed_gateway = false;
    for outcome in &report.outcomes {
        if outcome.status == frog_token_limits_core::ProbeStatus::UnsupportedGateway {
            println!(
                "{}: Gateway doesn't report limits",
                terminal_safe(&outcome.agent)
            );
            showed_gateway = true;
        }
    }
    if report.accounts.is_empty() {
        if !showed_gateway {
            println!("No quota observations available.");
        }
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
        let agent_name = terminal_safe(&agent_name);
        let plan = terminal_safe(acc.plan.as_deref().unwrap_or("—"));
        if acc.source == frog_token_limits_core::ProbeSource::SessionLogCache
            || report.outcomes.iter().any(|o| {
                o.agent == acc.agent
                    && (o.status == frog_token_limits_core::ProbeStatus::Failed
                        || o.observed_at_ms.is_some_and(|at| at > acc.observed_at_ms))
            })
        {
            println!(
                "{agent_name} last observed at {} ms UTC ({:?})",
                acc.observed_at_ms, acc.source
            );
        }
        for (i, lane) in acc.lanes.iter().enumerate() {
            let left_agent = if i == 0 { agent_name.as_str() } else { "" };
            let left_plan = if i == 0 { plan.as_str() } else { "" };
            let win = terminal_safe(&format_lane_label(lane));
            let used = terminal_safe(&format_lane_used(lane));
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
        return "—".to_owned();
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
        return "Reset since observed".to_owned();
    }
    let Some(reset_ms) = lane.resets_at_ms else {
        return "—".to_owned();
    };
    let rem_ms = reset_ms.saturating_sub(now_ms);
    if rem_ms <= 0 {
        return "Reset since observed".to_owned();
    }
    let mins = rem_ms.saturating_add(59_999) / 60_000;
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

fn unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c,'\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}
fn terminal_safe(text: &str) -> String {
    text.chars().filter(|c| !unsafe_char(*c)).collect()
}
fn terminal_json(json: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c != '\n' && unsafe_char(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn terminal_controls_are_inert_in_both_output_modes() {
        let label = "abc\u{009b}1\u{202e}x\n";
        assert_eq!(super::terminal_safe(label), "abc1x");
        let json = serde_json::json!(label).to_string();
        let safe = super::terminal_json(&json);
        assert!(!safe.contains(['\u{009b}', '\u{202e}']));
        assert_eq!(
            serde_json::from_str::<String>(&safe).ok().as_deref(),
            Some(label)
        );
    }
}
