use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use serde::{Deserialize, Serialize};

const USAGE: &str = "Usage: cargo run -p xtask -- upstream-watch [--baseline <path>]";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UpstreamBaseline {
    upstreams: Vec<WatchedUpstream>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WatchedUpstream {
    name: String,
    repo: String,
    last_reviewed_commit: String,
    watched_paths: Vec<String>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some("upstream-watch") = args.first().map(String::as_str) {
        match run_upstream_watch(&args[1..]) {
            Ok(summary) => {
                println!("{summary}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("xtask: {err}");
                ExitCode::FAILURE
            }
        }
    } else {
        eprintln!("{USAGE}");
        ExitCode::from(2)
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run_upstream_watch(rest: &[String]) -> Result<String, String> {
    let baseline_path = if rest.len() >= 2 && rest[0] == "--baseline" {
        PathBuf::from(&rest[1])
    } else {
        workspace_root().join("upstream/BASELINE.json")
    };
    let raw = fs::read_to_string(&baseline_path)
        .map_err(|e| format!("{}: {e}", baseline_path.display()))?;
    let baseline: UpstreamBaseline =
        serde_json::from_str(&raw).map_err(|e| format!("invalid baseline JSON: {e}"))?;

    let mut report = Vec::new();
    for up in &baseline.upstreams {
        let out = Command::new("git")
            .args(["ls-remote", &up.repo, "HEAD"])
            .output()
            .map_err(|e| format!("git ls-remote {}: {e}", up.name))?;
        let head = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_owned();
        let changed = !head.is_empty() && head != up.last_reviewed_commit;
        report.push(serde_json::json!({
            "name": up.name,
            "repo": up.repo,
            "lastReviewedCommit": up.last_reviewed_commit,
            "latestHead": head,
            "needsReview": changed,
            "watchedPaths": up.watched_paths,
        }));
    }
    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())
}
