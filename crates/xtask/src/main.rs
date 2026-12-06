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
    let baseline_path = match rest {
        [] => workspace_root().join("upstream/BASELINE.json"),
        [flag, path] if flag == "--baseline" => PathBuf::from(path),
        _ => return Err(USAGE.into()),
    };
    let raw = fs::read_to_string(&baseline_path)
        .map_err(|e| format!("{}: {e}", baseline_path.display()))?;
    let baseline: UpstreamBaseline =
        serde_json::from_str(&raw).map_err(|e| format!("invalid baseline JSON: {e}"))?;

    let mut changed = Vec::new();
    for up in &baseline.upstreams {
        if up.watched_paths.is_empty()
            || up.last_reviewed_commit.len() != 40
            || !up
                .last_reviewed_commit
                .bytes()
                .all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!("invalid baseline for {}", up.name));
        }
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .current_dir(dir.path())
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(args)
                .output()
                .map_err(|e| e.to_string())?;
            if !output.status.success() {
                return Err(format!(
                    "{}: git {} failed ({})",
                    up.name, args[0], output.status
                ));
            }
            Ok(output.stdout)
        };
        git(&["init", "--quiet", "--bare"])?;
        git(&[
            "fetch",
            "--quiet",
            "--no-tags",
            "--depth=1",
            "--filter=blob:none",
            "--",
            &up.repo,
            &up.last_reviewed_commit,
            "+HEAD:refs/heads/watched-head",
        ])?;
        let mut args = vec![
            "diff",
            "--name-only",
            "--no-renames",
            &up.last_reviewed_commit,
            "refs/heads/watched-head",
            "--",
        ];
        args.extend(up.watched_paths.iter().map(String::as_str));
        let paths = git(&args)?;
        if !paths.is_empty() {
            changed.push(format!(
                "{}\n{}",
                up.name,
                String::from_utf8_lossy(&paths).trim_end()
            ));
        }
    }
    if changed.is_empty() {
        Ok("Watched paths match their reviewed commits.".into())
    } else {
        Err(format!(
            "Upstream paths changed since review\n{}",
            changed.join("\n")
        ))
    }
}
