use std::{
    fs, io,
    path::{Path, PathBuf},
};

use crate::model::LimitsReport;

pub const DEFAULT_CACHE_TTL_MS: i64 = 90_000;
const CACHE_FILENAME: &str = "limits-cache-v1.json";

#[must_use]
pub fn cache_file_path(cache_dir: &Path) -> PathBuf {
    cache_dir.join(CACHE_FILENAME)
}

#[must_use]
pub fn read_fresh(cache_dir: &Path, now_ms: i64, ttl_ms: i64) -> Option<LimitsReport> {
    let report = read_any(cache_dir)?;
    let age = now_ms.saturating_sub(report.sampled_at_ms);
    if (0..=ttl_ms).contains(&age) {
        Some(report.projected_at(now_ms))
    } else {
        None
    }
}

#[must_use]
pub fn read_any(cache_dir: &Path) -> Option<LimitsReport> {
    let raw = fs::read_to_string(cache_file_path(cache_dir)).ok()?;
    let report: LimitsReport = serde_json::from_str(&raw).ok()?;
    if report.schema_version != crate::model::SCHEMA_VERSION {
        return None;
    }
    Some(report)
}

pub fn write_atomic(cache_dir: &Path, report: &LimitsReport) -> io::Result<()> {
    fs::create_dir_all(cache_dir)?;
    let bytes = serde_json::to_vec(report).map_err(io::Error::other)?;
    let target = cache_file_path(cache_dir);
    let tmp = cache_dir.join(format!(".{CACHE_FILENAME}.tmp.{}", std::process::id()));
    write_private(&tmp, &bytes)?;
    fs::rename(&tmp, &target)
}

fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)
    }
}
