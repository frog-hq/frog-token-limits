use crate::{
    Deadline, DiagnosticCode, HttpError, HttpRequest, HttpResponse, HttpTransport, LimitsReport,
    ProbeOptions, ProbeStatus,
};

use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Duration,
};

pub const DEFAULT_CACHE_TTL_MS: i64 = 90_000;

fn prepare(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o022 != 0
        {
            return Err(io::Error::other("untrusted cache directory"));
        }
    }
    Ok(())
}
fn lock(path: &Path, deadline: Deadline) -> io::Result<(File, bool)> {
    let mut opts = File::options();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed());
    }
    let file = opts.open(path)?;
    let mut waited = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok((file, waited)),
            Err(fs::TryLockError::WouldBlock) if !deadline.remaining().is_zero() => {
                waited = true;
                std::thread::sleep(Duration::from_millis(5).min(deadline.remaining()));
            }
            Err(fs::TryLockError::WouldBlock) => return Err(io::ErrorKind::TimedOut.into()),
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
}
fn atomic(dir: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.persist(path)?;
    Ok(())
}
fn namespace(root: &Path, salt: Option<&[u8]>) -> PathBuf {
    let key = crate::account_scope_hash("cache", "namespace", salt);
    root.join("limits-v2").join(key.unwrap_or_default())
}
fn read(path: &Path) -> Option<LimitsReport> {
    let report: LimitsReport = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (report.schema_version == crate::SCHEMA_VERSION).then_some(report)
}
pub(super) fn cached_only(root: &Path, now: i64, salt: Option<&[u8]>) -> Option<LimitsReport> {
    let dir = namespace(root, salt);
    let reports: Vec<_> = crate::KNOWN_AGENTS
        .iter()
        .filter_map(|agent| read(&dir.join(format!("{agent}.json"))))
        .collect();
    (!reports.is_empty()).then(|| crate::combine(reports, now))
}
pub(super) fn probe(
    root: &Path,
    agent: &str,
    options: &ProbeOptions,
    now: i64,
    deadline: Deadline,
    live: impl FnOnce() -> LimitsReport,
) -> LimitsReport {
    let dir = namespace(root, options.scope_salt.as_deref());
    let guarded = prepare(&dir).and_then(|()| lock(&dir.join(format!("{agent}.lock")), deadline));
    let Ok((_lock, waited)) = guarded else {
        return crate::failed(
            agent,
            now,
            if deadline.remaining().is_zero() {
                DiagnosticCode::ProbeTimeout
            } else {
                DiagnosticCode::CacheError
            },
        );
    };
    let path = dir.join(format!("{agent}.json"));
    let old = read(&path);
    if let Some(report) = &old {
        let age = now.saturating_sub(report.sampled_at_ms);
        if waited || (!options.fresh && (0..=options.cache_ttl_ms).contains(&age)) {
            return report.projected_at(now);
        }
    }
    let mut report = live();
    if report.outcomes[0].status == ProbeStatus::Failed
        && let Some(previous) = old
    {
        report.accounts = previous.accounts;
        report.normalize_at(now);
    }
    if serde_json::to_vec(&report)
        .map_err(io::Error::other)
        .and_then(|bytes| atomic(&dir, &path, &bytes))
        .is_err()
    {
        report.diagnostics.push(crate::ProviderDiagnostic::new(
            agent,
            DiagnosticCode::CacheError,
        ));
    }
    report
}

pub(super) struct TimedTransport<'a> {
    pub transport: &'a dyn HttpTransport,
    pub dir: Option<&'a Path>,
    pub now: Option<i64>,
    pub deadline: Deadline,
}
impl HttpTransport for TimedTransport<'_> {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let send = || {
            let mut req = request.clone();
            req.timeout = req.timeout.min(self.deadline.remaining());
            if req.timeout.is_zero() {
                return Err(HttpError::Timeout);
            }
            self.transport.send(&req)
        };
        let Some(root) = self.dir else { return send() };
        let dir = root.join("limits-v2").join("origins");
        let origin = url::Url::parse(&request.url)
            .map_err(|_| HttpError::InvalidUrl)?
            .origin()
            .ascii_serialization();
        let key =
            crate::account_scope_hash("origin", &origin, None).ok_or(HttpError::InvalidUrl)?;
        let cache_error = |_: io::Error| HttpError::Cache;
        prepare(&dir).map_err(cache_error)?;
        let _guard = lock(&dir.join(format!("{key}.lock")), self.deadline).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                HttpError::Timeout
            } else {
                HttpError::Cache
            }
        })?;
        let path = dir.join(format!("{key}.retry"));
        let now = self.now.unwrap_or_else(crate::current_unix_ms);
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let until = raw.parse::<i64>().map_err(|_| HttpError::Cache)?;
                if until > now {
                    return Ok(HttpResponse {
                        status: 429,
                        retry_after_seconds: Some(
                            until.saturating_sub(now).unsigned_abs().div_ceil(1000),
                        ),
                        body: vec![],
                    });
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(HttpError::Cache),
        }
        let resp = send()?;
        let received = self.now.unwrap_or_else(crate::current_unix_ms);
        if let Some(until) = resp.diagnostic("", received).retry_after_ms {
            atomic(&dir, &path, until.to_string().as_bytes()).map_err(cache_error)?;
        }
        Ok(resp)
    }
}
