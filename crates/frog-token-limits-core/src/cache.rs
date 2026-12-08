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
    let key = crate::account_scope_hash("cache", "namespace:0.3", salt);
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
    let guarded = prepare(&root.join("limits-v2"))
        .and_then(|()| prepare(&dir))
        .and_then(|()| lock(&dir.join(format!("{agent}.lock")), deadline));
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
    let answered_without_limits = !report.diagnostics.is_empty()
        && report
            .diagnostics
            .iter()
            .all(|d| d.code == DiagnosticCode::UnsupportedTier);
    if let Some(previous) = old.filter(|_| !answered_without_limits) {
        match report.outcomes[0].status {
            ProbeStatus::Failed if !previous.accounts.is_empty() => {
                report.accounts = previous.accounts;
            }
            ProbeStatus::Ok if !report.diagnostics.is_empty() => {
                let retained = previous
                    .accounts
                    .into_iter()
                    .filter(|old| {
                        !report
                            .accounts
                            .iter()
                            .any(|new| new.source == old.source && new.via == old.via)
                    })
                    .collect::<Vec<_>>();
                report.accounts.extend(retained);
            }
            _ => {}
        }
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
        let gate = OriginGate::open(root, &request.url, self.deadline)?;
        let now = self.now.unwrap_or_else(crate::current_unix_ms);
        if let Some(until) = gate.retry_until(now)? {
            return Ok(HttpResponse {
                status: 429,
                retry_after_seconds: Some(until.saturating_sub(now).unsigned_abs().div_ceil(1000)),
                body: Vec::new(),
            });
        }
        let resp = send()?;
        let received = self.now.unwrap_or_else(crate::current_unix_ms);
        if let Some(until) = resp.diagnostic("", received).retry_after_ms {
            gate.defer(until)?;
        }
        Ok(resp)
    }
}

// A relay can appear under several agent names. Share only the normalized result
// across overlapping callers with the same base, credential and scope namespace.
pub(super) fn gateway(
    key: &str,
    agent: &str,
    sample: crate::Sample<'_>,
    deadline: Deadline,
    fetch: impl FnOnce() -> Result<crate::AccountQuota, crate::ProviderDiagnostic>,
) -> Result<crate::AccountQuota, crate::ProviderDiagnostic> {
    let Some(root) = sample.cache_dir else {
        return fetch();
    };
    let dir = namespace(root, sample.salt);
    let cache_error = || crate::ProviderDiagnostic::new(agent, DiagnosticCode::CacheError);
    let path = dir.join(format!("gateway-{key}.json"));
    let (_guard, waited) =
        lock(&dir.join(format!("gateway-{key}.lock")), deadline).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                crate::ProviderDiagnostic::new(agent, DiagnosticCode::ProbeTimeout)
            } else {
                cache_error()
            }
        })?;
    if (waited
        || path
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|at| at >= sample.started))
        && let Ok(bytes) = fs::read(&path)
        && let Ok(result) = serde_json::from_slice(&bytes)
    {
        return result;
    }
    let result = fetch();
    let bytes = serde_json::to_vec(&result).map_err(|_| cache_error())?;
    atomic(&dir, &path, &bytes).map_err(|_| cache_error())?;
    result
}

pub(super) struct OriginGate {
    _guard: File,
    dir: PathBuf,
    retry: PathBuf,
}
impl OriginGate {
    pub fn open(root: &Path, url: &str, deadline: Deadline) -> Result<Self, HttpError> {
        let dir = root.join("limits-v2").join("origins");
        let origin = url::Url::parse(url)
            .map_err(|_| HttpError::InvalidUrl)?
            .origin()
            .ascii_serialization();
        let key =
            crate::account_scope_hash("origin", &origin, None).ok_or(HttpError::InvalidUrl)?;
        prepare(&dir).map_err(|_| HttpError::Cache)?;
        let (guard, _) = lock(&dir.join(format!("{key}.lock")), deadline).map_err(|e| {
            if e.kind() == io::ErrorKind::TimedOut {
                HttpError::Timeout
            } else {
                HttpError::Cache
            }
        })?;
        let retry = dir.join(format!("{key}.retry"));
        Ok(Self {
            _guard: guard,
            dir,
            retry,
        })
    }
    pub fn retry_until(&self, now: i64) -> Result<Option<i64>, HttpError> {
        match fs::read_to_string(&self.retry) {
            Ok(s) => {
                Ok(Some(s.parse::<i64>().map_err(|_| HttpError::Cache)?)
                    .filter(|until| *until > now))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(HttpError::Cache),
        }
    }
    fn defer(&self, until: i64) -> Result<(), HttpError> {
        atomic(&self.dir, &self.retry, until.to_string().as_bytes()).map_err(|_| HttpError::Cache)
    }
}
