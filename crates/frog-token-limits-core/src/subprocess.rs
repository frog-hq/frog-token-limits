use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    time::Duration,
};

pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub timed_out: bool,
}
redacted_debug!(CommandOutput);

pub fn private_tempdir() -> std::io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.prefix("frog-limits-").tempdir()
}

pub fn find_in_path(name: &str, path: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .map(|p| p.join(name))
        .find(|p| is_executable(p))
}

#[cfg(unix)]
pub fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let uid = rustix::process::geteuid().as_raw();
    let trusted = |path: &Path| {
        path.ancestors().all(|p| {
            p.metadata()
                .is_ok_and(|m| (m.uid() == 0 || m.uid() == uid) && m.mode() & 0o022 == 0)
        })
    };
    path.is_absolute()
        && trusted(path)
        && path.canonicalize().is_ok_and(|p| trusted(&p))
        && path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}

#[cfg(not(unix))]
pub fn is_executable(_: &Path) -> bool {
    false
}

#[cfg(unix)]
pub fn run_bounded(
    binary: &Path,
    args: &[&str],
    envs: &[(&str, &OsStr)],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> std::io::Result<CommandOutput> {
    use rustix::{
        fs::{OFlags, fcntl_setfl},
        process::{Pid, Signal, kill_process_group},
    };
    use std::{
        io::{self, Read as _, Write as _},
        os::unix::process::CommandExt as _,
        process::{Command, Stdio},
        time::Instant,
    };
    let end = Instant::now() + timeout;
    if timeout.is_zero() || !is_executable(binary) {
        return Err(io::Error::other(
            "executable unavailable or deadline elapsed",
        ));
    }
    let resolved = binary.canonicalize()?;
    if !is_executable(&resolved) {
        return Err(io::Error::other("untrusted executable"));
    }
    let private_dir = private_tempdir()?;
    let mut command = Command::new(resolved);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .envs(envs.iter().copied())
        .process_group(0)
        .current_dir(cwd.unwrap_or(private_dir.path()))
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    let group = Pid::from_child(&child);
    let result = (|| {
        if let (Some(input), Some(mut pipe)) = (stdin_bytes, child.stdin.take()) {
            // Only the small fixed initialization batch is written.
            fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
            pipe.write_all(input)?;
        }
        let mut pipe = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        fcntl_setfl(&pipe, OFlags::NONBLOCK)?;
        let mut stdout = Vec::new();
        let mut buf = [0u8; 8192];
        let mut status = None;
        loop {
            if Instant::now() >= end {
                return Ok(CommandOutput {
                    exit_code: None,
                    stdout,
                    timed_out: true,
                });
            }
            match pipe.read(&mut buf) {
                Ok(0) if status.is_some() => break,
                Ok(n) if n > 0 => {
                    if stdout.len() + n > 1024 * 1024 {
                        return Err(io::Error::other("output exceeds limit"));
                    }
                    stdout.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
                _ => {}
            }
            if status.is_none() {
                status = child.try_wait()?;
            }
            std::thread::sleep(
                Duration::from_millis(4).min(end.saturating_duration_since(Instant::now())),
            );
        }
        Ok(CommandOutput {
            exit_code: status.and_then(|s| s.code()),
            stdout,
            timed_out: false,
        })
    })();
    let _ = kill_process_group(group, Signal::KILL);
    // Reap without holding up the caller on a process stuck in kernel I/O.
    if !matches!(child.try_wait(), Ok(Some(_))) {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
    result
}

#[cfg(not(unix))]
pub fn run_bounded(
    _: &Path,
    _: &[&str],
    _: &[(&str, &OsStr)],
    _: Option<&Path>,
    _: Option<&[u8]>,
    _: Duration,
) -> std::io::Result<CommandOutput> {
    Err(std::io::Error::other("CLI subprocesses require Unix"))
}
