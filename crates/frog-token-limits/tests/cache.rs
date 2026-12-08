#![allow(clippy::expect_used)]

use frog_token_limits_core::{
    HttpError, HttpRequest, HttpResponse, HttpTransport, ProbeEnv, ProbeOptions, UreqTransport,
    probe_with_options,
};
use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

struct Loopback(String);
impl HttpTransport for Loopback {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        assert_eq!(request.url, "https://openrouter.ai/api/v1/key");
        UreqTransport.send(&HttpRequest {
            url: self.0.clone(),
            ..request.clone()
        })
    }
}

#[test]
#[ignore = "launched by the cross-process cache test"]
fn probe_child() {
    let env = ProbeEnv::from_process();
    let report = probe_with_options(
        &env,
        &Loopback(std::env::var("FIXTURE_BASE").expect("server")),
        &ProbeOptions {
            fresh: true,
            cache_dir: Some(env.home_dir.join("cache")),
            agent_filter: Some("openrouter".into()),
            ..ProbeOptions::default()
        },
    );
    std::fs::write(
        std::env::var_os("FIXTURE_OUTPUT").expect("output"),
        serde_json::to_vec(&report).expect("report"),
    )
    .expect("write");
}

#[test]
fn fresh_processes_share_one_probe_and_retry_after() {
    let fixture = tempfile::tempdir().expect("fixture");
    let server = TcpListener::bind("127.0.0.1:0").expect("loopback fixture");
    let base = format!("http://{}", server.local_addr().expect("address"));
    let spawn = |name: &str| {
        Command::new(std::env::current_exe().expect("test executable"))
            .args(["--ignored", "--exact", "probe_child"])
            .env_clear()
            .env("HOME", fixture.path())
            .env("FIXTURE_BASE", &base)
            .env("FIXTURE_OUTPUT", fixture.path().join(name))
            .env("OPENROUTER_API_KEY", "synthetic-only")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn")
    };
    let a = spawn("a");
    let (mut socket, _) = server.accept().expect("request");
    let b = spawn("b");
    let mut buf = [0; 4096];
    let _read = socket.read(&mut buf).expect("read request");
    thread::sleep(Duration::from_millis(100));
    let body = r#"{"data":{"limit":10,"limit_remaining":9}}"#;
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("reply");
    drop(socket);
    for (child, name) in [(a, "a"), (b, "b")] {
        let out = child.wait_with_output().expect("exit");
        assert!(out.status.success());
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.path().join(name)).expect("result"))
                .expect("json");
        assert_eq!(report["outcomes"][0]["status"], "ok");
    }
    let c = spawn("c");
    let (mut socket, _) = server.accept().expect("fresh request");
    let _read = socket.read(&mut buf).expect("request");
    write!(socket,"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").expect("reply");
    drop(socket);
    let first = c.wait_with_output().expect("exit");
    let next = spawn("next").wait_with_output().expect("second process");
    for (out, name) in [(first, "c"), (next, "next")] {
        assert!(out.status.success());
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.path().join(name)).expect("result"))
                .expect("json");
        assert_eq!(report["outcomes"][0]["status"], "failed");
        assert_eq!(report["diagnostics"][0]["code"], "rate_limited");
        assert!(report["accounts"][0]["observedAtMs"].is_number());
    }
    server.set_nonblocking(true).expect("nonblocking");
    assert!(matches!(server.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
