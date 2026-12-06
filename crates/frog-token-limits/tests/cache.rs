#![allow(clippy::expect_used)]

use std::{
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

#[test]
fn fresh_processes_share_one_probe_and_retry_after() {
    let fixture = tempfile::tempdir().expect("fixture");
    let server = TcpListener::bind("127.0.0.1:0").expect("loopback fixture");
    let base = format!("http://{}", server.local_addr().expect("address"));
    let spawn = || {
        Command::new(env!("CARGO_BIN_EXE_frog-token-limits"))
            .args(["--fresh", "--agent", "sub2api", "--json"])
            .env_clear()
            .env("FROG_HOME", fixture.path())
            .env("SUB2API_BASE_URL", &base)
            .env("SUB2API_API_KEY", "synthetic-only")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn")
    };
    let a = spawn();
    let (mut socket, _) = server.accept().expect("request");
    let b = spawn();
    let mut buf = [0; 4096];
    let _read = socket.read(&mut buf).expect("read request");
    thread::sleep(Duration::from_millis(100));
    let body = r#"{"quota":{"used":1,"limit":10}}"#;
    write!(
        socket,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .expect("reply");
    drop(socket);
    for child in [a, b] {
        let out = child.wait_with_output().expect("exit");
        assert!(out.status.success());
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(report["outcomes"][0]["status"], "ok");
    }
    let c = spawn();
    let (mut socket, _) = server.accept().expect("fresh request");
    let _read = socket.read(&mut buf).expect("request");
    write!(socket,"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").expect("reply");
    drop(socket);
    let first = c.wait_with_output().expect("exit");
    let next = spawn().wait_with_output().expect("second process");
    for out in [first, next] {
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(report["outcomes"][0]["status"], "failed");
        assert_eq!(report["diagnostics"][0]["code"], "rate_limited");
        assert!(report["accounts"][0]["observedAtMs"].is_number());
    }
    server.set_nonblocking(true).expect("nonblocking");
    assert!(matches!(server.accept(),Err(e) if e.kind()==std::io::ErrorKind::WouldBlock));
}
