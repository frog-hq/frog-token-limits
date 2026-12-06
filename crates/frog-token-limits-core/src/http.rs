use std::{io::Read as _, net::IpAddr, time::Duration};

use base64::Engine as _;
use url::Url;

pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    InvalidUrl,
    InsecureOrigin,
    Timeout,
    Network(String),
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct UreqTransport;

impl HttpTransport for UreqTransport {
    fn send(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let parsed = Url::parse(&request.url).map_err(|_| HttpError::InvalidUrl)?;
        if !is_allowed_url(&parsed) {
            return Err(HttpError::InsecureOrigin);
        }

        let config = ureq::Agent::config_builder()
            .timeout_global(Some(request.timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .build();
        let agent: ureq::Agent = config.into();

        let response = if request.method.eq_ignore_ascii_case("POST") {
            let mut req = agent.post(&request.url);
            for (k, v) in &request.headers {
                req = req.header(k, v);
            }
            let payload = request.body.as_deref().unwrap_or(b"{}");
            req.send(payload)
        } else {
            let mut req = agent.get(&request.url);
            for (k, v) in &request.headers {
                req = req.header(k, v);
            }
            req.call()
        };

        let mut resp = response.map_err(|err| {
            let msg = err.to_string();
            if msg.to_ascii_lowercase().contains("timed out")
                || msg.to_ascii_lowercase().contains("timeout")
            {
                HttpError::Timeout
            } else {
                HttpError::Network(msg)
            }
        })?;

        let status = resp.status().as_u16();
        let retry_after_seconds = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());

        let mut body = Vec::new();
        let mut reader = resp
            .body_mut()
            .as_reader()
            .take((MAX_RESPONSE_BYTES + 1) as u64);
        reader
            .read_to_end(&mut body)
            .map_err(|err| HttpError::Network(err.to_string()))?;
        if body.len() > MAX_RESPONSE_BYTES {
            body.truncate(MAX_RESPONSE_BYTES);
        }

        Ok(HttpResponse {
            status,
            retry_after_seconds,
            body,
        })
    }
}

#[must_use]
pub fn is_allowed_url(url: &Url) -> bool {
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => is_private_or_loopback_host(url),
        _ => false,
    }
}

fn is_private_or_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.to_ascii_lowercase().ends_with(".local")
    {
        return true;
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[must_use]
pub fn decode_jwt_claims(token: &str) -> Option<serde_json::Value> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(payload))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}
