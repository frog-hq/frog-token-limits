use std::{io::Read as _, time::Duration};

use base64::Engine as _;
use url::Url;

pub const MAX_RESPONSE_BYTES: usize = 512 * 1024;

redacted_debug!(HttpRequest);
#[derive(Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
}

redacted_debug!(HttpResponse);
#[derive(Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub retry_after_seconds: Option<u64>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    Cache,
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

        let mut config = ureq::Agent::config_builder()
            .timeout_global(Some(request.timeout))
            .http_status_as_error(false)
            .max_redirects(0);
        if parsed.scheme() == "http" {
            config = config.proxy(None);
        }
        let agent: ureq::Agent = config.build().into();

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
            if matches!(err, ureq::Error::Timeout(_)) {
                HttpError::Timeout
            } else {
                HttpError::Network("request failed".into())
            }
        })?;

        let status = resp.status().as_u16();
        let retry_after_seconds = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_retry_after);

        if status != 200 && status != 403 {
            return Ok(HttpResponse {
                status,
                retry_after_seconds,
                body: Vec::new(),
            });
        }
        let mut body = Vec::new();
        let mut reader = resp
            .body_mut()
            .as_reader()
            .take((MAX_RESPONSE_BYTES + 1) as u64);
        reader.read_to_end(&mut body).map_err(|err| {
            if err.kind() == std::io::ErrorKind::TimedOut {
                HttpError::Timeout
            } else {
                HttpError::Network("response read failed".into())
            }
        })?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(HttpError::Network("response exceeds limit".into()));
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
        "http" => is_loopback_host(url),
        _ => false,
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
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

fn parse_retry_after(s: &str) -> Option<u64> {
    s.trim().parse().ok().or_else(|| {
        let date = httpdate::parse_http_date(s).ok()?;
        let delay = date
            .duration_since(std::time::SystemTime::now())
            .unwrap_or_default();
        Some(delay.as_secs() + u64::from(delay.subsec_nanos() > 0))
    })
}

impl HttpResponse {
    pub(crate) fn diagnostic(&self, agent: &str, now_ms: i64) -> crate::ProviderDiagnostic {
        use crate::DiagnosticCode as D;
        let code = match self.status {
            401 => D::CredentialsExpired,
            403 => D::AccessDenied,
            429 => D::RateLimited,
            200 => D::ParseFailed,
            _ => D::GatewayUnreachable,
        };
        let mut diag = crate::ProviderDiagnostic::new(agent, code);
        let seconds = self
            .retry_after_seconds
            .or((self.status == 429).then_some(60));
        diag.retry_after_ms = seconds.map(|s| {
            now_ms.saturating_add(i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX))
        });
        diag
    }
}
impl HttpError {
    pub(crate) fn diagnostic(&self, agent: &str) -> crate::ProviderDiagnostic {
        crate::ProviderDiagnostic::new(
            agent,
            match self {
                Self::Timeout => crate::DiagnosticCode::ProbeTimeout,
                Self::Cache => crate::DiagnosticCode::CacheError,
                _ => crate::DiagnosticCode::GatewayUnreachable,
            },
        )
    }
}

pub(crate) fn validated_base(raw: &str) -> Option<Url> {
    let url = Url::parse(raw.trim()).ok()?;
    (is_allowed_url(&url) && url.query().is_none() && url.fragment().is_none()).then_some(url)
}

#[cfg(test)]
mod tests {
    #[test]
    fn retry_after_accepts_seconds_and_http_dates() {
        assert_eq!(super::parse_retry_after(" 25"), Some(25));
        assert_eq!(
            super::parse_retry_after("Fri, 01 Jan 1999 00:00:00 GMT"),
            Some(0)
        );
        assert_eq!(super::parse_retry_after("never"), None);
    }
}
