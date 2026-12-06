use serde_json::Value;
use url::Url;

use crate::{
    http::{HttpRequest, HttpTransport, validated_base},
    model::{
        AccountQuota, DiagnosticCode, ProbeSource, ProviderDiagnostic, QuotaLane,
        account_scope_hash,
    },
};

redacted_debug!(GatewayTarget);
#[derive(Clone)]
pub struct GatewayTarget {
    pub agent: String,
    pub base_url: String,
    pub token: String,
}

#[must_use]
pub fn is_official_provider_host(base_url: &str) -> bool {
    let Ok(parsed) = Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower == "api.anthropic.com"
        || lower.ends_with(".anthropic.com")
        || lower == "api.openai.com"
        || lower.ends_with(".openai.com")
        || lower == "chatgpt.com"
        || lower.ends_with(".chatgpt.com")
        || lower.ends_with(".googleapis.com")
}

mod deepseek;
mod llm_proxy;
mod opencode;
mod openrouter;
mod sub2api;

struct Adapter {
    host: Option<&'static str>,
    endpoint: &'static str,
    parse: fn(&str, &Value, crate::Sample<'_>) -> Option<AccountQuota>,
    reports_no_limits: fn(&Value) -> bool,
}
const fn limits_always_expected(_: &Value) -> bool {
    false
}
const ADAPTERS: &[Adapter] = &[
    openrouter::ADAPTER,
    deepseek::ADAPTER,
    opencode::ADAPTER,
    sub2api::ADAPTER,
    llm_proxy::ADAPTER,
];

pub(super) fn probe_gateway(
    target: &GatewayTarget,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<AccountQuota, ProviderDiagnostic> {
    use sha2::{Digest, Sha256};
    let agent = &target.agent;
    let base = validated_base(&target.base_url)
        .ok_or_else(|| ProviderDiagnostic::new(agent, DiagnosticCode::GatewayUnreachable))?;
    let key_digest = crate::model::hex(&Sha256::digest(target.token.trim().as_bytes()));
    let key = crate::model::hex(&Sha256::digest(format!("{base}:{key_digest}").as_bytes()));
    let mut account = crate::cache::gateway(&key, agent, sample, deadline, || {
        fetch(target, &base, transport, sample, deadline)
    })
    .map_err(|mut diag| {
        diag.agent.clone_from(agent);
        diag
    })?;
    account.agent.clone_from(agent);
    let origin = base.origin().ascii_serialization();
    account.account_scope =
        account_scope_hash(agent, &format!("{origin}:{key_digest}"), sample.salt);
    Ok(account)
}

fn fetch(
    target: &GatewayTarget,
    base: &Url,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<AccountQuota, ProviderDiagnostic> {
    let agent = &target.agent;
    let named = ADAPTERS
        .iter()
        .any(|a| a.host.is_some() && a.host == base.host_str());

    let root = base.as_str().trim_end_matches('/');
    let root = root.strip_suffix("/v1").unwrap_or(root);
    let mut diagnostic = ProviderDiagnostic::new(agent, DiagnosticCode::ParseFailed);
    for adapter in ADAPTERS.iter().filter(|a| {
        if named {
            a.host == base.host_str()
        } else {
            a.host.is_none()
        }
    }) {
        let root = if adapter.host == Some("openrouter.ai") {
            root.strip_suffix("/api").unwrap_or(root)
        } else {
            root
        };
        let response = transport
            .send(&HttpRequest {
                method: "GET".into(),
                url: format!("{root}{}", adapter.endpoint),
                headers: vec![
                    (
                        "Authorization".into(),
                        format!("Bearer {}", target.token.trim()),
                    ),
                    ("Accept".into(), "application/json".into()),
                ],
                body: None,
                timeout: deadline.remaining(),
            })
            .map_err(|e| e.diagnostic(agent))?;
        diagnostic = response.diagnostic(agent, sample.at_ms);
        if response.status != 200 {
            if matches!(response.status, 404 | 405) && diagnostic.retry_after_ms.is_none() {
                continue;
            }
            return Err(diagnostic);
        }
        let json = serde_json::from_slice(&response.body).map_err(|_| diagnostic.clone())?;
        if let Some(account) = (adapter.parse)(agent, &json, sample.observed()) {
            return Ok(account);
        }
        if (adapter.reports_no_limits)(&json) {
            return Err(ProviderDiagnostic::new(
                agent,
                DiagnosticCode::UnsupportedTier,
            ));
        }
    }
    Err(diagnostic)
}
#[cfg(test)]
pub(crate) fn sub2api_reports_no_limits(body: &[u8]) -> bool {
    serde_json::from_slice(body).is_ok_and(|json| (sub2api::ADAPTER.reports_no_limits)(&json))
}
#[cfg(test)]
pub(crate) fn parse_sub2api_response(
    agent: &str,
    body: &[u8],
    sample: crate::Sample<'_>,
) -> Option<AccountQuota> {
    (sub2api::ADAPTER.parse)(agent, &serde_json::from_slice(body).ok()?, sample)
}
