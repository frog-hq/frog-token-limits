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

pub(crate) enum Gateway {
    Official,
    Supported(GatewayTarget),
    Unsupported,
    Absent,
}

impl Gateway {
    pub(super) fn classify(
        agent: &str,
        base_url: &str,
        token: Option<String>,
    ) -> Result<Self, ProviderDiagnostic> {
        let invalid = || ProviderDiagnostic::new(agent, DiagnosticCode::ParseFailed);
        let url = Url::parse(base_url.trim()).map_err(|_| invalid())?;
        let host = url.host_str().ok_or_else(invalid)?;
        let official = match agent {
            "claude" => host.ends_with(".anthropic.com"),
            "codex" => {
                host.ends_with(".openai.com")
                    || host == "chatgpt.com"
                    || host.ends_with(".chatgpt.com")
            }
            "gemini" => host.ends_with(".googleapis.com"),
            _ => false,
        };
        if !official && !ADAPTERS.iter().any(|a| a.host == host) {
            return Ok(Self::Unsupported);
        }
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        if official {
            return Ok(Self::Official);
        }
        let Some(token) = token.filter(|t| !t.trim().is_empty()) else {
            return Ok(Self::Absent);
        };
        Ok(Self::Supported(GatewayTarget {
            agent: agent.to_owned(),
            base_url: base_url.to_owned(),
            token,
        }))
    }
}

mod deepseek;
mod opencode;
mod openrouter;

struct Adapter {
    host: &'static str,
    endpoint: &'static str,
    parse: fn(&str, &Value, crate::Sample<'_>) -> Option<AccountQuota>,
}
const ADAPTERS: &[Adapter] = &[openrouter::ADAPTER, deepseek::ADAPTER, opencode::ADAPTER];

pub(crate) fn probe_gateway(
    target: &GatewayTarget,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> Result<AccountQuota, ProviderDiagnostic> {
    use sha2::{Digest, Sha256};
    let agent = &target.agent;
    if target.token.trim().is_empty() {
        return Err(ProviderDiagnostic::new(agent, DiagnosticCode::ReadFailed));
    }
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
    let adapter = ADAPTERS
        .iter()
        .find(|a| Some(a.host) == base.host_str())
        .ok_or_else(|| ProviderDiagnostic::new(agent, DiagnosticCode::GatewayUnreachable))?;
    let root = base.as_str().trim_end_matches('/');
    let root = root.strip_suffix("/v1").unwrap_or(root);
    let root = match adapter.host {
        "openrouter.ai" => root.strip_suffix("/api").unwrap_or(root),
        "opencode.ai" => root
            .strip_suffix("/zen/go")
            .or_else(|| root.strip_suffix("/zen"))
            .unwrap_or(root),
        "api.deepseek.com" => root.strip_suffix("/anthropic").unwrap_or(root),
        _ => root,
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
    let diagnostic = response.diagnostic(agent, sample.at_ms);
    if response.status != 200 {
        return Err(diagnostic);
    }
    let json = serde_json::from_slice(&response.body).map_err(|_| diagnostic.clone())?;
    (adapter.parse)(agent, &json, sample.observed()).ok_or(diagnostic)
}
