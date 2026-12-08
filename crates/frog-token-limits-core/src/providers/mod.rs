pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod gateway;
pub mod gemini;

use crate::{AccountQuota, HttpTransport, ProbeEnv, ProviderDiagnostic};
use gateway::{Gateway, GatewayTarget, probe_gateway};

pub const KNOWN_AGENTS: [&str; 7] = [
    "claude",
    "codex",
    "agy",
    "gemini",
    "openrouter",
    "dsh",
    "opencode",
];

pub(super) fn standalone(
    agent: &str,
    env: &ProbeEnv,
    transport: &dyn HttpTransport,
    sample: crate::Sample<'_>,
    deadline: crate::Deadline,
) -> (Vec<AccountQuota>, Vec<ProviderDiagnostic>) {
    if agent == "openrouter" && env.var("OPENROUTER_API_KEY").is_none() {
        let codex = codex::Config::read(env).and_then(|c| c.gateway(env));
        let claude = claude::detect_settings_gateway(env);
        let mut accounts = Vec::new();
        let mut diags = Vec::new();
        for (base_url, token) in [codex, claude]
            .into_iter()
            .filter_map(|route| match route {
                Ok(Gateway::Supported(t)) => Some((t.base_url, t.token)),
                _ => None,
            })
            .filter(|(base, _)| {
                crate::http::validated_base(base)
                    .is_some_and(|u| u.host_str() == Some("openrouter.ai"))
            })
            .collect::<std::collections::BTreeSet<_>>()
        {
            match probe_gateway(
                &GatewayTarget {
                    agent: agent.into(),
                    base_url,
                    token,
                },
                transport,
                sample,
                deadline,
            ) {
                Ok(a) => accounts.push(a),
                Err(d) => diags.push(d),
            }
        }
        return (accounts, diags);
    }
    let (base, key) = match agent {
        "openrouter" => ("https://openrouter.ai", env.var("OPENROUTER_API_KEY")),
        "dsh" => (
            "https://api.deepseek.com",
            env.var("DEEPSEEK_API_KEY")
                .or_else(|| env.var("DEEPSEEK_KEY")),
        ),
        "opencode" => ("https://opencode.ai", env.var("OPENCODE_API_KEY")),
        _ => return (vec![], vec![]),
    };
    let Some(token) = key else {
        return (vec![], vec![]);
    };
    let result = probe_gateway(
        &GatewayTarget {
            agent: agent.into(),
            base_url: base.into(),
            token,
        },
        transport,
        sample,
        deadline,
    );
    match result {
        Ok(acc) => (vec![acc], vec![]),
        Err(diag) => (vec![], vec![diag]),
    }
}
