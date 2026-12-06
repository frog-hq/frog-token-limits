pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod gateway;
pub mod gemini;

use crate::{AccountQuota, DiagnosticCode, HttpTransport, ProbeEnv, ProviderDiagnostic};
use gateway::{GatewayTarget, probe_gateway};

pub const KNOWN_AGENTS: [&str; 8] = [
    "claude",
    "codex",
    "agy",
    "gemini",
    "sub2api",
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
        let codex = env.var("OPENAI_BASE_URL").zip(env.var("OPENAI_API_KEY"));
        let claude_dir = env
            .var("CLAUDE_CONFIG_DIR")
            .map_or_else(|| env.home_dir.join(".claude"), std::path::PathBuf::from);
        let claude = claude::detect_settings_gateway(&claude_dir, env)
            .ok()
            .flatten()
            .map(|t| (t.base_url, t.token));
        let mut accounts = Vec::new();
        let mut diags = Vec::new();
        for (base_url, token) in [codex, claude]
            .into_iter()
            .flatten()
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
        "sub2api" => (env.var("SUB2API_BASE_URL"), env.var("SUB2API_API_KEY")),
        "openrouter" => (
            Some("https://openrouter.ai".into()),
            env.var("OPENROUTER_API_KEY"),
        ),
        "dsh" => (
            Some("https://api.deepseek.com".into()),
            env.var("DEEPSEEK_API_KEY")
                .or_else(|| env.var("DEEPSEEK_KEY")),
        ),
        "opencode" => (
            Some("https://opencode.ai".into()),
            env.var("OPENCODE_API_KEY"),
        ),
        _ => return (vec![], vec![]),
    };
    if key.is_none() && (agent != "sub2api" || base.is_none()) {
        return (vec![], vec![]);
    }
    let result = base
        .zip(key)
        .filter(|(b, k)| !b.trim().is_empty() && !k.trim().is_empty())
        .ok_or_else(|| ProviderDiagnostic::new(agent, DiagnosticCode::ReadFailed))
        .and_then(|(base_url, token)| {
            probe_gateway(
                &GatewayTarget {
                    agent: agent.into(),
                    base_url,
                    token,
                },
                transport,
                sample,
                deadline,
            )
        });
    match result {
        Ok(acc) => (vec![acc], vec![]),
        Err(diag) => (vec![], vec![diag]),
    }
}
