# Changelog

## Unreleased

- An agent that is installed but has no sign-in on this machine is `absent`, not `failed`: a configuration directory, session logs or a binary on `PATH` no longer count as a failed read on their own. Missing credentials stay silent; unreadable, malformed or expired credentials, a locked keychain and a timeout keep their diagnostics.
- Codex: when `account/read` of the app-server answers that no account is signed in, the probe is `absent`. An error reply, a missing reply or a failed rate-limit read of a signed-in account stays `parse_failed`.
- Antigravity: `ANTIGRAVITY_CLI_PATH` naming a file that cannot run is `read_failed`; leftover files without a CLI are `absent`.

## 0.3.0

- Removed the sub2api and llm-proxy adapters, their endpoint probes and the standalone sub2api agent and environment configuration.
- Added `ProbeStatus::UnsupportedGateway` to schema 2 outcomes. Claude and Codex skip all probing when their model endpoint selects an unsupported host. Consumers with exhaustive status matches must handle `unsupported_gateway`.
- Codex discovers the active model provider and its key environment variable from `config.toml`, including profile selection. The environment base remains available when the selected provider has no configured base.
- The new cache namespace prevents retired gateway observations from reappearing after an upgrade.

## 0.2.3

- Gemini counts as present only when `~/.gemini/oauth_creds.json` exists. A `~/.gemini` directory that only holds Antigravity files no longer reads as a failed Gemini probe.

## 0.2.2

- A provider that answers with `unsupportedTier` only no longer keeps the previous cached accounts, so a plan that dropped its limits stops showing the old ones.

## 0.2.1

- sub2api: a subscription group without limits (`remaining: -1`) and a quota-limited key without quota or rate limits report `unsupportedTier` instead of a negative balance or a parse failure. A wallet `balance` is still read as is.

## 0.2.0

- Schema 2 adds per-agent outcomes, account and lane observation times, lane sources, subscription expiry and reported reset intervals. An elapsed reset clears current usage and amounts.
- Account scopes are optional 128-bit identifiers. Callers can supply an HMAC key. The v2 cache isolates key namespaces, coordinates processes and retains observations when a refresh fails.
- Provider reads use one deadline. Direct ChatGPT credentials follow the selected HTTPS configuration. Unix child execution and macOS Keychain lookup have narrower privileges and environment exposure.
- Gemini preserves individual buckets. Codex reads scoped RPC windows and reset credits. Gateway adapters preserve credit limits and separate currency balances. OpenRouter has a standalone agent filter.
- Removed dispatch candidates, pace scoring and the CLI routing switch. Provider parsers, cache-file helpers and process launchers are implementation details in 0.2.
- Upstream watch compares the configured paths and fails on changes or Git errors.

## 0.1.0

Initial public release of the quota library and standalone CLI.
