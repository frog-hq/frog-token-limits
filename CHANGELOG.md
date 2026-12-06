# Changelog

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
