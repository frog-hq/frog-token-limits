# frog-token-limits

Local quota observations for Claude Code, Codex, Antigravity, Gemini CLI and API gateways. The Rust library and standalone CLI report usage windows, reset times, credits and balances. Historical token accounting lives in [frog-token-usage](https://github.com/frog-hq/frog-token-usage).

```sh
frog-token-limits
frog-token-limits --json
frog-token-limits --agent codex --fresh --timeout-ms 3000 --json
```

The default budget is five seconds. The CLI accepts 0–30000 ms. Selected agents run concurrently under one monotonic deadline, including lock waits, HTTP requests, the Antigravity version check and Codex fallbacks. Unix subprocesses use private working directories, a cleared environment with explicit entries, bounded output and process-group cleanup. The probe stops waiting on pipes at the deadline. Library-supplied HTTP transports must honor the timeout passed to each call. OS scheduling and filesystem I/O can add latency.

## Discovery and network access

| Agent | Reads | Requests and credentials |
|---|---|---|
| `claude` | `$CLAUDE_CONFIG_DIR` or `~/.claude`, including `.credentials.json` and gateway `settings.json`. On macOS a missing credential file can trigger the Keychain lookup below. | Sends the OAuth bearer to `https://api.anthropic.com/api/oauth/usage?cedar_ember=1`. Uses its own user agent. For a gateway, pairs `ANTHROPIC_BASE_URL` with `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY` from the same environment or settings object. |
| `codex` | `$CODEX_HOME` or `~/.codex`, including `auth.json` and `config.toml`. Can scan session directories and read the final 128 KiB of the newest JSONL, which may contain conversation text. Only timestamped token-count events contribute observations. | Sends the ChatGPT bearer and available account ID to `https://chatgpt.com/backend-api/wham/usage`. A top-level HTTPS `chatgpt_base_url` or an override in the selected `profiles.<profile>` sets the base for that call. Fallback uses the local Codex app-server account and rate-limit RPCs with the validated base, then the session log. For the model API, resolves the selected `model_provider` (active profile first, then root) in `model_providers.<name>`. Uses its `base_url` and the credential named by `env_key` (default `OPENAI_API_KEY`). Falls back to `OPENAI_BASE_URL` with `OPENAI_API_KEY` when the selected provider has no configured base. |
| `agy` | Locates `ANTIGRAVITY_CLI_PATH` or a trusted `agy` executable, checks version ≥1.1.11 and parses its JSON output. | Runs the installed CLI with `-p /usage`, update suppression and browser stubs. The installed program handles authentication and its own network requests. |
| `gemini` | `~/.gemini/oauth_creds.json`, including expiry and the ID token's subject. | Sends the access bearer to `https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` and `v1internal:retrieveUserQuota` on the same origin. The assist request includes CLI metadata. The quota request includes the returned project when available. |
| `openrouter` | `OPENROUTER_API_KEY`, or Claude/Codex gateway pairs bound to OpenRouter when that variable is unset. | Bearer to `https://openrouter.ai/api/v1/key` for the standalone key. An explicitly configured gateway keeps its own base and port. |
| `dsh` | `DEEPSEEK_API_KEY` or `DEEPSEEK_KEY`. | Bearer to `https://api.deepseek.com/user/balance`. Each reported currency gets a lane. |
| `opencode` | `OPENCODE_API_KEY`. | Reads the Go subscription’s 5-hour, 7-day and calendar-month percentage windows from `https://opencode.ai/zen/go/v1/usage` using a bearer token. |

Claude and Codex recognize model gateways at the exact hosts `api.deepseek.com`, `openrouter.ai` and `opencode.ai`. Any other non-official model host yields `unsupported_gateway` for that agent, even without a key. Discovery then skips HTTP, official credentials, CLI fallbacks and session logs for that agent.

Direct HTTP probes disable redirects. Gateway URLs require HTTPS except for HTTP loopback IPs or localhost. Cleartext loopback requests bypass environment proxies. Base URLs with embedded credentials, queries or fragments are rejected. Adapter suffixes preserve the configured deployment prefix and normalize a conventional trailing API version. Direct provider endpoints and installed CLI behavior can change independently of this library.

On macOS the Claude fallback launches the system `/usr/bin/osascript` with a fixed JavaScript for Automation program. It disables Security.framework user interaction in that child before querying the generic-password service `Claude Code-credentials`. It reads the credential item through a captured pipe, reports interaction or authentication failures, and exits. The library makes no credential refresh or credential-file writes. Installed provider CLIs run as the current user and control their own state updates. Set `ProbeEnv::allow_cli_subprocess = false` to disable child execution, including the Keychain lookup. Unix executable resolution accepts absolute executable paths with root- or user-owned, non-group/world-writable paths and ancestors. Child execution is Unix-only.

## Cache and identity

The CLI writes beneath `$FROG_HOME/usage/limits-v2` or `~/.frog/usage/limits-v2`. It stores normalized agent reports, gateway results for overlapping probes, lock files and per-origin retry deadlines. Reports can include provider-defined plan, group and model names and billing amounts. Cache files persist until removed. The 90-second TTL governs reuse. Writes use exclusively created temporary files and atomic replacement. Unix files are private and new cache directories use mode 0700. Browser stubs and child working directories are temporary. This repository has no cloud uploader or scheduled quota collector.

`--fresh` bypasses the normal report TTL. Callers sharing the cache directory coalesce overlapping probes and observe provider backoff across processes, including filtered requests. HTTP 429 without Retry-After uses a 60-second delay. Retry-After accepts seconds or an HTTP date. With `ProbeOptions::cache_dir = None` the library operates without persistent coordination. A failed refresh can return prior accounts with their original observation times. A definitive absence or an unsupported gateway clears the cached account list for that agent.

For a stable provider account UUID, ChatGPT account ID or Google subject, `accountScope` is the first 16 digest bytes as 32 lowercase hex characters. The input is UTF-8 `frog-token-limits:scope:v1:<lowercase trimmed agent>:<trimmed identifier>`. With `ProbeOptions::scope_salt = Some(secret)`, the digest is HMAC-SHA256 keyed with those exact bytes. Without a secret it is SHA-256 with a public prefix. **Unkeyed scopes are linkable and guessable for known identifiers.** Reuse a caller-owned random secret only within the desired merge domain. Salt namespaces isolate cached accounts.

For gateways that lack a stable account ID, the identifier is the canonical origin, a colon and the full lowercase SHA-256 hex digest of the trimmed key. Key rotation changes the scope. With no stable ID, including Antigravity and unattributed Codex log samples, `accountScope` is omitted. Keep such observations local to the originating machine and agent. A missing scope must never serve as a shared merge key.

## JSON report, schema 2

```json
{
  "schemaVersion": 2,
  "sampledAtMs": 1800000000000,
  "outcomes": [
    {"agent":"codex","status":"ok","observedAtMs":1799999900000},
    {"agent":"gemini","status":"failed"},
    {"agent":"agy","status":"absent"}
  ],
  "accounts": [{
    "agent":"codex",
    "observedAtMs":1799999900000,
    "source":"session_log_cache",
    "lanes":[{
      "id":"5h","observedAtMs":1799999900000,"source":"session_log_cache",
      "windowSeconds":18000,"resetsAtMs":1799999990000,"alreadyReset":true
    }]
  }],
  "diagnostics":[{"agent":"gemini","code":"rate_limited","retryAfterMs":1800000060000}]
}
```

All times ending in `Ms` are Unix epoch milliseconds. Optional fields are omitted. Integers below use their Rust range. Consumers should check the schema version and treat missing measurements as unknown. A portable example with live and elapsed lanes is available for consumer tests. [Wire fixture](fixtures/report-v2.json)

| Object | JSON field and type | Meaning |
|---|---|---|
| Report | `schemaVersion: u32`, `sampledAtMs: i64` | Format version and report assembly/projection time. Individual observations can be older. |
| Report | `outcomes: Outcome[]`, `accounts: Account[]`, `diagnostics?: Diagnostic[]` | One outcome per selected known agent. Empty diagnostics are omitted. |
| Outcome | `agent: string`, `status: "ok" / "failed" / "absent" / "unsupported_gateway"`, `observedAtMs?: i64` | Ok means an account was read, including a dated fallback. Its timestamp is the newest observation read. Failed means a configured/installed probe could not supply a reading, or the budget/coordination failed. Absent means discovery found no local source. An unsupported gateway means the configured model host has no built-in quota adapter. |
| Account | `agent: string`, `accountScope?: string`, `plan?: string`, `via?: string` | Agent ID, optional merge scope, plan label and gateway label. |
| Account | `source: Source`, `observedAtMs: i64`, `lanes: Lane[]` | Provenance, observation instant and independent quota pools. A credits-only observation may have zero lanes. |
| Account | `expiresAtMs?: i64`, `resetCredits?: u32` | Subscription expiry and count of available reset grants. Expiry does not reset a window. |
| Account | `bottleneckUsedBps?: u32`, `nextResetAtMs?: i64` | Largest measured usage across current lanes and earliest exhausted-lane reset, otherwise the future reset of a most-used lane when available. |
| Lane | `id: string`, `scope?: string`, `source: Source`, `observedAtMs: i64` | Pool identifier, optional model/group label, measurement source and time. Generated IDs fit 32 ASCII identifier characters. Long or non-ASCII IDs receive a digest-based ID. |
| Lane | `windowSeconds?: u64`, `resetInterval?: string`, `usedBps?: u32` | Known duration, reported reset cadence and used fraction in basis points (0–10000). Recognized monthly schedules use days in the UTC calendar month of observation. |
| Lane | `resetsAtMs?: i64`, `alreadyReset?: bool`, `amount?: Amount` | Reported or provider-offset reset instant, elapsed-window marker and quantity. False is omitted. At or beyond a reset, projection sets the marker and removes usage and amount. |
| Amount | `currency: string`, `usedMicros?: i64`, `limitMicros?: i64`, `remainingMicros?: i64` | Currency or provider unit, with integer millionths of that unit. |
| Diagnostic | `agent: string`, `code: DiagnosticCode`, `retryAfterMs?: i64` | Affected agent, reason and absolute retry deadline. Diagnostics can accompany successful partial results. |

`Source` is one of `oauth_api`, `cli_rpc`, `gateway_api`, `session_log_cache`. Antigravity CLI output uses `cli_rpc`. Diagnostic codes are `credentials_expired`, `keychain_locked`, `missing_profile_scope`, `rate_limited`, `gateway_unreachable`, `probe_timeout`, `unsupported_tier`, `parse_failed`, `access_denied`, `read_failed`, `invalid_value` and `cache_error`.

### Migrating from v0.2.x

Handle `ProbeStatus::UnsupportedGateway` (`unsupported_gateway` in JSON) as a definitive per-agent outcome. A fresh result has an empty account list for that agent and omits its observation timestamp. Clear previous readings for the agent on the selected machine. The 0.3 cache uses its own report namespace, so the first probe rebuilds observations. The wire fixture includes the new outcome.

### Migrating from v0.1.0

Read outcomes before applying removals. Preserve a machine's last good observation on failure, inspect diagnostics on partial success, and order updates by account or lane observation time. Limit removal to an explicitly absent agent on the selected machine. Treat provider labels as external text when displaying or exporting. A consumer with its own lane-count or upload-size budget must handle that budget at export.

Add `scope_salt` to explicit `ProbeOptions` literals or use `..Default::default()`. Change `AccountQuota::account_scope` to `Option<String>`, replace the 12-character scope validation, and handle schema 2 and its new fields. `LimitsReport::new` now takes outcomes before accounts. The v2 cache uses separate files. Obtain reports through `probe_with_options`, `probe_live`, `probe_cached_only` or `probe_cached_with_salt`. The dispatch type, ranking method, lane pace method and `--pick-best` flag were removed.

## Upstream watch

`cargo run --locked -p xtask -- upstream-watch` shallow-fetches the reviewed commits and current upstream HEADs. It compares the tree entries under the paths in `upstream/BASELINE.json`. Changes and Git failures exit nonzero. Identical watched paths succeed even when other parts of a repository have changed.

## Related

- **[Frog](https://usefrog.app)** — Run Claude Code, Codex, Gemini CLI, Antigravity CLI, OpenCode, and any CLI coding agent on your own machine over SSH, and inspect live subscription quota windows and hourly token usage from iOS, Android, or the browser (`frog usage limits` · [Token usage docs](https://usefrog.app/docs/usage)).
- **[`frog-hq/frog-token-usage`](https://github.com/frog-hq/frog-token-usage)** — Local-first hourly token usage and public API list-price cost accounting for AI coding agents.
- **[`frog-hq/frog-releases`](https://github.com/frog-hq/frog-releases)** — Signed `frog` CLI and host releases (`curl -fsSL https://usefrog.app/install | sh`).

Dual-licensed under MIT or Apache-2.0.
