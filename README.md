# frog-token-limits

Read-only rate-limit, quota-window, reset-timer, and gateway capacity probe for AI coding agents.

Companion to [`frog-hq/frog-token-usage`](https://github.com/frog-hq/frog-token-usage):
- **`frog-token-usage`** audits historical local token consumption and equivalent API value.
- **`frog-token-limits`** probes live quota windows, model-scoped carve-outs (such as Claude `Fable` / `weekly_scoped` and Codex `Spark`), reset countdowns, and gateway pools (`sub2api`, `LLM-Proxy`, `OpenRouter`, `DeepSeek`) for both human dashboards and automated multi-agent task routing.

## Design Guarantees

- **100% Read-Only**: Never refreshes, mutates, or overwrites agent credential files (`~/.claude/.credentials.json`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json`).
- **Non-Interactive & Headless-Safe**: No browser cookie decryption, no hidden WebViews, no interactive TUI scraping, and no macOS Keychain UI prompts over SSH.
- **Open-Closed Dynamic `QuotaLane` Schema**: New model-scoped limits (e.g. `Fable 5`, `Codex Spark`) flow through automatically without client schema updates.
- **Privacy-Preserving Scope Hashing**: Account deduplication uses a 12-hex salted SHA-256 scope identifier (`accountScope`) so raw tokens, emails, and private gateway URLs are never exported.

## CLI Usage

```sh
frog-token-limits                  # Human-readable table (uses 90s local cache)
frog-token-limits --fresh          # Bypass cache and probe live
frog-token-limits --json           # Structured JSON report
frog-token-limits --pick-best      # Rank healthiest agent pool for automated dispatch
```

## Upstream Contract Watch

```sh
cargo run -p xtask -- upstream-watch
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
