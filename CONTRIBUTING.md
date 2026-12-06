# Contributing

Use the pinned Rust toolchain and the workspace lockfile. Run the following from the repository root.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps -p frog-token-limits-core
```

For a gateway, add one module beside `providers/gateway/sub2api.rs`. Define an `Adapter` with an endpoint suffix, optional exact host and parser. Declare the module and register its constant in the ordered `ADAPTERS` list in `gateway.rs`. The shared fetcher handles credentials, validated bases, authentication failures, backoff and scope. Generic adapters fall through on unrecognized JSON or HTTP 404/405. Preserve unknown values and independent lanes.

For a new agent, add its discovery and probe under `providers/`, register its ID in `KNOWN_AGENTS` and wire discovery into `probe_agent` and `present`. Use the remaining deadline for every I/O step. Return diagnostics for configured sources that cannot be read. Record the observation time at its source.

Write synthetic fixtures from scratch. Use temporary homes, a recording HTTP transport or a loopback fixture server. Assert successful parses, destinations, units, missing fields and failure outcomes. The portable v2 example is round-tripped in the core tests. [Wire fixture](fixtures/report-v2.json)
