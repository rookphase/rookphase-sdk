# RookPhase Open-Source Guard SDKs & CLI (Apache-2.0)

Zero-dependency Apache-2.0 client libraries for **RookPhase Runtime Protection (Castle Guard)**, the **offline Ed25519 / SHA-256 Compliance Receipt Verifier**, and the **Privacy-Pact Workstation Discovery Daemon (`rookphase daemon`)**.

## Packages

| Directory | Runtime | Capability | Install |
|---|---|---|---|
| `guard-node/` | Node.js 20+ | In-app RASP & AI/MCP firewall (auto-heartbeat, lenient percent decoding, query-redacted routes) | `npm i https://github.com/rookphase/rookphase-sdk/releases/download/v0.8.0/rookphase-guard-0.8.0.tgz` |
| `guard-go/` | Go 1.22+ | In-app RASP & SSRF socket dialer (`CGO_ENABLED=0`, lenient percent decoding, auto-heartbeat) | `go get github.com/rookphase/rookphase-sdk/guard-go@v0.8.0` |
| `guard-python/` | Python 3.10+ | In-app RASP ASGI & WSGI middleware (FastAPI / Starlette / Flask / Django) | `pip install "git+https://github.com/rookphase/rookphase-sdk.git@v0.8.0#subdirectory=guard-python"` |
| `guard-ruby/` | Ruby 3.0+ / Rails | Aggregated fail-open telemetry Rack middleware (non-blocking, `Retry-After` backoff, `at_exit` flush) | `curl -fsSL https://raw.githubusercontent.com/rookphase/rookphase-sdk/v0.8.0/guard-ruby/rookphase_guard.rb -o config/initializers/rookphase_guard.rb` |
| `cli/` | Go 1.22+ | Offline receipt verifier (`verify-receipt`) & mandatory Ed25519 DPoP workstation daemon (`daemon`) | `go install github.com/rookphase/rookphase-sdk/cli/cmd/rookphase@v0.8.0` |
| `guard-rust/` | Rust 2021 | Local native RASP core + C-ABI FFI (offline sink evaluation) | `rookguard-core = { git = "https://github.com/rookphase/rookphase-sdk.git", tag = "v0.8.0" }` |
| `guard-java/` | Java 17+ | Local JVM sink evaluation library (offline) | `git clone --depth 1 --branch v0.8.0 https://github.com/rookphase/rookphase-sdk.git && mvn -f rookphase-sdk/guard-java/pom.xml install` |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
