# RookPhase Open-Source Guard SDKs & Verifier CLI (Apache-2.0)

Zero-dependency Apache-2.0 client libraries for **RookPhase Runtime Protection (Castle Guard)** and the offline **Ed25519 / SHA-256 Compliance Receipt Verifier CLI**.

## Packages

| Directory | Runtime | Capability | Install |
|---|---|---|---|
| `guard-node/` | Node.js 20+ | In-app RASP & AI/MCP firewall | `npm i https://github.com/rookphase/rookphase-sdk/releases/download/v0.5.0/rookphase-guard-0.5.0.tgz` |
| `guard-go/` | Go 1.22+ | In-app RASP & SSRF socket dialer (`CGO_ENABLED=0`) | `go get github.com/rookphase/rookphase-sdk/guard-go@v0.5.0` |
| `guard-python/` | Python 3.10+ | In-app RASP ASGI/WSGI middleware | `pip install "git+https://github.com/rookphase/rookphase-sdk.git@v0.5.0#subdirectory=guard-python"` |
| `guard-java/` | Java 17+ | Pure-JVM RASP & AI/MCP firewall | `git clone --depth 1 --branch v0.5.0 https://github.com/rookphase/rookphase-sdk.git && mvn -f rookphase-sdk/guard-java/pom.xml install` |
| `guard-rust/` | Rust 2021 | Native RASP core + C-ABI FFI | `rookguard-core = { git = "https://github.com/rookphase/rookphase-sdk.git", tag = "v0.5.0" }` |
| `guard-ruby/` | Ruby / Rails | Fail-open telemetry Rack middleware (non-blocking) | `curl -fsSL https://raw.githubusercontent.com/rookphase/rookphase-sdk/v0.5.0/guard-ruby/rookphase_guard.rb -o config/initializers/rookphase_guard.rb` |
| `cli/` | Go 1.22+ | Offline Ed25519 + SHA-256 receipt verifier (`rookphase verify-receipt`) | `go install github.com/rookphase/rookphase-sdk/cli/cmd/rookphase@v0.5.0` |

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](./LICENSE).
