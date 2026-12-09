# `@rookphase/guard`

Apache-2.0 fail-open in-app RASP & AI/MCP runtime firewall SDK for Node.js (`>= 20`).

- **Fail-open guarantee:** Errors or ingest timeouts never interrupt application traffic.
- **Zero runtime dependencies:** Uses built-in `node:zlib` and standard Fetch API over HTTPS `:443`.
- **Sub-millisecond local sink protection:** Blocks SQLi, SSRF (RFC1918/IMDS/loopback), path traversal, prompt injection, and non-reversibly redacts secrets & PII before outbound LLM/tool calls.

## Install

```bash
npm install @rookphase/guard
```

Or via GitHub Packages:

```bash
npm install @rookphase/guard --registry=https://npm.pkg.github.com
```

## Quickstart

```ts
import { initGuard } from '@rookphase/guard'

const guard = initGuard({
  service: 'my-api',
  key: process.env.ROOKPHASE_GUARD_KEY,
  endpoint: 'https://app.rookphase.com/api/v1/guard/ingest',
})

// Express / Connect middleware
app.use(guard.middleware())

// Or verify connectivity immediately
await guard.sendHeartbeat('GET /healthz')
```

## License

Apache-2.0
