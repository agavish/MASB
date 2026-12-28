# Security & Threat Model

## OWASP MCP Top 10 & Agentic Threat Coverage

| Threat Class | How MASB (MCP Access Security Broker) Defends Against It |
| :--- | :--- |
| **Tool Poisoning** | Scans NFKC/JSON-normalized `tools/list` descriptions (both JSON & SSE frames) against `POISON-*` signatures |
| **Silent Mid-Session Rug-Pulls** | Canonical recursive key-sorting + SHA-256 pinning of `tools/list`; blocks drift until reviewed & re-pinned in `/admin` |
| **Supply-Chain Compromises & CVEs** | Blocks known vulnerable MCP versions, CISA KEVs, compromised packages, and hijacked maintainer handles in `<1ms` |
| **Credential Exfiltration (DLP)** | Scans normalized outbound arguments for OpenAI/Anthropic/GitHub/AWS/Stripe/PEM/JWT secrets and redacts **before** audit logging |
| **SSRF & Redirect Chains** | Enforces HTTPS-only, strips trailing dots, blocks loopback/RFC1918/IPv6/IPv4/metadata literals, and sets `redirect: 'manual'` |
| **JSON-RPC Batch Evasion** | Parses every element of JSON-RPC batch arrays so denied tools or `tools/list` calls cannot hide inside batches |
| **Admin Takeover & Control-Plane Drift** | Fail-closed constant-time auth, dual-key rotation, zero inline `onclick` XSS, Emergency Lockdown confirmation modal, and full `admin_change` audit trail |

## Scope Boundaries (Honest Limitations)
* **Remote HTTP/SSE MCPs only:** As an edge proxy on Cloudflare/Vercel, this protects remote Streamable HTTP / SSE MCP servers and HTTP APIs. Local `stdio` subprocesses (`npx`/`uvx`) running directly on a developer's laptop bypass the edge unless routed through a local shim or governed by an endpoint scanner.
* **Cloudflare KV Audit Scale:** KV is ideal for low-write policy, rulepacks, and pins. For high-RPS production traffic (>1 RPS), configure `AUDIT_WEBHOOK_URL` (or Cloudflare Logpush / Workers Analytics Engine) for unbounded SIEM retention.
