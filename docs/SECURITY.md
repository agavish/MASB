# Security & Threat Model

## OWASP MCP Top 10, OWASP MCP Security Taxonomy & Agentic Coverage

MASB maps detections to the [OWASP Top 10 for LLM Applications (2026)](https://genai.owasp.org/top-10-for-llm-applications-2026/), [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/), [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10), and [OWASP MCP Security Taxonomy](https://github.com/OWASP/MCP-Taxonomy):

| Threat Class | How MASB (MCP Access Security Broker) Defends Against It |
| :--- | :--- |
| **Tool Poisoning** | Scans Unicode/homoglyph/bidi/Base64/URL-normalized `tools/list` descriptions (both JSON & SSE frames) against `POISON-*` signatures |
| **Silent Mid-Session Rug-Pulls** | Canonical recursive key-sorting + SHA-256 pinning of `tools/list`; blocks drift until reviewed & re-pinned in `/admin` |
| **Supply-Chain Compromises & CVEs** | Blocks known vulnerable MCP versions, OpenSSF `MAL-*` malware, CISA KEVs, MITRE ATLAS tools, and hijacked maintainer handles in `<1ms` |
| **Credential Exfiltration (DLP)** | Scans normalized outbound arguments for OpenAI/Anthropic/GitHub/AWS/Stripe/PEM/JWT secrets and redacts **before** audit logging |
| **SSRF & Redirect Chains** | Enforces HTTPS-only, strips trailing dots, blocks loopback/RFC1918/decimal/hex/octal/IPv6/metadata literals, and sets `redirect: 'manual'` |
| **JSON-RPC Batch & Replay Evasion** | Parses every element of JSON-RPC batch arrays and binds HITL approvals + Session Taint to `sessionId` + `clientId` |
| **Admin Takeover & Session Abuse** | Fail-closed constant-time auth, `HttpOnly; Secure; SameSite=Strict` cookies, server-side `jti` revocation + `revoke-all` epoch, 30-min idle timeout, 5-fail `429` login lockout, canonical `PUBLIC_ORIGIN`, `REQUIRE_ADMIN_MFA`, and full `admin_change` audit trail |
| **Adversarial Evasion Drift (SecRSI)** | Nightly & CLI adversarial mutation fuzzer (`npx masb-cli secrsi --fail-on-bypass`) tests 23+ obfuscation/encoding/SSRF/SQL/tool-alias bypasses with a `0.0%` false-positive gate |

## Scope Boundaries (Honest Limitations)
* **Remote HTTP/SSE MCPs vs Local `stdio`:** The edge proxy protects remote Streamable HTTP / SSE MCP servers and LLM APIs (`/v1/chat/completions`, `/v1/messages`). For local `stdio` subprocesses (`npx`/`uvx`) on developer laptops, wrap them with `npx masb-cli stdio -- <cmd>` and audit configs via `npx masb-cli scan`.
* **Cloudflare KV / Upstash Audit Scale:** KV/Redis is ideal for policy, rulepacks, pins, and TTL security state. For high-RPS production traffic (>1 RPS), configure `AUDIT_WEBHOOK_URL` (or Cloudflare Logpush / Vercel Log Drains) for unbounded SIEM retention.
