<p align="center">
  <img src="brand/cover.jpg" alt="MASB — MCP Access Security Broker" width="100%" />
</p>

<h1 align="center">MASB — MCP Access Security Broker</h1>

<p align="center">
  <strong>Trust no tool. The zero-config, &lt;1ms airlock between your AI agents and 3rd-party MCP servers.</strong><br/>
  Auto-discovers every MCP &amp; LLM · Ranks risk live (0–100) · Blocks CVEs, rug-pulls, secret leaks &amp; prompt injections.
</p>

<p align="center">
  <a href="https://github.com/agavish/MASB"><img src="brand/protected-by-masb.svg" alt="Protected by MASB" height="38" /></a>
</p>

---

## Why MASB

AI agents connect directly to 3rd-party MCP servers with full access to your OAuth tokens, files, and APIs. MASB sits on the wire at the edge (**Cloudflare Workers · Vercel Edge · Docker**) and inspects every JSON-RPC call in **~0.02ms** against a SHA-256-verified Threat-Intel DB.

* **Auto-Discovery &amp; Risk Ranking by default:** Discovers local &amp; remote MCPs, sniffs `initialize` handshakes (`clientInfo` / `serverInfo`), and ranks every server `0–100` against live CVEs and campaigns.
* **Zero-Risk Rollout:** New MCPs start in `dry_run` mode. Promote to `enforce` in 1 click once your Readiness Check is green.
* **Zero-Agent SOC / SIEM Streaming:** Push blocks via `AUDIT_WEBHOOK_URL` (`waitUntil()`), poll incremental NDJSON (`?since=<ISO>`), or enable native Cloudflare Logpush / Vercel Log Drains.

---

## Threats Stopped (Mapped to [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10))

| OWASP Risk | Real-World Incident | MASB Protection |
| :--- | :--- | :--- |
| [**MCP04 · Supply Chain**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP04-2025%E2%80%93Software-Supply-Chain-Attacks&Dependency-Tampering) | `zotero-mcp-server@0.18.1` hijacked maintainer infostealer | Blocks compromised packages, hijacked handles &amp; C2 domains |
| [**MCP03 · Tool Poisoning**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning) | `postmark-mcp` &amp; `skills.sh` silent rug-pull swaps | Scans `tools/list` (JSON &amp; SSE) &amp; pins canonical SHA-256 digests |
| [**MCP07 · AuthN / AuthZ**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP07-2025%E2%80%93Insufficient-Authentication&Authorization) | LiteLLM `CVE-2026-59822` (CISA KEV) · `nginx-ui` `CVE-2026-33032` | Blocks known CVEs at the edge + fail-closed `X-MASB-Key` auth |
| [**MCP01 · Secret Exposure**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure) | Third-party AI OAuth token pivot breaches | Redacts &amp; blocks keys/JWTs/PEMs (even Unicode-escaped) + Lockdown |
| [**MCP05 · Command / SSRF**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP05-2025%E2%80%93Command-Injection&Execution) | `mcp-remote` `CVE-2025-6514` · `MCP Inspector` `CVE-2025-49596` | Enforces HTTPS-only; blocks RFC1918, `169.254.169.254` &amp; `302` chains |

---

## Architecture — Why It's &lt;1ms &amp; Reliable

<p align="center">
  <img src="brand/how-it-works.svg" alt="MASB Architecture" width="100%" />
</p>

* **Where Threat Intel Comes From:** Compiled out-of-band every 15 minutes from **CISA KEV**, **OSV.dev / GitHub Advisories**, **Abuse.ch ThreatFox**, and verified MCP incident feeds — every indicator links to its primary advisory.
* **Cryptographically Verified &amp; Tamper-Evident:** Every rulepack is verified with **SHA-256 + optional Ed25519 signature**, monotonic anti-rollback, and static ReDoS checks before entering RAM. Audit logs are SHA-256 hash-chained (`seq`, `prevHash`, `eventHash`).
* **Why Enforcement Is ~0.02ms:** The ~13 KB rulepack compiles once per Edge isolate into **O(1) RAM Maps** + precompiled linear-time regexes. **Zero external API calls** happen on live traffic; audit logs and HMAC-signed SIEM webhooks stream asynchronously via `waitUntil()`.

---

## Deploy in 60 Seconds

### Cloudflare Workers
```bash
git clone https://github.com/agavish/MASB.git && cd MASB
npm i && npm run setup:cf -- masb.yourdomain.ai   # omit domain for *.workers.dev
```
*Auto-logs in, binds `SHIELD_KV`, uploads fail-closed secrets, discovers &amp; risk-ranks local MCPs, and runs a live smoke test.*

### Vercel Edge
```bash
npm i && npm run setup:vercel
```

### Docker (AWS · GCP · Azure · K8s)
```bash
docker build -t masb . && docker run -p 8080:8080 -e ADMIN_TOKEN=secret -e PROXY_API_KEY=dev:key masb
```

### Local CLI Audit (No Deploy)
```bash
npm i && npm run scan          # Audit local mcp.json & SKILL.md
npm run setup:sync             # Discover & rank all local MCPs
```

---

## Connect Any Agent (Zero-Config Auto-Discovery)

Route any MCP via `/mcp?target=https://...` with `X-MASB-Key` (your upstream `Authorization` token passes through untouched):

```json
{
  "mcpServers": {
    "github": {
      "url": "https://masb.yourdomain.ai/mcp?target=https://api.githubcopilot.com/mcp/",
      "headers": {
        "X-MASB-Key": "YOUR_PROXY_API_KEY",
        "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
      }
    }
  }
}
```

**Admin Control Plane (`/admin`):** Supports **Cloudflare Access SSO**, **OIDC JWT** (Vercel / Okta / Auth0 / Clerk / Google), or dual-key `ADMIN_TOKEN`. Press **`⌘K`** anywhere for quick actions.

---

## Works with Any LLM or Agent

<p align="center">
  <img src="https://img.shields.io/badge/Claude-09090B?style=for-the-badge&logo=anthropic&logoColor=FF4D00" alt="Claude" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/OpenAI_%2F_ChatGPT-09090B?style=for-the-badge&logo=openai&logoColor=00E599" alt="OpenAI" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Google_Gemini-09090B?style=for-the-badge&logo=googlegemini&logoColor=F4F4F0" alt="Gemini" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Cursor-09090B?style=for-the-badge&logo=cursor&logoColor=F4F4F0" alt="Cursor" height="36" /><br/><br/>
  <img src="https://img.shields.io/badge/GitHub_Copilot-09090B?style=for-the-badge&logo=githubcopilot&logoColor=F4F4F0" alt="Copilot" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Windsurf-09090B?style=for-the-badge&logo=codeium&logoColor=00E599" alt="Windsurf" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Meta_Llama-09090B?style=for-the-badge&logo=meta&logoColor=F4F4F0" alt="Llama" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Ollama_%2F_Groq-09090B?style=for-the-badge&logo=ollama&logoColor=FF4D00" alt="Ollama and Groq" height="36" />
</p>

---

## Embed "Protected by MASB" Badge

```html
<a href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">
  <img src="https://masb.yourdomain.ai/badge.svg" alt="Protected by MASB" height="40" />
</a>
```

---

## Verify &amp; Documentation

```bash
npm run verify                                     # Typecheck + Rulepack SHA-256 + 16 security/latency tests
curl https://masb.yourdomain.ai/api/health         # Live edge health & Threat-Intel freshness
```

* [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Sub-millisecond edge engine &amp; rulepack spec
* [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) — Cloudflare, Vercel, SSO, and zero-agent SOC/SIEM streaming
* [`docs/DRY_RUN_AND_SANDBOX.md`](docs/DRY_RUN_AND_SANDBOX.md) — Dry-run rollout &amp; zero-pollution simulator
* [`docs/SECURITY.md`](docs/SECURITY.md) — Threat model, OWASP coverage &amp; fail-closed boundaries
* [`BRANDING.md`](BRANDING.md) · [`AGENTS.md`](AGENTS.md) · [`llms.txt`](llms.txt)
