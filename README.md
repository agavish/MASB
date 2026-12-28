<p align="center">
  <img src="brand/cover.jpg" alt="MASB: MCP Access Security Broker" width="100%" />
</p>

<h1 align="center">MASB: MCP Access Security Broker</h1>

<p align="center">
  <strong>Trust no tool. A zero-config, &lt;1ms edge airlock between AI agents and third-party MCP servers.</strong><br/>
  Auto-discovers MCPs &amp; LLMs · Live risk scoring (0-100) · Blocks CVEs, rug-pulls, secret leaks, and prompt injections.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/masb-cli"><img src="https://img.shields.io/npm/v/masb-cli?style=flat-square&label=npm&labelColor=18181D&color=FF4D00" alt="npm version" /></a>
  <a href="https://github.com/agavish/MASB/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-09090B?style=flat-square&labelColor=18181D&color=00E599" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Edge_Latency-~0.02ms-09090B?style=flat-square&labelColor=18181D&color=FF4D00" alt="Edge Latency" />
  <img src="https://img.shields.io/badge/Threat_Intel-OSV.dev_%2B_GHSA_%2B_EPSS_%2B_CISA_KEV_%2B_URLhaus-09090B?style=flat-square&labelColor=18181D&color=F4F4F0" alt="Threat Intel" />
  <img src="https://img.shields.io/badge/Enterprise-SSO_%2B_SCIM_2.0-09090B?style=flat-square&labelColor=18181D&color=00E599" alt="SSO and SCIM 2.0" />
  <a href="https://owasp.org/projects/mcp-top-10"><img src="https://img.shields.io/badge/OWASP-MCP_Top_10-09090B?style=flat-square&labelColor=18181D&color=FF4D00" alt="OWASP MCP Top 10" /></a>
</p>

<p align="center">
  <a href="#quickstart"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-works"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#enterprise-sso-and-scim-20"><strong>Enterprise SSO &amp; SCIM</strong></a> &nbsp;·&nbsp;
  <a href="#threats-stopped"><strong>OWASP Coverage</strong></a> &nbsp;·&nbsp;
  <a href="docs/DEPLOYMENT.md"><strong>Docs</strong></a>
</p>

<p align="center">
  <a href="https://github.com/agavish/MASB"><img src="brand/protected-by-masb.svg" alt="Protected by MASB" height="38" /></a>
</p>

---

## Quickstart

### 1. Audit your local MCP setup (no deploy required)
```bash
# npm
npx masb-cli scan                                    # Scans local mcp.json & SKILL.md for CVEs, secrets & poisoning
npx masb-cli wrap --proxy https://masb.yourdomain.ai # Rewrites configs to route through MASB (auto-backup)
npx masb-cli stdio -- npx @modelcontextprotocol/server-filesystem .  # Inspect local stdio MCPs inline

# Homebrew (macOS / Linux)
brew tap agavish/masb https://github.com/agavish/MASB && brew install masb
```

### 2. Deploy the edge proxy (Cloudflare, Vercel, or Docker)

* **Cloudflare Workers (1 command):**
  ```bash
  npx masb-cli deploy --cf masb.yourdomain.ai        # Omit domain for *.workers.dev
  ```
  Binds `SHIELD_KV`, provisions fail-closed secrets, discovers and risk-ranks local MCPs, and runs a live smoke test.

* **Vercel Edge:**
  ```bash
  npx masb-cli deploy --vercel                       # Pair with Upstash Redis / Vercel KV for multi-region state
  ```

* **Docker / GitHub Container Registry (AWS, GCP, Azure, Kubernetes):**
  ```bash
  docker run -p 8080:8080 -e ADMIN_TOKEN=secret -e PROXY_API_KEY=dev:key ghcr.io/agavish/masb:latest
  ```

### 3. Connect any MCP server with zero config
Point your agent at `/mcp?target=https://...` with `X-MASB-Key`. Your upstream `Authorization` token passes through untouched:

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

---

## Why MASB

AI agents talk directly to third-party MCP servers with access to your OAuth tokens, files, and internal APIs. A single hijacked package or silent `tools/list` swap compromises every connected agent.

* **Auto-discovery and live risk ranking (0-100):** Sniffs `initialize` handshakes (`clientInfo` / `serverInfo`), registers MCP servers automatically, and scores each server against live CVEs and active campaigns.
* **Safe dry-run to 1-click enforce:** Newly discovered MCPs start in non-blocking `dry_run` mode. Promote to `enforce` in one click once the Readiness Check is green.
* **Zero-agent SOC / SIEM streaming:** Push HMAC-signed alerts via `AUDIT_WEBHOOK_URL` (`waitUntil()`), poll hash-chained NDJSON with a read-only `SIEM_READ_TOKEN`, or use Cloudflare Logpush / Vercel Log Drains.

---

## Threats Stopped

Mapped to the [**OWASP MCP Top 10**](https://owasp.org/projects/mcp-top-10) and [**OWASP Top 10 for LLM Applications (2025)**](https://genai.owasp.org/llm-top-10/):

| OWASP Risk | Real-World Incident | How MASB Stops It |
| :--- | :--- | :--- |
| [**MCP04 / LLM03 · Supply Chain**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP04-2025%E2%80%93Software-Supply-Chain-Attacks&Dependency-Tampering) | `zotero-mcp-server@0.18.1` hijacked maintainer infostealer | Blocks OpenSSF `MAL-*` malware packages, hijacked handles, CVEs, and URLhaus C2 hosts |
| [**MCP03 / LLM01 · Prompt Injection**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning) | `postmark-mcp` &amp; `skills.sh` silent rug-pull swaps | Scans `tools/list` &amp; responses (JSON + SSE, Unicode-normalized) and pins canonical SHA-256 digests |
| [**MCP01 / LLM02 · Secret Exposure**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure) | Third-party AI OAuth token pivot breaches | Redacts and blocks keys, JWTs, and PEMs (even Unicode-escaped) + Emergency Lockdown |
| [**LLM04 · Data &amp; Memory Poisoning**](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/) | Poisoned instructions written to agent memory / KB | Scans memory/KB writes (`LLM04-POISONED-WRITE`) + Session Taint Graph stops lethal-trifecta chains |
| [**MCP05 / LLM05 · SSRF &amp; Injection**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP05-2025%E2%80%93Command-Injection&Execution) | `mcp-remote` `CVE-2025-6514` · `MCP Inspector` `CVE-2025-49596` | HTTPS-only; blocks RFC1918, `169.254.169.254`, dangerous URI schemes, DNS rebinding, and `302` chains |
| [**LLM06 · Excessive Agency**](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) | Autonomous `delete_*`, `DROP TABLE`, or `rm -rf` tool calls | Blocks destructive tools &amp; SQL/shell payloads unless allowlisted or approved via SHA-256 HITL gate |
| [**LLM07 · System Prompt Leakage**](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/) | Prompt extraction leaked via tool args or `/v1/*` completions | Canary tokens + hashed 6-gram prompt shingles across MCP and LLM Gateway (`/v1/chat/completions`, `/v1/messages`) |
| [**LLM08 · Vector &amp; RAG Weaknesses**](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/) | Cross-tenant vector DB retrieval &amp; unbounded `topK` | Enforces per-agent tenant/namespace isolation (`LLM08-CROSS-TENANT-LEAK`) and `maxTopK` bounds |
| [**LLM09 · Misinformation**](https://genai.owasp.org/llmrisk/llm092025-misinformation/) | Hallucinated tool parameters &amp; fabricated resource IDs | Validates calls against pinned `inputSchema` (`LLM09-SCHEMA-MISMATCH`) + session entity provenance |
| [**LLM10 · Unbounded Consumption**](https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/) | Stuck agent loops &amp; denial-of-wallet API spikes | O(1) per-agent/MCP rate limiter, token budget, &amp; runaway-loop circuit breaker (`429` + `Retry-After`) |

---

## How It Works

<p align="center">
  <img src="brand/how-it-works.svg" alt="MASB Architecture" width="100%" />
</p>

* **Live threat-intel pipeline (every 30 minutes):** Compiled out-of-band by GitHub Actions from [**OSV.dev**](https://osv.dev) (npm &amp; PyPI CVEs), [**GitHub Security Advisories (GHSA)**](https://github.com/advisories), **OpenSSF Malicious Packages (`MAL-*`)**, [**CISA KEV**](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [**FIRST.org EPSS**](https://www.first.org/epss/) (auto-escalating high-probability CVEs), and [**Abuse.ch URLhaus**](https://urlhaus.abuse.ch/). Every indicator links directly to its primary advisory.
* **Cryptographically verified:** Every rulepack is checked with **SHA-256 + optional Ed25519 signature**, monotonic anti-rollback, and static ReDoS validation before entering RAM. Audit logs are **SHA-256 hash-chained** (`seq`, `prevHash`, `eventHash`).
* **Why enforcement stays ~0.02ms:** The ~53 KB rulepack (66+ CVEs, 33+ malware packages, C2 hosts, DLP, and poisoning rules) compiles once per Edge isolate into **O(1) RAM Maps** and linear-time regexes. Zero external API calls run on live agent traffic; logs and SIEM webhooks ship asynchronously via `waitUntil()`.

---

## MASB at Enterprise Scale

Live Control Plane views from a 16-server enterprise MCP fleet (GitHub, Stripe, Snowflake, Linear, Slack, Jira, Datadog, AWS EKS, PagerDuty, LiteLLM, Postgres, Figma, Sentry) with real-time CVE blocks, `0.02ms` avg latency, and SOC/SIEM streaming:

### Live Edge Topology and Real-Time CVE Impact
<p align="center">
  <img src="brand/screenshots/01-enterprise-overview.png" alt="MASB Enterprise Overview: Live Topology, 0.03ms p95 Latency, and Real-Time CVE Impact" width="100%" />
</p>

### Auto-Discovered MCP Fleet and Live Risk Ranking (0-100)
<p align="center">
  <img src="brand/screenshots/02-enterprise-mcps.png" alt="MASB Enterprise MCP Fleet: Auto-Discovered Servers, Connected Agents, and Risk Ranking" width="100%" />
</p>

### Threat Intel Center (OSV.dev, GHSA, OpenSSF MAL, CISA KEV, EPSS, URLhaus)
<p align="center">
  <img src="brand/screenshots/03-enterprise-intel.png" alt="MASB Threat Intel Center: 109 In-Memory Indicators, Active Campaigns, and Exposure Mapping" width="100%" />
</p>

### Tamper-Evident Audit Log, SCIM Revocation, and Zero-Agent SOC / SIEM Streaming
<p align="center">
  <img src="brand/screenshots/04-enterprise-audit.png" alt="MASB Audit Log and SIEM: 0.02ms CVE/DLP Blocks, SCIM Offboarding, and Datadog/Splunk/Sentinel Streaming" width="100%" />
</p>

---

## Enterprise SSO and SCIM 2.0

The `/admin` Control Plane is server-gated with `HttpOnly; Secure; SameSite=Strict` signed session cookies (never stored in browser JS storage) and supports major identity providers out of the box:

<p align="center">
  <img src="https://img.shields.io/badge/Okta-09090B?style=for-the-badge&logo=okta&logoColor=007DC1" alt="Okta" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Microsoft_Entra_ID-09090B?style=for-the-badge&logo=microsoftazure&logoColor=0078D4" alt="Microsoft Entra ID" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Google_Workspace-09090B?style=for-the-badge&logo=google&logoColor=F4F4F0" alt="Google Workspace" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/GitHub-09090B?style=for-the-badge&logo=github&logoColor=F4F4F0" alt="GitHub" height="36" /><br/><br/>
  <img src="https://img.shields.io/badge/Cloudflare_Access-09090B?style=for-the-badge&logo=cloudflare&logoColor=F38020" alt="Cloudflare Access" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Vercel_Passport_%2F_OIDC-09090B?style=for-the-badge&logo=vercel&logoColor=F4F4F0" alt="Vercel Passport and Sign in with Vercel" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/Auth0_%2F_OneLogin_%2F_OIDC-09090B?style=for-the-badge&logo=auth0&logoColor=EB5424" alt="Auth0 and Generic OIDC" height="36" />&nbsp;
  <img src="https://img.shields.io/badge/SCIM_2.0_Provisioning-09090B?style=for-the-badge&logo=openid&logoColor=00E599" alt="SCIM 2.0" height="36" />
</p>

* **Okta and Microsoft Entra ID OIDC + PKCE `S256`:** Native `/auth/okta` and `/auth/microsoft` flows, plus generic `/auth/oidc` for Auth0, OneLogin, Ping, JumpCloud, Keycloak, and **Sign in with Vercel**.
* **RFC 7644 SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`):** Maps IdP groups (`masb-admin`, `masb-secops`, `masb-auditor`) to least-privilege RBAC and immediately revokes active sessions (`401`) when a user is offboarded in Okta or Entra ID.
* **SSO-only mode:** Set `REQUIRE_SSO_ONLY=true` to disable bootstrap token login completely. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for all environment variables.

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

## Protected by MASB Badge

Embed on your site or README:

```html
<a href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">
  <img src="https://masb.yourdomain.ai/badge.svg" alt="Protected by MASB" height="40" />
</a>
```

---

## Documentation and Verification

```bash
npm run verify                                     # Typecheck + Rulepack SHA-256 + 19 security/auth/latency tests
npm run intel:compile -- --live                    # Pull live OSV.dev + GHSA + OpenSSF MAL + CISA KEV + EPSS + URLhaus
curl https://masb.yourdomain.ai/api/health         # Live edge health & Threat-Intel freshness
```

| Guide | What's Inside |
| :--- | :--- |
| [**Deployment, SSO &amp; SCIM 2.0**](docs/DEPLOYMENT.md) | Cloudflare Workers, Vercel Edge, Okta, Entra ID, Vercel Passport, SCIM 2.0, and SIEM streaming |
| [**Architecture &amp; Latency**](docs/ARCHITECTURE.md) | O(1) edge engine, SHA-256/Ed25519 rulepacks, hash-chained audit logs |
| [**Dry-Run &amp; Sandbox**](docs/DRY_RUN_AND_SANDBOX.md) | Zero-risk rollout, Readiness Check, and zero-pollution attack simulator |
| [**Security &amp; Threat Model**](docs/SECURITY.md) | OWASP MCP Top 10 coverage, SSRF/DNS rebinding, and fail-closed boundaries |
| [**Branding**](BRANDING.md) · [**AGENTS.md**](AGENTS.md) · [**`llms.txt`**](llms.txt) | Brand kit and agent-readable endpoint manifest |
