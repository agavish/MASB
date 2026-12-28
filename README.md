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
npx masb-cli redteam                                 # Runs 10/10 OWASP LLM Top 10 local red-team scorecard
npx masb-cli secrsi --fail-on-bypass                 # Runs SecRSI adversarial mutation fuzzer (0% FPR gate)
npx masb-cli wrap --proxy https://masb.yourdomain.ai # Rewrites configs to route through MASB (auto-backup)
npx masb-cli stdio -- npx @modelcontextprotocol/server-filesystem .  # Inspect local stdio MCPs inline

# Homebrew (macOS / Linux)
brew tap agavish/masb https://github.com/agavish/MASB && brew install masb
```

### 2. Deploy the edge proxy (Cloudflare, Vercel, or Docker)

* **Cloudflare Workers (1 command, interactive SSO setup):**
  ```bash
  npx masb-cli deploy --cf masb.yourdomain.ai        # Prompts for GitHub/Google/CF Access/Okta/Entra SSO + provisions KV & secrets
  npx masb-cli auth --cf masb.yourdomain.ai          # Configure or switch Control Plane SSO anytime after deploy
  ```

* **Vercel Edge:**
  ```bash
  npx masb-cli deploy --vercel                       # Interactive SSO setup; pair with Upstash Redis / Vercel KV for multi-region state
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
* **Unified LLM Gateway + MCP Airlock:** Point `OPENAI_BASE_URL=https://masb.yourdomain.ai/v1` or `ANTHROPIC_BASE_URL=https://masb.yourdomain.ai` to protect `/v1/chat/completions` and `/v1/messages` with the same DLP, canary, and token-budget rules.
* **Zero-agent SOC / SIEM streaming:** Push HMAC-signed alerts via `AUDIT_WEBHOOK_URL` (`waitUntil()`), poll hash-chained NDJSON with a read-only `SIEM_READ_TOKEN`, or use Cloudflare Logpush / Vercel Log Drains.

### How MASB Compares

| Capability | **MASB (OSS BYOC)** | Cloudflare AI Gateway | Lakera Guard | Kong AI Gateway | Wiz / Prisma AIRS |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Inline Latency** | **~0.02ms (edge RAM)** | ~5ms | 50-250ms (ML SaaS) | ~5-15ms | Async / SASE |
| **MCP `tools/list` Rug-Pull Pinning** | **Yes (SHA-256)** | No | No | No | No |
| **Live MCP CVE & `MAL-*` Supply Chain** | **Yes (10+ feeds)** | No | No | No | Partial (CSPM) |
| **Zero Data Egress (Runs in Your Cloud)** | **Yes (CF/Vercel/K8s)** | Yes | No (3rd-party SaaS) | Yes | Partial |
| **Local `stdio` & `mcp.json` Audit** | **Yes (`masb scan/stdio`)** | No | No | No | No |

---

## Threats Stopped

Mapped to the [**OWASP Top 10 for LLM Applications (2026)**](https://genai.owasp.org/top-10-for-llm-applications-2026/), [**OWASP Top 10 for Agentic Applications (2026)**](https://genai.owasp.org/top-10-for-agentic-applications-2026/), and [**OWASP MCP Top 10**](https://owasp.org/projects/mcp-top-10):

| OWASP 2026 Risk | Agentic / MCP Mapping | How MASB Stops It |
| :--- | :--- | :--- |
| [**LLM01:2026 · Prompt Injection**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI01` Goal Hijack · `MCP03` | Scans `tools/list` &amp; responses (JSON + SSE, Unicode/role-delimiter normalized) + SHA-256 pinning |
| [**LLM02:2026 · Sensitive Info Disclosure**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI03` Privilege Abuse · `MCP01` | Redacts and blocks keys, JWTs, PEMs, and DB URIs (even Unicode-escaped) + Emergency Lockdown |
| [**LLM03:2026 · Excessive Agency**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI02` Tool Misuse · `ASI05` RCE · `ASI09` | Blocks destructive tools &amp; SQL/shell payloads (`DROP TABLE`, `rm -rf`, `curl\|sh`) + SHA-256 HITL Approval Gate |
| [**LLM04:2026 · Supply Chain**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI04` Agentic Supply Chain · `MCP04` | Blocks OpenSSF `MAL-*` malware, hijacked handles, OSV/GHSA/EPSS/CISA KEV CVEs, and URLhaus C2 hosts |
| [**LLM05:2026 · Data &amp; Model Poisoning**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI06` Memory Poisoning · `ASI10` | Scans memory/KB writes (`LLM04-POISONED-WRITE`) + Session Taint Graph stops lethal-trifecta chains |
| [**LLM06:2026 · Unbounded Consumption**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI08` Cascading Failures | O(1) per-agent/MCP rate limiter, LLM token budget, &amp; runaway-loop circuit breaker (`429` + `Retry-After`) |
| [**LLM07:2026 · Misinformation**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI02` Tool Misuse | Validates calls against pinned `inputSchema` (`LLM09-SCHEMA-MISMATCH`) + session entity provenance |
| [**LLM08:2026 · Hidden Context Exposure**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI03` Identity / Context | Canary tokens + hashed 6-gram prompt shingles across MCP and LLM Gateway (`/v1/chat/completions`, `/v1/messages`) |
| [**LLM09:2026 · Vector &amp; Embedding Weaknesses**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI06` Context Poisoning | Enforces per-agent tenant/namespace isolation (`LLM08-CROSS-TENANT-LEAK`) and `maxTopK` bounds |
| [**LLM10:2026 · Improper Output Handling**](https://genai.owasp.org/top-10-for-llm-applications-2026/) | `ASI05` RCE · `ASI07` · `MCP05` | HTTPS-only; blocks RFC1918, `169.254.169.254`, dangerous URI schemes, DNS rebinding, and `302` chains |

---

## How It Works

<p align="center">
  <img src="brand/how-it-works.svg" alt="MASB 3-Plane Architecture with SecRSI Closed-Loop Self-Improving Defense" width="100%" />
</p>

* **Plane 1A: Live threat-intel compiler (every 30 minutes):** Compiled out-of-band by GitHub Actions from **Google** ([**OSV.dev**](https://osv.dev) npm &amp; PyPI CVEs, [**OpenSSF Malicious Packages**](https://github.com/ossf/malicious-packages) npm + PyPI `MAL-*`, [**deps.dev**](https://deps.dev) Scorecard, optional **Google Safe Browsing**), **Cloudflare** ([**1.1.1.2 Security DNS**](https://developers.cloudflare.com/1.1.1.1/setup/) malware/phishing oracle, optional **Cloudflare Radar**), [**GitHub Security Advisories (GHSA)**](https://github.com/advisories), [**MITRE ATLAS Software**](https://atlas.mitre.org/software), [**CISA KEV**](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [**FIRST.org EPSS**](https://www.first.org/epss/), and [**Abuse.ch URLhaus &amp; ThreatFox**](https://urlhaus.abuse.ch/). Every rulepack is verified with **SHA-256 + optional Ed25519 signature**, monotonic anti-rollback, and ReDoS validation before entering RAM.
* **Plane 1B: SecRSI (Security Recursive Self-Improvement):** Nightly at `03:30 UTC` (or locally via `npx masb-cli secrsi`), MASB's adversarial mutation engine fuzzes its own detector across Unicode homoglyphs, bidi/soft-hyphen smuggling, URL/Base64 encoding, IPv4/IPv6/decimal SSRF, SQL comment splitting, and vendor tool aliases. Candidate rule upgrades must pass a strict **Blind "Just Better" Gate**: higher block rate, **0.0% false positives** on benign controls, ReDoS-safe linear regexes, and `<1ms` p95 latency before promotion to Edge RAM.
* **Plane 2: Sub-millisecond Edge Airlock (`~0.02ms`):** The ~58 KB rulepack compiles once per Edge isolate into **O(1) RAM Maps** and linear-time regexes. Zero external API calls run on live agent traffic.
* **Plane 3: Zero-latency Audit, Control Plane &amp; Feedback (`waitUntil()`):** Hash-chained audit logs (`seq`, `prevHash`, `eventHash`), SSO/SCIM admin controls, and SIEM webhooks ship asynchronously with `0ms` added latency and feed real-world production signals back into **SecRSI**.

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
* **Hardened session lifecycle:** Server-side `jti` revocation on logout + global `POST /api/admin/sessions/revoke-all` kill-switch, 30-minute rolling idle timeout (8h hard max), 5-attempt login brute-force lockout (`429`), canonical `PUBLIC_ORIGIN`, and `REQUIRE_ADMIN_MFA=true` (`amr` verification). Set `REQUIRE_SSO_ONLY=true` to disable bootstrap token login completely. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for all environment variables.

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
npm run verify                                     # Typecheck + CLI + Rulepack + 25 tests + 40 OWASP evals + 200 attacks
npm run secrsi -- --fail-on-bypass                 # Run SecRSI adversarial mutation fuzzer (23 mutations, 0% FPR)
npm run intel:compile -- --live                    # Pull live Google (OSV/OpenSSF/deps.dev) + Cloudflare 1.1.1.2 + GHSA + MITRE ATLAS + CISA KEV + EPSS + Abuse.ch
curl https://masb.yourdomain.ai/api/health         # Live edge health & Threat-Intel freshness
```

| Guide | What's Inside |
| :--- | :--- |
| [**Deployment, SSO &amp; SCIM 2.0**](docs/DEPLOYMENT.md) | Cloudflare Workers, Vercel Edge, Okta, Entra ID, Vercel Passport, SCIM 2.0, session hardening, and SIEM streaming |
| [**Architecture, SecRSI &amp; Latency**](docs/ARCHITECTURE.md) | 3-plane architecture, SecRSI closed loop, O(1) edge engine, SHA-256/Ed25519 rulepacks, hash-chained audit logs |
| [**Dry-Run &amp; Sandbox**](docs/DRY_RUN_AND_SANDBOX.md) | Zero-risk rollout, Readiness Check, and zero-pollution attack simulator |
| [**Security &amp; Threat Model**](docs/SECURITY.md) | OWASP MCP Top 10 &amp; Security Taxonomy coverage, SecRSI gate, SSRF/DNS rebinding, and fail-closed boundaries |
| [**Branding**](BRANDING.md) · [**AGENTS.md**](AGENTS.md) · [**`llms.txt`**](llms.txt) | Brand kit and agent-readable endpoint manifest |
