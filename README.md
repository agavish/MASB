<p align="center">
  <img src="brand/cover.jpg" alt="MASB — MCP Access Security Broker" width="100%" />
</p>

<h1 align="center">MASB — MCP Access Security Broker</h1>

<p align="center">
  <strong>Trust no tool. The zero-config, &lt;1ms security airlock between your AI agents and 3rd-party MCP servers.</strong><br/>
  Auto-discovers every MCP &amp; LLM · Ranks risk live (0–100) · Stops CVEs, rug-pulls, secret leaks &amp; prompt injections.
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
  <a href="#-quickstart-60-seconds"><strong>Quickstart</strong></a> &nbsp;·&nbsp;
  <a href="#-how-it-works"><strong>Architecture</strong></a> &nbsp;·&nbsp;
  <a href="#-enterprise-sso--scim-20"><strong>Enterprise SSO &amp; SCIM</strong></a> &nbsp;·&nbsp;
  <a href="#-threats-stopped"><strong>OWASP Coverage</strong></a> &nbsp;·&nbsp;
  <a href="docs/DEPLOYMENT.md"><strong>Docs</strong></a>
</p>

<p align="center">
  <a href="https://github.com/agavish/MASB"><img src="brand/protected-by-masb.svg" alt="Protected by MASB" height="38" /></a>
</p>

---

## ⚡ Quickstart (60 Seconds)

### 1. Audit your local MCP setup right now (npm or Homebrew — zero deploy)
```bash
# npm (1-liner)
npx masb-cli scan                                    # Scans local mcp.json & SKILL.md for CVEs, secrets & poisoning
npx masb-cli wrap --proxy https://masb.yourdomain.ai # Rewrites configs to route through MASB (auto-backup)
npx masb-cli stdio -- npx @modelcontextprotocol/server-filesystem .  # Protect local stdio MCPs inline

# Homebrew (macOS / Linux)
brew tap agavish/masb https://github.com/agavish/MASB && brew install masb
```

### 2. Deploy your own Edge Airlock (Cloudflare · Vercel · Docker GHCR)

* **Cloudflare Workers (Recommended — 1 command):**
  ```bash
  npx masb-cli deploy --cf masb.yourdomain.ai        # Omit domain for *.workers.dev
  ```
  *Auto-binds `SHIELD_KV`, provisions fail-closed secrets, discovers &amp; risk-ranks local MCPs, and runs a live smoke test.*

* **Vercel Edge:**
  ```bash
  npx masb-cli deploy --vercel                       # Pair with Upstash Redis / Vercel KV for multi-region state
  ```

* **Docker / GitHub Container Registry (AWS · GCP · Azure · Kubernetes):**
  ```bash
  docker run -p 8080:8080 -e ADMIN_TOKEN=secret -e PROXY_API_KEY=dev:key ghcr.io/agavish/masb:latest
  ```

### 3. Connect any MCP server with zero config
Point your agent at `/mcp?target=https://...` with `X-MASB-Key` (your upstream `Authorization` token passes through untouched):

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

## 🛡️ Why Teams Run MASB

AI agents connect directly to 3rd-party MCP servers with your OAuth tokens, files, and internal APIs. One hijacked package or silent `tools/list` rug-pull compromises every connected agent.

* **🔍 Auto-Discovery &amp; Live Risk Ranking (0–100):** Sniffs `initialize` handshakes (`clientInfo` / `serverInfo`), discovers every MCP automatically, and scores each server against live CVEs and active campaigns.
* **🧪 Safe Dry-Run → 1-Click Enforce:** Every newly discovered MCP starts in non-blocking `dry_run` mode. Promote to `enforce` in one click once your Readiness Check is green.
* **📡 Zero-Agent SOC / SIEM Streaming:** Push HMAC-signed alerts via `AUDIT_WEBHOOK_URL` (`waitUntil()`), poll tamper-evident hash-chained NDJSON with a read-only `SIEM_READ_TOKEN`, or enable Cloudflare Logpush / Vercel Log Drains.

---

## 🔥 Threats Stopped

Mapped directly to the [**OWASP MCP Top 10**](https://owasp.org/projects/mcp-top-10):

| OWASP Risk | Real-World Incident | How MASB Stops It |
| :--- | :--- | :--- |
| [**MCP04 · Supply Chain**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP04-2025%E2%80%93Software-Supply-Chain-Attacks&Dependency-Tampering) | `zotero-mcp-server@0.18.1` hijacked maintainer infostealer | Blocks OpenSSF `MAL-*` malware packages, hijacked handles &amp; URLhaus C2 hosts |
| [**MCP03 · Tool Poisoning**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning) | `postmark-mcp` &amp; `skills.sh` silent rug-pull swaps | Scans `tools/list` (JSON &amp; SSE) &amp; pins canonical SHA-256 digests |
| [**MCP07 · AuthN / AuthZ**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP07-2025%E2%80%93Insufficient-Authentication&Authorization) | LiteLLM `CVE-2026-59822` (CISA KEV) · `nginx-ui` `CVE-2026-33032` | Blocks live OSV.dev, GHSA &amp; EPSS-scored CISA KEV CVEs + fail-closed `X-MASB-Key` auth |
| [**MCP01 · Secret Exposure**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure) | Third-party AI OAuth token pivot breaches | Redacts &amp; blocks keys/JWTs/PEMs (even Unicode-escaped) + Emergency Lockdown |
| [**MCP05 · Command / SSRF**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP05-2025%E2%80%93Command-Injection&Execution) | `mcp-remote` `CVE-2025-6514` · `MCP Inspector` `CVE-2025-49596` | HTTPS-only; blocks RFC1918, `169.254.169.254`, DNS-rebinding &amp; `302` chains |

---

## ⚙️ How It Works

<p align="center">
  <img src="brand/how-it-works.svg" alt="MASB Architecture" width="100%" />
</p>

* **Live Threat-Intel Pipeline (Every 30 Minutes):** Compiled out-of-band by GitHub Actions from [**OSV.dev**](https://osv.dev) (live npm &amp; PyPI CVEs), [**GitHub Security Advisories (GHSA)**](https://github.com/advisories), **OpenSSF Malicious Packages (`MAL-*`)**, [**CISA KEV**](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [**FIRST.org EPSS**](https://www.first.org/epss/) (auto-escalating high-probability CVEs), and [**Abuse.ch URLhaus**](https://urlhaus.abuse.ch/) — every indicator links to its primary advisory.
* **Cryptographically Verified:** Every rulepack is verified with **SHA-256 + optional Ed25519 signature**, monotonic anti-rollback, and static ReDoS checks before entering RAM. Audit logs are **SHA-256 hash-chained** (`seq`, `prevHash`, `eventHash`).
* **Why Enforcement Is ~0.02ms:** The lean ~53 KB rulepack (66+ CVEs, 33+ malware packages, C2 hosts, DLP &amp; poisoning rules) compiles once per Edge isolate into **O(1) RAM Maps** + linear-time regexes. **Zero external API calls** happen on live agent traffic; logs &amp; SIEM webhooks stream asynchronously via `waitUntil()`.

---

## 🔐 Enterprise SSO &amp; SCIM 2.0

The `/admin` Control Plane is **server-gated** with `HttpOnly; Secure; SameSite=Strict` signed session cookies (never stored in browser JS storage) and supports all major identity providers out of the box:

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

* **Okta &amp; Microsoft Entra ID OIDC + PKCE `S256`:** Native `/auth/okta` and `/auth/microsoft` flows plus generic `/auth/oidc` for Auth0, OneLogin, Ping, JumpCloud, Keycloak, and **Sign in with Vercel**.
* **RFC 7644 SCIM 2.0 (`/scim/v2/Users`, `/scim/v2/Groups`):** Maps IdP groups (`masb-admin`, `masb-secops`, `masb-auditor`) to least-privilege RBAC and **immediately revokes active sessions (`401`)** the second a user is offboarded in Okta or Entra ID.
* **SSO-Only Mode:** Set `REQUIRE_SSO_ONLY=true` to disable bootstrap token login completely. See [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) for all env vars.

---

## 🤖 Works with Any LLM or Agent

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

## 🏷️ Embed the "Protected by MASB" Badge

Show users your AI endpoints are protected:

```html
<a href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">
  <img src="https://masb.yourdomain.ai/badge.svg" alt="Protected by MASB" height="40" />
</a>
```

---

## 📚 Documentation &amp; Verification

```bash
npm run verify                                     # Typecheck + Rulepack SHA-256 + 19 security/auth/latency tests
npm run intel:compile -- --live                    # Pull live OSV.dev + GHSA + OpenSSF MAL + CISA KEV + EPSS + URLhaus
curl https://masb.yourdomain.ai/api/health         # Live edge health & Threat-Intel freshness
```

| Guide | What's Inside |
| :--- | :--- |
| [**Deployment, SSO &amp; SCIM 2.0**](docs/DEPLOYMENT.md) | Cloudflare Workers, Vercel Edge, Okta, Entra ID, Vercel Passport, SCIM 2.0 &amp; SIEM streaming |
| [**Architecture &amp; Latency**](docs/ARCHITECTURE.md) | O(1) edge engine, SHA-256/Ed25519 rulepacks, hash-chained audit logs |
| [**Dry-Run &amp; Sandbox**](docs/DRY_RUN_AND_SANDBOX.md) | Zero-risk rollout, Readiness Check &amp; zero-pollution attack simulator |
| [**Security &amp; Threat Model**](docs/SECURITY.md) | OWASP MCP Top 10 coverage, SSRF/DNS-rebinding &amp; fail-closed boundaries |
| [**Branding**](BRANDING.md) · [**AGENTS.md**](AGENTS.md) · [**`llms.txt`**](llms.txt) | Swiss-industrial brand kit &amp; agent-readable endpoint manifest |
