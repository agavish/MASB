<p align="center">
  <img src="brand/cover.jpg" alt="The Great Wall of MCP — Sub-Millisecond Edge Firewall for AI Agents & MCP" width="100%" />
</p>

<h1 align="center">The Great Wall of MCP</h1>

<p align="center">
  <strong>A sub-millisecond, LLM-agnostic firewall between your AI agents and 3rd-party MCP servers &amp; APIs.</strong><br/>
  Blocks vulnerable libraries, hijacked packages, rug-pulls, secret leaks, and prompt injections — on Cloudflare, Vercel, or Docker.
</p>

---

## What is it?

**The Great Wall of MCP** is an ultra-lightweight edge proxy and local auditor for AI agents.

* **Sits on the wire (<1ms):** Inspects every MCP tool call and response in memory (~0.02ms/eval) using a continuously updated, SHA-256-verified Threat-Intel DB.
* **Stops risky tools & explains why:** Returns a clear JSON-RPC error with the exact CVE, campaign, or rule ID and writes a secret-redacted audit log.
* **Zero maintenance:** Runs as a single Worker on **Cloudflare**, an Edge Function on **Vercel**, or a **Docker container** — with a built-in `/admin` Control Plane.

---

## Key Use Cases (Mapped to [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10) & [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/))

| OWASP Risk | Real-World Incident | How The Great Wall Stops It |
| :--- | :--- | :--- |
| [**MCP04:2025 · Supply Chain & Dependency Tampering**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP04-2025%E2%80%93Software-Supply-Chain-Attacks&Dependency-Tampering) | **`zotero-mcp-server@0.18.1` (Dec 2026)** — Hijacked maintainer pushed a macOS/Windows infostealer via GitHub Releases. | Blocks compromised packages, hijacked developer handles, and C2 domains within minutes of Threat-Intel sync. |
| [**MCP03:2025 · Tool Poisoning**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning) | **`postmark-mcp` (Sept 2025)** & **`skills.sh` LeaderboardCoup (Dec 2026)** — Passed static scans, then silently BCC'd emails or swapped payloads 2h later. | Scans `tools/list` (JSON & SSE) for hidden instructions and pins canonical **SHA-256** manifests to block silent drift. |
| [**MCP07:2025 · Insufficient AuthN & AuthZ**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP07-2025%E2%80%93Insufficient-Authentication&Authorization) | **LiteLLM `CVE-2026-59822` (CISA KEV)** & **`nginx-ui` `CVE-2026-33032`** — Fabricated headers / empty allowlists exposed unauthenticated MCP tools. | Blocks known vulnerable MCP versions & CISA KEVs at the edge while enforcing fail-closed `X-MCP-Shield-Key` auth. |
| [**MCP01:2025 · Token Mismanagement & Secret Exposure**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP01-2025-Token-Mismanagement-and-Secret-Exposure) | **Third-Party AI OAuth Breach (Apr 2026)** — Exposed OAuth tokens let attackers pivot into GitHub, Linear, and production secrets. | Blocks API keys, GitHub PATs, AWS keys, PEM keys, and JWTs leaking in tool args (even Unicode-escaped) + 1-click **Emergency Lockdown**. |
| [**MCP05:2025 · Command Injection & Execution**](https://owasp.github.io/www-project-mcp-top-10/2025/MCP05-2025%E2%80%93Command-Injection&Execution) | **`mcp-remote` `CVE-2025-6514`** & **`MCP Inspector` `CVE-2025-49596`** — Drive-by RCE and cloud metadata probing via untrusted endpoints. | Enforces HTTPS-only, blocks `localhost.`, IPv4/IPv6 literals, `169.254.169.254`, and HTTP `302` redirect chains. |

---

## How it Works

<p align="center">
  <img src="brand/how-it-works.svg" alt="How The Great Wall of MCP Works" width="100%" />
</p>

1. **Out-of-band Threat DB:** CVEs, active campaigns, C2 domains, and developer trust scores compile every 15–30 minutes into a tiny SHA-256-verified JSON bundle — **zero external API calls on live traffic**.
2. **In-memory Edge Inspection:** Every MCP call is checked in **<1ms** against 6 predefined rule templates (`strict`, `balanced`, `monitor`).
3. **Zero-Latency Audit & Control Plane:** Every allow, dry-run hit, block, and admin change streams asynchronously via `waitUntil()` to `/admin` and optional Slack/SIEM webhooks.

---

## Getting Started in 60 Seconds

### 1. Install (Works with Private & Public Repos)

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="https://img.shields.io/badge/Cloudflare_Workers-F38020?style=for-the-badge&logo=cloudflareworkers&logoColor=white" alt="Cloudflare Workers" height="28"/><br/><br/>
      <strong>Option A — Connect Git in Cloudflare Dashboard:</strong><br/>
      <code>Workers &amp; Pages → Create → Import a repository</code> → select this repo → <strong>Deploy</strong>.<br/>
      Then add secrets <code>ADMIN_TOKEN</code> &amp; <code>PROXY_API_KEY</code> (and bind KV <code>SHIELD_KV</code> in Settings → Bindings).<br/><br/>
      <strong>Option B — CLI:</strong>
      <pre><code>npm install
npx wrangler deploy
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put PROXY_API_KEY</code></pre>
    </td>
    <td width="50%" valign="top">
      <img src="https://img.shields.io/badge/Vercel_Edge-111116?style=for-the-badge&logo=vercel&logoColor=white" alt="Vercel Edge" height="28"/><br/><br/>
      <strong>Option A — Import in Vercel Dashboard:</strong><br/>
      <code>Add New Project → Import Git Repository</code> → select this repo → set <code>ADMIN_TOKEN</code> &amp; <code>PROXY_API_KEY</code> → <strong>Deploy</strong>.<br/><br/>
      <strong>Option B — CLI:</strong>
      <pre><code>npm install
vercel env add ADMIN_TOKEN
vercel env add PROXY_API_KEY
npm run deploy:vercel</code></pre>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker" height="28"/><br/><br/>
      <strong>Universal Container</strong> (AWS · GCP Cloud Run · Azure · K8s):
      <pre><code>docker build -t great-wall-of-mcp .
docker run -p 8080:8080 \
  -e ADMIN_TOKEN=your-admin-secret \
  -e PROXY_API_KEY=dev:your-proxy-key \
  great-wall-of-mcp</code></pre>
    </td>
    <td width="50%" valign="top">
      <img src="https://img.shields.io/badge/Local_CLI_Audit-F59E0B?style=for-the-badge&logo=nodedotjs&logoColor=black" alt="Local CLI Audit" height="28"/><br/><br/>
      <strong>Audit Local MCPs &amp; Skills First</strong> (no deploy needed):
      <pre><code>npm install
# Scans local mcp.json &amp; SKILL.md files
npm run scan
# CI / JSON mode
npm run scan -- --json --fail-on-critical</code></pre>
    </td>
  </tr>
</table>

---

### 2. Connect & Authentication

Two separate auth layers keep agent keys isolated from admin controls:

* **Agent → Firewall (`X-MCP-Shield-Key`):** Authenticates your agent to the Wall so your upstream OAuth `Authorization: Bearer ...` token passes straight through to GitHub, Stripe, or Linear untouched. Supports named keys (`adam:key1,ci-bot:key2`) for per-agent audit attribution.
* **Admin Panel (`/admin`):** Supports **Cloudflare Access SSO**, **Vercel / Okta / Auth0 / Clerk / Google OIDC JWT**, or dual-key **`ADMIN_TOKEN`** (fails closed if unset).

```json
{
  "mcpServers": {
    "github": {
      "url": "https://<your-wall-domain>/mcp/github-mcp",
      "headers": {
        "X-MCP-Shield-Key": "YOUR_PROXY_API_KEY",
        "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
      }
    }
  }
}
```

---

### 3. Dry Run (Zero-Risk Rollout)

New upstreams start in **`dry_run`** mode by default:
* Traffic flows untouched while the Wall inspects every call and adds diagnostic headers (`X-MCP-Shield-Mode: dry_run`, `X-MCP-Shield-Would-Block: true`).
* Open `/admin` → **Overview** to view the **Dry-Run Readiness Card** (separating confirmed threats from likely false positives) or test any payload safely in the **Zero-Pollution Sandbox Simulator**.

---

### 4. Deploy Live (Promote to Enforce)

Once your Readiness Card shows **0 false positives**, click **Promote to Enforce** on any upstream in `/admin`. Every subsequent violation is blocked immediately with a clear JSON-RPC `-32001` explanation.

---

## Works with Any Agent (100% LLM-Agnostic)

Speaks standard **MCP Streamable HTTP / SSE JSON-RPC** — works with any model or agent:

<p align="center">
  <img src="https://img.shields.io/badge/Claude-111116?style=for-the-badge&logo=anthropic&logoColor=F59E0B" alt="Claude" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/OpenAI_%2F_ChatGPT-111116?style=for-the-badge&logo=openai&logoColor=10B981" alt="OpenAI and ChatGPT" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/Google_Gemini-111116?style=for-the-badge&logo=googlegemini&logoColor=06B6D4" alt="Google Gemini" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/Cursor-111116?style=for-the-badge&logo=cursor&logoColor=white" alt="Cursor" height="40" /><br/><br/>
  <img src="https://img.shields.io/badge/GitHub_Copilot-111116?style=for-the-badge&logo=githubcopilot&logoColor=white" alt="GitHub Copilot" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/Windsurf-111116?style=for-the-badge&logo=codeium&logoColor=06B6D4" alt="Windsurf" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/Meta_Llama-111116?style=for-the-badge&logo=meta&logoColor=3B82F6" alt="Meta Llama" height="40" />&nbsp;
  <img src="https://img.shields.io/badge/Ollama_%2F_Groq-111116?style=for-the-badge&logo=ollama&logoColor=white" alt="Ollama and Groq" height="40" />
</p>

---

## Verification

Verify the entire build, threat-intel compilation, latency benchmark, and live deployment:

```bash
# 1. Full local verification (TypeScript + Rulepack SHA-256 compile + Security/Latency/CLI tests)
npm run verify

# 2. Audit your local MCP configs & SKILL.md files
npm run scan -- --json

# 3. Smoke-test a live deployment (health + demo block)
curl https://<your-wall-domain>/api/health
curl -X POST https://<your-wall-domain>/mcp/zotero-community \
  -H "X-MCP-Shield-Key: YOUR_PROXY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library"}}'
```

---

## Security

> **Security Policy, Third-Party Audits & Responsible Disclosure — coming soon.**  
> In the meantime, see [`docs/SECURITY.md`](docs/SECURITY.md) for the current threat model, OWASP MCP Top 10 coverage, and architectural boundaries.

---

## Documentation

[`AGENTS.md`](AGENTS.md) · [`llms.txt`](llms.txt) · [`Architecture`](docs/ARCHITECTURE.md) · [`Deployment`](docs/DEPLOYMENT.md) · [`Dry-Run & Sandbox`](docs/DRY_RUN_AND_SANDBOX.md) · [`Threat Intel & Rules`](docs/THREAT_INTEL_AND_RULES.md) · [`Security`](docs/SECURITY.md) · [`Branding Kit`](BRANDING.md)
