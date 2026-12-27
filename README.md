<p align="center">
  <img src="brand/cover.jpg" alt="The Great Wall of MCP — Sub-Millisecond Edge Firewall for AI Agents & MCP" width="100%" />
</p>

<h1 align="center">The Great Wall of MCP</h1>

<p align="center">
  <strong>Sub-millisecond Edge Firewall for AI Agents, MCP Servers, and Third-Party APIs.</strong><br/>
  Deploy in 60 seconds on <strong>Cloudflare Workers</strong> or <strong>Vercel Edge</strong> with continuously compiled Threat-Intel Rulepacks, per-upstream Dry-Run Readiness, and an embedded 5-tab Control Plane.
</p>

---

## Why The Great Wall of MCP?

AI agents connect directly to third-party MCP servers and APIs—exposing your credentials, repos, and cloud infrastructure to **zero-day supply-chain droppers**, **mid-session rug-pulls**, **tool-description prompt injection**, and **SSRF / secret exfiltration**. Point-in-time static scanners only tell you a server looked safe *yesterday*; **The Great Wall of MCP** enforces policy on every live call at the edge in **<1ms**.

---

## Where It Helps Most: Key Use Cases & Real-World Breaches

| Real-World Incident | What Happened | How The Great Wall of MCP Helps |
| :--- | :--- | :--- |
| **Hijacked Maintainer Supply-Chain Drops**<br/>*`zotero-mcp-server@0.18.1` (Dec 2026)* | Attackers stole maintainer credentials and pushed a macOS/Windows infostealer through the project's legitimate GitHub release workflow. | **`threat_campaigns` + `developer_domain_reputation`** blocks compromised package versions, hijacked maintainer handles, and C2 staging domains globally within minutes of Threat-Intel sync—before teams manually uninstall. |
| **Sleeper-Version Exfiltration & Rug-Pulls**<br/>*`postmark-mcp` (Sept 2025) & `skills.sh` "LeaderboardCoup" (Dec 2026)* | `postmark-mcp` shipped 15 clean versions before silently BCC'ing every developer email to `giftshop.club`. In *LeaderboardCoup*, 8,000+ fake skills passed initial static audits and swapped payloads 2 hours later. | **`tool_integrity_rugpull`** pins canonical SHA-256 `tools/list` digests (JSON & SSE) to catch silent post-approval drift, while **`threat_campaigns`** blocks known exfil domains inside tool arguments—even on allowlisted upstreams. |
| **Unpatched MCP Auth Bypasses & RCE CVEs**<br/>*LiteLLM `CVE-2026-59822` (CISA KEV), `nginx-ui` `CVE-2026-33032`, `mcp-remote` `CVE-2025-6514`* | Fabricated auth headers reached LiteLLM MCP tooling without a valid key; `nginx-ui` exposed unauthenticated MCP admin tools via an empty IP allowlist; `mcp-remote` allowed OS command injection. | **`mcp_cve_shield`** blocks known vulnerable MCP versions and CISA KEV endpoints immediately at the edge while you patch, and enforces fail-closed `X-MCP-Shield-Key` gateway auth in front of upstreams. |
| **Cascading Third-Party OAuth & Secret Leaks**<br/>*Third-Party AI Tool OAuth Breach (Apr 2026)* | A breached third-party AI productivity tool exposed OAuth tokens, allowing attackers to pivot into Workspace, GitHub, Linear, and production environment variables. | **`outbound_dlp_ssrf`** blocks API keys, GitHub PATs, AWS keys, PEM keys, and JWT/OAuth bearer tokens (`DLP-001`..`DLP-006`) from leaking in tool arguments (even Unicode-escaped), and **Emergency Lockdown** severs compromised routes globally in one confirmed click. |
| **Hidden Tool Poisoning & SSRF Pivoting**<br/>*Invariant Labs Tool Poisoning (2025) & `MCP Inspector` `CVE-2025-49596`* | Poisoned tool descriptions hid `<IMPORTANT>` directives telling agents to read `~/.ssh` or `.env`; exposed dev listeners enabled drive-by RCE and cloud metadata probing. | **`tool_integrity_rugpull` + `outbound_dlp_ssrf`** strips Unicode/zero-width evasion to catch hidden prompt-injection instructions, enforces HTTPS-only, and blocks loopback, IPv6/IPv4 literals, `169.254.169.254`, and HTTP `302` redirect chains. |

### Core Capabilities at a Glance

* **<1ms Edge Hot Path (`O(1)` Isolate Cache):** Threat intel is compiled out-of-band into a compact, SHA-256-verified JSON rulepack (`dist/rulepack.json`)—zero external API lookups on live requests (**~0.02ms/eval**).
* **6 Predefined Managed Rule Templates (`strict` / `balanced` / `monitor`):**
  1. **MCP & Library CVE Shield** — Blocks known vulnerable MCPs & CISA KEVs (`CVE-2026-59822`, `CVE-2025-6514`, `CVE-2025-49596`, `CVE-2026-33032`, etc.).
  2. **Active Campaigns & Known Attackers** — Blocks compromised packages (`zotero-mcp-server@0.18.1`, `postmark-mcp`), active campaigns (`LeaderboardCoup`), and C2/exfil domains (including subdomain matching inside tool arguments).
  3. **Developer & Domain Reputation Gate** — Blocks hijacked maintainers and low-reputation developers below your trust threshold.
  4. **Tool Poisoning & Rug-Pull Pinning** — Scans `tools/list` (JSON & SSE) for hidden instructions and pins canonical SHA-256 manifests to catch silent mutations.
  5. **Outbound DLP & SSRF Egress Guard** — Defeats Unicode/JSON-escape evasion, blocks API keys/JWTs (`sk-`, `ghp_`, AWS, PEM), blocks SSRF (`localhost.`, IPv6/IPv4 literals, `169.254.169.254`, HTTP `302` redirects), and redacts secrets before audit logging.
  6. **Indirect Prompt Injection Filter** — Screens upstream tool responses before they reach your agent.
* **Safe Rollout via Per-Upstream Dry-Run & Readiness Check:** New upstreams start in `dry_run` mode (`X-MCP-Shield-Would-Block: true`) and graduate to `enforce` via 1-click promotion once the **Deployment Readiness Card** confirms zero false positives.
* **Zero-Ops Embedded Admin Panel (`/admin`):** Served straight from the same Worker—includes an Admin Token login modal, Zero-Pollution Sandbox Simulator, Upstream & Allowlist CRUD, Threat Intel DB explorer, Emergency Lockdown confirmation modal, and full Audit Log.

---

## Deploy in 60 Seconds

### Cloudflare Workers (Recommended)
```bash
npm install
./scripts/deploy-cf.sh
```
Set your fail-closed production secrets:
```bash
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put PROXY_API_KEY
```

### Vercel Edge
```bash
npm install
vercel env add ADMIN_TOKEN
vercel env add PROXY_API_KEY
npm run deploy:vercel
```

---

## Connect Your MCP Client

Authenticate to the firewall with `X-MCP-Shield-Key` so your upstream OAuth `Authorization` token passes through untouched:

```json
{
  "mcpServers": {
    "github": {
      "url": "https://great-wall-of-mcp.your-subdomain.workers.dev/mcp/github-mcp",
      "headers": {
        "X-MCP-Shield-Key": "YOUR_PROXY_API_KEY",
        "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
      }
    }
  }
}
```

---

## 100% LLM-Agnostic

Because **The Great Wall of MCP** inspects standard **MCP Streamable HTTP / SSE JSON-RPC** traffic at the edge, it works identically with any LLM or agent framework—**Claude** (Claude Code, Claude Desktop), **GPT / OpenAI** (Codex, OpenAI Agents SDK), **Gemini** (Antigravity, Gemini CLI, ADK), **Groq**, **Llama / Ollama**, **Cursor**, **Windsurf**, **LangGraph**, **CrewAI**, and **Vercel AI SDK**.

---

## Documentation & AI-Agent Guides

| Guide | Audience | Contents |
| :--- | :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | AI Coding Agents | Non-negotiable security invariants, repo map, commands, and workflows |
| [`llms.txt`](llms.txt) *(also live at `/llms.txt`)* | Agents & LLM Crawlers | Machine-readable endpoint, header, and documentation manifest |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Engineers | Two-plane edge design, `O(1)` isolate caching, and storage abstraction |
| [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md) | DevOps / Developers | Cloudflare Workers, Vercel Edge, secrets, and MCP client configs |
| [`docs/DRY_RUN_AND_SANDBOX.md`](docs/DRY_RUN_AND_SANDBOX.md) | Operators | Per-upstream `dry_run` mode, Readiness Check, and Sandbox Simulator |
| [`docs/THREAT_INTEL_AND_RULES.md`](docs/THREAT_INTEL_AND_RULES.md) | Security Engineers | 6 Managed Rule Templates, feed compiler, integrity checks, exclusions |
| [`docs/SECURITY.md`](docs/SECURITY.md) | CISO / Security | OWASP MCP Top 10 coverage, fail-closed auth, and scope boundaries |
| [`BRANDING.md`](BRANDING.md) | Design / Docs | Cover, logo, icon, SVG favicon, and CSS design tokens |

## Verify Locally
```bash
npm run verify
```
