<p align="center">
  <img src="brand/cover.jpg" alt="MASB: MCP Access Security Broker" width="100%" />
</p>

<h1 align="center">MASB: MCP Access Security Broker</h1>

<p align="center">
  <strong>Trust no tool. A zero-config, ~0.02ms edge airlock between AI agents and external MCP servers.</strong><br/>
  Cloudflare Workers · Vercel Edge · Docker · Local CLI
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/masb-cli"><img src="https://img.shields.io/npm/v/masb-cli?style=flat-square&label=npm&labelColor=18181D&color=FF4D00" alt="npm version" /></a>
  <a href="https://github.com/agavish/MASB/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-09090B?style=flat-square&labelColor=18181D&color=00E599" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Edge_Latency-~0.02ms-09090B?style=flat-square&labelColor=18181D&color=FF4D00" alt="Edge Latency" />
  <img src="https://img.shields.io/badge/Live_Feeds-10-09090B?style=flat-square&labelColor=18181D&color=F4F4F0" alt="10 Live Feeds" />
  <img src="https://img.shields.io/badge/SecRSI-100%2F100-09090B?style=flat-square&labelColor=18181D&color=00E599" alt="SecRSI 100/100" />
  <a href="https://github.com/OWASP/MCP-Taxonomy"><img src="https://img.shields.io/badge/OWASP-MCP_Taxonomy-09090B?style=flat-square&labelColor=18181D&color=FF4D00" alt="OWASP MCP Taxonomy" /></a>
</p>

<p align="center">
  <a href="#install-and-deploy"><strong>Install</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-works"><strong>Architecture &amp; SecRSI</strong></a> &nbsp;·&nbsp;
  <a href="#why-was-a-tool-call-blocked"><strong>CLI Diagnostics</strong></a> &nbsp;·&nbsp;
  <a href="#enterprise-sso-and-scim-20"><strong>SSO &amp; SCIM</strong></a> &nbsp;·&nbsp;
  <a href="docs/DEPLOYMENT.md"><strong>Docs</strong></a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md"><strong>Changelog</strong></a>
</p>

<p align="center">
  <a href="https://github.com/agavish/MASB"><img src="brand/protected-by-masb.svg" alt="Protected by MASB" height="38" /></a>
</p>

---

## Why MASB?

AI coding and operations agents talk directly to third-party MCP servers with your OAuth tokens, files, and internal APIs. A single hijacked npm package or silent mid-session `tools/list` swap compromises every connected agent.

MASB sits in front of your MCP servers and LLM APIs as an edge airlock that you deploy once into your own Cloudflare, Vercel, or Docker account. New MCP servers start in non-blocking `dry_run` mode so nothing breaks on day one. Preview what would be blocked, check the Readiness score, and flip to `enforce` (or **MASB-Only Zero-Bypass Mode**) in one click.

## What You Get

* **Sub-millisecond enforcement (`~0.02ms`):** 10 live threat-intel feeds compile out-of-band into a ~58 KB signed rulepack loaded into O(1) edge RAM. Zero external API calls run on live agent traffic.
* **Self-improving defense (SecRSI):** Nightly adversarial mutation testing (`npx masb-cli secrsi`) hunts Unicode, Base64, SSRF, SQL, and tool-alias bypasses under a strict `0.0%` false-positive gate.
* **Anti-Swarm Defense Pack (ARTEX-ready):** Stops autonomous agent swarms with OOB exfil sink blocking (`webhook.site`, `oast.fun`, `interact.sh`, `pipedream.net`), silent bulk-read & error-burst `429` (`Retry-After: 900`) backoff, terse "boring" external 403s, and decoy honeypot tools.
* **OWASP 10/10 + MCP Security Taxonomy:** Every block, audit log, and SIEM webhook is tagged with `MCP01-MCP10`, root-cause weakness tags (`TOKEN-LEAK`, `SSRF`, `INJ-CMD`, `X-TENANT`, `SHADOW-MCP`), and CWE IDs.
* **Zero-bypass MASB-Only Mode & Enterprise SSO:** Lock traffic to registered `/mcp/<id>` endpoints with MASB Credential Custody, Okta/Entra/GitHub/Google/CF Access SSO, SCIM 2.0 instant revocation, and hash-chained SIEM streaming.

---

## Install and Deploy

Audit your local setup right now with zero deployment:

```bash
npx masb-cli scan          # Audit local mcp.json & SKILL.md for CVEs, secrets & poisoning
npx masb-cli doctor        # Check which local MCPs route through MASB vs bypassing directly
npx masb-cli redteam       # Run 10/10 OWASP LLM Top 10 local red-team scorecard
npx masb-cli secrsi        # Run SecRSI adversarial mutation fuzzer (0% FPR gate)
```

<details open>
<summary><strong>Cloudflare Workers (1 command, idempotent updates)</strong></summary>

```bash
npx masb-cli deploy --cf masb.yourdomain.ai
```

Auto-logs in, binds `SHIELD_KV`, prompts for SSO on first install, and **skips the auth wizard while preserving existing secrets** on every future update. Switch IdPs anytime with `npx masb-cli auth --cf masb.yourdomain.ai`.

</details>

<details>
<summary><strong>Vercel Edge</strong></summary>

```bash
npx masb-cli deploy --vercel
```

Pair with Upstash Redis / Vercel KV (`UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN`) for multi-region state. `vercel.json` schedules `/api/cron/sync-intel` every 15 minutes.

</details>

<details>
<summary><strong>Docker (GHCR) &amp; Homebrew</strong></summary>

```bash
# Multi-arch Docker (amd64 + arm64)
docker run -p 8080:8080 -e ADMIN_TOKEN=secret -e PROXY_API_KEY=dev:key ghcr.io/agavish/masb:latest

# Homebrew (macOS / Linux)
brew tap agavish/masb https://github.com/agavish/MASB && brew install masb
```

</details>

<details>
<summary><strong>Connect any MCP server (or wrap existing configs automatically)</strong></summary>

Rewrite existing local configs automatically (creates `.masb.bak` backups):
```bash
npx masb-cli wrap --proxy https://masb.yourdomain.ai
```

Or connect manually (`Authorization` passes through untouched in flexible mode, or lives encrypted inside MASB in MASB-Only Mode):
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

For local `stdio` subprocesses (`npx` / `uvx`), inspect them inline:
```bash
npx masb-cli stdio -- npx @modelcontextprotocol/server-filesystem .
```

</details>

---

## How It Works

<p align="center">
  <img src="brand/how-it-works.svg" alt="MASB 3-Plane Architecture with SecRSI Closed-Loop Self-Improving Defense" width="100%" />
</p>

* **Plane 1A (Live Threat Intel · 30m sync):** Compiles 10 live feeds out-of-band into a SHA-256 + Ed25519 verified ~58 KB rulepack with a per-feed **Freshness Watchdog** (`intelWatchdog` on `/api/health`).
* **Plane 1B (SecRSI · Nightly + On-Demand):** Fuzzes MASB against 23+ adversarial evasion mutations and promotes upgrades only through a strict **Blind "Just Better" Gate** (`0.0%` benign FPR, ReDoS-safe, `<1ms` p95).
* **Plane 2 (Edge Airlock · `~0.02ms`):** Inspects outbound MCP/LLM calls and inbound JSON/SSE responses in O(1) RAM with canonical SHA-256 `tools/list` rug-pull pinning.
* **Plane 3 (Async Audit, `/admin` & SIEM · `0ms` overhead):** Ships hash-chained audit logs and HMAC webhooks via `waitUntil()` and feeds production signals back into **SecRSI**.

<details>
<summary><strong>Current threat-intel feeds (10 live sources)</strong></summary>

* **Google:** [OSV.dev](https://osv.dev) (npm + PyPI MCP/AI CVEs), [OpenSSF Malicious Packages](https://github.com/ossf/malicious-packages) (`MAL-*` npm + PyPI), [deps.dev](https://deps.dev) OpenSSF Scorecard, optional **Google Safe Browsing v4**
* **Cloudflare:** [1.1.1.2 Security DNS](https://developers.cloudflare.com/1.1.1.1/setup/) malware/phishing oracle
* **Industry & Government:** [GitHub Security Advisories (GHSA)](https://github.com/advisories), [MITRE ATLAS Software](https://atlas.mitre.org/software), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST.org EPSS](https://www.first.org/epss/), [Abuse.ch URLhaus &amp; ThreatFox](https://urlhaus.abuse.ch/)

</details>

<details>
<summary><strong>When is a rulepack or feed rejected?</strong></summary>

Before any remote rulepack enters Edge RAM, `verifyRulepackIntegrity()` rejects it fail-closed if:
1. **SHA-256 or Ed25519 signature mismatch** (tampered feed or MITM).
2. **Rollback timestamp** (`generatedAt` older than the currently active rulepack).
3. **ReDoS hazard** (any regex > 260 chars, invalid syntax, or nested quantifiers).
4. **Feed spike/drop anomaly:** During live compilation, if a feed's indicator count suddenly spikes `>8x` or collapses `<1/8` against its prior validated count, the anomaly is flagged (`degraded`/`stale`) instead of silently overwriting protection. Two consecutive failures trigger an `INTEL-FEED-STALE` audit event and SIEM webhook.

</details>

---

## Why Was a Tool Call Blocked?

For a read-only AI agent workflow, bundle the included [`skills/masb/SKILL.md`](skills/masb/SKILL.md) skill so Claude, Cursor, Codex, or Antigravity can explain blocks and check feed health without mutating policies.

```bash
npx masb-cli why zotero-mcp-server                       # Explain CVE/malware/taxonomy match & fix
npx masb-cli why DLP-001 --json                          # Machine-readable OWASP MCP Taxonomy lookup
npx masb-cli status --url https://masb.yourdomain.ai     # Rulepack version, Feed Watchdog & Auth posture
npx masb-cli doctor --url https://masb.yourdomain.ai     # Prove local MCPs route via MASB (finds bypasses)
```

---

## Threats Stopped & Comparison

<details open>
<summary><strong>OWASP 2026 LLM, Agentic &amp; MCP Security Taxonomy Coverage (10/10)</strong></summary>

| OWASP 2026 Risk | MCP Taxonomy / Agentic | How MASB Stops It |
| :--- | :--- | :--- |
| **LLM01 · Prompt Injection** | `MCP03` · `ASI01` | Scans `tools/list` &amp; responses (JSON + SSE, Unicode/homoglyph/bidi/Base64 normalized) + SHA-256 pinning |
| **LLM02 · Sensitive Info Disclosure** | `MCP01` · `TOKEN-LEAK` | Blocks keys, JWTs, PEMs, DB URIs + redacts before logging + MASB-Only Credential Custody |
| **LLM03 · Excessive Agency** | `MCP02` · `MCP05` · `INJ-CMD` | Blocks destructive tools, SQL comment-split payloads, `base64 -d\|sh` + SHA-256 HITL Approval Gate |
| **LLM04 · Supply Chain** | `MCP04` · `SUPPLY-CHAIN` | Blocks OpenSSF `MAL-*` malware, hijacked handles, OSV/GHSA/EPSS/CISA KEV CVEs, URLhaus C2 hosts |
| **LLM05 · Data &amp; Model Poisoning** | `MCP06` · `ASI06` | Scans memory/KB writes (`LLM04-POISONED-WRITE`) + Session Taint Graph stops lethal-trifecta chains |
| **LLM06 · Unbounded Consumption** | `MCP08` · `DOS-EX` | O(1) per-agent/MCP rate limiter, LLM token budget, &amp; runaway-loop circuit breaker (`429`) |
| **LLM07 · Misinformation** | `MCP03` · `PARSER-DIFF` | Validates calls against pinned `inputSchema` (`LLM09-SCHEMA-MISMATCH`) + session entity provenance |
| **LLM08 · Hidden Context Exposure** | `MCP01` · `TOKEN-LEAK` | Case-insensitive canary tokens + hashed 6-gram prompt shingles across MCP &amp; LLM Gateway |
| **LLM09 · Vector &amp; RAG Weaknesses** | `MCP10` · `X-TENANT` | Enforces per-agent tenant/namespace isolation and `maxTopK` / `k` bounds across vendor RAG tools |
| **LLM10 · Improper Output Handling** | `MCP05` · `SSRF` | HTTPS-only; blocks RFC1918, `169.254.169.254`, decimal/hex/IPv6 SSRF, DNS rebinding, &amp; `302` chains |

</details>

<details>
<summary><strong>How MASB compares to Cloudflare AI Gateway, Lakera, Kong &amp; Wiz</strong></summary>

| Capability | **MASB (OSS BYOC)** | Cloudflare AI Gateway | Lakera Guard | Kong AI Gateway | Wiz / Prisma AIRS |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Inline Latency** | **~0.02ms (edge RAM)** | ~5ms | 50-250ms (ML SaaS) | ~5-15ms | Async / SASE |
| **MCP `tools/list` Rug-Pull Pinning** | **Yes (SHA-256)** | No | No | No | No |
| **Live MCP CVE &amp; `MAL-*` Supply Chain** | **Yes (10 feeds)** | No | No | No | Partial (CSPM) |
| **Self-Improving Evasion Fuzzer (SecRSI)** | **Yes (built-in)** | No | No | No | No |
| **Zero Data Egress (Your Cloud)** | **Yes (CF/Vercel/K8s)** | Yes | No (3rd-party SaaS) | Yes | Partial |
| **Local `stdio` &amp; `mcp.json` Audit** | **Yes (`scan/stdio`)** | No | No | No | No |

</details>

---

## MASB at Enterprise Scale

<details open>
<summary><strong>Live Control Plane views (16-server MCP fleet, 0.02ms avg latency, real-time CVE blocks)</strong></summary>

<p align="center">
  <img src="brand/screenshots/01-enterprise-overview.png" alt="MASB Enterprise Overview: Live Topology, 0.03ms p95 Latency, and Real-Time CVE Impact" width="100%" />
</p>
<p align="center">
  <img src="brand/screenshots/02-enterprise-mcps.png" alt="MASB Enterprise MCP Fleet: Auto-Discovered Servers, Connected Agents, and Risk Ranking" width="100%" />
</p>
<p align="center">
  <img src="brand/screenshots/03-enterprise-intel.png" alt="MASB Threat Intel Center: 109 In-Memory Indicators, Active Campaigns, and Exposure Mapping" width="100%" />
</p>
<p align="center">
  <img src="brand/screenshots/04-enterprise-audit.png" alt="MASB Audit Log and SIEM: 0.02ms CVE/DLP Blocks, SCIM Offboarding, and Datadog/Splunk/Sentinel Streaming" width="100%" />
</p>

</details>

---

## Enterprise SSO and SCIM 2.0

The `/admin` Control Plane is server-gated with `HttpOnly; Secure; SameSite=Strict` signed session cookies, server-side `jti` revocation on logout, global `POST /api/admin/sessions/revoke-all`, 30-minute rolling idle timeout (8h hard max), 5-fail `429` brute-force lockout, canonical `PUBLIC_ORIGIN`, and optional `REQUIRE_ADMIN_MFA=true` (`amr` check).

<p align="center">
  <img src="https://img.shields.io/badge/Okta-09090B?style=for-the-badge&logo=okta&logoColor=007DC1" alt="Okta" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/Microsoft_Entra_ID-09090B?style=for-the-badge&logo=microsoftazure&logoColor=0078D4" alt="Microsoft Entra ID" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/Google_Workspace-09090B?style=for-the-badge&logo=google&logoColor=F4F4F0" alt="Google Workspace" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/GitHub-09090B?style=for-the-badge&logo=github&logoColor=F4F4F0" alt="GitHub" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/Cloudflare_Access-09090B?style=for-the-badge&logo=cloudflare&logoColor=F38020" alt="Cloudflare Access" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/Vercel_Passport-09090B?style=for-the-badge&logo=vercel&logoColor=F4F4F0" alt="Vercel Passport" height="34" />&nbsp;
  <img src="https://img.shields.io/badge/SCIM_2.0-09090B?style=for-the-badge&logo=openid&logoColor=00E599" alt="SCIM 2.0" height="34" />
</p>

---

## Verification and Documentation

```bash
npm run verify                                     # Typecheck + CLI + Rulepack + 27 tests + 40 OWASP + 200 attacks + 12 Anti-Swarm evals
npm run secrsi -- --fail-on-bypass                 # Run SecRSI adversarial mutation fuzzer (100/100, 0% FPR)
npm run eval:swarm                                 # Run 12-case ARTEX / Agent-Swarm defense eval suite
npm run intel:compile -- --live                    # Pull all 10 live threat-intel feeds with anomaly & freshness watchdog
```

| Guide | What's Inside |
| :--- | :--- |
| [**Deployment, SSO &amp; SCIM 2.0**](docs/DEPLOYMENT.md) | Cloudflare Workers, Vercel Edge, Okta, Entra ID, session hardening, and SIEM streaming |
| [**Architecture, SecRSI &amp; Latency**](docs/ARCHITECTURE.md) | 3-plane architecture, SecRSI closed loop, O(1) edge engine, SHA-256/Ed25519 rulepacks |
| [**Threat Intel &amp; Watchdog**](docs/THREAT_INTEL_AND_RULES.md) | Managed rule templates, OWASP MCP Taxonomy tags, Feed Freshness Watchdog |
| [**Dry-Run &amp; Sandbox**](docs/DRY_RUN_AND_SANDBOX.md) | Zero-risk rollout, Readiness Check, and zero-pollution attack simulator |
| [**Security &amp; Threat Model**](docs/SECURITY.md) | OWASP MCP Top 10 &amp; Taxonomy coverage, MASB-Only Mode, SSRF/DNS rebinding |
| [**Agent Skill (`skills/masb/SKILL.md`)**](skills/masb/SKILL.md) · [**`llms.txt`**](llms.txt) | Read-only agent skill and machine-readable endpoint manifest |
