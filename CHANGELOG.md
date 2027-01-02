# Changelog

All notable changes to **MASB (MCP Access Security Broker)** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.4.1] - 2027-01-02

### Changed
* **Unified Calm Daylight Design System (`src/ui/landingHtml.ts`, `src/ui/loginHtml.ts`, `src/ui/adminHtml.ts`):**
  * Replaced the multi-accent dark theme across the entire product (landing page, login page, and dashboard) with one calm, high-clarity daylight editorial palette (`#FAFAF8` paper, `#FFFFFF` cards, `#111113` ink primary actions, `#15803D` safe green, `#B91C1C` blocked crimson).
  * Simplified the landing page so anyone understands MASB in 3 seconds: centered plain-English hero ("A firewall for your AI agents."), 5-second interactive 3-node firewall visual (`Protected by MASB` vs `Without MASB`), 3-step `How it works`, matching daylight Control Plane screenshots (`For Humans`), and clean CLI visuals + copyable agent prompt (`For AI Agents`).
* **Expanded Live Threat-Intel Coverage (`scripts/compile-intel.ts`):**
  * Added `openclaw`, `langflow`, `ruflo`, `mcp-shell`, and `github.com/modelcontextprotocol/go-sdk` to the 30-minute live OSV/NVD/GHSA compiler with fair round-robin sampling (expanding live tracked CVEs from 63 to 111).

## [0.4.0] - 2027-01-02

### Added
* **Live Threat-Intel Sync for CLI (`cli/intel.ts`):**
  * `masb scan`, `masb check-skill`, `masb audit-deps`, and `masb safe-install` now automatically pull MASB's ongoing 30-minute updated threat-intel DB (with SHA-256 integrity verification, 30-minute local cache in `~/.masb/rulepack-cache.json`, and instant `--offline` fallback).
* **Deep Skill & Bundled Script Scanner (`cli/scan.ts`, `masb check-skill`):**
  * Scans both `SKILL.md` and all bundled executable scripts (`*.sh`, `*.py`, `*.js`, `*.ts`, `*.ps1`, `*.rb`) inside skill directories for `curl|sh` RCE backdoors (`SKILL-RCE-PIPE-SH`), obfuscated `base64`/`eval` staging (`SKILL-RCE-OBFUSCATED`), SSH/AWS/Keychain credential harvesting (`SKILL-CRED-HARVEST`), OOB webhooks (`SKILL-OOB-EXFIL`), hardcoded secrets (`DLP-*`), and live threat-intel IOC domains (`IOC-DOM:*`).
* **npm & Python Supply-Chain Guard (`cli/deps.ts`, `masb audit-deps`, `masb safe-install`):**
  * Audits `package.json`, `package-lock.json`, `requirements.txt`, `pyproject.toml`, `setup.py`, and npm install lifecycle hooks (`preinstall`, `install`, `postinstall`) against both MASB's live threat-intel DB and the keyless **OSV.dev** batch API (`MAL-*` malware + CVEs).
  * `masb safe-install <npm|pip|uv> <pkg...>` pre-flights packages before installation, blocks `MAL-*` malware and critical compromises, and runs npm installs with `--ignore-scripts` to neutralize malicious `postinstall` hooks.

### Verified
* `36/36` unit & integration tests (including 3 new v0.4.0 skill + npm/Python suites), `40/40` OWASP LLM Top 10 evals, `200/200` attacks stopped (`0.0%` FPR), and `16/16` anti-swarm evals.

## [0.3.2] - 2027-01-01

### Changed
* **Landing Page Upgrade (`src/ui/landingHtml.ts`, `brand/screenshots/`):**
  * Added clickable **npm badge** (`npm | masb-cli@0.3.2`) directly on the navbar.
  * Added **For Humans** interactive Control Plane screenshot gallery (`overview.png`, `mcps.png`, `intel.png`, `audit.png`) showcasing Live Protection Test, MCP Servers & Read-Only lock, 10-feed Threat Intel, and Audit Chain & Compliance.
  * Added **For AI Agents** interactive Swiss CLI terminal showcase (`masb scan`, `masb stdio --readonly`, `masb proxy`, `masb redteam`, `masb secrsi`, `masb lock --check`) with 1-click Copy Command and a copyable agent prompt box.
  * Fixed global CSP middleware in `src/app.ts` to preserve route-specific `Content-Security-Policy` headers (allowing GitHub raw screenshots on `GET /` while keeping `/admin` strictly locked to `'self' data:`).

## [0.3.1] - 2027-01-01

### Added
* **Human + AI Agent Landing Page (`GET /`, `src/ui/landingHtml.ts`):**
  * Replaced the bare login redirect on `GET /` with a public Swiss-editorial landing page (keeping `/admin` and `/admin/*` strictly server-side gated).
  * Added an interactive **Live Traffic & Attack Surface Visualizer** built as a single-canvas animated SVG with real-time packet flow (`With MASB` vs `Without MASB`) simulating Bash `.env` exfiltration, MCP tool rug-pulls, `--readonly` SQL mutations, Google A2A IMDS SSRF, and TLS-SNI domain fronting.
  * Added dual-audience quickstarts for humans (1-line CLI commands) and AI agents (JSON-LD `SoftwareApplication`, `<link rel="alternate" href="/llms.txt">`, and updated `/llms.txt` covering all `v0.3.x` MCP, A2A, `--readonly`, and `masb proxy` capabilities).

## [0.3.0] - 2027-01-01

### Added
* **1-Flag `--readonly` Mode (`cli/stdio.ts`, `src/engine/index.ts`, `src/ui/adminHtml.ts`):**
  * Lock any local stdio MCP server (`masb stdio --readonly -- <cmd>`) or remote upstream (1-click `Read-Only` toggle in `/admin/mcps`) to deterministically block mutating tool names (`create`, `write`, `update`, `delete`, `exec`, `flush`, `transfer`) and mutating SQL/Redis payloads (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `FLUSHALL`, `SET ROLE`) with `READONLY-MUTATION-BLOCKED` (`MCP02`).
* **Google A2A Proxy Protection (`/a2a/:upstreamId/*`, `src/engine/index.ts`, `src/app.ts`):**
  * Full Agent-to-Agent proxy alongside `/mcp/:upstreamId` with `/.well-known/agent.json` SSRF blocking (`A2A-SSRF-BLOCKED`), automatic CNSA 2.0 SHA-384 Agent Card pinning against silent rug-pulls (`A2A-CARD-DRIFT`), outbound DLP secret scrubbing, and CaMeL-style cross-agent taint blocking (`A2A-TAINT-BLOCKED`).
* **Local Bash & HTTP/TLS-SNI Egress Airlock (`masb proxy`, `cli/proxy.ts`):**
  * Local `HTTP_PROXY` / `HTTPS_PROXY` (`127.0.0.1:8788`) closing the bash bypass gap: scrubs leaked credentials on HTTP requests (`403` before bytes leave localhost), enforces `--allow` / `--block` domain policies and SSRF defense, and verifies TLS `ClientHello` SNI on `HTTPS CONNECT` without MITM certs (`EGRESS-SNI-MISMATCH` blocks domain fronting with 0 bytes sent upstream).
* **Broader Client Auto-Discovery (`cli/scan.ts`, `cli/sync.ts`, `cli/lock.ts`, `cli/wrap.ts`):**
  * Added zero-dependency TOML and JSON discovery for **Codex CLI** (`~/.codex/config.toml`), **OpenClaw** (`~/.openclaw/openclaw.json`), **Grok Build** (`.grok/config.toml`, `~/.grok/config.toml`), and **VS Code** user/workspace `mcp.json` configs.

### Verified
* `32/32` unit & integration tests (including 4 new v0.3.0 suites), `40/40` OWASP LLM Top 10 evals, `200/200` attacks stopped (`0.0%` FPR), and `16/16` anti-swarm evals.

## [0.2.9] - 2026-12-31

### Changed
* **Simplified Swiss-Minimalist Control Plane (`src/ui/adminHtml.ts`):**
  * Stripped color noise down to calm Carbon monochrome (`#09090B` / `#111114` / `#F4F4F0`) with Signal Orange (`#FF4D00`) reserved strictly for primary actions and quiet green/red dots for status.
  * Demoted header `Sync Intel` and idle `Lockdown: OFF` buttons so there is no visual competition with the primary CTA on screen.
  * Condensed `/admin/overview` into a single-screen layout: 4-metric stat strip, 1-click `Live Protection Test`, collapsible `Connect an AI client (1-line setup)`, clean 4-column `MCP Servers` table (`Protect` / `Pause`), and progressive disclosure (`Advanced telemetry & topology`) for topology SVG, HITL approvals, and session taint traces.

## [0.2.8] - 2026-12-31

### Added
* **NSA CNSA 2.0 Post-Quantum Cryptography (`src/crypto/pqc.ts`):**
  * **ML-KEM-1024 (FIPS 203)** + HKDF-SHA-384 + **AES-256-GCM** envelope sealing (`pqcSealEnvelope` / `pqcOpenEnvelope`).
  * **ML-DSA-87 (FIPS 204)** hybrid rulepack signature verification (`RULEPACK_PQC_PUBLIC_KEY`) alongside Ed25519.
  * **HMAC-SHA-384** session cookies (`pqc.` prefix with transparent read-fallback for legacy `v1` SHA-256 cookies).
  * Dual audit hash chain (`eventHash` + `eventHashSha384`) and `x-masb-signature-pqc: sha384=...` SIEM webhook signature header.
  * CNSA 2.0 cryptographic posture exposed on `GET /api/health` and `GET /api/admin/compliance-report`.
* **OIDC `nonce` Replay Protection:** Embeds a cryptographic `nonce` in the signed OAuth state cookie and enforces strict `id_token.nonce` verification on Okta, Microsoft Entra ID, Google, and generic OIDC callbacks (`401` on replay/mismatch).
* **Hashed Scoped Agent API Keys (`GET/POST/DELETE /api/admin/agent-keys`):** Generates show-once `masb_ak_<prefix>_<secret>` keys stored only as lookup prefix + SHA-384 hash, with per-key `allowedUpstreams` scoping (`403` outside scope), expiration, and instant revocation (`401`).
* **Transport & Rate-Limit Headers:** Emits `Strict-Transport-Security` (HSTS) on HTTPS requests and IETF `RateLimit-Limit`, `RateLimit-Remaining`, and `RateLimit-Reset` alongside `Retry-After` on `429` responses.
* **MITRE ATT&CK v20 + MITRE ATLAS Taxonomy:** Every rule family now maps to `mitreAttackId` and `mitreAtlasId` alongside `OWASP MCP01-MCP10` and `CWE`.
* **Git-Committable Lockfile (`masb lock`):** Pins local MCP configs into `masb.lock` with CNSA 2.0 SHA-384 + SHA-256 digests and provides `masb lock --check` as a CI/PR drift gate.
* **1-Click Compliance Report (`GET /api/admin/compliance-report`):** Exports live MCP inventory, risk posture, pin coverage, and telemetry mapped to NIST AI RMF 1.0, ISO/IEC 42001, EU AI Act, OWASP LLM/MCP Top 10, MITRE ATT&CK v20 + ATLAS, and NSA CNSA 2.0.

### Verified
* `28/28` unit & integration tests, `40/40` OWASP LLM Top 10 evals, `200/200` attacks stopped (`0.0%` FPR), `16/16` anti-swarm & log-poisoning evals, `5/5` torture tiers (`10,000` fuzz inputs, `p99=0.08ms`), and `100/100` SecRSI resilience.

## [0.2.7] - 2026-12-30

### Added
* **Log-Poisoning & AI-SOC Triage Evasion Defense (`LOG-INJECTION-ATTEMPT`, `CWE-117`, `MCP06`):**
  * Linear-time `detectLogInjection` and `sanitizeLogField` catch CRLF/ANSI log forging and AI-SOC prompt-injection pretexts in `User-Agent`, `X-Agent-Id`, MCP `clientInfo.name`, and tool names.
  * Strips control/newline characters before persisting or streaming to SIEM webhooks and attaches a server-authoritative `deterministicVerdict` envelope separated from `untrustedMetadata`.
* **Expanded Evals:** Added 4 log-poisoning scenarios to `evals/anti-swarm.eval.ts` (`16/16`) and 3 adversarial metadata mutations + 1 benign control to `cli/secrsi.ts` (`26/26` blocked, `0/9` FPR).

## [0.2.6] - 2026-12-29

### Changed
* **Full Swiss-Editorial CLI UX:** Upgraded every `masb` CLI command (`--help`, `deploy --cf`, `deploy --vercel`, `auth`, `doctor`, `status`, `why`, `scan`, `redteam`, `secrsi`, `sync`, `wrap`, `stdio`) with framed Swiss banners, animated geometric spinners (`◰ ◳ ◲ ◱`), aligned `swissKv` tables, badges, and `█░` risk meters.
* Cleanly degrades under `!isTTY`, `NO_COLOR`, and `--json`, and keeps `masb stdio` `stdout` 100% pure JSON-RPC by writing visuals strictly to `stderr`.

## [0.2.5] - 2026-12-29

### Added
* **Live Attack Lab in `/admin/overview`:** 1-click interactive test (`POST /api/admin/demo/live-attack`) that registers a real risky MCP server (`demo-malicious-mcp`), fires 4 live attacks (supply-chain CVE, secret exfil, IMDS SSRF, destructive SQL) through MASB, displays real-time `403` blocks, and cleans up in one click.
* **5-Tier Battle-Hardening Torture Suite (`npm run torture`):** Live TCP/HTTP/SSE conformance, 10,000-input ReDoS/property fuzzing, 32-way HITL race + hash-chain concurrency test, 200-case benign dev FPR corpus, and fail-closed chaos fault injection.
* **Threat-Intel Link Integrity Audit (`npm run audit:links`):** Verifies all curated advisory URLs against live sources; fixed broken Endor Labs slug and replaced stale references with primary OSV/GHSA/OWASP links.

### Fixed
* Added secret-safe `app.onError` handler so storage outages return a clean `500` without leaking internal errors.

## [0.2.4] - 2026-12-28

### Added
* **Anti-Swarm Defense Pack (ARTEX-ready):**
  * Autonomous scanner User-Agent & `artex-probe-*` payload blocking (`SWARM-PROBE-IOC`).
  * Out-of-band exfiltration sink blocking (`webhook.site`, `oast.fun`, `interact.sh`, `pipedream.net`, `requestbin.com`).
  * Silent bulk-read enumeration and error-burst `429` (`Retry-After: 900`) backoff.
  * Terse "boring" external `403` mode (full detail preserved in audit logs) and decoy honeypot tools (`HONEYPOT-TRIPWIRE`).
  * 12-case `evals/anti-swarm.eval.ts` suite wired into `npm run verify`.

## [0.2.3] - 2026-12-28

### Added
* **Operator Diagnostics CLI:** Added `masb doctor`, `masb status`, and `masb why <ruleId|cve|package|domain>` powered by the new `cli/ui.ts` Swiss visual library.
* **Feed Anomaly Guard:** Added `>8x` / `<1/8` feed spike/drop anomaly detection to `scripts/compile-intel.ts`.
* **Agent Skill:** Added read-only `skills/masb/SKILL.md` for coding agents.
* **Operator-First README:** Refactored `README.md` with scannable quickstarts and collapsible `<details>` reference sections.

## [0.2.2] - 2026-12-28

### Fixed
* **Idempotent Redeploys (`deploy --cf` / `deploy --vercel`):** Detects already-configured SSO providers and preserves existing `ADMIN_TOKEN`, `PROXY_API_KEY`, and SSO secrets on redeploy instead of re-running the auth wizard.

## [0.2.0] - 2026-12-28

### Added
* **MASB-Only Traffic Mode (Zero-Bypass):** Blocks unregistered `/mcp?target=` shadow MCPs, enforces Credential Custody by rejecting client-supplied upstream `Authorization` headers, stamps `x-masb-only` proof headers, and exports Cloudflare Gateway egress policies.
* **OWASP MCP Security Taxonomy & Feed Freshness Watchdog:** Tags every detection/audit event with `MCP01-MCP10`, weakness tags, and CWEs; tracks per-feed health on `/api/health`.
* **SecRSI v1 (`masb secrsi`):** Adversarial mutation fuzzer and bypass hunter with a `0.0%` false-positive gate (`100/100` resilience).
* **Hardened Admin Auth:** Server-side logout `jti` revocation, `revoke-all`, login brute-force `429`, 30-minute idle timeout, and optional Admin MFA (`amr`) enforcement.
* **Enterprise SSO & SCIM 2.0:** Okta, Microsoft Entra ID, GitHub, Google, Cloudflare Access, generic OIDC, and RFC 7643/7644 SCIM 2.0 instant offboarding revocation.

## [0.1.0] - 2026-12-27

### Added
* Initial public release of `masb-cli` on npm, GHCR (`ghcr.io/agavish/masb`), and Homebrew.
* Sub-millisecond edge MCP airlock for Cloudflare Workers, Vercel Edge, Docker, and local `masb stdio`.
* 10/10 OWASP LLM Top 10 (2025) defenses, HITL Approval Gate, Session Taint Graph, Unified LLM Gateway (`/v1/chat/completions`, `/v1/messages`), and automated multi-feed Threat-Intel compilation.
