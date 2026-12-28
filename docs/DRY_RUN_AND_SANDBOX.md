# Dry-Run Mode, Readiness Check & Sandboxing Guide

The #1 reason teams disable firewalls is premature blocking on day 1. **MASB (MCP Access Security Broker)** solves this with a 4-stage trust pipeline.

## 1. Per-Upstream `dry_run` Mode (Default for New Upstreams)
When you register a new upstream in `/admin`, it starts in **`dry_run`** mode:
* Every MCP call is **forwarded untouched** to the upstream (zero workflow breakage).
* The firewall runs full policy inspection in parallel and attaches diagnostic headers:
  * `X-MCP-Shield-Mode: dry_run`
  * `X-MCP-Shield-Verdict: would_block` (or `allow`)
  * `X-MCP-Shield-Would-Block: true`
  * `X-MCP-Shield-Latency-Ms: 0.04`
* `would_block` hits are logged in the Audit Log separately from enforced blocks.
* **Emergency Lockdown** is the only control that overrides `dry_run` during an active incident.

## 2. Deployment Readiness Check
On the **Overview** tab in `/admin` (or `GET /api/admin/overview`), each `dry_run` upstream displays a **Readiness Card** classifying `would_block` events into:
* **Confirmed Risks:** CVEs, CISA KEVs, compromised packages, C2 domains, DLP secret leaks, SSRF, or `RUGPULL-DRIFT`.
* **Likely False Positives:** Repeated heuristic prompt-injection matches on benign tools.

Once an upstream shows **0 likely false positives** (or you've added narrow scoped exclusions), click **Promote to Enforce**. Enforcement is always an explicit human decision.

## 3. Zero-Pollution Sandbox Simulator
Use **Rule Templates → Zero-Pollution Sandbox Simulator** (`POST /api/admin/simulate`) to test any upstream URL, package/version, developer handle, mode (`enforce` vs. `dry_run`), or JSON-RPC payload:
* Runs the exact production `CompiledThreatIndex` in `<1ms` with zero outbound network calls.
* **Never writes to production audit logs** and never distorts Overview KPIs or Readiness metrics.

## 4. Local & Preview Sandboxing
* **Unit + Red-Team Suite (`npm run verify`):** Runs TypeScript checks, compiles the Threat-Intel Rulepack, and executes latency, SSRF, Unicode DLP evasion, JSON-RPC batch, SSE rug-pull, and auth tests in <250ms.
* **Cloudflare Worker Previews (`wrangler preview`):** Deploy any PR to an isolated preview URL bound to a staging KV namespace before rolling out to production with Cloudflare Gradual Deployments.
