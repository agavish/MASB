# AGENTS.md — Instructions for AI Coding Agents Working on MASB (MCP Access Security Broker)

**MASB (MCP Access Security Broker)** (`masb-cli`, `agavish/MASB`) is a sub-millisecond, zero-server-maintenance **Edge MCP & API Security Broker** built on pure Web Standards (TypeScript + Hono) for **Cloudflare Workers**, **Vercel Edge**, and **Docker / GHCR**, with built-in **Enterprise SSO (Okta, Microsoft Entra ID, Google, GitHub, OIDC)** and **RFC 7644 SCIM 2.0** provisioning.

Follow these invariants whenever modifying, extending, testing, or deploying this repository.

---

## 1. Non-Negotiable Architecture & Security Invariants

1. **Zero External Lookups on the Hot Path:** Never call OSV.dev, GitHub, Abuse.ch, or any external threat-intel API inline during `POST /mcp/:upstreamId`. All threat intelligence MUST be compiled out-of-band by [`scripts/compile-intel.ts`](scripts/compile-intel.ts) into `dist/rulepack.json` and indexed once per isolate in [`CompiledThreatIndex`](src/engine/index.ts).
2. **Pure Web Standards Runtime:** Everything under `src/` and `api/` MUST run on both Cloudflare Workers and Vercel Edge with **zero Node.js-only runtime imports** (`fs`, `child_process`, `net`, etc. are strictly limited to `scripts/` and `tests/`).
3. **Fail-Closed AuthN by Default:** Never allow unauthenticated access to `/api/admin/*` or `/mcp/:upstreamId` when `ADMIN_TOKEN` / `PROXY_API_KEY` are unset (except when `ALLOW_INSECURE_DEV=true` is explicitly set for local sandbox testing). Always compare tokens with constant-time [`timingSafeEqualStr`](src/engine/index.ts).
4. **Preserve Upstream OAuth (`X-MCP-Shield-Key`):** Proxy authentication MUST accept `X-MCP-Shield-Key` so client `Authorization: Bearer ...` tokens can pass through untouched to real upstream MCP servers (GitHub, Stripe, Linear). Never forward the proxy key upstream.
5. **Egress DLP/SSRF Always Runs:** Outbound DLP, SSRF (`isPrivateOrUnsafeUrl`, `redirect: 'manual'`), and malicious-domain checks on tool arguments MUST execute *even for allowlisted upstreams*. Always redact secrets **before** slicing previews for audit logs.
6. **Verify Remote Rulepacks Before Loading:** Never trust remote `THREAT_FEED_URL` payloads blindly. Always run [`verifyRulepackIntegrity`](src/engine/index.ts) (SHA-256 checksum + regex ReDoS safety checks) before persisting or compiling.
7. **Zero-Pollution Sandbox:** `POST /api/admin/simulate` MUST NEVER write synthetic simulation events into production audit logs or skew Overview KPIs / Readiness Checks.
8. **Zero Inline `onclick` in Admin UI:** Keep [`src/ui/adminHtml.ts`](src/ui/adminHtml.ts) free of inline `onclick="..."` event handlers (use `data-action` + delegated `addEventListener`) to prevent DOM XSS.

---

## 2. Repository Map

| Path | Role |
| :--- | :--- |
| `src/engine/index.ts` | `O(1)` `CompiledThreatIndex`, NFKC/JSON normalization, SSRF/DLP/CVE/Campaign/Reputation evaluators, canonical JSON hashing, rulepack integrity verifier |
| `src/app.ts` | Portable Hono Edge application: `/mcp/:upstreamId` proxy (POST/GET/DELETE, JSON-RPC batch + SSE inspection), `/api/admin/*`, `/api/health`, `/api/cron/sync-intel`, `/llms.txt`, `/favicon.svg` |
| `src/presets.ts` | 6 Managed Rule Templates + `strict` / `balanced` / `monitor` presets + default upstreams (`dry_run` by default for official upstreams) |
| `src/storage/store.ts` | Portable `ShieldStore` interface + `MemoryShieldStore` and `CloudflareKVShieldStore` |
| `src/adapters/cloudflare.ts` | Cloudflare Workers entrypoint with module-scope isolate caching + 15-min Cron Trigger |
| `api/index.ts` | Vercel Edge Function entrypoint |
| `src/ui/adminHtml.ts` | Embedded 5-tab Control Plane UI (Overview + Readiness, Rule Templates + Sandbox Simulator, Upstreams & Pins, Threat Intel DB, Audit Log) |
| `intel/curated-threats.json` | Source threat-intel database (CVEs, compromised packages, C2 domains, developer trust scores, campaigns, poisoning & DLP patterns) |
| `scripts/compile-intel.ts` | Out-of-band compiler generating `dist/rulepack.json` and `src/data/rulepack.generated.ts` |
| `tests/firewall.test.ts` | Latency benchmark (<2ms p95 over 500 evals) + red-team bypass, dry-run, SSE rug-pull, and auth tests |
| `brand/` & `BRANDING.md` | Visual identity kit (cover, logo, icon, SVG favicon, design tokens) |

---

## 3. Standard Agent Commands

```bash
# Install dependencies
npm install

# Full verification (REQUIRED before concluding any change)
npm run verify
# Runs: tsc --noEmit && node --experimental-strip-types scripts/compile-intel.ts && node --experimental-strip-types --test tests/firewall.test.ts

# Recompile Threat-Intel Rulepack with optional live CISA KEV enrichment
node --experimental-strip-types scripts/compile-intel.ts --live

# Deploy to Cloudflare Workers (creates SHIELD_KV if needed)
./scripts/deploy-cf.sh
```

---

## 4. Common Agent Workflows

### Adding a New CVE, Compromised Package, or Campaign
1. Edit [`intel/curated-threats.json`](intel/curated-threats.json) (keep regexes linear-time, no nested quantifiers).
2. Run `npm run intel:compile` to regenerate `dist/rulepack.json` and `src/data/rulepack.generated.ts`.
3. Add a targeted test case in [`tests/firewall.test.ts`](tests/firewall.test.ts).
4. Run `npm run verify` and confirm exit code `0`.

### Connecting an Agent Client to a Deployed Instance
Route remote MCP servers through `/mcp/<upstreamId>` using `X-MCP-Shield-Key` for firewall auth and `Authorization` for upstream OAuth:
```json
{
  "mcpServers": {
    "github": {
      "url": "https://masb.yourdomain.ai/mcp/github-mcp",
      "headers": {
        "X-MCP-Shield-Key": "<PROXY_API_KEY>",
        "Authorization": "Bearer <UPSTREAM_OAUTH_TOKEN>"
      }
    }
  }
}
```
