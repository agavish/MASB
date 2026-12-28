# Architecture: MASB (MCP Access Security Broker)

MASB (MCP Access Security Broker) is split into **three decoupled planes** so that live AI agent traffic stays under `~0.02ms` while threat intelligence and adversarial hardening improve continuously out-of-band.

![MASB 3-Plane Architecture with SecRSI](../brand/how-it-works.svg)

```
┌────────────────────────────────────────┐   ┌────────────────────────────────────────┐
│ PLANE 1A: LIVE THREAT INTEL (30m sync) │   │ PLANE 1B: SecRSI (Nightly + CLI)       │
│ Google OSV · OpenSSF MAL · deps.dev    │   │ 1. MUTATE: 23+ adversarial fuzzers     │
│ GHSA · CISA KEV · ATLAS · CF 1.1.1.2   │   │ 2. BLIND GATE: strictly better, 0% FPR │
│ -> SHA-256 + Ed25519 dist/rulepack.json│   │ 3. PROMOTE: sign & push to Edge RAM    │
└──────────────────┬─────────────────────┘   └──────────────────┬─────────────────────┘
                   │ SHA-256 + Ed25519                          │ Strictly better rules
                   ▼                                            ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ PLANE 2: SUB-MILLISECOND EDGE AIRLOCK (Cloudflare Workers / Vercel Edge / Docker)   │
│                                                                                     │
│ AI Agent -> [1. Fail-Closed Auth (X-MASB-Key or OIDC JWT, constant-time)]           │
│             [2. Isolate-Cached CompiledThreatIndex (~0.02ms, O(1) RAM)]             │
│                 * Auto-Discover MCP/LLM + Live Risk Score (0-100)                   │
│                 * O(1) CVE, MAL-* malware, C2 domain & dev-trust Maps               │
│                 * Unicode/homoglyph/bidi/Base64/URL-normalized DLP, SSRF & SQL      │
│                 * Session Taint Graph, HITL SHA-256 Approval & Token Budgets        │
│             [3. Verdict]                                                            │
│                 * BLOCK (enforce) -> JSON-RPC -32001 + exact CVE / OWASP rule       │
│                 * WOULD_BLOCK (dry_run) -> Forward + shadow headers                 │
│                 * ALLOW -> Forward (redirect: manual, 15s timeout, OAuth untouched) │
│             [4. Inbound Response Inspection (JSON & SSE frames)]                    │
│                 * Tool-poisoning & indirect prompt-injection scan                   │
│                 * Canonical SHA-256 tools/list rug-pull pinning                     │
└───────────────────────────────────────┬─────────────────────────────────────────────┘
                                        │ waitUntil() (0ms added latency)
                                        ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ PLANE 3: ASYNC AUDIT LOG, CONTROL PLANE (/admin) & SIEM                             │
│ * Hash-chained tamper-evident NDJSON (seq, prevHash, eventHash)                     │
│ * Server-gated SSO (Okta, Entra, Google, GitHub, CF Access, OIDC) + SCIM 2.0        │
│ * Real-time HMAC webhooks -> Datadog / Splunk / Sentinel                            │
│ * Feedback Rail -> Production anomalies & misses feed back into Plane 1B (SecRSI)   │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

1. **SecRSI Closed-Loop Self-Improvement (`cli/secrsi.ts`, `.github/workflows/secrsi.yml`):**
   - Static rules rot as attackers adopt Unicode confusables, bidi controls, Base64/URL wrappers, SQL comment splitting, and vendor-specific tool aliases.
   - SecRSI runs nightly at `03:30 UTC` (and locally via `npx masb-cli secrsi --fail-on-bypass`) to mutate known attacks against the live detector. Any candidate fix must pass the **Blind "Just Better" Gate**: higher block rate, `0.0%` false positives on benign developer controls, linear-time ReDoS safety, and `<1ms` p95 latency.
2. **Module-Scope Isolate Caching (`src/adapters/cloudflare.ts`, `api/index.ts`):**
   - Both the Hono app router and `CompiledThreatIndex` (Maps, Sets, precompiled RegExps) are memoized at module scope with a 30-second rulepack version TTL check. Warm edge requests perform **zero** `JSON.parse()` or `RegExp` allocations.
3. **Pure Web Standards Core (`src/`):**
   - Minimal runtime dependencies (`hono`). Uses Web Standard `fetch`, `Headers`, `crypto.subtle`, and `AbortSignal.timeout()` so the exact same engine runs on Cloudflare Workers, Vercel Edge, and the compiled Node/Docker container (`dist/node.mjs`).
4. **Unified `ShieldStore` Abstraction (`src/storage/store.ts`, `src/storage/upstash.ts`):**
   - Decouples policy, rulepack, tool manifest pins, serialized hash-chained audit logs, and TTL security state (`getState`/`setState`/`deleteState` for session `jti` revocation, login rate limits, HITL approvals, and session taint) across Cloudflare KV, Upstash Redis / Vercel KV, and in-memory test stores.
5. **Canonical Rug-Pull Pinning (`canonicalizeJson`):**
   - Recursively sorts object keys inside `tools/list` (`name`, `description`, `inputSchema`) before SHA-256 hashing so harmless JSON key reordering from SaaS upstreams never triggers false-positive drift alerts.
