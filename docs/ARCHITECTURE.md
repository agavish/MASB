# Architecture — MASB (MCP Access Security Broker)

MASB (MCP Access Security Broker) is split into **two decoupled planes** so that live AI agent traffic never pays the latency or reliability cost of external threat-intelligence API calls.

```
┌─────────────────────────────────────────────────────────────────────────┐
│  PLANE 1: OUT-OF-BAND THREAT-INTEL COMPILER (GitHub Actions / Cron)     │
│  intel/curated-threats.json + live feeds (CISA KEV, OSV, Abuse.ch)      │
│    └─► scripts/compile-intel.ts ──► SHA-256 verified dist/rulepack.json │
└─────────────────────────────────┬───────────────────────────────────────┘
                                  ▼ (synced every 15m into KV / Edge RAM)
┌─────────────────────────────────────────────────────────────────────────┐
│  PLANE 2: SUB-MILLISECOND EDGE RUNTIME (Cloudflare Workers / Vercel)    │
│                                                                         │
│  AI Agent ──► [1. Fail-Closed Auth (X-MCP-Shield-Key, constant-time)]   │
│               [2. Isolate-Cached CompiledThreatIndex (<0.05ms)]         │
│                   • O(1) CVE & compromised-package Maps                 │
│                   • Parent-suffix malicious domain lookup               │
│                   • Developer reputation threshold gate                 │
│                   • NFKC/JSON-decoded DLP & SSRF guard                  │
│               [3. Verdict]                                              │
│                   • BLOCK (enforce) ──► JSON-RPC -32001 + exact reason  │
│                   • WOULD_BLOCK (dry_run) ──► Forward + shadow headers  │
│                   • ALLOW ──► Forward (redirect: manual, 15s timeout)   │
│               [4. Inbound Response Inspection (JSON & SSE frames)]      │
│                   • Tool-poisoning & indirect prompt-injection scan     │
│                   • Canonical SHA-256 tools/list rug-pull pinning       │
│               [5. Async Audit & Webhook Sink via ctx.waitUntil() (0ms)] │
└─────────────────────────────────────────────────────────────────────────┘
```

## Key Design Decisions

1. **Module-Scope Isolate Caching (`src/adapters/cloudflare.ts`):**
   - The Hono router and `CompiledThreatIndex` (Maps, Sets, precompiled RegExps) are hoisted to module scope with a 30-second rulepack version TTL check. Warm edge requests perform **zero** `JSON.parse()` or `RegExp` allocations.
2. **Pure Web Standards Core (`src/`):**
   - Only one runtime dependency (`hono`). Uses Web Standard `fetch`, `Headers`, `crypto.subtle`, and `AbortSignal.timeout()` so the exact same code runs on Cloudflare Workers and Vercel Edge.
3. **Storage Abstraction (`src/storage/store.ts`):**
   - `ShieldStore` decouples policy, rulepack, tool manifest pins, and audit events from the underlying platform (`CloudflareKVShieldStore` on Workers, `MemoryShieldStore` for tests/sandbox, plus optional `AUDIT_WEBHOOK_URL` for SIEM/Slack streaming).
4. **Canonical Rug-Pull Pinning (`canonicalizeJson`):**
   - Recursively sorts object keys inside `tools/list` (`name`, `description`, `inputSchema`) before SHA-256 hashing so harmless JSON key reordering from SaaS upstreams never triggers false-positive drift alerts.
