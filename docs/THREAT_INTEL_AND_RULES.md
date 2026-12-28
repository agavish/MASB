# Threat-Intel Database & Managed Rule Templates

## 1. The 6 Predefined Managed Rule Templates

Configure globally via Presets (`strict`, `balanced`, `monitor`) or tune individually (`block`, `log`, `off`):

| Template ID | What It Protects Against | Balanced Default |
| :--- | :--- | :--- |
| `mcp_cve_shield` | Known MCP & library CVEs and CISA KEV advisories (`CVE-2026-59822`, `CVE-2025-6514`, `CVE-2025-49596`, `CVE-2026-33032`, etc.) | `block` |
| `threat_campaigns` | Compromised packages (`zotero-mcp-server@0.18.1`, `postmark-mcp`), active campaigns (`LeaderboardCoup`), and C2/exfil domains in upstream URLs or tool arguments | `block` |
| `developer_domain_reputation` | Compromised/malicious maintainers and developers below `reputationThreshold` (default `40/100`) | `block` |
| `tool_integrity_rugpull` | Hidden prompt injections in `tools/list` descriptions + canonical SHA-256 manifest pinning to detect silent mid-session rug-pulls (JSON & SSE) | `block` |
| `outbound_dlp_ssrf` | Outbound API keys, GitHub/AWS/Stripe secrets, PEM keys, JWTs (`DLP-001`..`DLP-006`) + SSRF (`localhost.`, IPv6/IPv4 literals, cloud metadata, HTTP redirects) | `block` |
| `response_injection_guard` | Indirect prompt-injection payloads inside upstream `tools/call` responses | `log` |

## 2. Extending the Threat-Intel DB

Edit [`intel/curated-threats.json`](../intel/curated-threats.json) and run:
```bash
npm run intel:compile
# Or enrich with live CISA KEV data:
node --experimental-strip-types scripts/compile-intel.ts --live
```
This outputs:
1. `dist/rulepack.json`: Compact, SHA-256-checksummed bundle pulled by edge cron jobs.
2. `src/data/rulepack.generated.ts`: Embedded fallback so the firewall keeps enforcing even if the remote feed is unreachable.

## 3. Rulepack Integrity Verification
Before loading any remote rulepack, `verifyRulepackIntegrity()` checks:
* Schema version (`1.0`) and required arrays
* Constant-time SHA-256 digest match over the rulepack body
* Regex length cap (`<= 260` chars), syntax validity, and rejection of nested quantifiers (ReDoS protection)

## 4. Scoped Exclusions
Instead of disabling a rule globally, narrow exclusions can be added via `PUT /api/admin/policy` under `exclusions`:
```json
{
  "exclusions": [
    {
      "id": "exc-github-tests",
      "upstreamId": "github-mcp",
      "ruleId": "POISON-001",
      "toolName": "get_file_contents",
      "reason": "Security test fixtures contain prompt-injection strings",
      "createdAt": "2026-12-27T00:00:00Z",
      "expiresAt": "2027-01-27T00:00:00Z"
    }
  ]
}
```

## 5. Feed Freshness Watchdog & OWASP MCP Security Taxonomy
- **Zero Silent Blind Spots (`intelWatchdog`):** `scripts/compile-intel.ts` records per-feed `feedHealth` (`status`, `lastSuccessAt`, `consecutiveFailures`, `indicatorCount`) inside every signed rulepack. `GET /api/health` exposes `intelWatchdog` (`healthy` / `degraded` / `stale`), and `/api/cron/sync-intel` emits an `INTEL-FEED-STALE` audit event and SIEM webhook if any upstream feed fails 2+ consecutive sync cycles or rulepack age exceeds 180 minutes.
- **OWASP MCP Security Taxonomy Tagging:** Every `RuleMatch` on blocked JSON-RPC responses, audit logs, and SIEM webhooks includes `taxonomy: { owaspMcpId, weaknessTag, cweId }` aligned with [`OWASP/MCP-Taxonomy`](https://github.com/OWASP/MCP-Taxonomy) (for example `MCP01 / TOKEN-LEAK / CWE-798`, `MCP05 / SSRF / CWE-918`, `MCP05 / INJ-CMD / CWE-78`, `MCP10 / X-TENANT / CWE-200`).
