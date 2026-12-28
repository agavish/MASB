# Deployment & SOC / SIEM Guide

## 1. Cloudflare Workers (Recommended)

```bash
npm i && npm run setup:cf -- masb.yourdomain.ai
```
Auto-logs in, binds `SHIELD_KV`, uploads `ADMIN_TOKEN` + `PROXY_API_KEY`, discovers &amp; risk-ranks local MCPs, and runs a live smoke test.

**SSO (Optional):** Set `CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD` (or `OIDC_JWKS_URL` + `OIDC_AUDIENCE` + `OIDC_ISSUER`) and `ADMIN_ALLOWED_EMAILS` in **Cloudflare Dashboard → Settings → Variables & Secrets**.

---

## 2. Vercel Edge

```bash
npm i && npm run setup:vercel
```
For persistent multi-region state, bind `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` (or Vercel KV). `vercel.json` schedules `/api/cron/sync-intel` every 15 minutes (`CRON_SECRET`).

---

## 3. Connect Agents (Zero-Config Auto-Discovery)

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
*(Legacy `X-MCP-Shield-Key` is also accepted for backwards compatibility.)*

---

## 4. Stream Audit Logs to SOC / SIEM (Zero-Agent)

1. **Real-Time Webhook Push (0ms overhead):** Set `AUDIT_WEBHOOK_URL` (Datadog HTTP Logs, Splunk HEC, Slack, PagerDuty). MASB ships `block` and `RUGPULL-DRIFT` events asynchronously via `waitUntil()`.
2. **Incremental Cursor Pull (NDJSON):** Poll from Panther, Tines, Microsoft Sentinel, or cron:
   ```bash
   curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" \
     "https://masb.yourdomain.ai/api/admin/audit/export?format=ndjson&since=2026-12-28T00:00:00Z"
   ```
3. **Native Cloud Log Drain:** Enable **Cloudflare Logpush** or **Vercel Log Drains** to stream directly to S3, Datadog, Splunk, or Google SecOps with zero code.
