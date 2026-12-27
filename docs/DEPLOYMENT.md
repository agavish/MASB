# Deployment & MCP Client Setup Guide

## 1. Deploy on Cloudflare Workers (Recommended)

### Option A: 1-Command CLI Script
```bash
npm install
./scripts/deploy-cf.sh
```
The script verifies tests, creates the `SHIELD_KV` namespace if not yet configured, updates `wrangler.jsonc`, and runs `wrangler deploy`.

### Option B: Cloudflare Workers Builds (Git Integration)
1. Push this repo to GitHub.
2. In **Cloudflare Dashboard → Workers & Pages → Create → Connect to Git**, select `great-wall-of-mcp`.
3. Create a KV namespace named `SHIELD_KV` and bind it in `wrangler.jsonc`.
4. Add production secrets in **Settings → Variables & Secrets**:
   - `ADMIN_TOKEN` — Bearer token for `/admin` and `/api/admin/*` (supports comma-separated dual keys for zero-downtime rotation, e.g. `old_token,new_token`).
   - `PROXY_API_KEY` — Key for `X-MCP-Shield-Key` on `/mcp/:upstreamId` (supports comma-separated dual keys).
   - `AUDIT_WEBHOOK_URL` *(optional)* — Slack/Discord/SIEM webhook for real-time `block` and `RUGPULL-DRIFT` alerts.

> **Fail-Closed Default:** If `ADMIN_TOKEN` or `PROXY_API_KEY` are unset, the Worker returns `503` by default. For a temporary open sandbox only, set `ALLOW_INSECURE_DEV=true`.

---

## 2. Deploy on Vercel Edge

```bash
npm install
vercel env add ADMIN_TOKEN
vercel env add PROXY_API_KEY
vercel env add CRON_SECRET
npm run deploy:vercel
```
`vercel.json` routes all requests to `api/index.ts` (Edge Runtime) and schedules `/api/cron/sync-intel` every 15 minutes (authenticated via `CRON_SECRET`).

---

## 3. Connect Your AI Agent / MCP Client

Use `X-MCP-Shield-Key` for firewall authentication so your upstream OAuth `Authorization: Bearer ...` header passes through untouched.

### Claude Code / Cursor / Windsurf / Antigravity (`mcp.json`)
```json
{
  "mcpServers": {
    "github": {
      "url": "https://great-wall-of-mcp.<your-subdomain>.workers.dev/mcp/github-mcp",
      "headers": {
        "X-MCP-Shield-Key": "YOUR_PROXY_API_KEY",
        "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
      }
    }
  }
}
```

### Verify Health & Live Block
```bash
# Check health & Threat-Intel freshness
curl https://great-wall-of-mcp.<your-subdomain>.workers.dev/api/health

# Test live block against demo compromised upstream (zotero-community)
curl -X POST https://great-wall-of-mcp.<your-subdomain>.workers.dev/mcp/zotero-community \
  -H "X-MCP-Shield-Key: YOUR_PROXY_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library"}}'
```
