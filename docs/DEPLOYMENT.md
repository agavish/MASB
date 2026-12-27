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
   - **Admin Auth (pick SSO or Token):**
     - *Cloudflare Access SSO (Recommended):* `CF_ACCESS_TEAM_DOMAIN` (`https://<team>.cloudflareaccess.com`), `CF_ACCESS_AUD`, and optional `ADMIN_ALLOWED_EMAILS` (`adam@company.com,sec@company.com`).
     - *Portable OIDC SSO (Okta / Auth0 / Clerk / Google):* `OIDC_JWKS_URL`, `OIDC_AUDIENCE`, `OIDC_ISSUER`, `ADMIN_ALLOWED_EMAILS`.
     - *Or Static / Dual-Key Token:* `ADMIN_TOKEN` (supports comma-separated dual keys for zero-downtime rotation).
   - **Proxy Data Plane Auth:** `PROXY_API_KEY` — supports named per-agent keys (`adam-laptop:key1,ci-runner:key2`) for verified caller attribution in audit logs, or plain comma-separated keys.
   - `AUDIT_WEBHOOK_URL` *(optional)* — Slack/Discord/SIEM webhook for real-time `block` and `RUGPULL-DRIFT` alerts.

> **Fail-Closed Default:** If no admin auth (`CF_ACCESS_*`, `OIDC_*`, or `ADMIN_TOKEN`) or `PROXY_API_KEY` is configured, the Worker returns `503` by default. For a temporary open sandbox only, set `ALLOW_INSECURE_DEV=true`.

---

## 2. Deploy on Vercel Edge (Full Parity with Upstash / Vercel KV + OIDC SSO)

```bash
npm install
# Persistent multi-region storage (atomic LPUSH/LTRIM audit log + policy + rug-pull pins)
vercel env add UPSTASH_REDIS_REST_URL    # or KV_REST_API_URL
vercel env add UPSTASH_REDIS_REST_TOKEN  # or KV_REST_API_TOKEN

# Admin Auth (Vercel/Okta/Auth0/Clerk OIDC SSO or ADMIN_TOKEN)
vercel env add OIDC_JWKS_URL
vercel env add OIDC_AUDIENCE
vercel env add OIDC_ISSUER
vercel env add ADMIN_ALLOWED_EMAILS

# Proxy Auth (supports named keys: "adam:key1,ci-bot:key2") & Cron Secret
vercel env add PROXY_API_KEY
vercel env add CRON_SECRET

npm run deploy:vercel
```
`vercel.json` routes all requests to `api/index.ts` (Edge Runtime), persists state via `UpstashRestShieldStore`, verifies RS256 OIDC JWTs (`x-vercel-oidc-token` or `Authorization: Bearer <jwt>`), and schedules `/api/cron/sync-intel` every 15 minutes (authenticated via `CRON_SECRET`).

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
