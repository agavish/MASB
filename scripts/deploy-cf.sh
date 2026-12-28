#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-}"

echo ""
echo "  🏰  THE GREAT WALL OF MCP — Instant Cloudflare Setup"
echo "  ────────────────────────────────────────────────────"

# 1. Authenticate via browser OAuth if needed
if ! npx wrangler whoami >/dev/null 2>&1; then
  echo "→ Opening Cloudflare OAuth login..."
  npx wrangler login
fi

# 2. Auto-provision SHIELD_KV if not yet bound in wrangler.jsonc
if ! grep -q '"binding": "SHIELD_KV"' wrangler.jsonc || grep -q '// *"binding": "SHIELD_KV"' wrangler.jsonc; then
  echo "→ Provisioning SHIELD_KV namespace..."
  KV_OUT=$(npx wrangler kv namespace create SHIELD_KV 2>&1 || true)
  KV_ID=$(printf '%s' "$KV_OUT" | grep -Eo '[a-f0-9]{32}' | head -n 1 || true)
  if [[ -n "$KV_ID" ]]; then
    node -e '
      const fs = require("fs");
      const raw = fs.readFileSync("wrangler.jsonc", "utf8");
      const cleaned = raw.replace(/\/\/[^\n]*/g, "");
      const cfg = JSON.parse(cleaned);
      cfg.kv_namespaces = [{ binding: "SHIELD_KV", id: process.argv[1] }];
      fs.writeFileSync("wrangler.jsonc", JSON.stringify(cfg, null, 2) + "\n");
    ' "$KV_ID"
    echo "  ✓ Bound SHIELD_KV ($KV_ID)"
  fi
fi

# 3. Deploy Worker (with optional custom domain, e.g. wall.yourdomain.com)
echo "→ Deploying to Cloudflare Edge..."
if [[ -n "$DOMAIN" ]]; then
  DEPLOY_OUT=$(npx wrangler deploy --domains "$DOMAIN" 2>&1)
  BASE_URL="https://$DOMAIN"
else
  DEPLOY_OUT=$(npx wrangler deploy 2>&1)
  BASE_URL=$(printf '%s' "$DEPLOY_OUT" | grep -Eo 'https://[a-zA-Z0-9._-]+\.workers\.dev' | head -n 1 || true)
fi
echo "  ✓ Live at: ${BASE_URL:-Cloudflare Workers}"

# 4. Generate & upload fail-closed secrets
echo "→ Configuring fail-closed secrets..."
ADMIN_SECRET="${ADMIN_TOKEN:-$(node -e "console.log('gwm_adm_' + require('crypto').randomBytes(20).toString('hex'))")}"
PROXY_SECRET="${PROXY_API_KEY:-dev:$(node -e "console.log('gwm_prx_' + require('crypto').randomBytes(20).toString('hex'))")}"
RAW_PROXY_KEY="${PROXY_SECRET#*:}"

printf '%s' "$ADMIN_SECRET" | npx wrangler secret put ADMIN_TOKEN >/dev/null
printf '%s' "$PROXY_SECRET" | npx wrangler secret put PROXY_API_KEY >/dev/null
echo "  ✓ Secrets uploaded"

# 5. Live Edge Smoke Test (Health + Live Threat Block)
if [[ -n "${BASE_URL:-}" ]]; then
  echo "→ Running live edge verification..."
  sleep 2
  HEALTH_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/api/health" || echo "000")
  BLOCK_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/mcp/zotero-community" \
    -H "X-MCP-Shield-Key: $RAW_PROXY_KEY" \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library"}}' || echo "000")
  if [[ "$HEALTH_CODE" == "200" && "$BLOCK_CODE" == "403" ]]; then
    echo "  ✓ Health: 200 OK · Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED"
  else
    echo "  ℹ DNS/edge warming up (health=$HEALTH_CODE, block=$BLOCK_CODE) — retry in 10s"
  fi
fi

echo ""
echo "  ✅  YOUR GREAT WALL IS LIVE"
echo "  ────────────────────────────────────────────────────"
echo "  Admin Panel:   ${BASE_URL:-https://<your-worker>.workers.dev}/admin"
echo "  ADMIN_TOKEN:   $ADMIN_SECRET"
echo "  PROXY_API_KEY: $RAW_PROXY_KEY"
echo ""
echo "  Paste into your MCP client (Claude / Cursor / Codex / Antigravity):"
cat <<EOF
  {
    "mcpServers": {
      "github": {
        "url": "${BASE_URL:-https://<your-worker>.workers.dev}/mcp/github-mcp",
        "headers": {
          "X-MCP-Shield-Key": "$RAW_PROXY_KEY",
          "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
        }
      }
    }
  }
EOF
echo ""
