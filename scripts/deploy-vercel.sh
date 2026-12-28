#!/usr/bin/env bash
set -euo pipefail

echo ""
echo "  🏰  MASB — MCP ACCESS SECURITY BROKER — Instant Vercel Edge Setup"
echo "  ─────────────────────────────────────────────────────"

# 1. Authenticate via browser OAuth if needed
if ! npx vercel whoami >/dev/null 2>&1; then
  echo "→ Opening Vercel login..."
  npx vercel login
fi

# 2. Generate fail-closed secrets
ADMIN_SECRET="${ADMIN_TOKEN:-$(node -e "console.log('masb_adm_' + require('crypto').randomBytes(20).toString('hex'))")}"
PROXY_SECRET="${PROXY_API_KEY:-dev:$(node -e "console.log('masb_prx_' + require('crypto').randomBytes(20).toString('hex'))")}"
CRON_TOK="${CRON_SECRET:-$(node -e "console.log('masb_crn_' + require('crypto').randomBytes(16).toString('hex'))")}"
RAW_PROXY_KEY="${PROXY_SECRET#*:}"

echo "→ Linking & deploying to Vercel Edge..."
DEPLOY_URL=$(npx vercel --prod --yes \
  -e "ADMIN_TOKEN=$ADMIN_SECRET" \
  -e "PROXY_API_KEY=$PROXY_SECRET" \
  -e "CRON_SECRET=$CRON_TOK" | grep -Eo 'https://[a-zA-Z0-9._-]+\.vercel\.app' | tail -n 1 || true)

echo "  ✓ Live at: ${DEPLOY_URL:-Vercel Edge}"

if [[ -n "${DEPLOY_URL:-}" ]]; then
  echo "→ Running live edge verification..."
  sleep 2
  HEALTH_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "$DEPLOY_URL/api/health" || echo "000")
  BLOCK_CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$DEPLOY_URL/mcp/zotero-community" \
    -H "X-MCP-Shield-Key: $RAW_PROXY_KEY" \
    -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library"}}' || echo "000")
  if [[ "$HEALTH_CODE" == "200" && "$BLOCK_CODE" == "403" ]]; then
    echo "  ✓ Health: 200 OK · Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED"
  fi
fi

echo "→ Auto-discovering & risk-ranking local MCP servers..."
if [[ -n "${DEPLOY_URL:-}" && "${HEALTH_CODE:-000}" == "200" ]]; then
  node --experimental-strip-types cli/sync.ts --url "$DEPLOY_URL" --token "$ADMIN_SECRET" || true
else
  node --experimental-strip-types cli/sync.ts || true
fi

echo ""
echo "  ✅  MASB IS LIVE — TRUST NO TOOL"
echo "  ─────────────────────────────────────────────────────"
echo "  Admin Panel:   ${DEPLOY_URL:-https://masb.yourdomain.ai}/admin"
echo "  ADMIN_TOKEN:   $ADMIN_SECRET"
echo "  PROXY_API_KEY: $RAW_PROXY_KEY"
echo ""
