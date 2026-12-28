#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-}"

echo "🏰 The Great Wall of MCP — Zero-Friction Cloudflare Deploy"

# 1. Authenticate via browser OAuth if not already logged in
if ! npx wrangler whoami >/dev/null 2>&1; then
  npx wrangler login
fi

# 2. Deploy Worker (with optional custom domain, e.g. wall.gavish.ai)
if [[ -n "$DOMAIN" ]]; then
  npx wrangler deploy --domains "$DOMAIN"
else
  npx wrangler deploy
fi

# 3. Generate & upload fail-closed secrets automatically (skip if already provided via env)
ADMIN_SECRET="${ADMIN_TOKEN:-$(node -e "console.log('gwm_adm_' + crypto.randomBytes(20).toString('hex'))")}"
PROXY_SECRET="${PROXY_API_KEY:-dev:$(node -e "console.log('gwm_prx_' + crypto.randomBytes(20).toString('hex'))")}"

printf '%s' "$ADMIN_SECRET" | npx wrangler secret put ADMIN_TOKEN >/dev/null
printf '%s' "$PROXY_SECRET" | npx wrangler secret put PROXY_API_KEY >/dev/null

echo ""
echo "✅ Deployed! Save these generated credentials (shown once):"
echo "   ADMIN_TOKEN:   $ADMIN_SECRET"
echo "   PROXY_API_KEY: $PROXY_SECRET"
if [[ -n "$DOMAIN" ]]; then
  echo "   Admin Panel:   https://$DOMAIN/admin"
fi
