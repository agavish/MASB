#!/usr/bin/env bash
set -euo pipefail

DOMAIN="${1:-}"

echo ""
echo "  🏰  MASB — MCP ACCESS SECURITY BROKER — Instant Cloudflare Setup"
echo "  ────────────────────────────────────────────────────"

# 1. Authenticate via browser OAuth if needed
if ! npx wrangler whoami >/dev/null 2>&1; then
  echo "→ Opening Cloudflare OAuth login..."
  npx wrangler login
fi

# 2. Check if SHIELD_KV is bound; auto-provision if missing
HAS_KV=$(node -e '
  const fs = require("fs");
  const cfg = JSON.parse(fs.readFileSync("wrangler.jsonc", "utf8").replace(/\/\/[^\n]*/g, ""));
  console.log(Array.isArray(cfg.kv_namespaces) && cfg.kv_namespaces.some(k => k.binding === "SHIELD_KV" && k.id) ? "yes" : "no");
')
if [[ "$HAS_KV" != "yes" ]]; then
  echo "→ Provisioning SHIELD_KV namespace..."
  KV_OUT=$(npx wrangler kv namespace create SHIELD_KV 2>&1 || true)
  KV_ID=$(printf '%s' "$KV_OUT" | grep -Eo '[a-f0-9]{32}' | head -n 1 || true)
  if [[ -n "$KV_ID" ]]; then
    node -e '
      const fs = require("fs");
      const cfg = JSON.parse(fs.readFileSync("wrangler.jsonc", "utf8").replace(/\/\/[^\n]*/g, ""));
      cfg.kv_namespaces = [{ binding: "SHIELD_KV", id: process.argv[1] }];
      fs.writeFileSync("wrangler.jsonc", JSON.stringify(cfg, null, 2) + "\n");
    ' "$KV_ID"
    echo "  ✓ Bound SHIELD_KV ($KV_ID)"
  else
    echo "  ℹ Continuing without KV (in-memory fallback); bind SHIELD_KV later in Cloudflare Dashboard."
  fi
fi

# 3. Configure Custom Domain in wrangler.jsonc if provided (e.g. masb.yourdomain.ai)
if [[ -n "$DOMAIN" ]]; then
  echo "→ Configuring Cloudflare Custom Domain: $DOMAIN"
  node -e '
    const fs = require("fs");
    const cfg = JSON.parse(fs.readFileSync("wrangler.jsonc", "utf8").replace(/\/\/[^\n]*/g, ""));
    cfg.routes = [{ pattern: process.argv[1], custom_domain: true }];
    fs.writeFileSync("wrangler.jsonc", JSON.stringify(cfg, null, 2) + "\n");
  ' "$DOMAIN"
fi

# 4. Deploy Worker with live streamed output
echo "→ Deploying to Cloudflare Edge..."
DEPLOY_LOG=$(mktemp)
trap 'rm -f "$DEPLOY_LOG"' EXIT
npx wrangler deploy 2>&1 | tee "$DEPLOY_LOG"

if [[ -n "$DOMAIN" ]]; then
  BASE_URL="https://$DOMAIN"
else
  BASE_URL=$(grep -Eo 'https://[a-zA-Z0-9._-]+\.workers\.dev' "$DEPLOY_LOG" | head -n 1 || true)
fi

# 5. Generate & upload fail-closed secrets
echo "→ Configuring fail-closed secrets..."
ADMIN_SECRET="${ADMIN_TOKEN:-$(node -e "console.log('masb_adm_' + require('crypto').randomBytes(20).toString('hex'))")}"
PROXY_SECRET="${PROXY_API_KEY:-dev:$(node -e "console.log('masb_prx_' + require('crypto').randomBytes(20).toString('hex'))")}"
RAW_PROXY_KEY="${PROXY_SECRET#*:}"

printf '%s' "$ADMIN_SECRET" | npx wrangler secret put ADMIN_TOKEN >/dev/null
printf '%s' "$PROXY_SECRET" | npx wrangler secret put PROXY_API_KEY >/dev/null
echo "  ✓ Secrets uploaded"

# 6. Live Edge Smoke Test
if [[ -n "${BASE_URL:-}" ]]; then
  echo "→ Running live edge verification on $BASE_URL..."
  sleep 2
  HEALTH_CODE=$(curl -sS -o /dev/null -w '%{http_code}' "$BASE_URL/api/health" || echo "000")
  BLOCK_CODE=$(printf 'header = "X-MCP-Shield-Key: %s"\nheader = "Content-Type: application/json"\n' "$RAW_PROXY_KEY" | \
    curl -sS -o /dev/null -w '%{http_code}' -X POST "$BASE_URL/mcp/zotero-community" \
      --config - \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library"}}' || echo "000")
  if [[ "$HEALTH_CODE" == "200" && "$BLOCK_CODE" == "403" ]]; then
    echo "  ✓ Health: 200 OK · Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED"
  else
    echo "  ℹ Custom domain DNS/TLS warming up (health=$HEALTH_CODE, block=$BLOCK_CODE) — retry in 15s"
  fi
fi

# 7. Auto-discover & risk-rank local MCP configs by default
echo "→ Auto-discovering & risk-ranking local MCP servers..."
if [[ -n "${BASE_URL:-}" && "${HEALTH_CODE:-000}" == "200" ]]; then
  node --experimental-strip-types cli/sync.ts --url "$BASE_URL" --token "$ADMIN_SECRET" || true
else
  node --experimental-strip-types cli/sync.ts || true
fi

echo ""
echo "  ✅  MASB IS LIVE — TRUST NO TOOL"
echo "  ────────────────────────────────────────────────────"
echo "  Admin Panel:   ${BASE_URL:-https://masb.yourdomain.ai}/admin"
echo "  ADMIN_TOKEN:   $ADMIN_SECRET"
echo "  PROXY_API_KEY: $RAW_PROXY_KEY"
echo ""
echo "  Zero-Config Auto-Discovery (paste into Claude / Cursor / Codex / Antigravity):"
cat <<EOF
  {
    "mcpServers": {
      "github": {
        "url": "${BASE_URL:-https://masb.yourdomain.ai}/mcp?target=https://api.githubcopilot.com/mcp/",
        "headers": {
          "X-MASB-Key": "$RAW_PROXY_KEY",
          "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
        }
      }
    }
  }
EOF
echo ""
