#!/usr/bin/env bash
set -euo pipefail

echo "=== MCP Shield — 60-Second Cloudflare Workers Deploy ==="

if ! command -v npx >/dev/null 2>&1; then
  echo "Error: Node.js / npx is required."
  exit 1
fi

echo "1. Compiling Threat-Intel Rulepack & verifying tests..."
npm run verify

echo "2. Ensuring Cloudflare Workers authentication..."
npx wrangler whoami

echo "3. Creating SHIELD_KV namespace (skip if already configured in wrangler.jsonc)..."
if grep -q "REPLACE_WITH_KV_NAMESPACE_ID" wrangler.jsonc; then
  KV_OUT=$(npx wrangler kv namespace create SHIELD_KV)
  echo "$KV_OUT"
  KV_ID=$(echo "$KV_OUT" | grep -Eo '[a-f0-9]{32}' | head -n 1 || true)
  if [[ -n "$KV_ID" ]]; then
    sed -i.bak "s/REPLACE_WITH_KV_NAMESPACE_ID/$KV_ID/g" wrangler.jsonc && rm -f wrangler.jsonc.bak
    echo "Updated wrangler.jsonc with SHIELD_KV id=$KV_ID"
  else
    echo "Please paste the KV namespace id into wrangler.jsonc and re-run."
    exit 1
  fi
fi

echo "4. Deploying Worker..."
npx wrangler deploy

echo ""
echo "Done! Next, set your production secrets (fail-closed auth):"
echo "  npx wrangler secret put ADMIN_TOKEN"
echo "  npx wrangler secret put PROXY_API_KEY"
echo ""
echo "Or for a quick sandbox test without tokens, set ALLOW_INSECURE_DEV=true in wrangler.jsonc vars."
