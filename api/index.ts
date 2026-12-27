import { createShieldApp } from '../src/app.ts';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { MemoryShieldStore } from '../src/storage/store.ts';
import { UpstashRestShieldStore } from '../src/storage/upstash.ts';
import type { PolicyPreset, ShieldStore } from '../src/types.ts';

export const config = {
  runtime: 'edge',
};

const preset = (process.env.SHIELD_PRESET as PolicyPreset | undefined) ?? 'balanced';

// Full multi-region persistence on Vercel Edge via Upstash Redis / Vercel KV REST API
const restUrl = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
const restToken = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;

const sharedStore: ShieldStore =
  restUrl && restToken
    ? new UpstashRestShieldStore(restUrl, restToken, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);

const app = createShieldApp({
  store: sharedStore,
  adminToken: process.env.ADMIN_TOKEN,
  proxyApiKey: process.env.PROXY_API_KEY,
  cfAccessTeamDomain: process.env.CF_ACCESS_TEAM_DOMAIN,
  cfAccessAud: process.env.CF_ACCESS_AUD,
  oidcJwksUrl: process.env.OIDC_JWKS_URL,
  oidcAudience: process.env.OIDC_AUDIENCE,
  oidcIssuer: process.env.OIDC_ISSUER,
  adminAllowedEmails: process.env.ADMIN_ALLOWED_EMAILS,
  cronSecret: process.env.CRON_SECRET,
  allowInsecureDev: process.env.ALLOW_INSECURE_DEV === 'true',
  threatFeedUrl: process.env.THREAT_FEED_URL,
  auditWebhookUrl: process.env.AUDIT_WEBHOOK_URL,
});

export default function handler(request: Request): Promise<Response> | Response {
  return app.fetch(request);
}
