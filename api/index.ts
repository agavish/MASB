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

export default function handler(
  request: Request,
  ctx?: { waitUntil?: (promise: Promise<unknown>) => void }
): Promise<Response> | Response {
  const app = createShieldApp({
    store: sharedStore,
    adminToken: process.env.ADMIN_TOKEN,
    proxyApiKey: process.env.PROXY_API_KEY,
    siemReadToken: process.env.SIEM_READ_TOKEN,
    requireSsoOnly: process.env.REQUIRE_SSO_ONLY === 'true',
    allowAutoDiscovery: process.env.ALLOW_AUTO_DISCOVERY !== 'false',
    rulepackPublicKey: process.env.RULEPACK_PUBLIC_KEY,
    cfAccessTeamDomain: process.env.CF_ACCESS_TEAM_DOMAIN,
    cfAccessAud: process.env.CF_ACCESS_AUD,
    oidcJwksUrl: process.env.OIDC_JWKS_URL,
    oidcAudience: process.env.OIDC_AUDIENCE,
    oidcIssuer: process.env.OIDC_ISSUER,
    oidcClientId: process.env.OIDC_CLIENT_ID,
    oidcClientSecret: process.env.OIDC_CLIENT_SECRET,
    oidcProviderName: process.env.OIDC_PROVIDER_NAME,
    oidcScopes: process.env.OIDC_SCOPES,
    oktaIssuer: process.env.OKTA_ISSUER,
    oktaClientId: process.env.OKTA_CLIENT_ID,
    oktaClientSecret: process.env.OKTA_CLIENT_SECRET,
    microsoftTenantId: process.env.MICROSOFT_TENANT_ID,
    microsoftClientId: process.env.MICROSOFT_CLIENT_ID,
    microsoftClientSecret: process.env.MICROSOFT_CLIENT_SECRET,
    scimBearerToken: process.env.SCIM_BEARER_TOKEN,
    adminAllowedEmails: process.env.ADMIN_ALLOWED_EMAILS,
    sessionSecret: process.env.SESSION_SECRET,
    githubClientId: process.env.GITHUB_CLIENT_ID,
    githubClientSecret: process.env.GITHUB_CLIENT_SECRET,
    adminAllowedGithubUsers: process.env.ADMIN_ALLOWED_GITHUB_USERS,
    googleClientId: process.env.GOOGLE_CLIENT_ID,
    googleClientSecret: process.env.GOOGLE_CLIENT_SECRET,
    cronSecret: process.env.CRON_SECRET,
    allowInsecureDev: process.env.ALLOW_INSECURE_DEV === 'true',
    threatFeedUrl: process.env.THREAT_FEED_URL,
    auditWebhookUrl: process.env.AUDIT_WEBHOOK_URL,
    auditWebhookAuthHeader: process.env.AUDIT_WEBHOOK_AUTH_HEADER,
    auditWebhookSecret: process.env.AUDIT_WEBHOOK_SECRET,
    auditStorePayloadPreview: process.env.AUDIT_STORE_PAYLOAD_PREVIEW !== 'false',
    waitUntil: ctx?.waitUntil ? (p) => ctx.waitUntil!(p) : undefined,
  });
  return app.fetch(request);
}
