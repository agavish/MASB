import { createShieldApp } from '../app.ts';
import { BUNDLED_RULEPACK } from '../data/rulepack.generated.ts';
import { isPrivateOrUnsafeUrl, verifyRulepackIntegrity } from '../engine/index.ts';
import { CloudflareKVShieldStore, MemoryShieldStore, type KVLike } from '../storage/store.ts';
import type { PolicyPreset, ThreatRulepack } from '../types.ts';

export interface CloudflareEnv {
  SHIELD_KV?: KVLike;
  ADMIN_TOKEN?: string;
  PROXY_API_KEY?: string;
  SIEM_READ_TOKEN?: string;
  REQUIRE_SSO_ONLY?: string;
  ALLOW_AUTO_DISCOVERY?: string;
  RULEPACK_PUBLIC_KEY?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  OIDC_JWKS_URL?: string;
  OIDC_AUDIENCE?: string;
  OIDC_ISSUER?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_PROVIDER_NAME?: string;
  OIDC_SCOPES?: string;
  OKTA_ISSUER?: string;
  OKTA_CLIENT_ID?: string;
  OKTA_CLIENT_SECRET?: string;
  MICROSOFT_TENANT_ID?: string;
  MICROSOFT_CLIENT_ID?: string;
  MICROSOFT_CLIENT_SECRET?: string;
  SCIM_BEARER_TOKEN?: string;
  ADMIN_ALLOWED_EMAILS?: string;
  SESSION_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  ADMIN_ALLOWED_GITHUB_USERS?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  CRON_SECRET?: string;
  ALLOW_INSECURE_DEV?: string;
  THREAT_FEED_URL?: string;
  AUDIT_WEBHOOK_URL?: string;
  AUDIT_WEBHOOK_AUTH_HEADER?: string;
  AUDIT_WEBHOOK_SECRET?: string;
  AUDIT_STORE_PAYLOAD_PREVIEW?: string;
  SHIELD_PRESET?: PolicyPreset;
}

function buildStore(env: CloudflareEnv) {
  const preset = env.SHIELD_PRESET ?? 'balanced';
  return env.SHIELD_KV
    ? new CloudflareKVShieldStore(env.SHIELD_KV, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);
}

export default {
  async fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext): Promise<Response> {
    // Fail closed if persistent SHIELD_KV binding is missing in production
    if (!env.SHIELD_KV && env.ALLOW_INSECURE_DEV !== 'true') {
      return new Response(
        JSON.stringify({
          error: 'Storage not configured: bind SHIELD_KV in wrangler.jsonc (or set ALLOW_INSECURE_DEV=true for local dev).',
        }),
        { status: 503, headers: { 'content-type': 'application/json' } }
      );
    }

    // Bind env.SHIELD_KV and ctx.waitUntil fresh per request (Cloudflare Workers I/O isolation rule).
    // The heavy O(1) CompiledThreatIndex stays cached at module scope in src/app.ts!
    const app = createShieldApp({
      store: buildStore(env),
      adminToken: env.ADMIN_TOKEN,
      proxyApiKey: env.PROXY_API_KEY,
      siemReadToken: env.SIEM_READ_TOKEN,
      requireSsoOnly: env.REQUIRE_SSO_ONLY === 'true',
      allowAutoDiscovery: env.ALLOW_AUTO_DISCOVERY !== 'false',
      rulepackPublicKey: env.RULEPACK_PUBLIC_KEY,
      cfAccessTeamDomain: env.CF_ACCESS_TEAM_DOMAIN,
      cfAccessAud: env.CF_ACCESS_AUD,
      oidcJwksUrl: env.OIDC_JWKS_URL,
      oidcAudience: env.OIDC_AUDIENCE,
      oidcIssuer: env.OIDC_ISSUER,
      oidcClientId: env.OIDC_CLIENT_ID,
      oidcClientSecret: env.OIDC_CLIENT_SECRET,
      oidcProviderName: env.OIDC_PROVIDER_NAME,
      oidcScopes: env.OIDC_SCOPES,
      oktaIssuer: env.OKTA_ISSUER,
      oktaClientId: env.OKTA_CLIENT_ID,
      oktaClientSecret: env.OKTA_CLIENT_SECRET,
      microsoftTenantId: env.MICROSOFT_TENANT_ID,
      microsoftClientId: env.MICROSOFT_CLIENT_ID,
      microsoftClientSecret: env.MICROSOFT_CLIENT_SECRET,
      scimBearerToken: env.SCIM_BEARER_TOKEN,
      adminAllowedEmails: env.ADMIN_ALLOWED_EMAILS,
      sessionSecret: env.SESSION_SECRET,
      githubClientId: env.GITHUB_CLIENT_ID,
      githubClientSecret: env.GITHUB_CLIENT_SECRET,
      adminAllowedGithubUsers: env.ADMIN_ALLOWED_GITHUB_USERS,
      googleClientId: env.GOOGLE_CLIENT_ID,
      googleClientSecret: env.GOOGLE_CLIENT_SECRET,
      cronSecret: env.CRON_SECRET,
      allowInsecureDev: env.ALLOW_INSECURE_DEV === 'true',
      threatFeedUrl: env.THREAT_FEED_URL,
      auditWebhookUrl: env.AUDIT_WEBHOOK_URL,
      auditWebhookAuthHeader: env.AUDIT_WEBHOOK_AUTH_HEADER,
      auditWebhookSecret: env.AUDIT_WEBHOOK_SECRET,
      auditStorePayloadPreview: env.AUDIT_STORE_PAYLOAD_PREVIEW !== 'false',
      waitUntil: (p) => ctx.waitUntil(p),
    });
    return app.fetch(request, env, ctx);
  },

  async scheduled(_event: ScheduledEvent, env: CloudflareEnv, ctx: ExecutionContext): Promise<void> {
    if (!env.THREAT_FEED_URL || !env.SHIELD_KV) return;
    if (isPrivateOrUnsafeUrl(env.THREAT_FEED_URL).unsafe) return;
    const store = buildStore(env);
    ctx.waitUntil(
      (async () => {
        const res = await fetch(env.THREAT_FEED_URL!, {
          redirect: 'manual',
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) return;
        const pack = (await res.json()) as ThreatRulepack;
        const existing = await store.getRulepack();
        const check = await verifyRulepackIntegrity(pack, existing?.generatedAt, env.RULEPACK_PUBLIC_KEY);
        if (check.ok) {
          await store.setRulepack(pack);
        }
      })()
    );
  },
};
