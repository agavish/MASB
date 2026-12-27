import { createShieldApp } from '../app.ts';
import { BUNDLED_RULEPACK } from '../data/rulepack.generated.ts';
import { verifyRulepackIntegrity } from '../engine/index.ts';
import { CloudflareKVShieldStore, MemoryShieldStore, type KVLike } from '../storage/store.ts';
import type { PolicyPreset, ThreatRulepack } from '../types.ts';

export interface CloudflareEnv {
  SHIELD_KV?: KVLike;
  ADMIN_TOKEN?: string;
  PROXY_API_KEY?: string;
  CF_ACCESS_TEAM_DOMAIN?: string;
  CF_ACCESS_AUD?: string;
  OIDC_JWKS_URL?: string;
  OIDC_AUDIENCE?: string;
  OIDC_ISSUER?: string;
  ADMIN_ALLOWED_EMAILS?: string;
  CRON_SECRET?: string;
  ALLOW_INSECURE_DEV?: string;
  THREAT_FEED_URL?: string;
  AUDIT_WEBHOOK_URL?: string;
  SHIELD_PRESET?: PolicyPreset;
}

// Module-scope isolate cache: preserves compiled Hono router + O(1) CompiledThreatIndex across warm requests!
let cachedApp: ReturnType<typeof createShieldApp> | null = null;
let cachedEnvFingerprint = '';
let pendingWaitUntil: ((p: Promise<unknown>) => void) | null = null;

function envFingerprint(env: CloudflareEnv): string {
  return [
    env.SHIELD_KV ? 'kv' : 'mem',
    env.SHIELD_PRESET ?? 'balanced',
    env.THREAT_FEED_URL ?? '',
    env.ALLOW_INSECURE_DEV ?? '',
    env.ADMIN_TOKEN ? 'adm' : '',
    env.PROXY_API_KEY ? 'prx' : '',
    env.CF_ACCESS_AUD ?? '',
    env.OIDC_AUDIENCE ?? '',
  ].join('|');
}

function buildStore(env: CloudflareEnv) {
  const preset = env.SHIELD_PRESET ?? 'balanced';
  return env.SHIELD_KV
    ? new CloudflareKVShieldStore(env.SHIELD_KV, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);
}

function getOrCreateApp(env: CloudflareEnv) {
  const fp = envFingerprint(env);
  if (!cachedApp || cachedEnvFingerprint !== fp) {
    cachedApp = createShieldApp({
      store: buildStore(env),
      adminToken: env.ADMIN_TOKEN,
      proxyApiKey: env.PROXY_API_KEY,
      cfAccessTeamDomain: env.CF_ACCESS_TEAM_DOMAIN,
      cfAccessAud: env.CF_ACCESS_AUD,
      oidcJwksUrl: env.OIDC_JWKS_URL,
      oidcAudience: env.OIDC_AUDIENCE,
      oidcIssuer: env.OIDC_ISSUER,
      adminAllowedEmails: env.ADMIN_ALLOWED_EMAILS,
      cronSecret: env.CRON_SECRET,
      allowInsecureDev: env.ALLOW_INSECURE_DEV === 'true',
      threatFeedUrl: env.THREAT_FEED_URL,
      auditWebhookUrl: env.AUDIT_WEBHOOK_URL,
      waitUntil: (p) => {
        if (pendingWaitUntil) pendingWaitUntil(p);
        else void p.catch(() => {});
      },
    });
    cachedEnvFingerprint = fp;
  }
  return cachedApp;
}

export default {
  async fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext): Promise<Response> {
    pendingWaitUntil = (p) => ctx.waitUntil(p);
    const app = getOrCreateApp(env);
    return app.fetch(request, env, ctx);
  },

  async scheduled(_event: ScheduledEvent, env: CloudflareEnv, ctx: ExecutionContext): Promise<void> {
    if (!env.THREAT_FEED_URL) return;
    const store = buildStore(env);
    ctx.waitUntil(
      (async () => {
        const res = await fetch(env.THREAT_FEED_URL!, {
          redirect: 'manual',
          signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) return;
        const pack = (await res.json()) as ThreatRulepack;
        const check = await verifyRulepackIntegrity(pack);
        if (check.ok) {
          await store.setRulepack(pack);
        }
      })()
    );
  },
};
