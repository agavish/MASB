import { createShieldApp } from '../app.ts';
import { BUNDLED_RULEPACK } from '../data/rulepack.generated.ts';
import { isPrivateOrUnsafeUrl, verifyRulepackIntegrity } from '../engine/index.ts';
import { CloudflareKVShieldStore, MemoryShieldStore, type KVLike } from '../storage/store.ts';
import type { PolicyPreset, ThreatRulepack } from '../types.ts';
import { envToShieldOptions } from './env.ts';

export type CloudflareEnv = Record<string, string | undefined> & {
  SHIELD_KV?: KVLike;
  SHIELD_PRESET?: PolicyPreset;
};

const buildStore = (env: CloudflareEnv) => {
  const preset = env.SHIELD_PRESET ?? 'balanced';
  return env.SHIELD_KV
    ? new CloudflareKVShieldStore(env.SHIELD_KV, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);
};

let cachedKey = '';
let cachedApp: ReturnType<typeof createShieldApp> | null = null;
let currentCtx: ExecutionContext | null = null;

function getOrCreateApp(env: CloudflareEnv): ReturnType<typeof createShieldApp> {
  const key = `${env.SHIELD_PRESET ?? ''}:${env.ADMIN_TOKEN ? '1' : '0'}:${env.PROXY_API_KEY ? '1' : '0'}:${env.ALLOW_INSECURE_DEV ?? ''}:${env.REQUIRE_SSO_ONLY ?? ''}`;
  if (!cachedApp || cachedKey !== key) {
    cachedKey = key;
    cachedApp = createShieldApp({
      store: buildStore(env),
      ...envToShieldOptions(env),
      waitUntil: (p) => currentCtx?.waitUntil(p),
    });
  }
  return cachedApp;
}

export default {
  async fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext): Promise<Response> {
    if (!env.SHIELD_KV && env.ALLOW_INSECURE_DEV !== 'true') {
      return new Response(
        JSON.stringify({ error: 'Storage not configured: bind SHIELD_KV in wrangler.jsonc (or set ALLOW_INSECURE_DEV=true).' }),
        { status: 503, headers: { 'content-type': 'application/json' } }
      );
    }
    currentCtx = ctx;
    const app = getOrCreateApp(env);
    return app.fetch(request, env, ctx);
  },

  async scheduled(_event: ScheduledEvent, env: CloudflareEnv, ctx: ExecutionContext): Promise<void> {
    if (!env.THREAT_FEED_URL || !env.SHIELD_KV || isPrivateOrUnsafeUrl(env.THREAT_FEED_URL).unsafe) return;
    const store = buildStore(env);
    ctx.waitUntil(
      (async () => {
        const res = await fetch(env.THREAT_FEED_URL!, { redirect: 'manual', signal: AbortSignal.timeout(8000) });
        if (!res.ok) return;
        const pack = (await res.json()) as ThreatRulepack;
        const current = await store.getRulepack();
        if ((await verifyRulepackIntegrity(pack, current?.generatedAt, env.RULEPACK_PUBLIC_KEY)).ok) {
          await store.setRulepack(pack);
        }
      })()
    );
  },
};
