import { createShieldApp } from '../src/app.ts';
import { envToShieldOptions } from '../src/adapters/env.ts';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { MemoryShieldStore } from '../src/storage/store.ts';
import { UpstashRestShieldStore } from '../src/storage/upstash.ts';
import type { PolicyPreset, ShieldStore } from '../src/types.ts';

export const config = { runtime: 'edge' };

const preset = (process.env.SHIELD_PRESET as PolicyPreset | undefined) ?? 'balanced';
const restUrl = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
const restToken = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;
const sharedStore: ShieldStore =
  restUrl && restToken
    ? new UpstashRestShieldStore(restUrl, restToken, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);

let activeWaitUntil: ((p: Promise<unknown>) => void) | undefined;
const sharedApp = createShieldApp({
  store: sharedStore,
  ...envToShieldOptions(process.env),
  waitUntil: (p) => activeWaitUntil?.(p),
});

export default function handler(
  request: Request,
  ctx?: { waitUntil?: (promise: Promise<unknown>) => void }
): Promise<Response> | Response {
  if ((!restUrl || !restToken) && process.env.ALLOW_INSECURE_DEV !== 'true') {
    return new Response(
      JSON.stringify({ error: 'Storage not configured: set UPSTASH_REDIS_REST_URL and UPSTASH_REDIS_REST_TOKEN (or ALLOW_INSECURE_DEV=true).' }),
      { status: 503, headers: { 'content-type': 'application/json' } }
    );
  }
  activeWaitUntil = ctx?.waitUntil ? (p) => ctx.waitUntil!(p) : undefined;
  return sharedApp.fetch(request);
}
