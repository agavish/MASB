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

export default function handler(
  request: Request,
  ctx?: { waitUntil?: (promise: Promise<unknown>) => void }
): Promise<Response> | Response {
  const app = createShieldApp({
    store: sharedStore,
    ...envToShieldOptions(process.env),
    waitUntil: ctx?.waitUntil ? (p) => ctx.waitUntil!(p) : undefined,
  });
  return app.fetch(request);
}
