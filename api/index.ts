import { createShieldApp } from '../src/app.ts';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { MemoryShieldStore } from '../src/storage/store.ts';
import type { PolicyPreset } from '../src/types.ts';

export const config = {
  runtime: 'edge',
};

const preset = (process.env.SHIELD_PRESET as PolicyPreset | undefined) ?? 'balanced';
const sharedStore = new MemoryShieldStore(BUNDLED_RULEPACK, preset);

const app = createShieldApp({
  store: sharedStore,
  adminToken: process.env.ADMIN_TOKEN,
  proxyApiKey: process.env.PROXY_API_KEY,
  cronSecret: process.env.CRON_SECRET,
  allowInsecureDev: process.env.ALLOW_INSECURE_DEV === 'true',
  threatFeedUrl: process.env.THREAT_FEED_URL,
  auditWebhookUrl: process.env.AUDIT_WEBHOOK_URL,
});

export default function handler(request: Request): Promise<Response> | Response {
  return app.fetch(request);
}
