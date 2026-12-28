import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createShieldApp } from '../app.ts';
import { BUNDLED_RULEPACK } from '../data/rulepack.generated.ts';
import { MemoryShieldStore } from '../storage/store.ts';
import { UpstashRestShieldStore } from '../storage/upstash.ts';
import type { PolicyPreset, ShieldStore } from '../types.ts';

function buildStore(): ShieldStore {
  const preset = (process.env.SHIELD_PRESET as PolicyPreset | undefined) ?? 'balanced';
  const restUrl = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
  const restToken = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;
  if (restUrl && restToken) {
    return new UpstashRestShieldStore(restUrl, restToken, BUNDLED_RULEPACK, preset);
  }
  return new MemoryShieldStore(BUNDLED_RULEPACK, preset);
}

const MAX_NODE_BODY_BYTES = 2 * 1024 * 1024;

class BodyTooLargeError extends Error {
  constructor() {
    super('Payload too large');
  }
}

async function readRequestBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    total += buf.length;
    if (total > MAX_NODE_BODY_BYTES) {
      req.destroy();
      throw new BodyTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export function createNodeServer(store: ShieldStore = buildStore()) {
  const app = createShieldApp({
    store,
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

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const host = req.headers.host ?? 'localhost';
      const url = `http://${host}${req.url ?? '/'}`;
      const method = (req.method ?? 'GET').toUpperCase();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }

      const body = method === 'GET' || method === 'HEAD' ? undefined : await readRequestBody(req);
      const webReq = new Request(url, {
        method,
        headers,
        body: body && body.length > 0 ? new Uint8Array(body) : undefined,
      });

      const webRes = await app.fetch(webReq);
      res.statusCode = webRes.status;
      webRes.headers.forEach((value, key) => res.setHeader(key, value));
      const outBuf = Buffer.from(await webRes.arrayBuffer());
      res.end(outBuf);
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        res.statusCode = 413;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'Payload too large (max 2 MiB)' }));
        return;
      }
      res.statusCode = 500;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Internal server error' }));
    }
  });
}

// Direct CLI entrypoint (`npm start` or `docker run`)
if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? '8080');
  const host = process.env.HOST ?? '127.0.0.1';
  const server = createNodeServer();
  server.listen(port, host, () => {
    console.log(`[great-wall-of-mcp] Listening on http://${host}:${port} (Admin UI: /admin)`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
