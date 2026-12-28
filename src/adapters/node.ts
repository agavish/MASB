import { lookup } from 'node:dns/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { isIP } from 'node:net';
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

/**
 * Checks whether a resolved IPv4/IPv6 address belongs to loopback, RFC1918, link-local,
 * CGNAT (100.64.0.0/10), IPv6 ULA/link-local, or IPv4-mapped private space.
 */
export function isPrivateResolvedIp(ip: string): boolean {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, '');
  const version = isIP(clean);
  if (version === 4) {
    const parts = clean.split('.').map(Number);
    const [a, b] = parts;
    if (a === undefined || b === undefined) return true;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud IMDS
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (version === 6) {
    if (clean === '::' || clean === '::1') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) return true; // link-local
    if (clean.startsWith('::ffff:')) {
      const mapped = clean.slice(7);
      return isPrivateResolvedIp(mapped);
    }
    return false;
  }
  return true;
}

/**
 * DNS-resolved SSRF guard for Node/Docker deployments: resolves A/AAAA records before fetch
 * and rejects any hostname that resolves to private/loopback/metadata/CGNAT IPs.
 */
export async function dnsGuardedFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
  const parsed = new URL(urlStr);
  const host = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const records = await lookup(host, { all: true });
  if (records.length === 0) {
    throw new Error(`DNS lookup returned no records for ${host}`);
  }
  for (const rec of records) {
    if (isPrivateResolvedIp(rec.address)) {
      throw new Error(`SSRF blocked: ${host} resolved to private/non-routable IP ${rec.address}`);
    }
  }
  return fetch(input, init);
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
    fetcher: dnsGuardedFetch,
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
    console.log(`[masb] Listening on http://${host}:${port} (Admin UI: /admin)`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}
