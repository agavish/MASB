import { lookup } from 'node:dns/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { isIP } from 'node:net';
import { createShieldApp } from '../app.ts';
import { BUNDLED_RULEPACK } from '../data/rulepack.generated.ts';
import { MemoryShieldStore } from '../storage/store.ts';
import { UpstashRestShieldStore } from '../storage/upstash.ts';
import type { PolicyPreset, ShieldStore } from '../types.ts';
import { envToShieldOptions } from './env.ts';

const MAX_NODE_BODY_BYTES = 2 * 1024 * 1024;
class BodyTooLargeError extends Error {}

function buildStore(): ShieldStore {
  const preset = (process.env.SHIELD_PRESET as PolicyPreset | undefined) ?? 'balanced';
  const restUrl = process.env.UPSTASH_REDIS_REST_URL ?? process.env.KV_REST_API_URL;
  const restToken = process.env.UPSTASH_REDIS_REST_TOKEN ?? process.env.KV_REST_API_TOKEN;
  return restUrl && restToken
    ? new UpstashRestShieldStore(restUrl, restToken, BUNDLED_RULEPACK, preset)
    : new MemoryShieldStore(BUNDLED_RULEPACK, preset);
}

/** Checks if a resolved IPv4/IPv6 address is loopback, RFC1918, link-local, IMDS, CGNAT, or IPv4-mapped private. */
export function isPrivateResolvedIp(ip: string): boolean {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, '');
  const version = isIP(clean);
  if (version === 4) {
    const [a, b] = clean.split('.').map(Number);
    if (a === undefined || b === undefined) return true;
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  if (version === 6) {
    if (clean === '::' || clean === '::1' || /^(fc|fd|fe[89ab])/.test(clean)) return true;
    if (clean.startsWith('::ffff:')) return isPrivateResolvedIp(clean.slice(7));
    return false;
  }
  return true;
}

/** DNS-resolved SSRF guard for Node/Docker deployments (supports explicit PRIVATE_UPSTREAM_HOSTS for VPC MCPs). */
export async function dnsGuardedFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
  const host = new URL(urlStr).hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  const allowedPrivate = new Set(
    (process.env.PRIVATE_UPSTREAM_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean)
  );
  if (allowedPrivate.has(host)) return fetch(input, init);
  const records = await lookup(host, { all: true });
  if (records.length === 0) throw new Error(`DNS lookup returned no records for ${host}`);
  for (const rec of records) {
    if (isPrivateResolvedIp(rec.address)) throw new Error(`SSRF blocked: ${host} resolved to private IP ${rec.address}`);
  }
  return fetch(input, init);
}

async function readRequestBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
    if ((total += buf.length) > MAX_NODE_BODY_BYTES) throw new BodyTooLargeError();
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export function createNodeServer(store: ShieldStore = buildStore()) {
  const app = createShieldApp({ store, ...envToShieldOptions(process.env), fetcher: dnsGuardedFetch });

  return createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const method = (req.method ?? 'GET').toUpperCase();
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) v.forEach((item) => headers.append(k, item));
        else if (v !== undefined) headers.set(k, v);
      }
      const body = method !== 'GET' && method !== 'HEAD' ? await readRequestBody(req) : undefined;
      const response = await app.fetch(
        new Request(`http://${req.headers.host ?? 'localhost'}${req.url ?? '/'}`, {
          method,
          headers,
          body: body && body.length > 0 ? new Uint8Array(body) : undefined,
        })
      );
      res.statusCode = response.status;
      response.headers.forEach((val, key) => {
        if (key.toLowerCase() !== 'set-cookie') res.setHeader(key, val);
      });
      const setCookies = typeof response.headers.getSetCookie === 'function' ? response.headers.getSetCookie() : [];
      if (setCookies.length > 0) res.setHeader('set-cookie', setCookies);
      res.end(Buffer.from(await response.arrayBuffer()));
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        res.statusCode = 413;
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ error: 'Payload exceeds 2MB limit' }));
        return;
      }
      res.statusCode = 500;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'Internal proxy error' }));
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 8080);
  const host = process.env.HOST ?? '0.0.0.0';
  createNodeServer().listen(port, host, () => {
    console.log(`[MASB] Universal Node/Docker proxy listening on http://${host}:${port} (admin: /admin)`);
  });
}
