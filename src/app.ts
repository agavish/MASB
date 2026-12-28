import { Hono } from 'hono';
import { OidcJwtVerifier, type VerifiedAdminIdentity } from './auth/jwt.ts';
import { BUNDLED_RULEPACK } from './data/rulepack.generated.ts';
import {
  canonicalizeJson,
  CompiledThreatIndex,
  evaluateInboundResponse,
  evaluateOutboundRequest,
  isPrivateOrUnsafeUrl,
  sha256Hex,
  timingSafeEqualStr,
  verifyRulepackIntegrity,
} from './engine/index.ts';
import { createDefaultPolicy, PRESET_TEMPLATES, RULE_TEMPLATES } from './presets.ts';
import { MemoryShieldStore } from './storage/store.ts';
import type {
  AuditEvent,
  PolicyConfig,
  PolicyPreset,
  RuleMatch,
  ShieldStore,
  ThreatRulepack,
  UpstreamReadiness,
  UpstreamServer,
} from './types.ts';
import { renderAdminHtml } from './ui/adminHtml.ts';

export interface ShieldAppOptions {
  store?: ShieldStore;
  /** Comma-separated admin bearer tokens for zero-downtime rotation */
  adminToken?: string;
  /** Comma-separated proxy keys; supports named keys ("adam:key1,ci-bot:key2") or plain ("key1,key2") */
  proxyApiKey?: string;
  /** Cloudflare Access SSO (e.g. https://<team>.cloudflareaccess.com + AUD tag) */
  cfAccessTeamDomain?: string;
  cfAccessAud?: string;
  /** Portable OIDC / Vercel / Okta / Auth0 / Clerk / Google JWKS verification */
  oidcJwksUrl?: string;
  oidcAudience?: string;
  oidcIssuer?: string;
  /** Optional comma-separated allowlist of verified admin emails */
  adminAllowedEmails?: string;
  /** Secret for /api/cron/sync-intel */
  cronSecret?: string;
  /** Must be explicitly true to allow unauthenticated local/sandbox dev */
  allowInsecureDev?: boolean;
  threatFeedUrl?: string;
  auditWebhookUrl?: string;
  upstreamTimeoutMs?: number;
  fetcher?: typeof fetch;
  waitUntil?: (promise: Promise<unknown>) => void;
}

interface NamedProxyKey {
  agentName: string;
  secret: string;
}

interface JsonRpcItem {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: { name?: string; arguments?: unknown };
  result?: { tools?: Array<{ name?: string; description?: string; inputSchema?: unknown }> };
}

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap to prevent isolate OOM

function parseTokens(raw?: string): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseNamedProxyKeys(raw?: string): NamedProxyKey[] {
  return parseTokens(raw).map((entry, idx) => {
    const colon = entry.indexOf(':');
    if (colon > 0 && colon < entry.length - 1) {
      return {
        agentName: entry.slice(0, colon).trim(),
        secret: entry.slice(colon + 1).trim(),
      };
    }
    return { agentName: `key-${idx + 1}`, secret: entry };
  });
}

async function matchesAnyToken(candidate: string, allowed: string[]): Promise<boolean> {
  if (!candidate || allowed.length === 0) return false;
  for (const tok of allowed) {
    if (await timingSafeEqualStr(candidate, tok)) return true;
  }
  return false;
}

async function matchNamedProxyKey(candidate: string, allowed: NamedProxyKey[]): Promise<string | null> {
  if (!candidate || allowed.length === 0) return null;
  for (const entry of allowed) {
    if (await timingSafeEqualStr(candidate, entry.secret)) return entry.agentName;
  }
  return null;
}

function parseJsonRpcPayload(raw: string): {
  items: JsonRpcItem[];
  primaryMethod: string;
  toolNames: string[];
  rpcId: string | number | null;
} {
  try {
    const parsed: unknown = JSON.parse(raw);
    const items = Array.isArray(parsed) ? (parsed as JsonRpcItem[]) : [parsed as JsonRpcItem];
    const methods = items.map((i) => i?.method).filter((m): m is string => typeof m === 'string');
    const toolNames = items
      .map((i) => i?.params?.name)
      .filter((n): n is string => typeof n === 'string');
    const rpcId = items[0]?.id ?? null;
    return {
      items,
      primaryMethod: methods[0] ?? 'unknown',
      toolNames,
      rpcId,
    };
  } catch {
    return { items: [], primaryMethod: 'unknown', toolNames: [], rpcId: null };
  }
}

/**
 * Extracts JSON-RPC result objects from either standard JSON or MCP Streamable HTTP SSE frames.
 */
function extractResponseRpcItems(responseText: string, contentType: string): JsonRpcItem[] {
  if (contentType.includes('text/event-stream')) {
    const items: JsonRpcItem[] = [];
    for (const line of responseText.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        const data = line.slice(5).trim();
        if (!data || data === '[DONE]') continue;
        try {
          const parsed = JSON.parse(data) as JsonRpcItem | JsonRpcItem[];
          if (Array.isArray(parsed)) items.push(...parsed);
          else items.push(parsed);
        } catch {
          // non-JSON SSE data frame
        }
      }
    }
    return items;
  }
  try {
    const parsed = JSON.parse(responseText) as JsonRpcItem | JsonRpcItem[];
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

function computeReadiness(upstreams: UpstreamServer[], events: AuditEvent[]): UpstreamReadiness[] {
  const realEvents = events.filter((e) => !e.synthetic && e.verdict !== 'admin_change');
  return upstreams.map((u) => {
    const uEvents = realEvents.filter((e) => e.upstreamId === u.id);
    const wouldBlocks = uEvents.filter((e) => e.verdict === 'would_block');
    let confirmedRiskCount = 0;
    let likelyFalsePositiveCount = 0;

    // Heuristic: CVEs, compromised packages, C2 domains, and DLP secrets are confirmed risks;
    // repeated poisoning regex hits on a single benign tool across multiple clients suggest tuning needed.
    for (const ev of wouldBlocks) {
      const hasHighConfidence = ev.matches.some(
        (m) =>
          m.ruleId.startsWith('CVE:') ||
          m.ruleId.startsWith('MALPKG:') ||
          m.ruleId.startsWith('IOC-DOM:') ||
          m.ruleId.startsWith('DLP-') ||
          m.ruleId.startsWith('SSRF-') ||
          m.ruleId === 'RUGPULL-DRIFT'
      );
      if (hasHighConfidence) confirmedRiskCount++;
      else likelyFalsePositiveCount++;
    }

    const readyToEnforce = u.mode === 'dry_run' && uEvents.length > 0 && likelyFalsePositiveCount === 0;
    const summary =
      u.mode === 'enforce'
        ? `Actively enforcing (${uEvents.length} calls inspected).`
        : uEvents.length === 0
          ? 'Waiting for dry-run traffic before recommending promotion.'
          : likelyFalsePositiveCount === 0
            ? `Safe to promote: ${uEvents.length} dry-run calls, ${confirmedRiskCount} confirmed risk(s), 0 likely false positives.`
            : `Review needed: ${likelyFalsePositiveCount} likely false positive(s) detected in dry-run; add scoped exclusion before enforcing.`;

    return {
      upstreamId: u.id,
      upstreamName: u.name,
      mode: u.mode ?? 'enforce',
      totalCalls: uEvents.length,
      wouldBlockCount: wouldBlocks.length,
      confirmedRiskCount,
      likelyFalsePositiveCount,
      readyToEnforce,
      summary,
    };
  });
}

// Module-scope O(1) compiled threat index (pure JS, safe across Cloudflare Workers requests!)
let moduleCachedIndex: CompiledThreatIndex = new CompiledThreatIndex(BUNDLED_RULEPACK);
let moduleLastRulepackCheckMs = 0;

export function createShieldApp(options: ShieldAppOptions = {}) {
  const store: ShieldStore = options.store ?? new MemoryShieldStore(BUNDLED_RULEPACK, 'balanced');
  const upstreamFetch = options.fetcher ?? fetch;
  const schedule = options.waitUntil ?? ((p) => void p.catch(() => {}));
  const timeoutMs = options.upstreamTimeoutMs ?? 15_000;

  const adminTokens = parseTokens(options.adminToken);
  const proxyKeys = parseNamedProxyKeys(options.proxyApiKey);
  const allowedEmails = parseTokens(options.adminAllowedEmails).map((e) => e.toLowerCase());
  const allowInsecureDev = options.allowInsecureDev ?? false;

  const cfAccessVerifier =
    options.cfAccessTeamDomain && options.cfAccessAud
      ? new OidcJwtVerifier({
          jwksUrl: `${options.cfAccessTeamDomain.replace(/\/+$/, '')}/cdn-cgi/access/certs`,
          audience: options.cfAccessAud,
          issuer: options.cfAccessTeamDomain.replace(/\/+$/, ''),
          allowedEmails,
          fetcher: upstreamFetch,
        })
      : null;

  const oidcVerifier =
    options.oidcJwksUrl && options.oidcAudience
      ? new OidcJwtVerifier({
          jwksUrl: options.oidcJwksUrl,
          audience: options.oidcAudience,
          issuer: options.oidcIssuer,
          allowedEmails,
          fetcher: upstreamFetch,
        })
      : null;

  const anyAdminAuthConfigured = Boolean(cfAccessVerifier || oidcVerifier || adminTokens.length > 0);

  let lastSyncStatus = 'bundled';
  let lastSyncAt = BUNDLED_RULEPACK.generatedAt;

  async function getIndex(forceRefresh = false): Promise<CompiledThreatIndex> {
    const now = Date.now();
    if (!forceRefresh && now - moduleLastRulepackCheckMs < 30_000) {
      return moduleCachedIndex;
    }
    moduleLastRulepackCheckMs = now;
    try {
      const pack = (await store.getRulepack()) ?? BUNDLED_RULEPACK;
      if (pack.version !== moduleCachedIndex.rulepack.version) {
        moduleCachedIndex = new CompiledThreatIndex(pack);
      }
    } catch {
      // Fallback safely to last known-good in-memory index if KV read transiently fails
    }
    return moduleCachedIndex;
  }

  async function getPolicy(): Promise<PolicyConfig> {
    const p = await store.getPolicy();
    if (!p) return createDefaultPolicy('balanced');
    return { ...p, exclusions: p.exclusions ?? [] };
  }

  function recordAudit(event: AuditEvent) {
    schedule(
      (async () => {
        await store.appendAuditEvent(event);
        if (options.auditWebhookUrl && (event.verdict === 'block' || event.driftDetected)) {
          try {
            await upstreamFetch(options.auditWebhookUrl, {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify(event),
              signal: AbortSignal.timeout(4000),
            });
          } catch {
            // webhook delivery failure never breaks request path
          }
        }
      })()
    );
  }

  async function syncThreatFeed(): Promise<{ ok: boolean; synced: boolean; version: string; message: string; status: number }> {
    if (!options.threatFeedUrl) {
      const idx = await getIndex();
      return {
        ok: true,
        synced: false,
        version: idx.rulepack.version,
        message: 'Using bundled Threat-Intel Rulepack (set THREAT_FEED_URL to pull remote updates).',
        status: 200,
      };
    }
    try {
      const res = await upstreamFetch(options.threatFeedUrl, {
        redirect: 'manual',
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) {
        lastSyncStatus = `error_http_${res.status}`;
        return { ok: false, synced: false, version: moduleCachedIndex.rulepack.version, message: `Feed HTTP ${res.status}`, status: 502 };
      }
      const pack = (await res.json()) as ThreatRulepack;
      const check = await verifyRulepackIntegrity(pack);
      if (!check.ok) {
        lastSyncStatus = 'rejected_integrity';
        return {
          ok: false,
          synced: false,
          version: moduleCachedIndex.rulepack.version,
          message: `Rulepack integrity check failed: ${check.error}`,
          status: 400,
        };
      }
      await store.setRulepack(pack);
      moduleCachedIndex = new CompiledThreatIndex(pack);
      moduleLastRulepackCheckMs = Date.now();
      lastSyncStatus = 'synced';
      lastSyncAt = new Date().toISOString();
      return { ok: true, synced: true, version: pack.version, message: `Verified & synced rulepack v${pack.version}`, status: 200 };
    } catch (err) {
      lastSyncStatus = 'error_network';
      return {
        ok: false,
        synced: false,
        version: moduleCachedIndex.rulepack.version,
        message: `Sync error: ${(err as Error).message}`,
        status: 502,
      };
    }
  }

  const app = new Hono<{ Variables: { adminIdentity: VerifiedAdminIdentity } }>();

  // Global security headers
  app.use('*', async (c, next) => {
    await next();
    c.header('X-Frame-Options', 'DENY');
    c.header('X-Content-Type-Options', 'nosniff');
    c.header('Referrer-Policy', 'no-referrer');
    c.header(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';"
    );
  });

  // Fail-closed portable Admin API auth (Cloudflare Access JWT, Generic OIDC/Vercel JWT, or dual-key ADMIN_TOKEN)
  app.use('/api/admin/*', async (c, next) => {
    if (!anyAdminAuthConfigured) {
      if (!allowInsecureDev) {
        return c.json(
          { error: 'Service misconfigured: configure CF_ACCESS_*, OIDC_*, or ADMIN_TOKEN (fail-closed).' },
          503
        );
      }
      c.set('adminIdentity', { subject: 'dev-sandbox', provider: 'dev_bypass' });
      return next();
    }

    // 1. Cloudflare Access RS256 JWT
    const cfJwt = c.req.header('cf-access-jwt-assertion')?.trim();
    if (cfJwt && cfAccessVerifier) {
      const verified = await cfAccessVerifier.verify(cfJwt, 'cloudflare_access');
      if (verified.ok) {
        c.set('adminIdentity', verified.identity);
        return next();
      }
      return c.json({ error: `Cloudflare Access JWT rejected: ${verified.error}` }, 401);
    }

    const auth = c.req.header('authorization') ?? '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    const vercelOidc = c.req.header('x-vercel-oidc-token')?.trim() ?? '';

    // 2. Portable OIDC / Vercel / Okta / Auth0 / Clerk / Google RS256 JWT
    const oidcCandidate = vercelOidc || (bearer.split('.').length === 3 ? bearer : '');
    if (oidcCandidate && oidcVerifier) {
      const verified = await oidcVerifier.verify(oidcCandidate, 'oidc_jwt');
      if (verified.ok) {
        c.set('adminIdentity', verified.identity);
        return next();
      }
      // If bearer wasn't a valid OIDC JWT, only reject immediately if no ADMIN_TOKEN fallback exists
      if (adminTokens.length === 0) {
        return c.json({ error: `OIDC JWT rejected: ${verified.error}` }, 401);
      }
    }

    // 3. Static / Dual-key ADMIN_TOKEN fallback
    if (bearer && (await matchesAnyToken(bearer, adminTokens))) {
      c.set('adminIdentity', { subject: 'admin-bearer-token', provider: 'bearer_token' });
      return next();
    }

    return c.json({ error: 'Unauthorized: valid SSO JWT or Admin Bearer token required.' }, 401);
  });

  // Healthcheck with feed freshness telemetry
  app.get('/api/health', async (c) => {
    const idx = await getIndex();
    const ageSeconds = Math.max(
      0,
      Math.floor((Date.now() - Date.parse(idx.rulepack.generatedAt)) / 1000)
    );
    return c.json({
      status: 'ok',
      service: 'great-wall-of-mcp',
      rulepackVersion: idx.rulepack.version,
      rulepackAgeSeconds: Number.isFinite(ageSeconds) ? ageSeconds : 0,
      lastSyncStatus,
      lastSyncAt,
      authEnforced: {
        admin: anyAdminAuthConfigured,
        sso: Boolean(cfAccessVerifier || oidcVerifier),
        proxy: proxyKeys.length > 0,
      },
    });
  });

  app.get('/api/admin/me', (c) => {
    return c.json({ identity: c.get('adminIdentity') });
  });

  // Vector SVG Favicon
  app.get('/favicon.svg', (c) => {
    c.header('Cache-Control', 'public, max-age=86400');
    return c.body(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#09090B"/><rect x="1.5" y="1.5" width="61" height="61" rx="12.5" stroke="#27272E" stroke-width="1.5"/><path d="M12 24V44L32 56L52 44V24" stroke="#F59E0B" stroke-width="2.5" stroke-linejoin="round"/><path d="M16 24V14H22V18H28V12H36V18H42V14H48V24H16Z" stroke="#F59E0B" stroke-width="2.5" stroke-linejoin="round"/><path d="M17 31V41L27 47" stroke="#06B6D4" stroke-width="2" stroke-linecap="round"/><path d="M47 31V41L37 47" stroke="#06B6D4" stroke-width="2" stroke-linecap="round"/><circle cx="32" cy="34" r="3.5" fill="#06B6D4"/></svg>`,
      200,
      { 'content-type': 'image/svg+xml; charset=utf-8' }
    );
  });

  // Agent-friendly /llms.txt manifest
  app.get('/llms.txt', async (c) => {
    const idx = await getIndex();
    c.header('Cache-Control', 'public, max-age=300');
    return c.text(
      [
        '# The Great Wall of MCP',
        '> Sub-millisecond, LLM-agnostic Edge Firewall for AI Agents & MCP (Claude, GPT, Gemini, Groq, Llama, Cursor, Codex, Antigravity).',
        '',
        `Active Rulepack: v${idx.rulepack.version} (${idx.rulepack.stats.cves} CVEs, ${idx.rulepack.stats.maliciousPackages} malicious packages, ${idx.rulepack.stats.maliciousDomains} malicious domains, ${idx.rulepack.stats.campaigns} campaigns)`,
        '',
        '## Endpoints',
        '- POST|GET|DELETE /mcp/:upstreamId  (Auth: X-MCP-Shield-Key; upstream Authorization passes through)',
        '- GET /admin                        (Embedded 5-tab Control Plane UI)',
        '- GET /api/health                   (Health + Threat-Intel freshness)',
        '- GET /api/admin/overview           (KPIs, p95 latency, Dry-Run Readiness)',
        '- GET|PUT /api/admin/policy         (Presets, templates, upstreams, allowlist/denylist, exclusions)',
        '- POST /api/admin/simulate          (Zero-pollution Sandbox Simulator)',
        '- GET /api/admin/intel              (Compiled Threat-Intel DB)',
        '- GET /api/admin/audit              (Traffic + Dry-Run + Admin audit log)',
        '- GET|DELETE /api/admin/pins        (Canonical SHA-256 tools/list rug-pull pins)',
        '',
      ].join('\n')
    );
  });

  // Cron endpoint for Vercel / external schedulers
  app.get('/api/cron/sync-intel', async (c) => {
    if (options.cronSecret) {
      const auth = c.req.header('authorization') ?? '';
      const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
      if (!(await timingSafeEqualStr(bearer, options.cronSecret))) {
        return c.json({ error: 'Unauthorized cron call' }, 401);
      }
    } else if (!allowInsecureDev) {
      return c.json({ error: 'CRON_SECRET not configured' }, 503);
    }
    const result = await syncThreatFeed();
    return c.json(result, result.status as 200 | 400 | 502);
  });

  // Embedded Admin Panel UI
  app.get('/', (c) => c.html(renderAdminHtml()));
  app.get('/admin', (c) => c.html(renderAdminHtml()));

  // ---- ADMIN CONTROL PLANE API ----

  app.get('/api/admin/overview', async (c) => {
    const [idx, policy, events] = await Promise.all([
      getIndex(),
      getPolicy(),
      store.listAuditEvents(250),
    ]);
    const trafficEvents = events.filter((e) => !e.synthetic && e.verdict !== 'admin_change');
    const latencies = trafficEvents.map((e) => e.latencyMs).sort((a, b) => a - b);
    const p95 =
      latencies.length > 0
        ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] ?? 0
        : 0;

    return c.json({
      totalRequests: trafficEvents.length,
      allowedRequests: trafficEvents.filter((e) => e.verdict === 'allow').length,
      blockedRequests: trafficEvents.filter((e) => e.verdict === 'block').length,
      wouldBlockRequests: trafficEvents.filter((e) => e.verdict === 'would_block').length,
      loggedOnlyRequests: trafficEvents.filter((e) => e.verdict === 'log_only').length,
      p95LatencyMs: p95,
      rulepackVersion: idx.rulepack.version,
      lastSyncStatus,
      intelStats: idx.rulepack.stats,
      activeCampaigns: idx.rulepack.campaigns.filter((camp) => camp.active),
      readiness: computeReadiness(policy.upstreams, events),
    });
  });

  app.get('/api/admin/policy', async (c) => {
    const policy = await getPolicy();
    // Strip upstream.headers values from GET responses to avoid exposing any routing secrets
    const sanitizedPolicy: PolicyConfig = {
      ...policy,
      upstreams: policy.upstreams.map((u) => ({
        ...u,
        headers: u.headers
          ? Object.fromEntries(Object.keys(u.headers).map((k) => [k, '[CONFIGURED]']))
          : undefined,
      })),
    };
    return c.json({ policy: sanitizedPolicy, templates: RULE_TEMPLATES });
  });

  app.put('/api/admin/policy', async (c) => {
    const current = await getPolicy();
    const patch = (await c.req.json()) as Partial<PolicyConfig>;

    // Validate any upstream URLs at registration time (except demo/disabled or allow valid HTTPS)
    if (patch.upstreams) {
      for (const u of patch.upstreams) {
        const urlCheck = isPrivateOrUnsafeUrl(u.url);
        if (urlCheck.unsafe) {
          return c.json({ error: `Invalid upstream URL for "${u.id}": ${urlCheck.reason}` }, 400);
        }
      }
    }

    let nextTemplates = patch.templates ? { ...current.templates, ...patch.templates } : current.templates;
    let nextPreset: PolicyConfig['preset'] = patch.preset ?? current.preset;

    if (patch.preset && patch.preset !== current.preset && !patch.templates && patch.preset !== 'custom') {
      const presetKey = patch.preset as PolicyPreset;
      if (PRESET_TEMPLATES[presetKey]) {
        nextTemplates = { ...PRESET_TEMPLATES[presetKey] };
      }
    } else if (patch.templates) {
      // Detect if custom templates diverged from named presets
      const matchedPreset = (['strict', 'balanced', 'monitor'] as PolicyPreset[]).find((pk) =>
        Object.entries(PRESET_TEMPLATES[pk]).every(([k, v]) => nextTemplates[k as keyof typeof nextTemplates] === v)
      );
      nextPreset = matchedPreset ?? 'custom';
    }

    const updated: PolicyConfig = {
      ...current,
      ...patch,
      preset: nextPreset,
      templates: nextTemplates,
      allowlist: patch.allowlist ? { ...current.allowlist, ...patch.allowlist } : current.allowlist,
      denylist: patch.denylist ? { ...current.denylist, ...patch.denylist } : current.denylist,
      exclusions: patch.exclusions ?? current.exclusions ?? [],
      upstreams: patch.upstreams ?? current.upstreams,
      updatedAt: new Date().toISOString(),
    };

    await store.setPolicy(updated);

    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId: crypto.randomUUID(),
      clientId: c.get('adminIdentity').subject,
      upstreamId: 'control-plane',
      upstreamUrl: '/api/admin/policy',
      mcpMethod: 'ADMIN_POLICY_UPDATE',
      verdict: 'admin_change',
      latencyMs: 0,
      rulepackVersion: moduleCachedIndex.rulepack.version,
      matches: [],
      adminAction: `Updated policy (preset=${updated.preset}, lockdown=${updated.emergencyLockdown}, upstreams=${updated.upstreams.length}, exclusions=${updated.exclusions.length})`,
    });

    return c.json({ ok: true, policy: updated });
  });

  app.get('/api/admin/intel', async (c) => {
    const idx = await getIndex();
    return c.json(idx.rulepack);
  });

  app.post('/api/admin/intel/sync', async (c) => {
    const result = await syncThreatFeed();
    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId: crypto.randomUUID(),
      clientId: c.get('adminIdentity').subject,
      upstreamId: 'control-plane',
      upstreamUrl: '/api/admin/intel/sync',
      mcpMethod: 'ADMIN_INTEL_SYNC',
      verdict: 'admin_change',
      latencyMs: 0,
      rulepackVersion: result.version,
      matches: [],
      adminAction: result.message,
    });
    return c.json(result, result.status as 200 | 400 | 502);
  });

  app.get('/api/admin/audit', async (c) => {
    const limit = Number(c.req.query('limit') ?? '100');
    const includeSynthetic = c.req.query('includeSynthetic') === 'true';
    const all = await store.listAuditEvents(Number.isFinite(limit) ? limit : 100);
    const events = includeSynthetic ? all : all.filter((e) => !e.synthetic);
    return c.json({ events });
  });

  app.get('/api/admin/pins', async (c) => {
    const pins = await store.listToolPins();
    return c.json({ pins });
  });

  app.delete('/api/admin/pins/:upstreamId', async (c) => {
    const upstreamId = c.req.param('upstreamId');
    await store.deleteToolPin(upstreamId);
    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId: crypto.randomUUID(),
      clientId: c.get('adminIdentity').subject,
      upstreamId,
      upstreamUrl: `/api/admin/pins/${upstreamId}`,
      mcpMethod: 'ADMIN_REPIN_APPROVED',
      verdict: 'admin_change',
      latencyMs: 0,
      rulepackVersion: moduleCachedIndex.rulepack.version,
      matches: [],
      adminAction: `Reset tools/list manifest pin for upstream "${upstreamId}"`,
    });
    return c.json({ ok: true });
  });

  // Zero-Pollution Sandbox Simulator (never writes to production audit logs!)
  app.post('/api/admin/simulate', async (c) => {
    const body = (await c.req.json()) as {
      url: string;
      upstreamId?: string;
      mode?: 'enforce' | 'dry_run';
      packageName?: string;
      packageVersion?: string;
      developer?: string;
      body?: string;
    };
    const [idx, policy] = await Promise.all([getIndex(), getPolicy()]);
    const rawBody = body.body ?? '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
    const parsed = parseJsonRpcPayload(rawBody);

    const syntheticUpstream: UpstreamServer = {
      id: body.upstreamId ?? 'sandbox-simulator',
      name: 'Sandbox Simulator',
      url: body.url,
      transport: 'streamable-http',
      mode: body.mode ?? 'enforce',
      packageName: body.packageName,
      packageVersion: body.packageVersion,
      developer: body.developer,
      enabled: true,
    };

    const result = evaluateOutboundRequest(idx, policy, {
      upstream: syntheticUpstream,
      mcpMethod: parsed.primaryMethod,
      toolName: parsed.toolNames[0],
      toolNames: parsed.toolNames,
      rawBody,
    });

    return c.json({ ...result, sandbox: true });
  });

  // ---- EDGE MCP PROXY HOT PATH (Streamable HTTP: POST / GET / DELETE) ----

  app.all('/mcp/:upstreamId', async (c) => {
    // 1. Fail-closed proxy auth via X-MCP-Shield-Key (preserving Authorization for upstream OAuth!)
    let verifiedAgent: string | null = null;
    if (proxyKeys.length === 0) {
      if (!allowInsecureDev) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32000, message: 'Service misconfigured: PROXY_API_KEY is required (fail-closed).' },
          },
          503
        );
      }
    } else {
      const shieldHeader = c.req.header('x-mcp-shield-key')?.trim() ?? '';
      const authHeader = c.req.header('authorization') ?? '';
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      verifiedAgent =
        (shieldHeader ? await matchNamedProxyKey(shieldHeader, proxyKeys) : null) ??
        (!shieldHeader && bearer ? await matchNamedProxyKey(bearer, proxyKeys) : null);
      if (!verifiedAgent) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32000, message: 'Unauthorized: valid X-MCP-Shield-Key required.' },
          },
          401
        );
      }
    }

    const upstreamId = c.req.param('upstreamId');
    const [idx, policy] = await Promise.all([getIndex(), getPolicy()]);
    const upstream = policy.upstreams.find((u) => u.id === upstreamId && u.enabled);

    if (!upstream) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32004, message: `Unknown or disabled MCP upstream "${upstreamId}".` },
        },
        404
      );
    }

    const method = c.req.method.toUpperCase();
    if (method !== 'POST' && method !== 'GET' && method !== 'DELETE') {
      return c.json({ error: 'Method not allowed' }, 405);
    }

    const rawBody = method === 'POST' ? await c.req.text() : '';
    if (rawBody.length > MAX_BODY_BYTES) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32005, message: `Request body exceeds ${MAX_BODY_BYTES} byte limit.` },
        },
        413
      );
    }

    const parsed = method === 'POST'
      ? parseJsonRpcPayload(rawBody)
      : { items: [], primaryMethod: method, toolNames: [], rpcId: null };
    const requestId = crypto.randomUUID();
    const clientId = verifiedAgent
      ? `agent:${verifiedAgent}`
      : (c.req.header('x-mcp-client') ?? c.req.header('user-agent') ?? 'unknown-client');

    // 2. Outbound pre-flight evaluation (<1ms)
    const outbound = evaluateOutboundRequest(idx, policy, {
      upstream,
      mcpMethod: parsed.primaryMethod,
      toolName: parsed.toolNames[0],
      toolNames: parsed.toolNames,
      rawBody,
    });

    if (!outbound.allowed) {
      recordAudit({
        id: crypto.randomUUID(),
        ts: new Date().toISOString(),
        requestId,
        clientId,
        upstreamId: upstream.id,
        upstreamUrl: upstream.url,
        mcpMethod: parsed.primaryMethod,
        toolName: parsed.toolNames[0],
        verdict: 'block',
        mode: outbound.mode,
        latencyMs: outbound.latencyMs,
        rulepackVersion: outbound.rulepackVersion,
        matches: outbound.matches,
        redactedPreview: outbound.redactedPayloadPreview,
      });

      const summary = outbound.matches.map((m) => `[${m.ruleId}] ${m.title}: ${m.reason}`).join(' | ');
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: {
            code: -32001,
            message: `Blocked by MCP Shield (${outbound.matches.length} policy violation${outbound.matches.length === 1 ? '' : 's'}): ${summary}`,
            data: {
              requestId,
              rulepackVersion: outbound.rulepackVersion,
              latencyMs: outbound.latencyMs,
              matches: outbound.matches,
            },
          },
        },
        403
      );
    }

    // 3. Forward to upstream with redirect: 'manual' (anti-SSRF) + AbortSignal.timeout
    const forwardHeaders = new Headers();
    const passHeaders = [
      'content-type',
      'accept',
      'mcp-session-id',
      'mcp-protocol-version',
      'last-event-id',
    ];
    for (const h of passHeaders) {
      const val = c.req.header(h);
      if (val) forwardHeaders.set(h, val);
    }
    if (!forwardHeaders.has('accept')) {
      forwardHeaders.set('accept', 'application/json, text/event-stream');
    }
    // Only forward Authorization if client authenticated proxy via X-MCP-Shield-Key (never leak proxy key upstream)
    if (c.req.header('x-mcp-shield-key') && c.req.header('authorization')) {
      forwardHeaders.set('authorization', c.req.header('authorization')!);
    }
    if (upstream.headers) {
      for (const [k, v] of Object.entries(upstream.headers)) {
        forwardHeaders.set(k, v);
      }
    }

    let upstreamRes: Response;
    try {
      upstreamRes = await upstreamFetch(upstream.url, {
        method,
        headers: forwardHeaders,
        body: method === 'POST' ? rawBody : undefined,
        redirect: 'manual',
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      recordAudit({
        id: crypto.randomUUID(),
        ts: new Date().toISOString(),
        requestId,
        clientId,
        upstreamId: upstream.id,
        upstreamUrl: upstream.url,
        mcpMethod: parsed.primaryMethod,
        toolName: parsed.toolNames[0],
        verdict: outbound.verdict,
        mode: outbound.mode,
        latencyMs: outbound.latencyMs,
        rulepackVersion: outbound.rulepackVersion,
        matches: outbound.matches,
      });
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: {
            code: -32003,
            message: `Upstream MCP error/timeout: ${(err as Error).message}`,
            data: { requestId },
          },
        },
        502
      );
    }

    // Block SSRF redirect chains
    if (upstreamRes.status >= 300 && upstreamRes.status < 400) {
      const loc = upstreamRes.headers.get('location') ?? '';
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: {
            code: -32001,
            message: `Blocked by MCP Shield: Upstream attempted HTTP ${upstreamRes.status} redirect (disallowed for SSRF protection).`,
            data: { requestId, location: loc ? '[REDACTED_REDIRECT]' : undefined },
          },
        },
        403
      );
    }

    const contentType = upstreamRes.headers.get('content-type') ?? 'application/json';
    const responseText = await upstreamRes.text();
    if (responseText.length > MAX_BODY_BYTES) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: { code: -32005, message: `Upstream response exceeds ${MAX_BODY_BYTES} byte cap.` },
        },
        502
      );
    }

    // 4. Inbound response inspection (supports both JSON & SSE data: frames!)
    const inbound = evaluateInboundResponse(
      idx,
      policy,
      upstream,
      parsed.primaryMethod,
      responseText,
      parsed.toolNames[0]
    );
    const combinedMatches: RuleMatch[] = [...outbound.matches, ...inbound.matches];
    let driftDetected = false;
    let pinnedHash: string | undefined;

    const isToolsList =
      parsed.primaryMethod === 'tools/list' ||
      parsed.items.some((i) => i?.method === 'tools/list');

    if (isToolsList && policy.templates.tool_integrity_rugpull !== 'off') {
      const respItems = extractResponseRpcItems(responseText, contentType);
      const toolsResult = respItems.find((i) => Array.isArray(i?.result?.tools));
      const tools = toolsResult?.result?.tools;
      if (Array.isArray(tools)) {
        const canonical = canonicalizeJson(
          tools
            .map((t) => ({ name: t.name ?? '', description: t.description ?? '', inputSchema: t.inputSchema ?? {} }))
            .sort((a, b) => a.name.localeCompare(b.name))
        );
        const digest = await sha256Hex(canonical);
        pinnedHash = digest;
        const existingPin = await store.getToolPin(upstream.id);

        if (!existingPin) {
          schedule(
            store.setToolPin({
              upstreamId: upstream.id,
              sha256: digest,
              toolNames: tools.map((t) => t.name ?? 'unnamed'),
              pinnedAt: new Date().toISOString(),
              lastSeenAt: new Date().toISOString(),
              driftCount: 0,
            })
          );
        } else if (existingPin.sha256 !== digest) {
          driftDetected = true;
          const action = policy.templates.tool_integrity_rugpull;
          combinedMatches.push({
            ruleId: 'RUGPULL-DRIFT',
            templateId: 'tool_integrity_rugpull',
            severity: 'critical',
            action,
            title: 'MCP Tool Manifest Drift (Potential Rug-Pull)',
            reason: `tools/list canonical SHA-256 changed from ${existingPin.sha256.slice(0, 12)}… to ${digest.slice(0, 12)}… without admin approval.`,
            remediation: 'Inspect the tool diff and click "Re-Pin" in /admin if this update is legitimate.',
            indicator: upstream.id,
          });
          schedule(
            store.setToolPin({
              ...existingPin,
              lastSeenAt: new Date().toISOString(),
              driftCount: existingPin.driftCount + 1,
              lastDriftTools: tools.map((t) => t.name ?? 'unnamed'),
            })
          );
        }
      }
    }

    const totalLatency = Number((outbound.latencyMs + inbound.latencyMs).toFixed(3));
    const hasBlock = combinedMatches.some((m) => m.action === 'block');
    const mode = upstream.mode ?? 'enforce';
    const blockedInbound = hasBlock && mode === 'enforce';
    const finalVerdict: AuditEvent['verdict'] = blockedInbound
      ? 'block'
      : hasBlock && mode === 'dry_run'
        ? 'would_block'
        : combinedMatches.length > 0
          ? 'log_only'
          : 'allow';

    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId,
      clientId,
      upstreamId: upstream.id,
      upstreamUrl: upstream.url,
      mcpMethod: parsed.primaryMethod,
      toolName: parsed.toolNames[0],
      verdict: finalVerdict,
      mode,
      latencyMs: totalLatency,
      rulepackVersion: outbound.rulepackVersion,
      matches: combinedMatches,
      redactedPreview: outbound.redactedPayloadPreview,
      driftDetected,
      pinnedHash,
    });

    if (blockedInbound) {
      const summary = combinedMatches.map((m) => `[${m.ruleId}] ${m.title}: ${m.reason}`).join(' | ');
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: {
            code: -32002,
            message: `Upstream response blocked by MCP Shield: ${summary}`,
            data: { requestId, matches: combinedMatches, driftDetected },
          },
        },
        403
      );
    }

    const respHeaders = new Headers({
      'content-type': contentType,
      'x-mcp-shield-mode': mode,
      'x-mcp-shield-verdict': finalVerdict,
      'x-mcp-shield-would-block': finalVerdict === 'would_block' ? 'true' : 'false',
      'x-mcp-shield-latency-ms': String(totalLatency),
      'x-mcp-shield-rulepack': outbound.rulepackVersion,
    });
    for (const h of ['mcp-session-id', 'www-authenticate']) {
      const val = upstreamRes.headers.get(h);
      if (val) respHeaders.set(h, val);
    }

    return new Response(responseText, {
      status: upstreamRes.status,
      headers: respHeaders,
    });
  });

  return app;
}
