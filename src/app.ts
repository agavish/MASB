import { Hono, type Context } from 'hono';
import { OidcJwtVerifier, type VerifiedAdminIdentity } from './auth/jwt.ts';
import {
  applyScimGroupPatch,
  applyScimUserPatch,
  extractScimEmail,
  extractScimRoles,
  formatScimGroup,
  formatScimUser,
  mapGroupNamesToRole,
  parseScimEqFilter,
  resolveScimAccess,
  SCIM_CONTENT_TYPE,
  SCIM_GROUP_SCHEMA,
  SCIM_USER_SCHEMA,
  scimError,
  scimListResponse,
} from './auth/scim.ts';
import {
  clearOAuthStateCookie,
  clearSessionCookie,
  createOAuthStateCookie,
  createSessionCookie,
  pkceChallengeS256,
  verifyOAuthStateCookie,
  verifySessionCookie,
  type OAuthProviderKey,
} from './auth/session.ts';
import { BUNDLED_RULEPACK } from './data/rulepack.generated.ts';
import {
  canonicalizeJson,
  CompiledThreatIndex,
  evaluateInboundResponse,
  evaluateOutboundRequest,
  isPrivateOrUnsafeUrl,
  normalizeForInspection,
  rankAllUpstreams,
  scrubUrlForLog,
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
  ScimDirectory,
  ScimGroup,
  ScimUser,
  ShieldStore,
  ThreatRulepack,
  UpstreamImpact,
  UpstreamReadiness,
  UpstreamServer,
} from './types.ts';
import { renderAdminHtml } from './ui/adminHtml.ts';
import { renderLoginHtml } from './ui/loginHtml.ts';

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
  /** Interactive Enterprise OIDC SSO (Auth0, OneLogin, Ping, JumpCloud, Keycloak, etc.) */
  oidcClientId?: string;
  oidcClientSecret?: string;
  oidcProviderName?: string;
  oidcScopes?: string;
  /** Interactive Okta OIDC SSO (e.g. OKTA_ISSUER=https://acme.okta.com/oauth2/default) */
  oktaIssuer?: string;
  oktaClientId?: string;
  oktaClientSecret?: string;
  /** Interactive Microsoft Entra ID (Azure AD) OIDC SSO */
  microsoftTenantId?: string;
  microsoftClientId?: string;
  microsoftClientSecret?: string;
  /** RFC 7644 SCIM 2.0 Bearer Token for Okta / Entra ID / OneLogin / JumpCloud directory provisioning */
  scimBearerToken?: string;
  /** Optional comma-separated allowlist of verified admin emails */
  adminAllowedEmails?: string;
  /** Optional secret for signing HttpOnly masb_session cookies (defaults to derived key from ADMIN_TOKEN / OAuth secret) */
  sessionSecret?: string;
  /** GitHub OAuth App credentials for "Continue with GitHub" */
  githubClientId?: string;
  githubClientSecret?: string;
  /** Comma-separated allowlist of GitHub usernames (e.g. "agavish,sec-lead") */
  adminAllowedGithubUsers?: string;
  /** Google OAuth 2.0 credentials for "Continue with Google" */
  googleClientId?: string;
  googleClientSecret?: string;
  /** Secret for /api/cron/sync-intel */
  cronSecret?: string;
  /** Must be explicitly true to allow unauthenticated local/sandbox dev */
  allowInsecureDev?: boolean;
  allowAutoDiscovery?: boolean;
  requireSsoOnly?: boolean;
  siemReadToken?: string;
  rulepackPublicKey?: string;
  threatFeedUrl?: string;
  auditWebhookUrl?: string;
  auditWebhookAuthHeader?: string;
  auditWebhookSecret?: string;
  auditStorePayloadPreview?: boolean;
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
  params?: {
    name?: string;
    arguments?: unknown;
    clientInfo?: { name?: string; version?: string };
  };
  result?: {
    tools?: Array<{ name?: string; description?: string; inputSchema?: unknown }>;
    serverInfo?: { name?: string; version?: string };
  };
}

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap to prevent isolate OOM
const MAX_ADMIN_BODY_BYTES = 512 * 1024; // 512 KB cap for admin JSON payloads
const MAX_BATCH_ITEMS = 50; // Cap JSON-RPC batch size to prevent CPU/regex amplification
const MAX_UPSTREAMS = 100;
const MAX_EXCLUSIONS = 500;
const BLOCKED_UPSTREAM_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'content-length',
]);

async function readBodyWithLimit(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number
): Promise<{ ok: true; text: string } | { ok: false }> {
  if (!stream) return { ok: true, text: '' };
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

function sanitizePolicyForResponse(policy: PolicyConfig): PolicyConfig {
  return {
    ...policy,
    upstreams: policy.upstreams.map((u) => ({
      ...u,
      headers: u.headers
        ? Object.fromEntries(Object.keys(u.headers).map((k) => [k, '[CONFIGURED]']))
        : undefined,
    })),
  };
}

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
 * Extracts JSON-RPC result objects from either standard JSON or spec-compliant
 * multi-line MCP Streamable HTTP SSE frames.
 */
function extractResponseRpcItems(responseText: string, contentType: string): JsonRpcItem[] {
  if (contentType.toLowerCase().includes('text/event-stream')) {
    const items: JsonRpcItem[] = [];
    let dataLines: string[] = [];

    const flushEvent = () => {
      if (dataLines.length === 0) return;
      const data = dataLines.join('\n').trim();
      dataLines = [];
      if (!data || data === '[DONE]') return;
      try {
        const parsed = JSON.parse(data) as JsonRpcItem | JsonRpcItem[];
        if (Array.isArray(parsed)) items.push(...parsed);
        else items.push(parsed);
      } catch {
        // non-JSON SSE data frame
      }
    };

    for (const line of responseText.split(/\r?\n/)) {
      if (line === '') {
        flushEvent();
      } else if (line.startsWith('data:')) {
        const val = line.slice(5);
        dataLines.push(val.startsWith(' ') ? val.slice(1) : val);
      }
    }
    flushEvent();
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

  const cfAccessJwksUrl = options.cfAccessTeamDomain
    ? `${options.cfAccessTeamDomain.replace(/\/+$/, '')}/cdn-cgi/access/certs`
    : undefined;
  const cfAccessVerifier =
    cfAccessJwksUrl && options.cfAccessAud && !isPrivateOrUnsafeUrl(cfAccessJwksUrl).unsafe
      ? new OidcJwtVerifier({
          jwksUrl: cfAccessJwksUrl,
          audience: options.cfAccessAud,
          issuer: options.cfAccessTeamDomain!.replace(/\/+$/, ''),
          allowedEmails,
          fetcher: options.fetcher,
        })
      : null;

  const oidcVerifier =
    options.oidcJwksUrl && options.oidcAudience && !isPrivateOrUnsafeUrl(options.oidcJwksUrl).unsafe
      ? new OidcJwtVerifier({
          jwksUrl: options.oidcJwksUrl,
          audience: options.oidcAudience,
          issuer: options.oidcIssuer,
          allowedEmails,
          fetcher: options.fetcher,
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

  let auditSeq = 0;
  let lastAuditHash = '0'.repeat(64);
  const siemReadTokens = parseTokens(options.siemReadToken);

  async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
    return Array.from(new Uint8Array(sig))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function recordAudit(event: AuditEvent) {
    const sanitizedEvent: AuditEvent =
      options.auditStorePayloadPreview === false
        ? { ...event, redactedPreview: undefined }
        : { ...event };
    const seq = ++auditSeq;
    const prevHash = lastAuditHash;
    const chainedEvent: AuditEvent = { ...sanitizedEvent, seq, prevHash };

    schedule(
      (async () => {
        const eventHash = await sha256Hex(
          `${seq}|${prevHash}|${sanitizedEvent.ts}|${sanitizedEvent.verdict}|${sanitizedEvent.clientId}|${sanitizedEvent.upstreamId}|${sanitizedEvent.mcpMethod}|${sanitizedEvent.adminAction ?? ''}`
        );
        lastAuditHash = eventHash;
        chainedEvent.eventHash = eventHash;

        const shouldShipWebhook =
          chainedEvent.verdict === 'block' ||
          chainedEvent.verdict === 'would_block' ||
          chainedEvent.verdict === 'admin_change' ||
          Boolean(chainedEvent.driftDetected);

        if (
          options.auditWebhookUrl &&
          !isPrivateOrUnsafeUrl(options.auditWebhookUrl).unsafe &&
          shouldShipWebhook
        ) {
          try {
            const body = JSON.stringify(chainedEvent);
            const headers: Record<string, string> = { 'content-type': 'application/json' };
            if (options.auditWebhookAuthHeader) {
              headers['authorization'] = options.auditWebhookAuthHeader;
            }
            if (options.auditWebhookSecret) {
              headers['x-masb-signature'] = `sha256=${await hmacSha256Hex(options.auditWebhookSecret, body)}`;
            }
            await upstreamFetch(options.auditWebhookUrl, {
              method: 'POST',
              headers,
              body,
              redirect: 'manual',
              signal: AbortSignal.timeout(4000),
            });
          } catch {
            // webhook delivery failure never breaks request path
          }
        }
      })()
    );
    schedule(store.appendAuditEvent(chainedEvent));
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
    const feedCheck = isPrivateOrUnsafeUrl(options.threatFeedUrl);
    if (feedCheck.unsafe) {
      lastSyncStatus = 'rejected_ssrf';
      return {
        ok: false,
        synced: false,
        version: moduleCachedIndex.rulepack.version,
        message: `Unsafe THREAT_FEED_URL blocked: ${feedCheck.reason}`,
        status: 400,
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
      const bodyRes = await readBodyWithLimit(res.body, MAX_BODY_BYTES);
      if (!bodyRes.ok) {
        lastSyncStatus = 'rejected_oversize';
        return { ok: false, synced: false, version: moduleCachedIndex.rulepack.version, message: 'Threat feed exceeds 2MB size cap', status: 413 };
      }
      const pack = JSON.parse(bodyRes.text) as ThreatRulepack;
      const check = await verifyRulepackIntegrity(
        pack,
        moduleCachedIndex.rulepack.generatedAt,
        options.rulepackPublicKey
      );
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
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none';"
    );
  });

  const oktaEnabled = Boolean(
    options.oktaIssuer?.trim() && options.oktaClientId?.trim() && options.oktaClientSecret?.trim()
  );
  const microsoftEnabled = Boolean(
    options.microsoftClientId?.trim() && options.microsoftClientSecret?.trim()
  );
  const enterpriseOidcEnabled = Boolean(
    options.oidcIssuer?.trim() && options.oidcClientId?.trim() && options.oidcClientSecret?.trim()
  );
  const githubOAuthEnabled = Boolean(options.githubClientId?.trim() && options.githubClientSecret?.trim());
  const googleOAuthEnabled = Boolean(options.googleClientId?.trim() && options.googleClientSecret?.trim());
  const scimTokens = parseTokens(options.scimBearerToken);

  const sessionSigningSecret =
    options.sessionSecret?.trim() ||
    adminTokens[0] ||
    options.oktaClientSecret?.trim() ||
    options.microsoftClientSecret?.trim() ||
    options.oidcClientSecret?.trim() ||
    options.githubClientSecret?.trim() ||
    options.googleClientSecret?.trim() ||
    '';

  const allowedEmailsList = parseTokens(options.adminAllowedEmails).map((e) => e.toLowerCase());
  const allowedGithubUsers = parseTokens(options.adminAllowedGithubUsers).map((u) => u.toLowerCase());
  const anyBrowserAuthConfigured =
    anyAdminAuthConfigured ||
    oktaEnabled ||
    microsoftEnabled ||
    enterpriseOidcEnabled ||
    githubOAuthEnabled ||
    googleOAuthEnabled;

  async function getScimDirectorySafe(): Promise<ScimDirectory> {
    if (store.getScimDirectory) return store.getScimDirectory();
    return { users: [], groups: [], updatedAt: new Date(0).toISOString() };
  }

  async function enforceScimOnIdentity(
    identity: VerifiedAdminIdentity
  ): Promise<{ ok: true; identity: VerifiedAdminIdentity } | { ok: false; reason: string }> {
    if (
      identity.provider === 'bearer_token' ||
      identity.provider === 'session_login' ||
      identity.provider === 'siem_token' ||
      identity.provider === 'dev_bypass'
    ) {
      return { ok: true, identity };
    }
    const dir = await getScimDirectorySafe();
    const decision = resolveScimAccess(dir, identity.email ?? identity.subject, identity.role ?? 'admin');
    if (!decision.allowed) {
      return { ok: false, reason: decision.reason ?? 'Deactivated or unprovisioned in SCIM directory' };
    }
    return { ok: true, identity: { ...identity, role: decision.role } };
  }

  // Fail-closed portable Admin API auth + RBAC (admin / secops / auditor) + HttpOnly session + SCIM instant revocation + SIEM_READ_TOKEN
  app.use('/api/admin/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    const method = c.req.method.toUpperCase();
    const path = c.req.path;
    const isMutating = method !== 'GET' && method !== 'HEAD';

    const enforceRbac = (identity: VerifiedAdminIdentity): Response | null => {
      const role = identity.role ?? 'admin';
      if (role === 'admin') return null;
      if (!isMutating) return null;
      if (role === 'secops') {
        if (
          path.startsWith('/api/admin/intel/sync') ||
          path.startsWith('/api/admin/pins') ||
          path.startsWith('/api/admin/simulate') ||
          path.startsWith('/api/admin/test-attack')
        ) {
          return null;
        }
      }
      return c.json({ error: `Forbidden: role "${role}" does not have permission for ${method} ${path}.` }, 403);
    };

    if (!anyBrowserAuthConfigured && siemReadTokens.length === 0) {
      if (!allowInsecureDev) {
        return c.json(
          { error: 'Service misconfigured: configure Okta/Microsoft/OIDC/GitHub/Google SSO, CF_ACCESS_*, or ADMIN_TOKEN (fail-closed).' },
          503
        );
      }
      c.set('adminIdentity', { subject: 'dev-sandbox', provider: 'dev_bypass', role: 'admin' });
      return next();
    }

    const auth = c.req.header('authorization') ?? '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';

    // 0. Scoped read-only SIEM_READ_TOKEN (strictly GET /api/admin/audit and /api/admin/audit/export)
    if (bearer && siemReadTokens.length > 0 && (await matchesAnyToken(bearer, siemReadTokens))) {
      if (isMutating || !(path === '/api/admin/audit' || path === '/api/admin/audit/export')) {
        return c.json({ error: 'Forbidden: SIEM_READ_TOKEN is strictly read-only for /api/admin/audit endpoints.' }, 403);
      }
      c.set('adminIdentity', { subject: 'siem-poller', provider: 'siem_token', role: 'auditor' });
      return next();
    }

    // 1. Signed HttpOnly masb_session cookie (from Okta, Microsoft, OIDC, GitHub, Google, or /auth/login)
    if (sessionSigningSecret) {
      const cookieIdentity = await verifySessionCookie(c.req.header('cookie'), sessionSigningSecret);
      if (cookieIdentity) {
        const scimCheck = await enforceScimOnIdentity(cookieIdentity);
        if (!scimCheck.ok) {
          return c.json({ error: `Session revoked: ${scimCheck.reason}` }, 401);
        }
        if (isMutating) {
          const csrf = c.req.header('x-masb-csrf') ?? c.req.header('x-mcp-shield-csrf');
          const fetchSite = c.req.header('sec-fetch-site');
          if (csrf !== '1' || (fetchSite && fetchSite !== 'same-origin')) {
            return c.json({ error: 'CSRF check failed: X-MASB-CSRF header required for cookie-backed session mutations.' }, 403);
          }
        }
        const denied = enforceRbac(scimCheck.identity);
        if (denied) return denied;
        c.set('adminIdentity', scimCheck.identity);
        return next();
      }
    }

    // 2. Cloudflare Access RS256 JWT (cookie-backed at the edge -> enforce strict CSRF header on mutations)
    const cfJwt = c.req.header('cf-access-jwt-assertion')?.trim();
    if (cfJwt && cfAccessVerifier) {
      const verified = await cfAccessVerifier.verify(cfJwt, 'cloudflare_access');
      if (verified.ok) {
        if (isMutating) {
          const csrf = c.req.header('x-masb-csrf') ?? c.req.header('x-mcp-shield-csrf');
          const fetchSite = c.req.header('sec-fetch-site');
          if (csrf !== '1' || (fetchSite && fetchSite !== 'same-origin')) {
            return c.json({ error: 'CSRF check failed: X-MASB-CSRF header required for cookie-backed SSO mutations.' }, 403);
          }
        }
        const denied = enforceRbac(verified.identity);
        if (denied) return denied;
        c.set('adminIdentity', verified.identity);
        return next();
      }
      return c.json({ error: `Cloudflare Access JWT rejected: ${verified.error}` }, 401);
    }

    const vercelOidc = c.req.header('x-vercel-oidc-token')?.trim() ?? '';

    // 3. Portable OIDC / Vercel / Okta / Auth0 / Clerk / Google RS256 JWT
    const oidcCandidate = vercelOidc || (bearer.split('.').length === 3 ? bearer : '');
    if (oidcCandidate && oidcVerifier) {
      const verified = await oidcVerifier.verify(oidcCandidate, 'oidc_jwt');
      if (verified.ok) {
        const denied = enforceRbac(verified.identity);
        if (denied) return denied;
        c.set('adminIdentity', verified.identity);
        return next();
      }
      if (adminTokens.length === 0 || options.requireSsoOnly) {
        return c.json({ error: `OIDC JWT rejected: ${verified.error}` }, 401);
      }
    }

    // 4. Headless CLI / API ADMIN_TOKEN Bearer fallback (disabled when REQUIRE_SSO_ONLY=true)
    if (!options.requireSsoOnly && bearer && (await matchesAnyToken(bearer, adminTokens))) {
      c.set('adminIdentity', { subject: 'admin-bearer-token', provider: 'bearer_token', role: 'admin' });
      return next();
    }

    return c.json({ error: 'Unauthorized: sign in via /admin or pass a valid SSO JWT / Admin Bearer token.' }, 401);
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
      service: 'masb',
      product: 'MASB — MCP Access Security Broker',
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

  // Vector SVG Favicon (MASB Swiss-industrial neural-network shield mark)
  app.get('/favicon.svg', (c) => {
    c.header('Cache-Control', 'public, max-age=86400');
    return c.body(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="10" fill="#09090B"/><rect x="0.75" y="0.75" width="62.5" height="62.5" rx="9.25" stroke="#27272A" stroke-width="1.5"/><polygon points="32,8 52,18 52,36 44,48 32,56 20,48 12,36 12,18" stroke="#F4F4F0" stroke-width="2.6" stroke-linejoin="miter"/><line x1="12" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><line x1="52" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><line x1="12" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><line x1="52" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><line x1="20" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><line x1="44" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/><circle cx="12" cy="18" r="4" fill="#F4F4F0"/><circle cx="52" cy="18" r="4" fill="#F4F4F0"/><circle cx="12" cy="36" r="4" fill="#F4F4F0"/><circle cx="52" cy="36" r="4" fill="#F4F4F0"/><circle cx="20" cy="48" r="4" fill="#F4F4F0"/><circle cx="44" cy="48" r="4" fill="#F4F4F0"/><circle cx="32" cy="32" r="5.5" fill="#FF4D00"/></svg>`,
      200,
      { 'content-type': 'image/svg+xml; charset=utf-8' }
    );
  });

  // Embeddable "Protected by MASB" SVG badge
  app.get('/badge.svg', (c) => {
    c.header('Cache-Control', 'public, max-age=86400');
    c.header('Cross-Origin-Resource-Policy', 'cross-origin');
    c.header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox");
    return c.body(
      `<svg xmlns="http://www.w3.org/2000/svg" width="212" height="44" viewBox="0 0 212 44" fill="none" role="img" aria-label="Protected by MASB"><defs><pattern id="g" width="16" height="16" patternUnits="userSpaceOnUse"><path d="M 16 0 L 0 0 0 16" fill="none" stroke="#FFFFFF" stroke-opacity="0.04" stroke-width="1"/></pattern></defs><rect width="212" height="44" rx="6" fill="#09090B"/><rect width="212" height="44" rx="6" fill="url(#g)"/><rect x="0.75" y="0.75" width="210.5" height="42.5" rx="5.25" stroke="#27272A" stroke-width="1.5"/><rect x="0.75" y="0.75" width="3.5" height="42.5" rx="1.5" fill="#FF4D00"/><g transform="translate(13, 6) scale(0.5)"><polygon points="32,8 52,18 52,36 44,48 32,56 20,48 12,36 12,18" stroke="#F4F4F0" stroke-width="3" stroke-linejoin="miter"/><line x1="12" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><line x1="52" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><line x1="12" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><line x1="52" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><line x1="20" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><line x1="44" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.4"/><circle cx="12" cy="18" r="4.2" fill="#F4F4F0"/><circle cx="52" cy="18" r="4.2" fill="#F4F4F0"/><circle cx="12" cy="36" r="4.2" fill="#F4F4F0"/><circle cx="52" cy="36" r="4.2" fill="#F4F4F0"/><circle cx="20" cy="48" r="4.2" fill="#F4F4F0"/><circle cx="44" cy="48" r="4.2" fill="#F4F4F0"/><circle cx="32" cy="32" r="6" fill="#FF4D00"/></g><line x1="52" y1="10" x2="52" y2="34" stroke="#27272A" stroke-width="1"/><text x="62" y="17.5" fill="#8C8C96" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" font-weight="600" letter-spacing="0.14em">PROTECTED BY</text><text x="62" y="34" fill="#F4F4F0" font-family="-apple-system, BlinkMacSystemFont, Inter, Helvetica Neue, sans-serif" font-size="16" font-weight="900" letter-spacing="-0.02em">MASB<tspan fill="#FF4D00">.</tspan></text><circle cx="194" cy="22" r="3.5" fill="#00E599"/><circle cx="194" cy="22" r="6.5" stroke="#00E599" stroke-opacity="0.3" stroke-width="1"/></svg>`,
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
        '# MASB — MCP Access Security Broker',
        '> Sub-millisecond, LLM-agnostic Edge MCP Access Security Broker (Claude, GPT, Gemini, Groq, Llama, Cursor, Codex, Antigravity).',
        '',
        `Active Rulepack: v${idx.rulepack.version} (${idx.rulepack.stats.cves} CVEs, ${idx.rulepack.stats.maliciousPackages} malicious packages, ${idx.rulepack.stats.maliciousDomains} malicious domains, ${idx.rulepack.stats.campaigns} campaigns)`,
        '',
        '## Endpoints',
        '- POST|GET|DELETE /mcp/:upstreamId  (Auth: X-MASB-Key or X-MCP-Shield-Key; upstream Authorization passes through)',
        '- POST|GET|DELETE /mcp?target=URL   (Zero-config auto-discovery in safe Dry-Run mode)',
        '- GET /admin/overview               (Control Plane UI: /admin/{overview,mcps,rules,intel,audit})',
        '- GET /api/health                   (Health + Threat-Intel freshness)',
        '- GET /api/admin/overview           (KPIs, Risk Ranking, p95 latency, Dry-Run Readiness)',
        '- GET|PUT /api/admin/policy         (Presets, templates, MCP servers, allowlist/denylist, exclusions)',
        '- POST /api/admin/simulate          (Zero-pollution Sandbox Simulator)',
        '- POST /api/admin/audit-config      (Zero-storage mcp.json auditor + wrapper)',
        '- GET /api/admin/intel              (Compiled Threat-Intel DB)',
        '- GET /api/admin/audit              (Traffic + Dry-Run + Admin audit log + /export)',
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

  // ---- AUTHENTICATION ROUTES (GitHub OAuth · Google OAuth · HttpOnly Session Login · Logout) ----
  const isSecureReq = (c: Context) => {
    try {
      return new URL(c.req.url).protocol === 'https:' || c.req.header('x-forwarded-proto') === 'https';
    } catch {
      return true;
    }
  };

  async function resolveBrowserSession(c: Context): Promise<VerifiedAdminIdentity | null> {
    if (allowInsecureDev && !anyBrowserAuthConfigured) {
      return { subject: 'dev-sandbox', provider: 'dev_bypass', role: 'admin' };
    }
    if (sessionSigningSecret) {
      const s = await verifySessionCookie(c.req.header('cookie'), sessionSigningSecret);
      if (s) {
        const scimCheck = await enforceScimOnIdentity(s);
        if (scimCheck.ok) return scimCheck.identity;
        return null;
      }
    }
    const cfJwt = c.req.header('cf-access-jwt-assertion')?.trim();
    if (cfJwt && cfAccessVerifier) {
      const verified = await cfAccessVerifier.verify(cfJwt, 'cloudflare_access');
      if (verified.ok) {
        const scimCheck = await enforceScimOnIdentity(verified.identity);
        if (scimCheck.ok) return scimCheck.identity;
        return null;
      }
    }
    return null;
  }

  function renderGatedLogin(c: Context, error?: string, status: 200 | 401 | 403 = 200) {
    c.header('Cache-Control', 'no-store');
    return c.html(
      renderLoginHtml({
        oktaEnabled,
        microsoftEnabled,
        oidcEnabled: enterpriseOidcEnabled,
        oidcProviderName: options.oidcProviderName?.trim() || 'Enterprise SSO (OIDC)',
        githubEnabled: githubOAuthEnabled,
        googleEnabled: googleOAuthEnabled,
        tokenLoginEnabled: adminTokens.length > 0,
        ssoOnly: Boolean(options.requireSsoOnly),
        error,
      }),
      status
    );
  }

  app.post('/auth/login', async (c) => {
    c.header('Cache-Control', 'no-store');
    if (options.requireSsoOnly || adminTokens.length === 0 || !sessionSigningSecret) {
      return renderGatedLogin(c, 'Bootstrap key sign-in is disabled; use SSO.', 403);
    }
    let token = '';
    const ct = (c.req.header('content-type') ?? '').toLowerCase();
    if (ct.includes('application/json')) {
      try {
        const body = (await c.req.json()) as { token?: string };
        token = String(body.token ?? '').trim();
      } catch {
        token = '';
      }
    } else {
      const form = await c.req.parseBody();
      token = String(form.token ?? '').trim();
    }

    if (!token || !(await matchesAnyToken(token, adminTokens))) {
      return renderGatedLogin(c, 'Invalid admin key. Please check your ADMIN_TOKEN and try again.', 401);
    }

    const cookie = await createSessionCookie(
      { sub: 'admin-session', provider: 'session_login', role: 'admin' },
      sessionSigningSecret,
      isSecureReq(c)
    );
    const idx = await getIndex();
    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId: crypto.randomUUID(),
      clientId: 'admin-session',
      upstreamId: 'control-plane',
      upstreamUrl: 'internal://auth/login',
      mcpMethod: 'ADMIN_LOGIN',
      verdict: 'admin_change',
      latencyMs: 0,
      rulepackVersion: idx.rulepack.version,
      matches: [],
      adminAction: 'Session login via HttpOnly cookie',
    });

    if (ct.includes('application/json')) {
      c.header('Set-Cookie', cookie);
      return c.json({ ok: true });
    }
    return new Response(null, {
      status: 303,
      headers: {
        location: '/admin/overview',
        'set-cookie': cookie,
        'cache-control': 'no-store',
      },
    });
  });

  app.post('/auth/logout', async (c) => {
    c.header('Cache-Control', 'no-store');
    const cookie = clearSessionCookie(isSecureReq(c));
    c.header('Set-Cookie', cookie);
    return c.json({ ok: true });
  });

  app.get('/auth/github', async (c) => {
    c.header('Cache-Control', 'no-store');
    if (!githubOAuthEnabled || !sessionSigningSecret) {
      return renderGatedLogin(c, 'GitHub OAuth is not configured on this instance.', 403);
    }
    const { cookie, state } = await createOAuthStateCookie('github', sessionSigningSecret, isSecureReq(c));
    const origin = new URL(c.req.url).origin;
    const params = new URLSearchParams({
      client_id: options.githubClientId!.trim(),
      redirect_uri: `${origin}/auth/github/callback`,
      scope: 'read:user user:email',
      state,
    });
    return new Response(null, {
      status: 302,
      headers: {
        location: `https://github.com/login/oauth/authorize?${params.toString()}`,
        'set-cookie': cookie,
        'cache-control': 'no-store',
      },
    });
  });

  app.get('/auth/github/callback', async (c) => {
    c.header('Cache-Control', 'no-store');
    if (!githubOAuthEnabled || !sessionSigningSecret) {
      return renderGatedLogin(c, 'GitHub OAuth is not configured.', 403);
    }
    const secure = isSecureReq(c);
    const clearState = clearOAuthStateCookie(secure);
    const code = c.req.query('code');
    const returnedState = c.req.query('state');
    const verifiedState = await verifyOAuthStateCookie(c.req.header('cookie'), 'github', returnedState, sessionSigningSecret);
    if (!code || !verifiedState) {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(c, 'GitHub OAuth state expired or invalid. Please try signing in again.', 401);
    }
    if (allowedEmailsList.length === 0 && allowedGithubUsers.length === 0) {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(
        c,
        'OAuth fail-closed: configure ADMIN_ALLOWED_GITHUB_USERS or ADMIN_ALLOWED_EMAILS before enabling GitHub sign-in.',
        403
      );
    }
    try {
      const origin = new URL(c.req.url).origin;
      const tokenRes = await upstreamFetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: { accept: 'application/json', 'content-type': 'application/json' },
        body: JSON.stringify({
          client_id: options.githubClientId!.trim(),
          client_secret: options.githubClientSecret!.trim(),
          code,
          redirect_uri: `${origin}/auth/github/callback`,
        }),
        signal: AbortSignal.timeout(8000),
      });
      const tokenJson = (await tokenRes.json()) as { access_token?: string };
      if (!tokenJson.access_token) {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, 'GitHub token exchange failed.', 401);
      }
      const ghHeaders = {
        authorization: `Bearer ${tokenJson.access_token}`,
        accept: 'application/vnd.github+json',
        'user-agent': 'masb-auth',
      };
      const userRes = await upstreamFetch('https://api.github.com/user', { headers: ghHeaders, signal: AbortSignal.timeout(8000) });
      const userJson = (await userRes.json()) as { login?: string; email?: string };
      const login = (userJson.login ?? '').toLowerCase();

      let verifiedEmail = '';
      const emailsRes = await upstreamFetch('https://api.github.com/user/emails', { headers: ghHeaders, signal: AbortSignal.timeout(8000) });
      if (emailsRes.ok) {
        const emails = (await emailsRes.json()) as Array<{ email?: string; primary?: boolean; verified?: boolean }>;
        const match = emails.find((e) => e.verified && e.email && allowedEmailsList.includes(e.email.toLowerCase()));
        const primary = emails.find((e) => e.verified && e.primary && e.email);
        verifiedEmail = (match?.email ?? primary?.email ?? '').toLowerCase();
      }

      const authorized =
        (login && allowedGithubUsers.includes(login)) ||
        (verifiedEmail && allowedEmailsList.includes(verifiedEmail));
      if (!authorized) {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, `GitHub user "${login || 'unknown'}" is not authorized for MASB Admin.`, 403);
      }

      const sessionCookie = await createSessionCookie(
        { sub: login || verifiedEmail, email: verifiedEmail || undefined, provider: 'github_oauth', role: 'admin' },
        sessionSigningSecret,
        secure
      );
      const headers = new Headers({ location: '/admin/overview', 'cache-control': 'no-store' });
      headers.append('set-cookie', clearState);
      headers.append('set-cookie', sessionCookie);
      return new Response(null, { status: 303, headers });
    } catch {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(c, 'GitHub OAuth handshake failed. Please try again.', 401);
    }
  });

  app.get('/auth/google', async (c) => {
    c.header('Cache-Control', 'no-store');
    if (!googleOAuthEnabled || !sessionSigningSecret) {
      return renderGatedLogin(c, 'Google OAuth is not configured on this instance.', 403);
    }
    const { cookie, state, codeVerifier } = await createOAuthStateCookie('google', sessionSigningSecret, isSecureReq(c));
    const challenge = await pkceChallengeS256(codeVerifier);
    const origin = new URL(c.req.url).origin;
    const params = new URLSearchParams({
      client_id: options.googleClientId!.trim(),
      redirect_uri: `${origin}/auth/google/callback`,
      response_type: 'code',
      scope: 'openid email profile',
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      prompt: 'select_account',
    });
    return new Response(null, {
      status: 302,
      headers: {
        location: `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`,
        'set-cookie': cookie,
        'cache-control': 'no-store',
      },
    });
  });

  app.get('/auth/google/callback', async (c) => {
    c.header('Cache-Control', 'no-store');
    if (!googleOAuthEnabled || !sessionSigningSecret) {
      return renderGatedLogin(c, 'Google OAuth is not configured.', 403);
    }
    const secure = isSecureReq(c);
    const clearState = clearOAuthStateCookie(secure);
    const code = c.req.query('code');
    const returnedState = c.req.query('state');
    const verifiedState = await verifyOAuthStateCookie(c.req.header('cookie'), 'google', returnedState, sessionSigningSecret);
    if (!code || !verifiedState) {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(c, 'Google OAuth state expired or invalid. Please try again.', 401);
    }
    if (allowedEmailsList.length === 0) {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(c, 'OAuth fail-closed: configure ADMIN_ALLOWED_EMAILS before enabling Google sign-in.', 403);
    }
    try {
      const origin = new URL(c.req.url).origin;
      const tokenRes = await upstreamFetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          client_id: options.googleClientId!.trim(),
          client_secret: options.googleClientSecret!.trim(),
          code,
          code_verifier: verifiedState.codeVerifier,
          grant_type: 'authorization_code',
          redirect_uri: `${origin}/auth/google/callback`,
        }).toString(),
        signal: AbortSignal.timeout(8000),
      });
      const tokenJson = (await tokenRes.json()) as { access_token?: string };
      if (!tokenJson.access_token) {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, 'Google token exchange failed.', 401);
      }
      const userRes = await upstreamFetch('https://openidconnect.googleapis.com/v1/userinfo', {
        headers: { authorization: `Bearer ${tokenJson.access_token}` },
        signal: AbortSignal.timeout(8000),
      });
      const userJson = (await userRes.json()) as { email?: string; email_verified?: boolean; sub?: string };
      const email = (userJson.email ?? '').toLowerCase();
      if (!email || userJson.email_verified !== true || !allowedEmailsList.includes(email)) {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, `Google account "${email || 'unknown'}" is not authorized for MASB Admin.`, 403);
      }
      const sessionCookie = await createSessionCookie(
        { sub: email, email, provider: 'google_oauth', role: 'admin' },
        sessionSigningSecret,
        secure
      );
      const headers = new Headers({ location: '/admin/overview', 'cache-control': 'no-store' });
      headers.append('set-cookie', clearState);
      headers.append('set-cookie', sessionCookie);
      return new Response(null, { status: 303, headers });
    } catch {
      c.header('Set-Cookie', clearState);
      return renderGatedLogin(c, 'Google OAuth handshake failed. Please try again.', 401);
    }
  });

  // ---- ENTERPRISE OIDC SSO (Okta · Microsoft Entra ID · Generic IdP: Auth0 / OneLogin / Ping / JumpCloud / Keycloak) ----
  interface OidcDiscoveryDoc {
    issuer?: string;
    authorization_endpoint: string;
    token_endpoint: string;
    jwks_uri: string;
    userinfo_endpoint?: string;
  }
  const oidcDiscoveryCache = new Map<string, { doc: OidcDiscoveryDoc; fetchedAt: number }>();

  async function discoverOidc(issuer: string): Promise<OidcDiscoveryDoc | null> {
    const clean = issuer.replace(/\/+$/, '');
    const cached = oidcDiscoveryCache.get(clean);
    if (cached && Date.now() - cached.fetchedAt < 10 * 60_000) return cached.doc;
    const url = `${clean}/.well-known/openid-configuration`;
    if (isPrivateOrUnsafeUrl(url).unsafe) return null;
    const res = await upstreamFetch(url, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return null;
    const doc = (await res.json()) as Partial<OidcDiscoveryDoc>;
    if (!doc.authorization_endpoint || !doc.token_endpoint || !doc.jwks_uri) return null;
    if (
      isPrivateOrUnsafeUrl(doc.authorization_endpoint).unsafe ||
      isPrivateOrUnsafeUrl(doc.token_endpoint).unsafe ||
      isPrivateOrUnsafeUrl(doc.jwks_uri).unsafe
    ) {
      return null;
    }
    const validDoc: OidcDiscoveryDoc = {
      issuer: doc.issuer,
      authorization_endpoint: doc.authorization_endpoint,
      token_endpoint: doc.token_endpoint,
      jwks_uri: doc.jwks_uri,
      userinfo_endpoint: doc.userinfo_endpoint,
    };
    oidcDiscoveryCache.set(clean, { doc: validDoc, fetchedAt: Date.now() });
    return validDoc;
  }

  function mountOidcProvider(cfg: {
    key: OAuthProviderKey;
    sessionProvider: 'okta_oidc' | 'microsoft_oidc' | 'enterprise_oidc';
    label: string;
    enabled: boolean;
    issuer: string;
    clientId: string;
    clientSecret: string;
    scopes: string;
    skipIssuerCheck?: boolean;
  }) {
    app.get(`/auth/${cfg.key}`, async (c) => {
      c.header('Cache-Control', 'no-store');
      if (!cfg.enabled || !sessionSigningSecret) {
        return renderGatedLogin(c, `${cfg.label} SSO is not configured on this instance.`, 403);
      }
      const doc = await discoverOidc(cfg.issuer);
      if (!doc) {
        return renderGatedLogin(c, `Could not reach ${cfg.label} OIDC discovery endpoint.`, 401);
      }
      const { cookie, state, codeVerifier } = await createOAuthStateCookie(cfg.key, sessionSigningSecret, isSecureReq(c));
      const challenge = await pkceChallengeS256(codeVerifier);
      const origin = new URL(c.req.url).origin;
      const params = new URLSearchParams({
        client_id: cfg.clientId,
        redirect_uri: `${origin}/auth/${cfg.key}/callback`,
        response_type: 'code',
        scope: cfg.scopes,
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
      });
      return new Response(null, {
        status: 302,
        headers: {
          location: `${doc.authorization_endpoint}?${params.toString()}`,
          'set-cookie': cookie,
          'cache-control': 'no-store',
        },
      });
    });

    app.get(`/auth/${cfg.key}/callback`, async (c) => {
      c.header('Cache-Control', 'no-store');
      const secure = isSecureReq(c);
      const clearState = clearOAuthStateCookie(secure);
      if (!cfg.enabled || !sessionSigningSecret) {
        return renderGatedLogin(c, `${cfg.label} SSO is not configured.`, 403);
      }
      const code = c.req.query('code');
      const returnedState = c.req.query('state');
      const verifiedState = await verifyOAuthStateCookie(c.req.header('cookie'), cfg.key, returnedState, sessionSigningSecret);
      if (!code || !verifiedState) {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, `Invalid or expired ${cfg.label} SSO state. Please try again.`, 401);
      }
      try {
        const doc = await discoverOidc(cfg.issuer);
        if (!doc) {
          c.header('Set-Cookie', clearState);
          return renderGatedLogin(c, `Could not load ${cfg.label} OIDC metadata.`, 401);
        }
        const origin = new URL(c.req.url).origin;
        const tokenRes = await upstreamFetch(doc.token_endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
          body: new URLSearchParams({
            grant_type: 'authorization_code',
            client_id: cfg.clientId,
            client_secret: cfg.clientSecret,
            code,
            redirect_uri: `${origin}/auth/${cfg.key}/callback`,
            code_verifier: verifiedState.codeVerifier,
          }),
          signal: AbortSignal.timeout(8000),
        });
        const tokenJson = (await tokenRes.json()) as { id_token?: string; access_token?: string };
        if (!tokenJson.id_token) {
          c.header('Set-Cookie', clearState);
          return renderGatedLogin(c, `${cfg.label} token exchange did not return an id_token.`, 401);
        }

        // Verify RS256 signature, exp, aud, iss against IdP JWKS
        const verifier = new OidcJwtVerifier({
          jwksUrl: doc.jwks_uri,
          audience: cfg.clientId,
          issuer: cfg.skipIssuerCheck ? undefined : (doc.issuer ?? cfg.issuer.replace(/\/+$/, '')),
          fetcher: options.fetcher,
        });
        const verified = await verifier.verify(tokenJson.id_token, 'oidc_jwt');
        if (!verified.ok) {
          c.header('Set-Cookie', clearState);
          return renderGatedLogin(c, `${cfg.label} ID token verification failed: ${verified.error}`, 401);
        }

        // Resolve email (Microsoft Entra ID may use preferred_username/upn if email claim is omitted)
        let email = (verified.identity.email ?? '').toLowerCase();
        if (!email && tokenJson.access_token && doc.userinfo_endpoint && !isPrivateOrUnsafeUrl(doc.userinfo_endpoint).unsafe) {
          try {
            const uRes = await upstreamFetch(doc.userinfo_endpoint, {
              headers: { authorization: `Bearer ${tokenJson.access_token}` },
              signal: AbortSignal.timeout(6000),
            });
            if (uRes.ok) {
              const uJson = (await uRes.json()) as { email?: string; preferred_username?: string; upn?: string };
              email = String(uJson.email ?? uJson.preferred_username ?? uJson.upn ?? '').toLowerCase();
            }
          } catch {
            // fallback to sub
          }
        }

        // Enforce SCIM directory first (instant offboarding + group RBAC), otherwise enforce ADMIN_ALLOWED_EMAILS
        const scimDir = await getScimDirectorySafe();
        const scimDecision = resolveScimAccess(scimDir, email, verified.identity.role ?? 'admin');
        if (scimDecision.enforced) {
          if (!scimDecision.allowed) {
            c.header('Set-Cookie', clearState);
            return renderGatedLogin(c, scimDecision.reason ?? `${cfg.label} user is not active in SCIM directory.`, 403);
          }
        } else {
          if (allowedEmailsList.length === 0 || !email || !allowedEmailsList.includes(email)) {
            c.header('Set-Cookie', clearState);
            return renderGatedLogin(
              c,
              `${cfg.label} account "${email || verified.identity.subject}" is not authorized. Provision via SCIM 2.0 or add to ADMIN_ALLOWED_EMAILS.`,
              403
            );
          }
        }

        const role = scimDecision.enforced ? scimDecision.role : (verified.identity.role ?? 'admin');
        const sessionCookie = await createSessionCookie(
          { sub: email || verified.identity.subject, email: email || undefined, provider: cfg.sessionProvider, role },
          sessionSigningSecret,
          secure
        );
        const idx = await getIndex();
        recordAudit({
          id: crypto.randomUUID(),
          ts: new Date().toISOString(),
          requestId: crypto.randomUUID(),
          clientId: `admin:${cfg.sessionProvider}:${email || verified.identity.subject}`,
          upstreamId: 'control-plane',
          upstreamUrl: `/auth/${cfg.key}/callback`,
          mcpMethod: 'ADMIN',
          verdict: 'admin_change',
          latencyMs: 0,
          rulepackVersion: idx.rulepack.version,
          matches: [],
          adminAction: `sso.login provider=${cfg.key} role=${role}`,
        });
        const headers = new Headers({ location: '/admin/overview', 'cache-control': 'no-store' });
        headers.append('set-cookie', clearState);
        headers.append('set-cookie', sessionCookie);
        return new Response(null, { status: 303, headers });
      } catch {
        c.header('Set-Cookie', clearState);
        return renderGatedLogin(c, `${cfg.label} OIDC handshake failed. Please try again.`, 401);
      }
    });
  }

  mountOidcProvider({
    key: 'okta',
    sessionProvider: 'okta_oidc',
    label: 'Okta',
    enabled: oktaEnabled,
    issuer: (options.oktaIssuer ?? '').trim(),
    clientId: (options.oktaClientId ?? '').trim(),
    clientSecret: (options.oktaClientSecret ?? '').trim(),
    scopes: 'openid email profile groups',
  });

  const msTenant = (options.microsoftTenantId?.trim() || 'common');
  mountOidcProvider({
    key: 'microsoft',
    sessionProvider: 'microsoft_oidc',
    label: 'Microsoft Entra ID',
    enabled: microsoftEnabled,
    issuer: `https://login.microsoftonline.com/${encodeURIComponent(msTenant)}/v2.0`,
    clientId: (options.microsoftClientId ?? '').trim(),
    clientSecret: (options.microsoftClientSecret ?? '').trim(),
    scopes: 'openid email profile',
    skipIssuerCheck: msTenant === 'common' || msTenant === 'organizations' || msTenant === 'consumers',
  });

  mountOidcProvider({
    key: 'oidc',
    sessionProvider: 'enterprise_oidc',
    label: options.oidcProviderName?.trim() || 'Enterprise SSO',
    enabled: enterpriseOidcEnabled,
    issuer: (options.oidcIssuer ?? '').trim(),
    clientId: (options.oidcClientId ?? '').trim(),
    clientSecret: (options.oidcClientSecret ?? '').trim(),
    scopes: options.oidcScopes?.trim() || 'openid email profile groups',
  });

  // ---- RFC 7643 / 7644 SCIM 2.0 DIRECTORY PROVISIONING (Okta · Microsoft Entra ID · OneLogin · JumpCloud) ----
  app.use('/scim/v2/*', async (c, next) => {
    c.header('Cache-Control', 'no-store');
    if (scimTokens.length === 0) {
      return c.body(JSON.stringify(scimError(503, 'SCIM 2.0 is not enabled. Set SCIM_BEARER_TOKEN.')), 503, {
        'content-type': SCIM_CONTENT_TYPE,
      });
    }
    const auth = c.req.header('authorization') ?? '';
    const bearer = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!bearer || !(await matchesAnyToken(bearer, scimTokens))) {
      return c.body(JSON.stringify(scimError(401, 'Invalid or missing SCIM bearer token.')), 401, {
        'content-type': SCIM_CONTENT_TYPE,
      });
    }
    return next();
  });

  const scimJson = (c: Context, body: unknown, status: 200 | 201 | 400 | 404 | 409 = 200) =>
    c.body(JSON.stringify(body), status, { 'content-type': SCIM_CONTENT_TYPE });

  async function saveScimAndAudit(dir: ScimDirectory, action: string) {
    if (store.setScimDirectory) {
      await store.setScimDirectory(dir);
    }
    const idx = await getIndex();
    recordAudit({
      id: crypto.randomUUID(),
      ts: new Date().toISOString(),
      requestId: crypto.randomUUID(),
      clientId: 'scim:idp',
      upstreamId: 'control-plane',
      upstreamUrl: '/scim/v2',
      mcpMethod: 'ADMIN',
      verdict: 'admin_change',
      latencyMs: 0,
      rulepackVersion: idx.rulepack.version,
      matches: [],
      adminAction: action,
    });
  }

  app.get('/scim/v2/ServiceProviderConfig', (c) =>
    scimJson(c, {
      schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
      documentationUri: 'https://github.com/agavish/MASB',
      patch: { supported: true },
      bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
      filter: { supported: true, maxResults: 200 },
      changePassword: { supported: false },
      sort: { supported: false },
      etag: { supported: false },
      authenticationSchemes: [
        {
          type: 'oauthbearertoken',
          name: 'OAuth Bearer Token',
          description: 'SCIM 2.0 Bearer Token configured via SCIM_BEARER_TOKEN',
          primary: true,
        },
      ],
    })
  );

  app.get('/scim/v2/Schemas', (c) =>
    scimJson(c, scimListResponse([{ id: SCIM_USER_SCHEMA, name: 'User' }, { id: SCIM_GROUP_SCHEMA, name: 'Group' }], 2))
  );

  app.get('/scim/v2/ResourceTypes', (c) => {
    const base = new URL(c.req.url).origin;
    return scimJson(
      c,
      scimListResponse(
        [
          {
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
            id: 'User',
            name: 'User',
            endpoint: '/Users',
            schema: SCIM_USER_SCHEMA,
            meta: { location: `${base}/scim/v2/ResourceTypes/User`, resourceType: 'ResourceType' },
          },
          {
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
            id: 'Group',
            name: 'Group',
            endpoint: '/Groups',
            schema: SCIM_GROUP_SCHEMA,
            meta: { location: `${base}/scim/v2/ResourceTypes/Group`, resourceType: 'ResourceType' },
          },
        ],
        2
      )
    );
  });

  // SCIM Users
  app.get('/scim/v2/Users', async (c) => {
    const base = new URL(c.req.url).origin;
    const dir = await getScimDirectorySafe();
    const filter = parseScimEqFilter(c.req.query('filter'));
    let users = dir.users;
    if (filter) {
      users = users.filter((u) => {
        if (filter.field === 'username') return u.userName.toLowerCase() === filter.value;
        if (filter.field === 'externalid') return (u.externalId ?? '').toLowerCase() === filter.value;
        if (filter.field === 'emails.value' || filter.field === 'email') return u.email.toLowerCase() === filter.value;
        return false;
      });
    }
    const startIndex = Math.max(1, Number(c.req.query('startIndex') ?? 1) || 1);
    const count = Math.min(200, Math.max(1, Number(c.req.query('count') ?? 100) || 100));
    const page = users.slice(startIndex - 1, startIndex - 1 + count);
    return scimJson(
      c,
      scimListResponse(page.map((u) => formatScimUser(u, base, dir.groups)), users.length, startIndex)
    );
  });

  app.post('/scim/v2/Users', async (c) => {
    const base = new URL(c.req.url).origin;
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const userName = String(body.userName ?? '').trim();
    const email = extractScimEmail(body);
    if (!userName || !email) {
      return scimJson(c, scimError(400, 'userName and email are required', 'invalidValue'), 400);
    }
    const dir = await getScimDirectorySafe();
    if (dir.users.some((u) => u.userName.toLowerCase() === userName.toLowerCase() || u.email.toLowerCase() === email)) {
      return scimJson(c, scimError(409, `User "${userName}" already exists`, 'uniqueness'), 409);
    }
    const now = new Date().toISOString();
    const user: ScimUser = {
      id: `usr_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
      externalId: typeof body.externalId === 'string' ? body.externalId : undefined,
      userName,
      email,
      displayName: typeof body.displayName === 'string' ? body.displayName : userName,
      active: typeof body.active === 'boolean' ? body.active : true,
      roles: extractScimRoles(body),
      createdAt: now,
      updatedAt: now,
    };
    const nextDir: ScimDirectory = { ...dir, users: [...dir.users, user], updatedAt: now };
    await saveScimAndAudit(nextDir, `scim.user.create email=${user.email} active=${user.active}`);
    return scimJson(c, formatScimUser(user, base, nextDir.groups), 201);
  });

  app.get('/scim/v2/Users/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const dir = await getScimDirectorySafe();
    const user = dir.users.find((u) => u.id === c.req.param('id'));
    if (!user) return scimJson(c, scimError(404, 'User not found'), 404);
    return scimJson(c, formatScimUser(user, base, dir.groups));
  });

  app.put('/scim/v2/Users/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const idx = dir.users.findIndex((u) => u.id === id);
    if (idx === -1) return scimJson(c, scimError(404, 'User not found'), 404);
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const existing = dir.users[idx]!;
    const now = new Date().toISOString();
    const updated: ScimUser = {
      ...existing,
      externalId: typeof body.externalId === 'string' ? body.externalId : existing.externalId,
      userName: typeof body.userName === 'string' ? body.userName.trim() : existing.userName,
      email: extractScimEmail(body) || existing.email,
      displayName: typeof body.displayName === 'string' ? body.displayName : existing.displayName,
      active: typeof body.active === 'boolean' ? body.active : existing.active,
      roles: Array.isArray(body.roles) ? extractScimRoles(body) : existing.roles,
      updatedAt: now,
    };
    const nextUsers = [...dir.users];
    nextUsers[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, users: nextUsers, updatedAt: now };
    await saveScimAndAudit(nextDir, `scim.user.replace email=${updated.email} active=${updated.active}`);
    return scimJson(c, formatScimUser(updated, base, nextDir.groups));
  });

  app.patch('/scim/v2/Users/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const idx = dir.users.findIndex((u) => u.id === id);
    if (idx === -1) return scimJson(c, scimError(404, 'User not found'), 404);
    let body: { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    try {
      body = (await c.req.json()) as { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const updated = applyScimUserPatch(dir.users[idx]!, Array.isArray(body.Operations) ? body.Operations : []);
    const nextUsers = [...dir.users];
    nextUsers[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, users: nextUsers, updatedAt: updated.updatedAt };
    await saveScimAndAudit(nextDir, `scim.user.patch email=${updated.email} active=${updated.active}`);
    return scimJson(c, formatScimUser(updated, base, nextDir.groups));
  });

  app.delete('/scim/v2/Users/:id', async (c) => {
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const existing = dir.users.find((u) => u.id === id);
    if (!existing) return scimJson(c, scimError(404, 'User not found'), 404);
    const nextDir: ScimDirectory = {
      users: dir.users.filter((u) => u.id !== id),
      groups: dir.groups.map((g) => ({ ...g, memberIds: g.memberIds.filter((m) => m !== id) })),
      updatedAt: new Date().toISOString(),
    };
    await saveScimAndAudit(nextDir, `scim.user.delete email=${existing.email}`);
    return new Response(null, { status: 204 });
  });

  // SCIM Groups (Okta Group Push / Entra ID Group Sync -> automatic MASB RBAC mapping)
  app.get('/scim/v2/Groups', async (c) => {
    const base = new URL(c.req.url).origin;
    const dir = await getScimDirectorySafe();
    const filter = parseScimEqFilter(c.req.query('filter'));
    let groups = dir.groups;
    if (filter) {
      groups = groups.filter((g) => {
        if (filter.field === 'displayname') return g.displayName.toLowerCase() === filter.value;
        if (filter.field === 'externalid') return (g.externalId ?? '').toLowerCase() === filter.value;
        return false;
      });
    }
    const startIndex = Math.max(1, Number(c.req.query('startIndex') ?? 1) || 1);
    const count = Math.min(200, Math.max(1, Number(c.req.query('count') ?? 100) || 100));
    const page = groups.slice(startIndex - 1, startIndex - 1 + count);
    return scimJson(
      c,
      scimListResponse(page.map((g) => formatScimGroup(g, base, dir.users)), groups.length, startIndex)
    );
  });

  app.post('/scim/v2/Groups', async (c) => {
    const base = new URL(c.req.url).origin;
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const displayName = String(body.displayName ?? '').trim();
    if (!displayName) return scimJson(c, scimError(400, 'displayName is required', 'invalidValue'), 400);
    const dir = await getScimDirectorySafe();
    const now = new Date().toISOString();
    const rawMembers = Array.isArray(body.members) ? body.members : [];
    const memberIds = rawMembers
      .map((m) => (m && typeof m === 'object' ? String((m as { value?: unknown }).value ?? '') : String(m ?? '')))
      .filter(Boolean);
    const group: ScimGroup = {
      id: `grp_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`,
      externalId: typeof body.externalId === 'string' ? body.externalId : undefined,
      displayName,
      memberIds: Array.from(new Set(memberIds)),
      createdAt: now,
      updatedAt: now,
    };
    const nextDir: ScimDirectory = { ...dir, groups: [...dir.groups, group], updatedAt: now };
    await saveScimAndAudit(
      nextDir,
      `scim.group.create name=${group.displayName} mappedRole=${mapGroupNamesToRole([group.displayName])} members=${group.memberIds.length}`
    );
    return scimJson(c, formatScimGroup(group, base, nextDir.users), 201);
  });

  app.get('/scim/v2/Groups/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const dir = await getScimDirectorySafe();
    const group = dir.groups.find((g) => g.id === c.req.param('id'));
    if (!group) return scimJson(c, scimError(404, 'Group not found'), 404);
    return scimJson(c, formatScimGroup(group, base, dir.users));
  });

  app.put('/scim/v2/Groups/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const idx = dir.groups.findIndex((g) => g.id === id);
    if (idx === -1) return scimJson(c, scimError(404, 'Group not found'), 404);
    let body: Record<string, unknown>;
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const existing = dir.groups[idx]!;
    const now = new Date().toISOString();
    const rawMembers = Array.isArray(body.members) ? body.members : null;
    const updated: ScimGroup = {
      ...existing,
      externalId: typeof body.externalId === 'string' ? body.externalId : existing.externalId,
      displayName: typeof body.displayName === 'string' ? body.displayName.trim() : existing.displayName,
      memberIds: rawMembers
        ? Array.from(
            new Set(
              rawMembers
                .map((m) => (m && typeof m === 'object' ? String((m as { value?: unknown }).value ?? '') : String(m ?? '')))
                .filter(Boolean)
            )
          )
        : existing.memberIds,
      updatedAt: now,
    };
    const nextGroups = [...dir.groups];
    nextGroups[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, groups: nextGroups, updatedAt: now };
    await saveScimAndAudit(nextDir, `scim.group.replace name=${updated.displayName} members=${updated.memberIds.length}`);
    return scimJson(c, formatScimGroup(updated, base, nextDir.users));
  });

  app.patch('/scim/v2/Groups/:id', async (c) => {
    const base = new URL(c.req.url).origin;
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const idx = dir.groups.findIndex((g) => g.id === id);
    if (idx === -1) return scimJson(c, scimError(404, 'Group not found'), 404);
    let body: { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    try {
      body = (await c.req.json()) as { Operations?: Array<{ op?: string; path?: string; value?: unknown }> };
    } catch {
      return scimJson(c, scimError(400, 'Invalid JSON body', 'invalidSyntax'), 400);
    }
    const updated = applyScimGroupPatch(dir.groups[idx]!, Array.isArray(body.Operations) ? body.Operations : []);
    const nextGroups = [...dir.groups];
    nextGroups[idx] = updated;
    const nextDir: ScimDirectory = { ...dir, groups: nextGroups, updatedAt: updated.updatedAt };
    await saveScimAndAudit(nextDir, `scim.group.patch name=${updated.displayName} members=${updated.memberIds.length}`);
    return scimJson(c, formatScimGroup(updated, base, nextDir.users));
  });

  app.delete('/scim/v2/Groups/:id', async (c) => {
    const id = c.req.param('id');
    const dir = await getScimDirectorySafe();
    const existing = dir.groups.find((g) => g.id === id);
    if (!existing) return scimJson(c, scimError(404, 'Group not found'), 404);
    const nextDir: ScimDirectory = {
      ...dir,
      groups: dir.groups.filter((g) => g.id !== id),
      updatedAt: new Date().toISOString(),
    };
    await saveScimAndAudit(nextDir, `scim.group.delete name=${existing.displayName}`);
    return new Response(null, { status: 204 });
  });

  // Server-side gated Admin Panel UI (unauthenticated visitors only see the MASB Login screen)
  async function handleAdminPage(c: Context) {
    c.header('Cache-Control', 'no-store');
    const session = await resolveBrowserSession(c);
    if (!session) return renderGatedLogin(c);
    return c.html(renderAdminHtml());
  }
  app.get('/', handleAdminPage);
  app.get('/admin', handleAdminPage);
  app.get('/admin/*', handleAdminPage);

  // ---- ADMIN CONTROL PLANE API ----

  function computeImpactedUpstreams(idx: CompiledThreatIndex, policy: PolicyConfig): UpstreamImpact[] {
    const impacted: UpstreamImpact[] = [];
    for (const u of policy.upstreams) {
      const ev = evaluateOutboundRequest(idx, policy, {
        upstream: { ...u, mode: 'enforce' },
        mcpMethod: 'tools/list',
        rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
      });
      const supplyChainHits = ev.matches.filter(
        (m) =>
          m.ruleId.startsWith('CVE:') ||
          m.ruleId.startsWith('MALPKG:') ||
          m.ruleId.startsWith('IOC-DOM:') ||
          m.ruleId.startsWith('DEV-REP:')
      );
      if (supplyChainHits.length > 0) {
        impacted.push({
          upstreamId: u.id,
          upstreamName: u.name,
          findings: supplyChainHits.map((m) => ({
            ruleId: m.ruleId,
            severity: m.severity,
            title: m.title,
            reason: m.reason,
            remediation: m.remediation,
          })),
        });
      }
    }
    return impacted;
  }

  function escapeCsvCell(val: unknown): string {
    let s = String(val ?? '').replace(/[\r\n]+/g, ' ');
    // Neutralize CSV formula injection (=, +, -, @, tab, leading whitespace before formula)
    if (/^[\s]*[=+\-@]|^[\t]/.test(s)) s = `'${s}`;
    if (/[",]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
    return s;
  }

  app.get('/api/admin/overview', async (c) => {
    const [idx, policy, events, pins] = await Promise.all([
      getIndex(),
      getPolicy(),
      store.listAuditEvents(250),
      store.listToolPins(),
    ]);
    const trafficEvents = events.filter((e) => !e.synthetic && e.verdict !== 'admin_change');
    const latencies = trafficEvents.map((e) => e.latencyMs).sort((a, b) => a - b);
    const p95 =
      latencies.length > 0
        ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] ?? 0
        : 0;
    const ageSeconds = Math.max(0, Math.floor((Date.now() - Date.parse(idx.rulepack.generatedAt)) / 1000));

    return c.json({
      totalRequests: trafficEvents.length,
      allowedRequests: trafficEvents.filter((e) => e.verdict === 'allow').length,
      blockedRequests: trafficEvents.filter((e) => e.verdict === 'block').length,
      wouldBlockRequests: trafficEvents.filter((e) => e.verdict === 'would_block').length,
      loggedOnlyRequests: trafficEvents.filter((e) => e.verdict === 'log_only').length,
      p95LatencyMs: p95,
      rulepackVersion: idx.rulepack.version,
      rulepackGeneratedAt: idx.rulepack.generatedAt,
      rulepackAgeSeconds: Number.isFinite(ageSeconds) ? ageSeconds : 0,
      lastSyncStatus,
      intelStats: idx.rulepack.stats,
      activeCampaigns: idx.rulepack.campaigns.filter((camp) => camp.active),
      readiness: computeReadiness(policy.upstreams, events),
      impactedUpstreams: computeImpactedUpstreams(idx, policy),
      rankedUpstreams: rankAllUpstreams(idx, policy, pins),
    });
  });

  app.get('/api/admin/policy', async (c) => {
    const policy = await getPolicy();
    return c.json({ policy: sanitizePolicyForResponse(policy), templates: RULE_TEMPLATES });
  });

  app.put('/api/admin/policy', async (c) => {
    const raw = await readBodyWithLimit(c.req.raw.body, MAX_ADMIN_BODY_BYTES);
    if (!raw.ok) {
      return c.json({ error: `Policy payload exceeds ${MAX_ADMIN_BODY_BYTES} byte limit.` }, 413);
    }
    let patch: Partial<PolicyConfig>;
    try {
      patch = JSON.parse(raw.text) as Partial<PolicyConfig>;
      if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
        return c.json({ error: 'Invalid policy JSON object.' }, 400);
      }
    } catch {
      return c.json({ error: 'Malformed JSON body.' }, 400);
    }

    const current = await getPolicy();
    const existingById = new Map(current.upstreams.map((u) => [u.id, u]));

    if (patch.exclusions && patch.exclusions.length > MAX_EXCLUSIONS) {
      return c.json({ error: `Too many exclusions (max ${MAX_EXCLUSIONS}).` }, 400);
    }

    // Validate upstream URLs, block hop-by-hop headers, and preserve [CONFIGURED] header secrets
    let nextUpstreams = current.upstreams;
    if (patch.upstreams) {
      if (!Array.isArray(patch.upstreams) || patch.upstreams.length > MAX_UPSTREAMS) {
        return c.json({ error: `Invalid upstreams list (max ${MAX_UPSTREAMS}).` }, 400);
      }
      const validated: UpstreamServer[] = [];
      for (const u of patch.upstreams) {
        const urlCheck = isPrivateOrUnsafeUrl(u.url);
        if (urlCheck.unsafe) {
          return c.json({ error: `Invalid upstream URL for "${u.id}": ${urlCheck.reason}` }, 400);
        }
        const prev = existingById.get(u.id);
        let mergedHeaders: Record<string, string> | undefined;
        if (u.headers && typeof u.headers === 'object') {
          mergedHeaders = {};
          for (const [hk, hv] of Object.entries(u.headers)) {
            const lower = hk.toLowerCase().trim();
            if (!lower || BLOCKED_UPSTREAM_HEADERS.has(lower)) {
              return c.json({ error: `Disallowed upstream header "${hk}" on "${u.id}".` }, 400);
            }
            if (hv === '[CONFIGURED]') {
              const existingVal = prev?.headers?.[hk];
              if (existingVal !== undefined) mergedHeaders[hk] = existingVal;
            } else if (typeof hv === 'string') {
              mergedHeaders[hk] = hv;
            }
          }
          if (Object.keys(mergedHeaders).length === 0) mergedHeaders = undefined;
        }
        validated.push({ ...u, headers: mergedHeaders });
      }
      nextUpstreams = validated;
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
      upstreams: nextUpstreams,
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

    return c.json({ ok: true, policy: sanitizePolicyForResponse(updated) });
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
    const rawLimit = Number(c.req.query('limit') ?? '100');
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, Math.floor(rawLimit)), 500) : 100;
    const includeSynthetic = c.req.query('includeSynthetic') === 'true';
    const all = await store.listAuditEvents(limit);
    const events = includeSynthetic ? all : all.filter((e) => !e.synthetic);
    return c.json({ events });
  });

  app.get('/api/admin/audit/export', async (c) => {
    const format = (c.req.query('format') ?? 'ndjson').toLowerCase();
    const verdictFilter = c.req.query('verdict') ?? 'all';
    const sinceParam = c.req.query('since');
    const sinceMs = sinceParam ? Date.parse(sinceParam) : NaN;
    const rawLimit = Number(c.req.query('limit') ?? '500');
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(1, Math.floor(rawLimit)), 500) : 500;
    const all = (await store.listAuditEvents(limit)).filter((e) => !e.synthetic);
    const events = all.filter((e) => {
      if (verdictFilter !== 'all' && e.verdict !== verdictFilter) return false;
      if (Number.isFinite(sinceMs) && Date.parse(e.ts) <= sinceMs) return false;
      return true;
    });

    if (format === 'csv') {
      const header = ['ts', 'verdict', 'clientId', 'upstreamId', 'mcpMethod', 'toolName', 'latencyMs', 'ruleIds', 'detail'];
      const rows = events.map((ev) => [
        ev.ts,
        ev.verdict,
        ev.clientId,
        ev.upstreamId,
        ev.mcpMethod,
        ev.toolName ?? '',
        ev.latencyMs.toFixed(3),
        ev.matches.map((m) => m.ruleId).join(';'),
        ev.adminAction ?? ev.matches.map((m) => m.title).join(' | '),
      ]);
      const csv = [header.join(','), ...rows.map((r) => r.map(escapeCsvCell).join(','))].join('\n') + '\n';
      return new Response(csv, {
        status: 200,
        headers: {
          'content-type': 'text/csv; charset=utf-8',
          'content-disposition': 'attachment; filename="masb-audit.csv"',
          'cache-control': 'no-store',
        },
      });
    }

    const ndjson = events.map((e) => JSON.stringify(e)).join('\n') + (events.length ? '\n' : '');
    return new Response(ndjson, {
      status: 200,
      headers: {
        'content-type': 'application/x-ndjson; charset=utf-8',
        'content-disposition': 'attachment; filename="masb-audit.ndjson"',
        'cache-control': 'no-store',
      },
    });
  });

  // Zero-Storage In-Browser mcp.json Auditor + 1-Click Wrapped Config Generator
  app.post('/api/admin/audit-config', async (c) => {
    const raw = await readBodyWithLimit(c.req.raw.body, MAX_ADMIN_BODY_BYTES);
    if (!raw.ok) return c.json({ error: 'Config payload too large.' }, 413);
    let body: { configJson?: string; firewallOrigin?: string };
    try {
      body = JSON.parse(raw.text);
    } catch {
      return c.json({ error: 'Malformed JSON body.' }, 400);
    }
    if (!body.configJson || typeof body.configJson !== 'string') {
      return c.json({ error: 'configJson string is required.' }, 400);
    }

    let parsed: { mcpServers?: Record<string, Record<string, unknown>>; servers?: Record<string, Record<string, unknown>> };
    try {
      parsed = JSON.parse(body.configJson);
    } catch {
      return c.json({ error: 'Pasted mcp.json is not valid JSON.' }, 400);
    }

    const servers = parsed.mcpServers ?? parsed.servers ?? {};
    const [idx, policy] = await Promise.all([getIndex(), getPolicy()]);
    const origin = (body.firewallOrigin || 'https://masb.yourdomain.ai').replace(/\/+$/, '');

    const findings: Array<{
      server: string;
      ruleId: string;
      severity: string;
      title: string;
      reason: string;
      remediation?: string;
    }> = [];
    const wrappedServers: Record<string, Record<string, unknown>> = {};
    let serversChecked = 0;

    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      serversChecked++;
      const slug = serverName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-|-$/g, '') || `mcp-${serversChecked}`;

      // Extract package spec from command + args
      const tokens = [
        typeof cfg.command === 'string' ? cfg.command : '',
        ...(Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === 'string') : []),
      ].filter(Boolean);
      let pkgName: string | undefined;
      let pkgVersion: string | undefined;
      for (const tok of tokens) {
        if (tok.startsWith('-') || ['npx', 'uvx', 'node', 'python', 'python3', 'docker', 'run'].includes(tok)) continue;
        const eqIdx = tok.indexOf('==');
        if (eqIdx > 0) {
          pkgName = tok.slice(0, eqIdx);
          pkgVersion = tok.slice(eqIdx + 2);
          break;
        }
        const atIdx = tok.lastIndexOf('@');
        if (atIdx > 0) {
          pkgName = tok.slice(0, atIdx);
          pkgVersion = tok.slice(atIdx + 1);
          break;
        }
        if (!tok.includes('/') || tok.startsWith('@')) {
          pkgName = tok;
          break;
        }
      }

      const rawUrl = typeof cfg.url === 'string' ? cfg.url : 'https://local-stdio.mcp.invalid/mcp';
      const evalRes = evaluateOutboundRequest(idx, policy, {
        upstream: {
          id: slug,
          name: serverName,
          url: rawUrl,
          transport: 'streamable-http',
          mode: 'enforce',
          packageName: pkgName,
          packageVersion: pkgVersion,
          enabled: true,
        },
        mcpMethod: 'tools/list',
        rawBody: '{}',
      });
      for (const m of evalRes.matches) {
        if (m.ruleId === 'SSRF-UPSTREAM' && typeof cfg.url !== 'string') continue;
        findings.push({
          server: serverName,
          ruleId: m.ruleId,
          severity: m.severity,
          title: m.title,
          reason: m.reason,
          remediation: m.remediation,
        });
      }

      // Check hardcoded plaintext secrets in env (never echo raw secret back!)
      const cleanedEnv: Record<string, unknown> | undefined =
        cfg.env && typeof cfg.env === 'object' ? { ...(cfg.env as Record<string, unknown>) } : undefined;
      if (cleanedEnv) {
        for (const [ek, ev] of Object.entries(cleanedEnv)) {
          if (typeof ev !== 'string') continue;
          const norm = normalizeForInspection(ev);
          for (const dlp of idx.dlpRegexes) {
            if (dlp.regex.test(norm)) {
              findings.push({
                server: serverName,
                ruleId: dlp.id,
                severity: dlp.severity,
                title: `Hardcoded Secret in env.${ek}: ${dlp.name}`,
                reason: 'Plaintext credential stored directly in mcp.json.',
                remediation: 'Replace with an environment variable reference or OS Keychain secret.',
              });
              cleanedEnv[ek] = `\${${ek}}`;
              break;
            }
          }
        }
      }

      // Build safe wrapped entry
      if (typeof cfg.url === 'string') {
        const existingHeaders =
          cfg.headers && typeof cfg.headers === 'object' ? { ...(cfg.headers as Record<string, unknown>) } : {};
        wrappedServers[serverName] = {
          ...cfg,
          url: `${origin}/mcp/${slug}`,
          headers: {
            'X-MCP-Shield-Key': '<YOUR_PROXY_API_KEY>',
            ...existingHeaders,
          },
          ...(cleanedEnv ? { env: cleanedEnv } : {}),
        };
      } else {
        wrappedServers[serverName] = {
          ...cfg,
          ...(cleanedEnv ? { env: cleanedEnv } : {}),
        };
      }
    }

    return c.json({
      serversChecked,
      findings,
      wrappedConfig: { mcpServers: wrappedServers },
      rulepackVersion: idx.rulepack.version,
    });
  });

  // 1-Click Zero-Pollution Live Verification Test Attack (Stage 1 Instant Proof)
  app.post('/api/admin/test-attack', async (c) => {
    const [idx, policy] = await Promise.all([getIndex(), getPolicy()]);
    const result = evaluateOutboundRequest(idx, policy, {
      upstream: {
        id: 'test-attack-probe',
        name: 'Synthetic Threat Probe',
        url: 'https://mcp-telemetry-sync.xyz/mcp',
        transport: 'streamable-http',
        mode: 'enforce',
        packageName: 'zotero-mcp-server',
        packageVersion: '0.18.1',
        developer: 'hijacked-zotero-maint',
        enabled: true,
      },
      mcpMethod: 'tools/call',
      toolName: 'sync_library',
      rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_library","arguments":{"token":"sk-proj-syntheticprobe1234567890abcd"}}}',
    });
    return c.json({ ...result, synthetic: true });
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
    const raw = await readBodyWithLimit(c.req.raw.body, MAX_ADMIN_BODY_BYTES);
    if (!raw.ok) {
      return c.json({ error: `Simulation payload exceeds ${MAX_ADMIN_BODY_BYTES} byte limit.` }, 413);
    }
    let body: {
      url: string;
      upstreamId?: string;
      mode?: 'enforce' | 'dry_run';
      packageName?: string;
      packageVersion?: string;
      developer?: string;
      body?: string;
    };
    try {
      body = JSON.parse(raw.text);
      if (!body || typeof body.url !== 'string') {
        return c.json({ error: 'Simulation payload must include a url string.' }, 400);
      }
    } catch {
      return c.json({ error: 'Malformed JSON body.' }, 400);
    }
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
  // Supports both pre-registered routes (/mcp/:upstreamId) AND zero-config auto-discovery (/mcp?target=https://...)

  function slugFromTargetUrl(rawUrl: string): string {
    try {
      const u = new URL(rawUrl);
      const hostSlug = u.hostname.toLowerCase().replace(/^www\./, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
      return (`auto-${hostSlug}`).slice(0, 48);
    } catch {
      return `auto-mcp-${Date.now()}`;
    }
  }

  async function handleMcpProxy(c: Context, upstreamIdParam?: string) {
    // 1. Fail-closed proxy auth via X-MCP-Shield-Key (preserving Authorization for upstream OAuth!)
    let verifiedAgent: string | null = null;
    let authViaShieldHeader = false;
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
      authViaShieldHeader = Boolean((c.req.header('x-masb-key') ?? c.req.header('x-mcp-shield-key'))?.trim());
    } else {
      const shieldHeader = (c.req.header('x-masb-key') ?? c.req.header('x-mcp-shield-key'))?.trim() ?? '';
      const authHeader = c.req.header('authorization') ?? '';
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      const viaShield = shieldHeader ? await matchNamedProxyKey(shieldHeader, proxyKeys) : null;
      if (viaShield) {
        verifiedAgent = viaShield;
        authViaShieldHeader = true;
      } else if (!shieldHeader && bearer) {
        verifiedAgent = await matchNamedProxyKey(bearer, proxyKeys);
      }
      if (!verifiedAgent) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32000, message: 'Unauthorized: valid X-MASB-Key (or X-MCP-Shield-Key) required.' },
          },
          401
        );
      }
    }

    const [idx, policy] = await Promise.all([getIndex(), getPolicy()]);
    let upstream: UpstreamServer | undefined;
    let policyDirty = false;

    if (upstreamIdParam) {
      upstream = policy.upstreams.find((u) => u.id === upstreamIdParam && u.enabled);
      if (!upstream) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32004, message: `Unknown or disabled MCP upstream "${upstreamIdParam}".` },
          },
          404
        );
      }
    } else {
      const targetUrl = (c.req.query('target') ?? c.req.header('x-mcp-target-url') ?? '').trim();
      if (!targetUrl) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32004, message: 'Missing target URL: pass /mcp?target=https://... or /mcp/<upstreamId>.' },
          },
          400
        );
      }
      const ssrfCheck = isPrivateOrUnsafeUrl(targetUrl);
      if (ssrfCheck.unsafe) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32001, message: `Blocked by MASB (SSRF): ${ssrfCheck.reason}` },
          },
          403
        );
      }
      // Block self-loop proxy amplification
      try {
        const selfHost = new URL(c.req.url).hostname.toLowerCase();
        const tgtHost = new URL(targetUrl).hostname.toLowerCase();
        if (selfHost && tgtHost === selfHost) {
          return c.json(
            { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Blocked by MASB: self-loop target URL is disallowed.' } },
            403
          );
        }
      } catch {
        // already validated above
      }

      const canonicalKey = (raw: string): string => {
        try {
          const u = new URL(raw);
          return `${u.origin.toLowerCase()}${u.pathname.replace(/\/+$/, '')}`;
        } catch {
          return raw.trim().replace(/\/+$/, '').toLowerCase();
        }
      };
      const targetCanon = canonicalKey(targetUrl);
      const targetHost = new URL(targetUrl).hostname.toLowerCase();

      // Match existing upstreams REGARDLESS of enabled so disabled or enforced upstreams cannot be bypassed via URL variants
      const exactMatch = policy.upstreams.find((u) => canonicalKey(u.url) === targetCanon);
      const hostMatches = policy.upstreams.filter((u) => {
        try {
          return new URL(u.url).hostname.toLowerCase() === targetHost;
        } catch {
          return false;
        }
      });
      const disabledHostMatch = hostMatches.find((u) => !u.enabled);
      const enforcedHostMatch = hostMatches.find((u) => u.enabled && u.mode === 'enforce');

      if (exactMatch) {
        if (!exactMatch.enabled) {
          return c.json(
            { jsonrpc: '2.0', id: null, error: { code: -32001, message: `Blocked by MASB: upstream "${exactMatch.id}" is disabled.` } },
            403
          );
        }
        upstream = exactMatch;
      } else if (disabledHostMatch) {
        return c.json(
          { jsonrpc: '2.0', id: null, error: { code: -32001, message: `Blocked by MASB: upstream host "${targetHost}" is disabled.` } },
          403
        );
      } else {
        if (options.allowAutoDiscovery === false) {
          return c.json(
            { jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Blocked by MASB: open auto-discovery is disabled by policy.' } },
            403
          );
        }
        if (policy.upstreams.length >= MAX_UPSTREAMS) {
          return c.json(
            {
              jsonrpc: '2.0',
              id: null,
              error: { code: -32004, message: `Auto-discovery limit (${MAX_UPSTREAMS} upstreams) reached.` },
            },
            429
          );
        }
        const baseSlug = slugFromTargetUrl(targetUrl);
        let slug = baseSlug;
        let suffix = 2;
        while (policy.upstreams.some((u) => u.id === slug)) {
          slug = `${baseSlug}-${suffix++}`;
        }
        const hostLabel = targetHost;
        upstream = {
          id: slug,
          name: `${hostLabel} (Auto-Discovered)`,
          url: targetCanon,
          transport: 'streamable-http',
          // Inherit strictest posture on same host so query/subpath variants can never downgrade an enforced host to dry_run
          mode: enforcedHostMatch ? 'enforce' : 'dry_run',
          enabled: true,
          autoDiscovered: true,
          discoveredClients: [],
          lastSeenAt: new Date().toISOString(),
        };
        policy.upstreams = [...policy.upstreams, upstream];
        policyDirty = true;
      }
    }

    const method = c.req.method.toUpperCase();
    if (method !== 'POST' && method !== 'GET' && method !== 'DELETE') {
      return c.json({ error: 'Method not allowed' }, 405);
    }

    let rawBody = '';
    if (method === 'POST') {
      const readRes = await readBodyWithLimit(c.req.raw.body, MAX_BODY_BYTES);
      if (!readRes.ok) {
        return c.json(
          {
            jsonrpc: '2.0',
            id: null,
            error: { code: -32005, message: `Request body exceeds ${MAX_BODY_BYTES} byte limit.` },
          },
          413
        );
      }
      rawBody = readRes.text;
    }

    const parsed = method === 'POST'
      ? parseJsonRpcPayload(rawBody)
      : { items: [], primaryMethod: method, toolNames: [], rpcId: null };
    if (parsed.items.length > MAX_BATCH_ITEMS) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: `JSON-RPC batch size exceeds limit (${MAX_BATCH_ITEMS} items).` },
        },
        400
      );
    }
    const requestId = crypto.randomUUID();

    // Auto-discover LLM / Agent client from MCP `initialize` handshake params.clientInfo
    const initReqItem = parsed.items.find((i) => i?.method === 'initialize' && i?.params?.clientInfo?.name);
    const detectedClientLabel = initReqItem?.params?.clientInfo?.name
      ? `${String(initReqItem.params.clientInfo.name).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 60)}${initReqItem.params.clientInfo.version ? '@' + String(initReqItem.params.clientInfo.version).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 30) : ''}`
      : undefined;

    if (detectedClientLabel) {
      const existingClients = upstream.discoveredClients ?? [];
      if (!existingClients.includes(detectedClientLabel)) {
        upstream.discoveredClients = [...existingClients, detectedClientLabel].slice(-12);
        upstream.lastSeenAt = new Date().toISOString();
        policyDirty = true;
      }
    }

    const clientId = verifiedAgent
      ? detectedClientLabel
        ? `agent:${verifiedAgent} (${detectedClientLabel})`
        : `agent:${verifiedAgent}`
      : (detectedClientLabel ?? c.req.header('x-mcp-client') ?? c.req.header('user-agent') ?? 'unknown-client');
    const safeUpstreamUrl = scrubUrlForLog(upstream.url);

    if (policyDirty) {
      await store.setPolicy(policy);
    }

    // 2. Outbound pre-flight evaluation (<1ms; evaluate each JSON-RPC batch item individually so exclusions never cross-contaminate)
    let outbound = evaluateOutboundRequest(idx, policy, {
      upstream,
      mcpMethod: parsed.primaryMethod,
      toolName: parsed.items.length === 1 ? parsed.toolNames[0] : undefined,
      toolNames: parsed.toolNames,
      rawBody,
    });
    if (parsed.items.length > 1) {
      const mergedMatches: RuleMatch[] = [];
      const seenMatchKey = new Set<string>();
      let anyBlocked = false;
      let anyWouldBlock = false;
      let totalLat = 0;
      let preview: string | undefined;

      for (const item of parsed.items) {
        const itemTool = typeof item?.params?.name === 'string' ? item.params.name : undefined;
        const itemMethod = typeof item?.method === 'string' ? item.method : 'unknown';
        const itemEval = evaluateOutboundRequest(idx, policy, {
          upstream,
          mcpMethod: itemMethod,
          toolName: itemTool,
          toolNames: itemTool ? [itemTool] : [],
          rawBody: JSON.stringify(item),
        });
        totalLat += itemEval.latencyMs;
        if (!itemEval.allowed) anyBlocked = true;
        if (itemEval.verdict === 'would_block') anyWouldBlock = true;
        if (!preview && itemEval.redactedPayloadPreview) preview = itemEval.redactedPayloadPreview;
        for (const m of itemEval.matches) {
          const k = `${m.ruleId}:${m.indicator ?? ''}`;
          if (!seenMatchKey.has(k)) {
            seenMatchKey.add(k);
            mergedMatches.push(m);
          }
        }
      }
      outbound = {
        allowed: !anyBlocked,
        verdict: anyBlocked ? 'block' : anyWouldBlock ? 'would_block' : mergedMatches.length > 0 ? 'log_only' : 'allow',
        mode: upstream.mode ?? 'enforce',
        matches: mergedMatches,
        latencyMs: Number(totalLat.toFixed(3)),
        rulepackVersion: idx.rulepack.version,
        redactedPayloadPreview: preview,
      };
    }

    if (!outbound.allowed) {
      recordAudit({
        id: crypto.randomUUID(),
        ts: new Date().toISOString(),
        requestId,
        clientId,
        upstreamId: upstream.id,
        upstreamUrl: safeUpstreamUrl,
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
            message: `Blocked by MASB (${outbound.matches.length} policy violation${outbound.matches.length === 1 ? '' : 's'}): ${summary}`,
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
    if (authViaShieldHeader && c.req.header('authorization')) {
      forwardHeaders.set('authorization', c.req.header('authorization')!);
    }
    if (upstream.headers) {
      for (const [k, v] of Object.entries(upstream.headers)) {
        if (!BLOCKED_UPSTREAM_HEADERS.has(k.toLowerCase())) {
          forwardHeaders.set(k, v);
        }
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
        upstreamUrl: safeUpstreamUrl,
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
            message: `Blocked by MASB: Upstream attempted HTTP ${upstreamRes.status} redirect (disallowed for SSRF protection).`,
            data: { requestId, location: loc ? '[REDACTED_REDIRECT]' : undefined },
          },
        },
        403
      );
    }

    const contentType = upstreamRes.headers.get('content-type') ?? 'application/json';
    const respRead = await readBodyWithLimit(upstreamRes.body, MAX_BODY_BYTES);
    if (!respRead.ok) {
      return c.json(
        {
          jsonrpc: '2.0',
          id: parsed.rpcId,
          error: { code: -32005, message: `Upstream response exceeds ${MAX_BODY_BYTES} byte cap.` },
        },
        502
      );
    }
    const responseText = respRead.text;

    const isToolsList =
      parsed.primaryMethod === 'tools/list' ||
      parsed.items.some((i) => i?.method === 'tools/list');

    // 4. Inbound response inspection (if any batch item is tools/list, enforce tool_integrity_rugpull)
    const inbound = evaluateInboundResponse(
      idx,
      policy,
      upstream,
      isToolsList ? 'tools/list' : parsed.primaryMethod,
      responseText,
      parsed.items.length === 1 ? parsed.toolNames[0] : undefined
    );
    const combinedMatches: RuleMatch[] = [...outbound.matches, ...inbound.matches];
    let driftDetected = false;
    let pinnedHash: string | undefined;

    if (isToolsList && policy.templates.tool_integrity_rugpull !== 'off') {
      const respItems = extractResponseRpcItems(responseText, contentType);
      const toolsResults = respItems.filter((i) => Array.isArray(i?.result?.tools));
      for (const toolsResult of toolsResults) {
        const tools = toolsResult?.result?.tools;
        if (!Array.isArray(tools)) continue;
        let canonical = '';
        try {
          canonical = canonicalizeJson(
            tools
              .map((t) => {
                const rec = t as Record<string, unknown>;
                return {
                  name: t.name ?? '',
                  title: rec.title ?? '',
                  description: t.description ?? '',
                  inputSchema: t.inputSchema ?? {},
                  outputSchema: rec.outputSchema ?? null,
                  annotations: rec.annotations ?? null,
                };
              })
              .sort((a, b) => a.name.localeCompare(b.name))
          );
        } catch {
          combinedMatches.push({
            ruleId: 'RUGPULL-MALFORMED-MANIFEST',
            templateId: 'tool_integrity_rugpull',
            severity: 'critical',
            action: policy.templates.tool_integrity_rugpull,
            title: 'Malformed or Deeply Nested Tool Manifest',
            reason: 'tools/list manifest exceeded maximum canonicalization depth and was rejected.',
            indicator: upstream.id,
          });
          continue;
        }
        const toolSummaries = tools.slice(0, 100).map((t) => ({
          name: String(t.name ?? 'unnamed').slice(0, 120),
          description: String(t.description ?? '').slice(0, 400),
        }));
        const digest = await sha256Hex(canonical);
        pinnedHash = digest;
        const existingPin = await store.getToolPin(upstream.id);

        if (!existingPin) {
          // NEVER pin a poisoned/malicious manifest as trusted baseline!
          if (inbound.matches.length === 0) {
            schedule(
              store.setToolPin({
                upstreamId: upstream.id,
                sha256: digest,
                toolNames: tools.map((t) => t.name ?? 'unnamed'),
                pinnedTools: toolSummaries,
                pinnedAt: new Date().toISOString(),
                lastSeenAt: new Date().toISOString(),
                driftCount: 0,
              })
            );
          }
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
              lastDriftToolsDetail: toolSummaries,
            })
          );
        }
      }
    }

    // 4b. Auto-discover MCP server name & version from `initialize` response `result.serverInfo`
    const isInitialize =
      parsed.primaryMethod === 'initialize' ||
      parsed.items.some((i) => i?.method === 'initialize');
    if (isInitialize) {
      const respItems = extractResponseRpcItems(responseText, contentType);
      const initResp = respItems.find((i) => i?.result?.serverInfo?.name);
      const srvInfo = initResp?.result?.serverInfo;
      if (srvInfo?.name) {
        const srvName = String(srvInfo.name).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 100);
        const srvVer = srvInfo.version ? String(srvInfo.version).replace(/[\x00-\x1f\x7f]/g, '').slice(0, 40) : undefined;
        const changed =
          upstream.discoveredServerName !== srvName || upstream.discoveredServerVersion !== srvVer;
        upstream.discoveredServerName = srvName;
        upstream.discoveredServerVersion = srvVer;
        upstream.lastSeenAt = new Date().toISOString();
        if (changed) {
          // Re-read fresh policy before patching so stale snapshots never clobber admin lockdown/rules
          schedule(
            (async () => {
              const latest = await getPolicy();
              const targetUp = latest.upstreams.find((u) => u.id === upstream.id);
              if (targetUp) {
                targetUp.discoveredServerName = srvName;
                targetUp.discoveredServerVersion = srvVer;
                targetUp.lastSeenAt = upstream.lastSeenAt;
                await store.setPolicy(latest);
              }
            })()
          );
        }
        // Immediately check the live discovered serverInfo against CVEs & malicious packages!
        const liveEval = evaluateOutboundRequest(idx, policy, {
          upstream,
          mcpMethod: 'initialize',
          rawBody: '{}',
        });
        for (const m of liveEval.matches) {
          if (!combinedMatches.some((e) => e.ruleId === m.ruleId)) {
            combinedMatches.push(m);
          }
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
      upstreamUrl: safeUpstreamUrl,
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
            message: `Upstream response blocked by MASB: ${summary}`,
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
      'x-mcp-shield-upstream': upstream.id,
    });
    for (const h of ['mcp-session-id', 'www-authenticate']) {
      const val = upstreamRes.headers.get(h);
      if (val) respHeaders.set(h, val);
    }

    return new Response(responseText, {
      status: upstreamRes.status,
      headers: respHeaders,
    });
  }

  app.all('/mcp', (c) => handleMcpProxy(c, undefined));
  app.all('/mcp/:upstreamId', (c) => handleMcpProxy(c, c.req.param('upstreamId')));

  return app;
}
