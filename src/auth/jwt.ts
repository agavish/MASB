export interface OidcVerifierConfig {
  /** JWKS endpoint URL (e.g. https://<team>.cloudflareaccess.com/cdn-cgi/access/certs or https://issuer/.well-known/jwks.json) */
  jwksUrl: string;
  /** Expected JWT `aud` claim */
  audience: string;
  /** Optional expected JWT `iss` claim */
  issuer?: string;
  /** Optional allowlist of admin emails (lowercased) */
  allowedEmails?: string[];
  /** Custom fetch for testing */
  fetcher?: typeof fetch;
}

export interface VerifiedAdminIdentity {
  subject: string;
  email?: string;
  provider:
    | 'cloudflare_access'
    | 'oidc_jwt'
    | 'okta_oidc'
    | 'microsoft_oidc'
    | 'enterprise_oidc'
    | 'github_oauth'
    | 'google_oauth'
    | 'session_login'
    | 'bearer_token'
    | 'siem_token'
    | 'dev_bypass';
  role?: 'admin' | 'secops' | 'auditor';
}

interface JwkKey extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
}

interface JwtPayload {
  sub?: string;
  email?: string;
  iss?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
}

function base64UrlToUint8Array(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJwtPart<T>(b64url: string): T | null {
  try {
    const json = new TextDecoder().decode(base64UrlToUint8Array(b64url));
    return JSON.parse(json) as T;
  } catch {
    return null;
  }
}

interface JwksCacheEntry {
  keys: Map<string, CryptoKey>;
  fetchedAtMs: number;
  lastMissRefreshMs: number;
}

const JWKS_TTL_MS = 10 * 60_000;
const JWKS_MISS_COOLDOWN_MS = 60_000;

// Module-scope cache (pure JS CryptoKey map — safe across Cloudflare Workers requests)
const moduleJwksCache = new Map<string, JwksCacheEntry>();

/**
 * Pure Web Standards RS256 JWKS verifier (works identically on Cloudflare Workers & Vercel Edge).
 * Caches imported CryptoKeys in-isolate for 10 minutes with a 60s unknown-kid refetch cooldown.
 */
export class OidcJwtVerifier {
  private readonly config: OidcVerifierConfig;
  private readonly fetcher: typeof fetch;
  private readonly useModuleCache: boolean;
  private instanceCache: JwksCacheEntry | null = null;

  constructor(config: OidcVerifierConfig) {
    this.config = config;
    this.fetcher = config.fetcher ?? fetch;
    this.useModuleCache = !config.fetcher;
  }

  private getCache(): JwksCacheEntry | null {
    return this.useModuleCache ? (moduleJwksCache.get(this.config.jwksUrl) ?? null) : this.instanceCache;
  }

  private setCache(entry: JwksCacheEntry): void {
    if (this.useModuleCache) {
      moduleJwksCache.set(this.config.jwksUrl, entry);
    } else {
      this.instanceCache = entry;
    }
  }

  private async getPublicKey(kid?: string): Promise<CryptoKey | null> {
    const now = Date.now();
    const cached = this.getCache();

    if (cached && cached.keys.size > 0 && now - cached.fetchedAtMs < JWKS_TTL_MS) {
      if (kid && cached.keys.has(kid)) return cached.keys.get(kid)!;
      if (!kid) return cached.keys.values().next().value ?? null;
      // Unknown kid: rate-limit upstream JWKS refetches to prevent outbound amplification DoS
      if (now - cached.lastMissRefreshMs < JWKS_MISS_COOLDOWN_MS) {
        return null;
      }
    }

    const res = await this.fetcher(this.config.jwksUrl, {
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    const jwks = (await res.json()) as { keys?: JwkKey[] };
    const next = new Map<string, CryptoKey>();

    for (const key of jwks.keys ?? []) {
      if (key.kty !== 'RSA') continue;
      if (key.use !== undefined && key.use !== 'sig') continue;
      if (key.alg !== undefined && key.alg !== 'RS256') continue;
      try {
        const imported = await crypto.subtle.importKey(
          'jwk',
          key,
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
          false,
          ['verify']
        );
        next.set(key.kid ?? `key_${next.size}`, imported);
      } catch {
        // skip unsupported key
      }
    }

    const entry: JwksCacheEntry = {
      keys: next,
      fetchedAtMs: now,
      lastMissRefreshMs: kid && !next.has(kid) ? now : (cached?.lastMissRefreshMs ?? 0),
    };
    this.setCache(entry);
    if (kid) return next.get(kid) ?? null;
    return next.values().next().value ?? null;
  }

  async verify(
    token: string,
    provider: 'cloudflare_access' | 'oidc_jwt'
  ): Promise<{ ok: true; identity: VerifiedAdminIdentity } | { ok: false; error: string }> {
    const parts = token.split('.');
    if (parts.length !== 3) return { ok: false, error: 'Malformed JWT' };
    const [hPart, pPart, sPart] = parts as [string, string, string];

    const header = decodeJwtPart<JwtHeader>(hPart);
    const payload = decodeJwtPart<JwtPayload>(pPart);
    if (!header || !payload) return { ok: false, error: 'Invalid JWT encoding' };
    if (header.alg !== 'RS256') return { ok: false, error: `Unsupported JWT alg "${header.alg ?? 'none'}"; RS256 required` };

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
      return { ok: false, error: 'JWT expired' };
    }
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) {
      return { ok: false, error: 'JWT not yet valid' };
    }
    if (this.config.issuer && payload.iss !== this.config.issuer) {
      return { ok: false, error: 'JWT issuer mismatch' };
    }

    const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
    if (!audList.includes(this.config.audience)) {
      return { ok: false, error: 'JWT audience mismatch' };
    }

    const pubKey = await this.getPublicKey(header.kid);
    if (!pubKey) return { ok: false, error: 'Matching JWKS signing key not found' };

    let sigBytes: Uint8Array;
    try {
      sigBytes = base64UrlToUint8Array(sPart);
    } catch {
      return { ok: false, error: 'Malformed JWT signature' };
    }
    const dataBytes = new TextEncoder().encode(`${hPart}.${pPart}`);
    const valid = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      pubKey,
      sigBytes.buffer as ArrayBuffer,
      dataBytes
    );
    if (!valid) return { ok: false, error: 'Invalid JWT cryptographic signature' };

    const email = payload.email?.toLowerCase();
    const emailVerified = (payload as Record<string, unknown>).email_verified;
    if (provider === 'oidc_jwt' && emailVerified === false) {
      return { ok: false, error: 'OIDC identity email_verified is false' };
    }
    if (this.config.allowedEmails && this.config.allowedEmails.length > 0) {
      if (!email || !this.config.allowedEmails.includes(email)) {
        return { ok: false, error: 'Authenticated identity is not in ADMIN_ALLOWED_EMAILS' };
      }
    }

    // Derive RBAC role from OIDC groups/roles claims (defaults to 'admin' when no role claim is present for backwards compatibility)
    const rawClaims = payload as Record<string, unknown>;
    const rawRoles = [
      ...(Array.isArray(rawClaims.roles) ? rawClaims.roles : []),
      ...(Array.isArray(rawClaims.groups) ? rawClaims.groups : []),
      ...(typeof rawClaims.role === 'string' ? [rawClaims.role] : []),
    ].map((r) => String(r).toLowerCase());

    let role: 'admin' | 'secops' | 'auditor' = 'admin';
    if (rawRoles.length > 0) {
      if (rawRoles.some((r) => r === 'admin' || r === 'masb-admin' || r === 'security_admin')) {
        role = 'admin';
      } else if (rawRoles.some((r) => r === 'secops' || r === 'masb-secops' || r === 'operator')) {
        role = 'secops';
      } else if (rawRoles.some((r) => r === 'auditor' || r === 'viewer' || r === 'masb-auditor' || r === 'readonly')) {
        role = 'auditor';
      }
    }

    return {
      ok: true,
      identity: {
        subject: email ?? payload.sub ?? 'unknown-subject',
        email,
        provider,
        role,
      },
    };
  }
}
