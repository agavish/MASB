export interface OidcVerifierConfig {
  jwksUrl: string;
  audience: string;
  issuer?: string;
  allowedEmails?: string[];
  requireAdminMfa?: boolean;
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

interface JwkKey extends JsonWebKey { kid?: string; alg?: string; use?: string }
interface JwtPayload { sub?: string; email?: string; iss?: string; aud?: string | string[]; exp?: number; nbf?: number; [k: string]: unknown }
interface JwksCacheEntry { keys: Map<string, CryptoKey>; fetchedAtMs: number; lastMissRefreshMs: number }

const JWKS_TTL_MS = 10 * 60_000;
const JWKS_MISS_COOLDOWN_MS = 60_000;
const moduleJwksCache = new Map<string, JwksCacheEntry>();

function b64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (b64url.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function decodeJwtPart<T>(b64url: string): T | null {
  try { return JSON.parse(new TextDecoder().decode(b64UrlToBytes(b64url))) as T; } catch { return null; }
}

/** Pure Web Standards RS256 JWKS verifier with 10m in-isolate cache and 60s miss-refetch cooldown. */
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
    if (this.useModuleCache) moduleJwksCache.set(this.config.jwksUrl, entry);
    else this.instanceCache = entry;
  }

  private async getPublicKey(kid?: string): Promise<CryptoKey | null> {
    const now = Date.now();
    const cached = this.getCache();
    if (cached && cached.keys.size > 0 && now - cached.fetchedAtMs < JWKS_TTL_MS) {
      if (kid && cached.keys.has(kid)) return cached.keys.get(kid)!;
      if (!kid) return cached.keys.values().next().value ?? null;
      if (now - cached.lastMissRefreshMs < JWKS_MISS_COOLDOWN_MS) return null;
    }
    const res = await this.fetcher(this.config.jwksUrl, { redirect: 'manual', signal: AbortSignal.timeout(5000) });
    if (!res.ok) return null;
    const jwks = (await res.json()) as { keys?: JwkKey[] };
    const next = new Map<string, CryptoKey>();
    for (const key of jwks.keys ?? []) {
      if (key.kty !== 'RSA' || (key.use && key.use !== 'sig') || (key.alg && key.alg !== 'RS256')) continue;
      try {
        const imported = await crypto.subtle.importKey('jwk', key, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
        next.set(key.kid ?? `key_${next.size}`, imported);
      } catch {}
    }
    this.setCache({ keys: next, fetchedAtMs: now, lastMissRefreshMs: kid && !next.has(kid) ? now : (cached?.lastMissRefreshMs ?? 0) });
    return kid ? (next.get(kid) ?? null) : (next.values().next().value ?? null);
  }

  async verify(token: string, provider: 'cloudflare_access' | 'oidc_jwt', expectedNonce?: string): Promise<{ ok: true; identity: VerifiedAdminIdentity } | { ok: false; error: string }> {
    const parts = token.split('.');
    if (parts.length !== 3) return { ok: false, error: 'Malformed JWT' };
    const [hPart, pPart, sPart] = parts as [string, string, string];
    const header = decodeJwtPart<{ alg?: string; kid?: string }>(hPart);
    const payload = decodeJwtPart<JwtPayload>(pPart);
    if (!header || !payload) return { ok: false, error: 'Invalid JWT encoding' };
    if (header.alg !== 'RS256') return { ok: false, error: `Unsupported JWT alg "${header.alg ?? 'none'}"; RS256 required` };

    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== 'number' || payload.exp <= nowSec) return { ok: false, error: 'JWT expired' };
    if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) return { ok: false, error: 'JWT not yet valid' };
    if (this.config.issuer && payload.iss !== this.config.issuer) return { ok: false, error: 'JWT issuer mismatch' };
    const audList = Array.isArray(payload.aud) ? payload.aud : payload.aud ? [payload.aud] : [];
    if (!audList.includes(this.config.audience)) return { ok: false, error: 'JWT audience mismatch' };
    if (expectedNonce && (typeof payload.nonce !== 'string' || payload.nonce !== expectedNonce)) {
      return { ok: false, error: 'OIDC ID token nonce mismatch or missing (replay rejected)' };
    }

    const pubKey = await this.getPublicKey(header.kid);
    if (!pubKey) return { ok: false, error: 'Matching JWKS signing key not found' };
    let sigBytes: Uint8Array;
    try { sigBytes = b64UrlToBytes(sPart); } catch { return { ok: false, error: 'Malformed JWT signature' }; }
    const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', pubKey, sigBytes.buffer as ArrayBuffer, new TextEncoder().encode(`${hPart}.${pPart}`));
    if (!valid) return { ok: false, error: 'Invalid JWT cryptographic signature' };

    const email = payload.email?.toLowerCase();
    if (provider === 'oidc_jwt' && payload.email_verified === false) return { ok: false, error: 'OIDC identity email_verified is false' };
    if (this.config.allowedEmails?.length && (!email || !this.config.allowedEmails.includes(email))) {
      return { ok: false, error: 'Authenticated identity is not in ADMIN_ALLOWED_EMAILS' };
    }

    const rawRoles = [
      ...(Array.isArray(payload.roles) ? payload.roles : []),
      ...(Array.isArray(payload.groups) ? payload.groups : []),
      ...(typeof payload.role === 'string' ? [payload.role] : []),
    ].map((r) => String(r).toLowerCase());
    const role: 'admin' | 'secops' | 'auditor' =
      rawRoles.length === 0 ? 'admin'
      : rawRoles.some((r) => r === 'admin' || r === 'masb-admin' || r === 'security_admin') ? 'admin'
      : rawRoles.some((r) => r === 'secops' || r === 'masb-secops' || r === 'operator') ? 'secops'
      : 'auditor';

    if (this.config.requireAdminMfa && role === 'admin') {
      const amr = Array.isArray(payload.amr) ? payload.amr.map((x) => String(x).toLowerCase()) : [];
      const hasMfa = amr.some((m) => m === 'mfa' || m === 'hwk' || m === 'otp' || m === 'webauthn' || m === 'swk' || m === 'fido');
      if (!hasMfa) return { ok: false, error: 'Admin MFA required (JWT missing MFA amr claim)' };
    }

    return { ok: true, identity: { subject: email ?? payload.sub ?? 'unknown-subject', email, provider, role } };
  }
}
