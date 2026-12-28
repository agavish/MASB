import { sha256Hex, timingSafeEqualStr } from '../engine/index.ts';
import type { VerifiedAdminIdentity } from './jwt.ts';

export const SESSION_COOKIE_NAME = 'masb_session';
export const OAUTH_STATE_COOKIE_NAME = 'masb_oauth_state';
const SESSION_TTL_SECONDS = 8 * 60 * 60; // 8 hours
const OAUTH_STATE_TTL_SECONDS = 5 * 60; // 5 minutes

export type OAuthProviderKey = 'github' | 'google' | 'okta' | 'microsoft' | 'oidc';

export interface SessionPayload {
  sub: string;
  email?: string;
  provider: 'github_oauth' | 'google_oauth' | 'okta_oidc' | 'microsoft_oidc' | 'enterprise_oidc' | 'session_login';
  role: 'admin' | 'secops' | 'auditor';
  exp: number;
}

export interface OAuthStatePayload {
  state: string;
  codeVerifier: string;
  provider: OAuthProviderKey;
  exp: number;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(str: string): Uint8Array {
  const clean = str.replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function randomTokenUrlSafe(bytes = 24): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return toBase64Url(buf);
}

export async function pkceChallengeS256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return toBase64Url(new Uint8Array(digest));
}

async function hmacSign(secret: string, data: string): Promise<string> {
  const derivedKey = await sha256Hex(`masb-session-v1|${secret}`);
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey('raw', enc.encode(derivedKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(data));
  return toBase64Url(new Uint8Array(sig));
}

async function signJson<T extends { exp: number }>(payload: T, secret: string): Promise<string> {
  const encoded = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = await hmacSign(secret, encoded);
  return `${encoded}.${sig}`;
}

async function verifyJson<T extends { exp: number }>(token: string, secret: string): Promise<T | null> {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts as [string, string];
  if (!encoded || !sig) return null;
  const expected = await hmacSign(secret, encoded);
  if (!(await timingSafeEqualStr(sig, expected))) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(fromBase64Url(encoded))) as T;
    if (typeof parsed.exp !== 'number' || parsed.exp <= Math.floor(Date.now() / 1000)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function parseCookieHeader(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) return part.slice(idx + 1).trim();
  }
  return undefined;
}

export function buildCookieHeader(
  name: string,
  value: string,
  opts: { maxAge: number; sameSite: 'Strict' | 'Lax'; secure: boolean }
): string {
  const parts = [
    `${name}=${value}`,
    'Path=/',
    'HttpOnly',
    `SameSite=${opts.sameSite}`,
    `Max-Age=${opts.maxAge}`,
  ];
  if (opts.secure) parts.push('Secure');
  return parts.join('; ');
}

export async function createSessionCookie(
  identity: { sub: string; email?: string; provider: SessionPayload['provider']; role?: 'admin' | 'secops' | 'auditor' },
  secret: string,
  secure: boolean
): Promise<string> {
  const payload: SessionPayload = {
    sub: identity.sub,
    email: identity.email,
    provider: identity.provider,
    role: identity.role ?? 'admin',
    exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
  };
  const token = await signJson(payload, secret);
  return buildCookieHeader(SESSION_COOKIE_NAME, token, {
    maxAge: SESSION_TTL_SECONDS,
    sameSite: 'Strict',
    secure,
  });
}

export function clearSessionCookie(secure: boolean): string {
  return buildCookieHeader(SESSION_COOKIE_NAME, '', {
    maxAge: 0,
    sameSite: 'Strict',
    secure,
  });
}

export async function verifySessionCookie(cookieHeader: string | undefined, secret: string): Promise<VerifiedAdminIdentity | null> {
  const raw = parseCookieHeader(cookieHeader, SESSION_COOKIE_NAME);
  if (!raw) return null;
  const payload = await verifyJson<SessionPayload>(raw, secret);
  if (!payload) return null;
  return {
    subject: payload.email ?? payload.sub,
    email: payload.email,
    provider: payload.provider,
    role: payload.role,
  };
}

export async function createOAuthStateCookie(
  provider: OAuthProviderKey,
  secret: string,
  secure: boolean
): Promise<{ cookie: string; state: string; codeVerifier: string }> {
  const state = randomTokenUrlSafe(24);
  const codeVerifier = randomTokenUrlSafe(32);
  const payload: OAuthStatePayload = {
    state,
    codeVerifier,
    provider,
    exp: Math.floor(Date.now() / 1000) + OAUTH_STATE_TTL_SECONDS,
  };
  const token = await signJson(payload, secret);
  const cookie = buildCookieHeader(OAUTH_STATE_COOKIE_NAME, token, {
    maxAge: OAUTH_STATE_TTL_SECONDS,
    sameSite: 'Lax',
    secure,
  });
  return { cookie, state, codeVerifier };
}

export async function verifyOAuthStateCookie(
  cookieHeader: string | undefined,
  expectedProvider: OAuthProviderKey,
  returnedState: string | undefined,
  secret: string
): Promise<OAuthStatePayload | null> {
  if (!returnedState) return null;
  const raw = parseCookieHeader(cookieHeader, OAUTH_STATE_COOKIE_NAME);
  if (!raw) return null;
  const payload = await verifyJson<OAuthStatePayload>(raw, secret);
  if (!payload || payload.provider !== expectedProvider) return null;
  if (!(await timingSafeEqualStr(payload.state, returnedState))) return null;
  return payload;
}

export function clearOAuthStateCookie(secure: boolean): string {
  return buildCookieHeader(OAUTH_STATE_COOKIE_NAME, '', {
    maxAge: 0,
    sameSite: 'Lax',
    secure,
  });
}
