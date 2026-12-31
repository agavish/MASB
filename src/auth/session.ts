import { sha256Hex, timingSafeEqualStr } from '../engine/index.ts';
import type { VerifiedAdminIdentity } from './jwt.ts';

export const SESSION_COOKIE_NAME = 'masb_session';
export const OAUTH_STATE_COOKIE_NAME = 'masb_oauth_state';
const SESSION_TTL_SECONDS = 8 * 60 * 60;
const SESSION_IDLE_SECONDS = 30 * 60;
const OAUTH_STATE_TTL_SECONDS = 5 * 60;

export type OAuthProviderKey = 'github' | 'google' | 'okta' | 'microsoft' | 'oidc';
export interface SessionPayload {
  jti: string;
  iat: number;
  idleExp: number;
  sub: string;
  email?: string;
  provider: 'github_oauth' | 'google_oauth' | 'okta_oidc' | 'microsoft_oidc' | 'enterprise_oidc' | 'session_login';
  role: 'admin' | 'secops' | 'auditor';
  exp: number;
}
export interface OAuthStatePayload { state: string; codeVerifier: string; nonce: string; provider: OAuthProviderKey; exp: number }

const toB64u = (bytes: Uint8Array): string => {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
};
const fromB64u = (str: string): Uint8Array => {
  const clean = str.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(clean + (clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4)))), (c) => c.charCodeAt(0));
};

export const randomTokenUrlSafe = (bytes = 24): string => toB64u(crypto.getRandomValues(new Uint8Array(bytes)));

export async function pkceChallengeS256(verifier: string): Promise<string> {
  return toB64u(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
}

/** NSA CNSA 2.0 HMAC-SHA-384 session token signer */
async function hmacSignSha384(secret: string, data: string): Promise<string> {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-384', enc.encode(`masb-session-v2-cnsa2:${secret}`));
  const key = await crypto.subtle.importKey('raw', digest, { name: 'HMAC', hash: 'SHA-384' }, false, ['sign']);
  return toB64u(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data))));
}

/** Legacy v1 HMAC-SHA-256 verifier (read-fallback for zero-downtime rolling upgrades) */
async function hmacSignLegacySha256(secret: string, data: string): Promise<string> {
  const enc = new TextEncoder();
  const derived = await sha256Hex(`masb-session-v1:${secret}`);
  const key = await crypto.subtle.importKey('raw', enc.encode(derived), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toB64u(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(data))));
}

async function signJson(payload: object, secret: string): Promise<string> {
  const body = toB64u(new TextEncoder().encode(JSON.stringify(payload)));
  return `pqc.${body}.${await hmacSignSha384(secret, body)}`;
}

async function verifyJson<T extends { exp: number }>(token: string, secret: string): Promise<T | null> {
  let body = '';
  let sig = '';
  let valid = false;
  if (token.startsWith('pqc.')) {
    const rest = token.slice(4);
    const dot = rest.indexOf('.');
    if (dot <= 0) return null;
    body = rest.slice(0, dot);
    sig = rest.slice(dot + 1);
    valid = Boolean(sig) && (await timingSafeEqualStr(sig, await hmacSignSha384(secret, body)));
  } else {
    const dot = token.indexOf('.');
    if (dot <= 0) return null;
    body = token.slice(0, dot);
    sig = token.slice(dot + 1);
    valid = Boolean(sig) && (await timingSafeEqualStr(sig, await hmacSignLegacySha256(secret, body)));
  }
  if (!valid) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(fromB64u(body))) as T;
    return typeof parsed.exp === 'number' && parsed.exp > Math.floor(Date.now() / 1000) ? parsed : null;
  } catch { return null; }
}

export function parseCookieHeader(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return decodeURIComponent(part.slice(eq + 1).trim());
  }
  return null;
}

const buildCookie = (name: string, value: string, maxAge: number, sameSite: 'Strict' | 'Lax', secure: boolean) =>
  `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;

export async function createSessionCookie(identity: Omit<SessionPayload, 'exp' | 'jti' | 'iat' | 'idleExp'>, secret: string, secure: boolean): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    ...identity,
    jti: randomTokenUrlSafe(16),
    iat: now,
    idleExp: now + SESSION_IDLE_SECONDS,
    exp: now + SESSION_TTL_SECONDS,
  };
  const token = await signJson(payload, secret);
  return buildCookie(SESSION_COOKIE_NAME, token, SESSION_TTL_SECONDS, 'Strict', secure);
}

export async function refreshSessionCookie(payload: SessionPayload, secret: string, secure: boolean): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const remaining = Math.max(1, payload.exp - now);
  const next: SessionPayload = { ...payload, idleExp: Math.min(payload.exp, now + SESSION_IDLE_SECONDS) };
  return buildCookie(SESSION_COOKIE_NAME, await signJson(next, secret), remaining, 'Strict', secure);
}

export const clearSessionCookie = (secure: boolean): string => buildCookie(SESSION_COOKIE_NAME, '', 0, 'Strict', secure);

export async function verifySessionCookieDetail(cookieHeader: string | undefined, secret: string): Promise<{ identity: VerifiedAdminIdentity; payload: SessionPayload } | null> {
  const raw = parseCookieHeader(cookieHeader, SESSION_COOKIE_NAME);
  const payload = raw ? await verifyJson<SessionPayload>(raw, secret) : null;
  if (!payload) return null;
  const now = Math.floor(Date.now() / 1000);
  if (typeof payload.idleExp === 'number' && payload.idleExp <= now) return null;
  return { identity: { subject: payload.email ?? payload.sub, email: payload.email, provider: payload.provider, role: payload.role }, payload };
}

export async function verifySessionCookie(cookieHeader: string | undefined, secret: string): Promise<VerifiedAdminIdentity | null> {
  const res = await verifySessionCookieDetail(cookieHeader, secret);
  return res ? res.identity : null;
}

export async function createOAuthStateCookie(provider: OAuthProviderKey, secret: string, secure: boolean) {
  const state = randomTokenUrlSafe(24);
  const codeVerifier = randomTokenUrlSafe(32);
  const nonce = randomTokenUrlSafe(24);
  const token = await signJson({ state, codeVerifier, nonce, provider, exp: Math.floor(Date.now() / 1000) + OAUTH_STATE_TTL_SECONDS }, secret);
  return { cookie: buildCookie(OAUTH_STATE_COOKIE_NAME, token, OAUTH_STATE_TTL_SECONDS, 'Lax', secure), state, codeVerifier, nonce };
}

export async function verifyOAuthStateCookie(cookieHeader: string | undefined, expectedProvider: OAuthProviderKey, returnedState: string | undefined, secret: string): Promise<OAuthStatePayload | null> {
  const raw = returnedState ? parseCookieHeader(cookieHeader, OAUTH_STATE_COOKIE_NAME) : null;
  const payload = raw ? await verifyJson<OAuthStatePayload>(raw, secret) : null;
  return payload && payload.provider === expectedProvider && (await timingSafeEqualStr(payload.state, returnedState!)) ? payload : null;
}

export const clearOAuthStateCookie = (secure: boolean): string => buildCookie(OAUTH_STATE_COOKIE_NAME, '', 0, 'Lax', secure);
