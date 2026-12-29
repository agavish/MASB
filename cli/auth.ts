import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';
import { c, swissBanner, swissRule } from './ui.ts';

export type AuthProvider = 'github' | 'google' | 'cloudflare' | 'okta' | 'microsoft' | 'oidc' | 'token';

export interface AuthWizardOptions {
  domain?: string;
  provider?: string;
  nonInteractive?: boolean;
  dryRun?: boolean;
}

export interface AuthWizardResult {
  provider: AuthProvider;
  secrets: Record<string, string>;
  summary: string;
}

const ENV_SSO_KEYS = [
  'GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET', 'ADMIN_ALLOWED_GITHUB_USERS',
  'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET',
  'CF_ACCESS_TEAM_DOMAIN', 'CF_ACCESS_AUD',
  'OKTA_ISSUER', 'OKTA_CLIENT_ID', 'OKTA_CLIENT_SECRET',
  'MICROSOFT_TENANT_ID', 'MICROSOFT_CLIENT_ID', 'MICROSOFT_CLIENT_SECRET',
  'OIDC_PROVIDER_NAME', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET',
  'ADMIN_ALLOWED_EMAILS', 'REQUIRE_SSO_ONLY', 'SESSION_SECRET',
] as const;

function collectPreconfiguredEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of ENV_SSO_KEYS) {
    const v = process.env[k]?.trim();
    if (v) out[k] = v;
  }
  return out;
}

export interface DetectedAuthState {
  hasAdminToken: boolean;
  hasProxyKey: boolean;
  hasCronSecret: boolean;
  ssoProviders: string[];
  hasAnyAuth: boolean;
  summary: string;
}

export function detectConfiguredAuthProviders(existingSecretNames: Iterable<string>): DetectedAuthState {
  const set = new Set(Array.from(existingSecretNames, (s) => s.trim().toUpperCase()).filter(Boolean));
  const ssoProviders: string[] = [];
  if (set.has('GITHUB_CLIENT_ID') && set.has('GITHUB_CLIENT_SECRET')) ssoProviders.push('GitHub OAuth');
  if (set.has('GOOGLE_CLIENT_ID') && set.has('GOOGLE_CLIENT_SECRET')) ssoProviders.push('Google OAuth');
  if (set.has('CF_ACCESS_TEAM_DOMAIN') && set.has('CF_ACCESS_AUD')) ssoProviders.push('Cloudflare Access');
  if (set.has('OKTA_ISSUER') && set.has('OKTA_CLIENT_ID')) ssoProviders.push('Okta OIDC');
  if (set.has('MICROSOFT_CLIENT_ID') && set.has('MICROSOFT_CLIENT_SECRET')) ssoProviders.push('Microsoft Entra ID');
  if (set.has('OIDC_ISSUER') && set.has('OIDC_CLIENT_ID')) ssoProviders.push('Generic OIDC');
  const hasAdminToken = set.has('ADMIN_TOKEN');
  const hasProxyKey = set.has('PROXY_API_KEY') || set.has('PROXY_API_KEYS');
  const hasCronSecret = set.has('CRON_SECRET');
  const hasAnyAuth = ssoProviders.length > 0 || hasAdminToken;
  const parts = [...ssoProviders, ...(hasAdminToken ? ['ADMIN_TOKEN'] : [])];
  const summary = parts.length ? `Preserved existing auth (${parts.join(' + ')})` : 'No existing auth detected';
  return { hasAdminToken, hasProxyKey, hasCronSecret, ssoProviders, hasAnyAuth, summary };
}

function normalizeProvider(raw?: string): AuthProvider | undefined {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === '1' || v === 'token' || v === 'key' || v === 'bootstrap') return 'token';
  if (v === '2' || v === 'github' || v === 'gh') return 'github';
  if (v === '3' || v === 'google' || v === 'gmail') return 'google';
  if (v === '4' || v === 'cloudflare' || v === 'cf' || v === 'cloudflare-access') return 'cloudflare';
  if (v === '5' || v === 'okta') return 'okta';
  if (v === '6' || v === 'microsoft' || v === 'entra' || v === 'azure') return 'microsoft';
  if (v === '7' || v === 'oidc' || v === 'auth0' || v === 'vercel') return 'oidc';
  return undefined;
}

async function askMasked(label: string): Promise<string> {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try { return (await rl.question(`  ${label}: `)).trim(); } finally { rl.close(); }
  }
  return new Promise((resolve) => {
    process.stdout.write(`  ${label} (hidden): `);
    let value = '';
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding('utf8');
    const onData = (ch: string) => {
      if (ch === '\r' || ch === '\n') {
        process.stdin.setRawMode(false);
        process.stdin.pause();
        process.stdin.removeListener('data', onData);
        process.stdout.write('\n');
        resolve(value.trim());
      } else if (ch === '\u0003') {
        process.stdin.setRawMode(false);
        process.stdout.write('\n');
        process.exit(130);
      } else if (ch === '\u007f' || ch === '\b') {
        if (value.length > 0) { value = value.slice(0, -1); process.stdout.write('\b \b'); }
      } else if (ch >= ' ') {
        value += ch;
        process.stdout.write('*');
      }
    };
    process.stdin.on('data', onData);
  });
}

export async function runAuthWizard(opts: AuthWizardOptions = {}): Promise<AuthWizardResult> {
  const envSecrets = collectPreconfiguredEnv();
  const hasEnvSso = Boolean(
    envSecrets.GITHUB_CLIENT_ID || envSecrets.GOOGLE_CLIENT_ID || envSecrets.CF_ACCESS_AUD ||
    envSecrets.OKTA_CLIENT_ID || envSecrets.MICROSOFT_CLIENT_ID || envSecrets.OIDC_CLIENT_ID
  );

  if (opts.dryRun) {
    const p = normalizeProvider(opts.provider) ?? 'token';
    return {
      provider: p,
      secrets: {},
      summary: `[dry-run] Auth provider: ${p}${opts.domain ? ` (callback base: https://${opts.domain})` : ''}`,
    };
  }

  if (hasEnvSso && !opts.provider) {
    if (!envSecrets.SESSION_SECRET) envSecrets.SESSION_SECRET = `masb_ses_${randomBytes(24).toString('hex')}`;
    return { provider: 'oidc', secrets: envSecrets, summary: 'Using SSO credentials detected in environment variables.' };
  }

  const interactive = !opts.nonInteractive && Boolean(process.stdin.isTTY && process.stdout.isTTY);
  const pre = normalizeProvider(opts.provider);

  if (!interactive) {
    return {
      provider: pre ?? 'token',
      secrets: envSecrets,
      summary: 'Non-interactive mode: using bootstrap ADMIN_TOKEN. Run "npx masb-cli auth" interactively to add SSO.',
    };
  }

  const baseUrl = opts.domain ? `https://${opts.domain.replace(/^https?:\/\//, '').replace(/\/+$/, '')}` : 'https://<your-masb-domain>';
  const ask = async (label: string, fallback?: string): Promise<string> => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      const ans = (await rl.question(`  ${label}${fallback ? ` [${fallback}]` : ''}: `)).trim();
      return ans || fallback || '';
    } finally {
      rl.close();
    }
  };

  let provider = pre;
  if (!provider) {
    console.log(swissBanner('CONTROL PLANE AUTHENTICATION', 'SSO + RBAC'));
    console.log(swissRule('Select Sign-In Method for /admin'));
    console.log(`
    ${c.orangeBold('[01]')} ${c.boneBold('Bootstrap Admin Key')}     ${c.muted('(instant; add SSO anytime via "masb auth")')}
    ${c.orangeBold('[02]')} ${c.boneBold('GitHub OAuth')}            ${c.muted('(developer SSO, ~60s)')}
    ${c.orangeBold('[03]')} ${c.boneBold('Google OAuth')}            ${c.muted('(Google Workspace / Gmail)')}
    ${c.orangeBold('[04]')} ${c.boneBold('Cloudflare Access')}       ${c.muted('(Zero Trust JWT, zero OAuth app needed)')}
    ${c.orangeBold('[05]')} ${c.boneBold('Okta OIDC')}               ${c.muted('(Enterprise SSO + SCIM 2.0)')}
    ${c.orangeBold('[06]')} ${c.boneBold('Microsoft Entra ID')}      ${c.muted('(Enterprise SSO + SCIM 2.0)')}
    ${c.orangeBold('[07]')} ${c.boneBold('Generic OIDC')}            ${c.muted('(Auth0, OneLogin, Vercel, Keycloak)')}
`);
    const choice = await ask('Choose authentication method (1-7)', '1');
    provider = normalizeProvider(choice) ?? 'token';
  }

  const secrets: Record<string, string> = {};
  if (provider === 'token') {
    console.log('  -> Using auto-generated ADMIN_TOKEN (add SSO anytime via: npx masb-cli auth)\n');
    return { provider, secrets, summary: 'Bootstrap ADMIN_TOKEN authentication' };
  }

  secrets.SESSION_SECRET = process.env.SESSION_SECRET ?? `masb_ses_${randomBytes(24).toString('hex')}`;
  const required: string[] = [];

  if (provider === 'github') {
    console.log(`\n  GitHub OAuth Setup (60 seconds):`);
    console.log(`  1. Open: https://github.com/settings/applications/new`);
    console.log(`  2. Homepage URL:               ${baseUrl}`);
    console.log(`  3. Authorization callback URL: ${baseUrl}/auth/github/callback\n`);
    secrets.GITHUB_CLIENT_ID = await ask('GitHub Client ID');
    secrets.GITHUB_CLIENT_SECRET = await askMasked('GitHub Client Secret');
    secrets.ADMIN_ALLOWED_GITHUB_USERS = await ask('Allowed GitHub username(s), comma-separated');
    required.push('GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET');
  } else if (provider === 'google') {
    console.log(`\n  Google OAuth Setup:`);
    console.log(`  1. Open: https://console.cloud.google.com/apis/credentials`);
    console.log(`  2. Create OAuth client ID (Web application)`);
    console.log(`  3. Authorized redirect URI:    ${baseUrl}/auth/google/callback\n`);
    secrets.GOOGLE_CLIENT_ID = await ask('Google Client ID');
    secrets.GOOGLE_CLIENT_SECRET = await askMasked('Google Client Secret');
    secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    required.push('GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET');
  } else if (provider === 'cloudflare') {
    console.log(`\n  Cloudflare Access (Zero Trust) Setup:`);
    console.log(`  1. Open: https://one.dash.cloudflare.com/ -> Access -> Applications`);
    console.log(`  2. Add Self-hosted application for: ${baseUrl}/admin\n`);
    secrets.CF_ACCESS_TEAM_DOMAIN = await ask('Team Domain (e.g. https://yourteam.cloudflareaccess.com)');
    secrets.CF_ACCESS_AUD = await ask('Application Audience (AUD) tag');
    secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    required.push('CF_ACCESS_TEAM_DOMAIN', 'CF_ACCESS_AUD');
  } else if (provider === 'okta') {
    console.log(`\n  Okta OIDC Setup:`);
    console.log(`  1. Create an OIDC Web Application in Okta Admin`);
    console.log(`  2. Sign-in redirect URI:       ${baseUrl}/auth/okta/callback\n`);
    secrets.OKTA_ISSUER = await ask('Okta Issuer URL (e.g. https://yourorg.okta.com/oauth2/default)');
    secrets.OKTA_CLIENT_ID = await ask('Okta Client ID');
    secrets.OKTA_CLIENT_SECRET = await askMasked('Okta Client Secret');
    secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    required.push('OKTA_ISSUER', 'OKTA_CLIENT_ID', 'OKTA_CLIENT_SECRET');
  } else if (provider === 'microsoft') {
    console.log(`\n  Microsoft Entra ID Setup:`);
    console.log(`  1. Open: https://portal.azure.com/ -> Microsoft Entra ID -> App registrations`);
    console.log(`  2. Web Redirect URI:           ${baseUrl}/auth/microsoft/callback\n`);
    secrets.MICROSOFT_TENANT_ID = await ask('Directory (tenant) ID', 'common');
    secrets.MICROSOFT_CLIENT_ID = await ask('Application (client) ID');
    secrets.MICROSOFT_CLIENT_SECRET = await askMasked('Client Secret value');
    secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    required.push('MICROSOFT_CLIENT_ID', 'MICROSOFT_CLIENT_SECRET');
  } else if (provider === 'oidc') {
    console.log(`\n  Generic OIDC Setup (Auth0, OneLogin, Vercel, Keycloak):`);
    console.log(`  1. Set Redirect / Callback URI: ${baseUrl}/auth/oidc/callback\n`);
    secrets.OIDC_PROVIDER_NAME = await ask('Provider Display Name', 'Enterprise SSO');
    secrets.OIDC_ISSUER = await ask('OIDC Issuer URL (https://...)');
    secrets.OIDC_CLIENT_ID = await ask('OIDC Client ID');
    secrets.OIDC_CLIENT_SECRET = await askMasked('OIDC Client Secret');
    secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    required.push('OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET');
  }

  const missing = required.filter((k) => !secrets[k]?.trim());
  if (missing.length > 0) {
    console.log(`  ! Skipped ${provider} SSO (missing required fields: ${missing.join(', ')}). Falling back to bootstrap ADMIN_TOKEN.\n`);
    return { provider: 'token', secrets: {}, summary: 'Bootstrap ADMIN_TOKEN (incomplete SSO skipped)' };
  }

  const ssoOnly = await ask('Disable bootstrap ADMIN_TOKEN login (enforce SSO-only)? (y/N)', 'N');
  if (/^y(es)?$/i.test(ssoOnly)) secrets.REQUIRE_SSO_ONLY = 'true';

  for (const [k, v] of Object.entries(secrets)) {
    if (!v) delete secrets[k];
  }

  console.log('');
  return { provider, secrets, summary: `Configured ${provider} SSO (${Object.keys(secrets).length} secret(s))` };
}
