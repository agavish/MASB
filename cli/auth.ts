import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline/promises';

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

function normalizeProvider(raw?: string): AuthProvider | undefined {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === '1' || v === 'github' || v === 'gh') return 'github';
  if (v === '2' || v === 'google' || v === 'gmail') return 'google';
  if (v === '3' || v === 'cloudflare' || v === 'cf' || v === 'cloudflare-access') return 'cloudflare';
  if (v === '4' || v === 'okta') return 'okta';
  if (v === '5' || v === 'microsoft' || v === 'entra' || v === 'azure') return 'microsoft';
  if (v === '6' || v === 'oidc' || v === 'auth0' || v === 'vercel') return 'oidc';
  if (v === '7' || v === 'token' || v === 'key' || v === 'bootstrap') return 'token';
  return undefined;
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
      summary: 'Non-interactive mode: using bootstrap ADMIN_TOKEN. Run "npx masb-cli auth" interactively to add GitHub, Google, Okta, Microsoft, or Cloudflare Access.',
    };
  }

  const baseUrl = opts.domain ? `https://${opts.domain.replace(/^https?:\/\//, '').replace(/\/+$/, '')}` : 'https://<your-masb-domain>';
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (label: string, fallback?: string): Promise<string> => {
    const ans = (await rl.question(`  ${label}${fallback ? ` [${fallback}]` : ''}: `)).trim();
    return ans || fallback || '';
  };

  try {
    let provider = pre;
    if (!provider) {
      console.log(`
  Admin Control Plane Authentication Setup
  ----------------------------------------
  How do you want to sign in to MASB (/admin)?

    [1] GitHub OAuth           (recommended for developers, ~60s)
    [2] Google OAuth           (Google Workspace / Gmail)
    [3] Cloudflare Access      (Zero Trust JWT, zero OAuth app needed)
    [4] Okta OIDC              (Enterprise SSO + SCIM 2.0)
    [5] Microsoft Entra ID     (Enterprise SSO + SCIM 2.0)
    [6] Generic OIDC           (Auth0, OneLogin, Vercel, Keycloak)
    [7] Bootstrap Admin Key    (auto-generated ADMIN_TOKEN only)
`);
      const choice = await ask('Choose authentication method (1-7)', '1');
      provider = normalizeProvider(choice) ?? 'token';
    }

    const secrets: Record<string, string> = {};
    if (provider === 'token') {
      console.log('  -> Using auto-generated ADMIN_TOKEN (you can add SSO anytime via: npx masb-cli auth)\n');
      return { provider, secrets, summary: 'Bootstrap ADMIN_TOKEN authentication' };
    }

    secrets.SESSION_SECRET = process.env.SESSION_SECRET ?? `masb_ses_${randomBytes(24).toString('hex')}`;

    if (provider === 'github') {
      console.log(`\n  GitHub OAuth Setup (60 seconds):`);
      console.log(`  1. Open: https://github.com/settings/applications/new`);
      console.log(`  2. Homepage URL:               ${baseUrl}`);
      console.log(`  3. Authorization callback URL: ${baseUrl}/auth/github/callback\n`);
      secrets.GITHUB_CLIENT_ID = await ask('GitHub Client ID');
      secrets.GITHUB_CLIENT_SECRET = await ask('GitHub Client Secret');
      secrets.ADMIN_ALLOWED_GITHUB_USERS = await ask('Allowed GitHub username(s), comma-separated');
    } else if (provider === 'google') {
      console.log(`\n  Google OAuth Setup:`);
      console.log(`  1. Open: https://console.cloud.google.com/apis/credentials`);
      console.log(`  2. Create OAuth client ID (Web application)`);
      console.log(`  3. Authorized redirect URI:    ${baseUrl}/auth/google/callback\n`);
      secrets.GOOGLE_CLIENT_ID = await ask('Google Client ID');
      secrets.GOOGLE_CLIENT_SECRET = await ask('Google Client Secret');
      secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    } else if (provider === 'cloudflare') {
      console.log(`\n  Cloudflare Access (Zero Trust) Setup:`);
      console.log(`  1. Open: https://one.dash.cloudflare.com/ -> Access -> Applications`);
      console.log(`  2. Add Self-hosted application for: ${baseUrl}/admin\n`);
      secrets.CF_ACCESS_TEAM_DOMAIN = await ask('Team Domain (e.g. https://yourteam.cloudflareaccess.com)');
      secrets.CF_ACCESS_AUD = await ask('Application Audience (AUD) tag');
      secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    } else if (provider === 'okta') {
      console.log(`\n  Okta OIDC Setup:`);
      console.log(`  1. Create an OIDC Web Application in Okta Admin`);
      console.log(`  2. Sign-in redirect URI:       ${baseUrl}/auth/okta/callback\n`);
      secrets.OKTA_ISSUER = await ask('Okta Issuer URL (e.g. https://yourorg.okta.com/oauth2/default)');
      secrets.OKTA_CLIENT_ID = await ask('Okta Client ID');
      secrets.OKTA_CLIENT_SECRET = await ask('Okta Client Secret');
      secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    } else if (provider === 'microsoft') {
      console.log(`\n  Microsoft Entra ID Setup:`);
      console.log(`  1. Open: https://portal.azure.com/ -> Microsoft Entra ID -> App registrations`);
      console.log(`  2. Web Redirect URI:           ${baseUrl}/auth/microsoft/callback\n`);
      secrets.MICROSOFT_TENANT_ID = await ask('Directory (tenant) ID', 'common');
      secrets.MICROSOFT_CLIENT_ID = await ask('Application (client) ID');
      secrets.MICROSOFT_CLIENT_SECRET = await ask('Client Secret value');
      secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    } else if (provider === 'oidc') {
      console.log(`\n  Generic OIDC Setup (Auth0, OneLogin, Vercel, Keycloak):`);
      console.log(`  1. Set Redirect / Callback URI: ${baseUrl}/auth/oidc/callback\n`);
      secrets.OIDC_PROVIDER_NAME = await ask('Provider Display Name', 'Enterprise SSO');
      secrets.OIDC_ISSUER = await ask('OIDC Issuer URL (https://...)');
      secrets.OIDC_CLIENT_ID = await ask('OIDC Client ID');
      secrets.OIDC_CLIENT_SECRET = await ask('OIDC Client Secret');
      secrets.ADMIN_ALLOWED_EMAILS = await ask('Allowed admin email(s), comma-separated');
    }

    const ssoOnly = await ask('Disable bootstrap ADMIN_TOKEN login (enforce SSO-only)? (y/N)', 'N');
    if (/^y(es)?$/i.test(ssoOnly)) secrets.REQUIRE_SSO_ONLY = 'true';

    // Strip any empty entries so we never upload blank secrets
    for (const [k, v] of Object.entries(secrets)) {
      if (!v) delete secrets[k];
    }

    console.log('');
    return { provider, secrets, summary: `Configured ${provider} SSO (${Object.keys(secrets).length} secret(s))` };
  } finally {
    rl.close();
  }
}
