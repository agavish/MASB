import type { ShieldAppOptions } from '../app.ts';

/**
 * Shared environment variable mapper for Cloudflare Workers, Vercel Edge, and Node/Docker adapters.
 * Eliminates 3x duplicated env-var wiring across adapters.
 */
export function envToShieldOptions(
  env: Record<string, string | undefined>
): Omit<ShieldAppOptions, 'store' | 'fetcher' | 'waitUntil'> {
  return {
    adminToken: env.ADMIN_TOKEN,
    proxyApiKey: env.PROXY_API_KEY,
    siemReadToken: env.SIEM_READ_TOKEN,
    requireSsoOnly: env.REQUIRE_SSO_ONLY === 'true',
    requireAdminMfa: env.REQUIRE_ADMIN_MFA === 'true',
    publicOrigin: env.PUBLIC_ORIGIN,
    allowAutoDiscovery: env.ALLOW_AUTO_DISCOVERY !== 'false',
    rulepackPublicKey: env.RULEPACK_PUBLIC_KEY,
    rulepackPqcPublicKey: env.RULEPACK_PQC_PUBLIC_KEY,
    cfAccessTeamDomain: env.CF_ACCESS_TEAM_DOMAIN,
    cfAccessAud: env.CF_ACCESS_AUD,
    oidcJwksUrl: env.OIDC_JWKS_URL,
    oidcAudience: env.OIDC_AUDIENCE,
    oidcIssuer: env.OIDC_ISSUER,
    oidcClientId: env.OIDC_CLIENT_ID,
    oidcClientSecret: env.OIDC_CLIENT_SECRET,
    oidcProviderName: env.OIDC_PROVIDER_NAME,
    oidcScopes: env.OIDC_SCOPES,
    oktaIssuer: env.OKTA_ISSUER,
    oktaClientId: env.OKTA_CLIENT_ID,
    oktaClientSecret: env.OKTA_CLIENT_SECRET,
    microsoftTenantId: env.MICROSOFT_TENANT_ID,
    microsoftClientId: env.MICROSOFT_CLIENT_ID,
    microsoftClientSecret: env.MICROSOFT_CLIENT_SECRET,
    scimBearerToken: env.SCIM_BEARER_TOKEN,
    adminAllowedEmails: env.ADMIN_ALLOWED_EMAILS,
    sessionSecret: env.SESSION_SECRET,
    githubClientId: env.GITHUB_CLIENT_ID,
    githubClientSecret: env.GITHUB_CLIENT_SECRET,
    adminAllowedGithubUsers: env.ADMIN_ALLOWED_GITHUB_USERS,
    googleClientId: env.GOOGLE_CLIENT_ID,
    googleClientSecret: env.GOOGLE_CLIENT_SECRET,
    cronSecret: env.CRON_SECRET,
    allowInsecureDev: env.ALLOW_INSECURE_DEV === 'true',
    threatFeedUrl: env.THREAT_FEED_URL,
    llmUpstreamUrl: env.LLM_UPSTREAM_URL,
    auditWebhookUrl: env.AUDIT_WEBHOOK_URL,
    auditWebhookAuthHeader: env.AUDIT_WEBHOOK_AUTH_HEADER,
    auditWebhookSecret: env.AUDIT_WEBHOOK_SECRET,
    auditStorePayloadPreview: env.AUDIT_STORE_PAYLOAD_PREVIEW !== 'false',
  };
}
