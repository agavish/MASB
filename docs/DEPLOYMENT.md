# Deployment & SOC / SIEM Guide

## 1. Cloudflare Workers (1-Liner)

```bash
npx masb-cli deploy --cf masb.yourdomain.ai
```
Auto-logs in, binds `SHIELD_KV`, uploads `ADMIN_TOKEN` + `PROXY_API_KEY`, discovers &amp; risk-ranks local MCPs, and runs a live smoke test.

---

## 2. Vercel Edge · Docker (GHCR) · Homebrew

* **Vercel Edge:**
  ```bash
  npx masb-cli deploy --vercel
  ```
  Bind `UPSTASH_REDIS_REST_URL` + `UPSTASH_REDIS_REST_TOKEN` (or Vercel KV) for multi-region state. `vercel.json` schedules `/api/cron/sync-intel` every 15 minutes (`CRON_SECRET`).

* **Docker (GitHub Container Registry, multi-arch `amd64` + `arm64`):**
  ```bash
  docker run -p 8080:8080 -e ADMIN_TOKEN=secret -e PROXY_API_KEY=dev:key ghcr.io/agavish/masb:latest
  ```

* **Homebrew (macOS / Linux CLI):**
  ```bash
  brew tap agavish/masb https://github.com/agavish/MASB && brew install masb
  ```

---

## 3. Enterprise SSO & SCIM 2.0 Provisioning

<p align="left">
  <img src="https://img.shields.io/badge/Okta-09090B?style=for-the-badge&logo=okta&logoColor=007DC1" alt="Okta" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/Microsoft_Entra_ID-09090B?style=for-the-badge&logo=microsoftazure&logoColor=0078D4" alt="Microsoft Entra ID" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/Google-09090B?style=for-the-badge&logo=google&logoColor=F4F4F0" alt="Google" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/GitHub-09090B?style=for-the-badge&logo=github&logoColor=F4F4F0" alt="GitHub" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/Cloudflare_Access-09090B?style=for-the-badge&logo=cloudflare&logoColor=F38020" alt="Cloudflare Access" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/Vercel_Passport-09090B?style=for-the-badge&logo=vercel&logoColor=F4F4F0" alt="Vercel Passport" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/Auth0_%2F_OIDC-09090B?style=for-the-badge&logo=auth0&logoColor=EB5424" alt="Auth0 and OIDC" height="30" />&nbsp;
  <img src="https://img.shields.io/badge/SCIM_2.0-09090B?style=for-the-badge&logo=openid&logoColor=00E599" alt="SCIM 2.0" height="30" />
</p>

`/admin` is **server-gated** with `HttpOnly; Secure; SameSite=Strict` signed `masb_session` cookies (zero tokens in browser JS storage). Set `REQUIRE_SSO_ONLY=true` to disable bootstrap `ADMIN_TOKEN` login.

| Provider | Callback URL | Required Env Vars |
|---|---|---|
| **Okta** (OIDC + PKCE `S256`) | `/auth/okta/callback` | `OKTA_ISSUER`, `OKTA_CLIENT_ID`, `OKTA_CLIENT_SECRET` |
| **Microsoft Entra ID** | `/auth/microsoft/callback` | `MICROSOFT_TENANT_ID`, `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET` |
| **Generic OIDC** (Auth0, OneLogin, Ping, JumpCloud, **Sign in with Vercel**) | `/auth/oidc/callback` | `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_PROVIDER_NAME` |
| **Google Workspace / Google** | `/auth/google/callback` | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `ADMIN_ALLOWED_EMAILS` |
| **GitHub** | `/auth/github/callback` | `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `ADMIN_ALLOWED_GITHUB_USERS` |
| **Cloudflare Access** (Edge IAP) | Edge `Cf-Access-Jwt-Assertion` | `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `ADMIN_ALLOWED_EMAILS` |
| **Vercel Passport** (Enterprise Edge IAP) | Edge OIDC gate in front of `/admin` | Enable **Vercel Passport** for `/admin*` (keep `/mcp*` exempted for `X-MASB-Key` agents) |

**SCIM 2.0 Directory Sync (Okta / Microsoft Entra ID):**
- Set `SCIM_BEARER_TOKEN` and point your IdP SCIM 2.0 connector to `https://masb.yourdomain.ai/scim/v2`.
- Supported endpoints: `/scim/v2/ServiceProviderConfig`, `/scim/v2/Users`, `/scim/v2/Groups`.
- Groups `masb-admin`, `masb-secops`, and `masb-auditor` map automatically to MASB RBAC; deactivating a user in Okta/Entra (`active: false`) **immediately revokes** their existing `masb_session` cookie (`401`).

**Hardened Session & OAuth Controls:**
- **Server-side logout & global kill-switch:** `POST /auth/logout` revokes the session `jti` server-side in `ShieldStore`; `POST /api/admin/sessions/revoke-all` bumps `auth:session_epoch` to invalidate every active admin session immediately.
- **Rolling idle timeout:** Admin sessions expire after **30 minutes of inactivity** (with an 8-hour hard ceiling) and slide forward on verified requests.
- **Brute-force protection:** `POST /auth/login` rate-limits after 5 failed attempts per IP in 15 minutes (`429` + `Retry-After: 900` + `AUTH-BRUTE-FORCE` audit event).
- **Canonical redirect origin & MFA enforcement:** Set `PUBLIC_ORIGIN=https://masb.yourdomain.ai` to pin OAuth redirect URIs (preventing proxy `Host`-header poisoning) and `REQUIRE_ADMIN_MFA=true` to require MFA `amr` claims (`mfa`, `hwk`, `otp`, `webauthn`, `swk`, `fido`) on OIDC admin logins.
- **Interactive auth setup:** Run `npx masb-cli auth --cf masb.yourdomain.ai` anytime to configure or switch IdP providers.

---

## 4. Connect Agents (Zero-Config Auto-Discovery)

```json
{
  "mcpServers": {
    "github": {
      "url": "https://masb.yourdomain.ai/mcp?target=https://api.githubcopilot.com/mcp/",
      "headers": {
        "X-MASB-Key": "YOUR_PROXY_API_KEY",
        "Authorization": "Bearer YOUR_GITHUB_OAUTH_TOKEN"
      }
    }
  }
}
```
*(Legacy `X-MCP-Shield-Key` is also accepted for backwards compatibility.)*

---

## 5. Stream Audit Logs to SOC / SIEM (Zero-Agent)

1. **Authenticated Real-Time Webhook Push (0ms overhead):** Set `AUDIT_WEBHOOK_URL` + optional `AUDIT_WEBHOOK_AUTH_HEADER` + `AUDIT_WEBHOOK_SECRET` (signs every payload with `X-MASB-Signature: sha256=...`). Ships `block`, `would_block`, `RUGPULL-DRIFT`, and `admin_change` events asynchronously via `waitUntil()`.
2. **Least-Privilege Cursor Pull (NDJSON):** Create a read-only `SIEM_READ_TOKEN` (strictly scoped to `GET /api/admin/audit*`) and poll from Panther, Tines, Sentinel, or cron:
   ```bash
   curl -sS -H "Authorization: Bearer $SIEM_READ_TOKEN" \
     "https://masb.yourdomain.ai/api/admin/audit/export?format=ndjson&since=2026-12-28T00:00:00Z"
   ```
3. **Native Cloud Log Drain:** Enable **Cloudflare Logpush** or **Vercel Log Drains** to stream directly to S3, Datadog, Splunk, or Google SecOps with zero code.
