export interface LoginHtmlOptions {
  oktaEnabled?: boolean;
  microsoftEnabled?: boolean;
  oidcEnabled?: boolean;
  oidcProviderName?: string;
  githubEnabled: boolean;
  googleEnabled: boolean;
  tokenLoginEnabled: boolean;
  ssoOnly: boolean;
  error?: string;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] ?? c));
const btn = (href: string, svg: string, label: string) => `<a class="oauth-btn" href="${href}">${svg}<span>${label}</span></a>`;

export function renderLoginHtml(opts: LoginHtmlOptions): string {
  const buttons = [
    opts.oktaEnabled && btn('/auth/okta', '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="#F4F4F0" stroke-width="4.5"/></svg>', 'Sign in with Okta'),
    opts.microsoftEnabled && btn('/auth/microsoft', '<svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="8.5" height="8.5" fill="#F25022"/><rect x="12.5" y="3" width="8.5" height="8.5" fill="#7FBA00"/><rect x="3" y="12.5" width="8.5" height="8.5" fill="#00A4EF"/><rect x="12.5" y="12.5" width="8.5" height="8.5" fill="#FFB900"/></svg>', 'Sign in with Microsoft'),
    opts.oidcEnabled && btn('/auth/oidc', '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 3l8 4v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V7l8-4z"/><path d="M9 12l2 2 4-4"/></svg>', `Sign in with ${esc(opts.oidcProviderName || 'Enterprise SSO (OIDC)')}`),
    opts.githubEnabled && btn('/auth/github', '<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.57.1.78-.25.78-.55v-1.94c-3.2.7-3.87-1.54-3.87-1.54-.52-1.33-1.28-1.68-1.28-1.68-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.76 2.7 1.25 3.36.96.1-.75.4-1.25.73-1.54-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.19-3.08-.12-.29-.52-1.46.11-3.04 0 0 .97-.31 3.18 1.18a11.06 11.06 0 0 1 5.79 0c2.21-1.49 3.18-1.18 3.18-1.18.63 1.58.23 2.75.11 3.04.74.8 1.19 1.83 1.19 3.08 0 4.41-2.69 5.39-5.25 5.67.41.36.78 1.06.78 2.14v3.17c0 .31.21.66.79.55A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"/></svg>', 'Continue with GitHub'),
    opts.googleEnabled && btn('/auth/google', '<svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><path fill="#F4F4F0" d="M21.35 11.1H12v2.92h5.35c-.23 1.5-1.74 4.4-5.35 4.4-3.22 0-5.85-2.67-5.85-5.92s2.63-5.92 5.85-5.92c1.83 0 3.06.78 3.76 1.45l2.56-2.47C16.68 4.03 14.55 3 12 3 7.03 3 3 7.03 3 12s4.03 9 9 9c5.2 0 8.65-3.65 8.65-8.8 0-.59-.06-1.04-.15-1.1Z"/></svg>', 'Continue with Google'),
  ].filter(Boolean).join('');

  const ssoTip = !buttons && !opts.ssoOnly
    ? '<div class="note" style="margin-top:14px;font-size:11.5px;">Want <strong>GitHub, Google, Okta, Microsoft, or Cloudflare Access</strong> sign-in? Run <code>npx masb-cli auth</code> to configure SSO in 60 seconds.</div>'
    : '';
  const tokenForm = opts.tokenLoginEnabled && !opts.ssoOnly
    ? `${buttons ? '<div class="divider"><span>OR BOOTSTRAP ADMIN KEY</span></div>' : ''}<form method="POST" action="/auth/login" autocomplete="off"><label for="token">Admin Bootstrap Key</label><input id="token" name="token" type="password" required autocomplete="one-time-code" placeholder="Enter ADMIN_TOKEN to start an HttpOnly session" autofocus /><button type="submit" class="primary-btn">Sign In to MASB Control Plane</button></form>${ssoTip}`
    : !buttons ? '<div class="note">SSO-only mode is enabled. Authenticate through your configured Okta, Microsoft Entra ID, OIDC, or Cloudflare Access provider.</div>' : '';

  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" /><title>Sign In | MASB</title>
<meta name="description" content="MASB (MCP Access Security Broker): Trust no tool. Zero-config, <1ms edge airlock for AI agents and MCP servers." />
<meta property="og:type" content="website" /><meta property="og:title" content="MASB: MCP Access Security Broker" /><meta property="og:description" content="Trust no tool. Zero-config, <1ms edge airlock for AI agents & MCP on Cloudflare, Vercel & Docker." /><meta property="og:image" content="https://raw.githubusercontent.com/agavish/MASB/main/brand/og-social-1280x640.png" />
<meta name="twitter:card" content="summary_large_image" /><meta name="twitter:title" content="MASB: MCP Access Security Broker" /><meta name="twitter:description" content="Trust no tool. Zero-config, <1ms edge airlock for AI agents & MCP." /><meta name="twitter:image" content="https://raw.githubusercontent.com/agavish/MASB/main/brand/og-social-1280x640.png" />
<link rel="icon" type="image/svg+xml" href="/favicon.svg" /><style>
:root{color-scheme:light;--bg:#fafaf8;--surface:#ffffff;--surface-2:#f3f3ef;--border:#e5e5df;--border-hi:#cecec6;--text:#111113;--muted:#64646e;--accent:#111113;--accent-hover:#27272c;--green:#15803d;--red:#b91c1c;--mono:ui-monospace,SFMono-Regular,"JetBrains Mono",Menlo,monospace;--sans:-apple-system,BlinkMacSystemFont,"Inter","Helvetica Neue",sans-serif}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:20px;background-color:var(--bg);color:var(--text);font-family:var(--sans);-webkit-font-smoothing:antialiased}
.card{width:100%;max-width:400px;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:28px 26px 24px;box-shadow:0 12px 32px rgba(17,17,19,0.06)}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:20px}
.brand-title{font-size:20px;font-weight:700;letter-spacing:-0.03em;line-height:1.1}
.brand-sub{font-size:12px;color:var(--muted);margin-top:2px}
h1{margin:0 0 6px;font-size:16px;font-weight:650}
.lead{margin:0 0 18px;color:var(--muted);font-size:13.5px;line-height:1.5}
.err{background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;padding:10px 12px;border-radius:6px;font-size:12.5px;margin-bottom:14px}
.oauth-stack{display:flex;flex-direction:column;gap:10px;margin-bottom:14px}
.oauth-btn{display:flex;align-items:center;justify-content:center;gap:10px;width:100%;padding:10px 14px;background:var(--surface);border:1px solid var(--border-hi);border-radius:6px;color:var(--text);text-decoration:none;font-size:13.5px;font-weight:600;transition:border-color 140ms ease,background 140ms ease}
.oauth-btn:hover{border-color:var(--text);background:var(--surface-2)}
.divider{display:flex;align-items:center;gap:10px;margin:16px 0;color:var(--muted);font-family:var(--mono);font-size:10px;letter-spacing:0.1em}
.divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--border)}
label{display:block;font-size:12px;font-weight:600;color:var(--muted);margin-bottom:6px}
input{width:100%;padding:10px 12px;background:var(--bg);border:1px solid var(--border-hi);border-radius:6px;color:var(--text);font-family:var(--mono);font-size:16px;outline:none;margin-bottom:12px}
input:focus{border-color:var(--text);background:var(--surface)}
.primary-btn{width:100%;padding:11px 14px;background:var(--accent);color:#ffffff;border:none;border-radius:6px;font-size:13.5px;font-weight:600;cursor:pointer;transition:background 140ms ease}
.primary-btn:hover{background:var(--accent-hover)}
.note{font-size:12.5px;color:var(--muted);background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:12px;line-height:1.5}
.foot{margin-top:18px;padding-top:14px;border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;font-family:var(--mono);font-size:11px;color:var(--muted)}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--green);margin-right:6px}
</style></head><body><div class="card">
<div class="brand"><svg width="34" height="34" viewBox="0 0 64 64" fill="none" aria-hidden="true"><rect width="64" height="64" rx="12" fill="#111113"/><polygon points="32,11 50,20 50,36 42,47 32,54 22,47 14,36 14,20" stroke="#FFFFFF" stroke-width="3" stroke-linejoin="miter"/><circle cx="32" cy="32" r="5" fill="#FFFFFF"/></svg><div><div class="brand-title">MASB</div><div class="brand-sub">AI Agent Firewall</div></div></div>
<h1>Sign in to Dashboard</h1>
<p class="lead">Manage your AI tools, rules, and activity logs. Sessions use signed <code>HttpOnly</code> cookies.</p>
${opts.error ? `<div class="err" role="alert">${esc(opts.error)}</div>` : ''}
${buttons ? `<div class="oauth-stack">${buttons}</div>` : ''}
${tokenForm}
<div class="foot"><span><i class="dot"></i>HttpOnly · SameSite=Strict</span><a href="/" style="color:var(--text);text-decoration:none;">← Home</a></div>
</div></body></html>`;
}
