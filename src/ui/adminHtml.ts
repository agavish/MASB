export function renderAdminHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>The Great Wall of MCP — Edge Firewall Control Plane</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <style>
    :root {
      --bg: #09090b;
      --surface: #111116;
      --surface-2: #18181f;
      --border: #272730;
      --text: #f4f4f5;
      --muted: #a1a1aa;
      --accent: #d97706;
      --accent-hover: #b45309;
      --cyan: #06b6d4;
      --green: #10b981;
      --amber: #f59e0b;
      --red: #ef4444;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    *:focus-visible { outline: 2px solid #60a5fa; outline-offset: 2px; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      display: flex;
      min-height: 100vh;
    }
    aside {
      width: 252px;
      border-right: 1px solid var(--border);
      background: #0c0c0f;
      padding: 20px 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      flex-shrink: 0;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 4px 10px 16px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 10px;
    }
    .brand-icon {
      width: 28px; height: 28px;
      border-radius: 7px;
      background: linear-gradient(135deg, #2563eb, #06b6d4);
      display: grid; place-items: center;
      font-weight: 800; font-size: 12px; color: #fff;
    }
    .brand-title { font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
    .brand-sub { font-size: 11px; color: var(--muted); }
    .nav-btn {
      background: transparent;
      border: 1px solid transparent;
      color: var(--muted);
      text-align: left;
      padding: 9px 12px;
      border-radius: 8px;
      cursor: pointer;
      font-size: 13.5px;
      font-weight: 500;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .nav-btn:hover { background: var(--surface); color: var(--text); }
    .nav-btn.active { background: var(--surface-2); color: var(--text); border-color: var(--border); }
    .pill {
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 999px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
      white-space: nowrap;
    }
    .pill.red { background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.4); color: #fca5a5; }
    .pill.green { background: rgba(16,185,129,.15); border-color: rgba(16,185,129,.4); color: #6ee7b7; }
    .pill.amber { background: rgba(245,158,11,.15); border-color: rgba(245,158,11,.4); color: #fcd34d; }
    .pill.blue { background: rgba(37,99,235,.22); border-color: rgba(96,165,250,.4); color: #bfdbfe; }
    .sidebar-footer {
      margin-top: auto;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 8px;
    }
    .lockdown-btn {
      width: 100%;
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid rgba(239,68,68,.45);
      background: rgba(239,68,68,.12);
      color: #fca5a5;
      font-weight: 600;
      font-size: 12.5px;
      cursor: pointer;
    }
    .lockdown-btn.active { background: var(--red); color: #fff; border-color: var(--red); }
    main {
      flex: 1;
      padding: 24px 32px;
      max-width: 1280px;
      overflow-y: auto;
      width: 100%;
    }
    .lockdown-banner {
      display: none;
      background: rgba(239,68,68,.18);
      border: 1px solid var(--red);
      color: #fecaca;
      padding: 12px 16px;
      border-radius: 9px;
      margin-bottom: 18px;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }
    .lockdown-banner.show { display: flex; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
      gap: 14px;
      flex-wrap: wrap;
    }
    h1 { margin: 0; font-size: 20px; font-weight: 650; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 13px; margin-top: 2px; }
    .btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 13px;
      border-radius: 7px;
      cursor: pointer;
      font-size: 13px;
      font-weight: 500;
    }
    .btn:hover:not(:disabled) { border-color: #4b5563; }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    .btn.primary:hover:not(:disabled) { background: var(--accent-hover); }
    .btn.danger { background: rgba(239,68,68,.18); border-color: rgba(239,68,68,.5); color: #fecaca; }
    .btn.sm { padding: 4px 9px; font-size: 12px; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
      gap: 14px;
      margin-bottom: 18px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 16px;
    }
    .kpi-label { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
    .kpi-val { font-size: 25px; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
    .kpi-meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .section-title { font-size: 14px; font-weight: 600; margin: 0 0 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; color: var(--muted); font-weight: 500; font-size: 12px; padding: 8px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    td { padding: 10px; border-bottom: 1px solid #1c1c22; vertical-align: top; }
    .mono { font-family: var(--mono); font-size: 12px; }
    .seg { display: inline-flex; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; background: var(--bg); }
    .seg button { background: transparent; border: 0; color: var(--muted); padding: 5px 10px; font-size: 12px; cursor: pointer; }
    .seg button.active { background: var(--surface-2); color: var(--text); font-weight: 600; }
    .seg button.active.block { background: rgba(239,68,68,.24); color: #fecaca; }
    .seg button.active.log { background: rgba(245,158,11,.24); color: #fde68a; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .field { margin-bottom: 10px; }
    .field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
    input, select, textarea {
      width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 8px 10px;
      font-family: var(--sans);
      font-size: 14px;
    }
    textarea { font-family: var(--mono); min-height: 84px; font-size: 12.5px; }
    .backdrop {
      position: fixed; inset: 0;
      background: rgba(0,0,0,.62);
      display: none;
      z-index: 35;
    }
    .backdrop.open { display: block; }
    .drawer {
      position: fixed;
      top: 0; right: 0; bottom: 0;
      width: 480px; max-width: 95vw;
      background: #0e0e12;
      border-left: 1px solid var(--border);
      padding: 22px;
      overflow-y: auto;
      transform: translateX(100%);
      transition: transform 0.2s ease;
      z-index: 40;
    }
    .drawer.open { transform: translateX(0); }
    .modal {
      position: fixed;
      top: 50%; left: 50%;
      transform: translate(-50%, -50%);
      width: 460px; max-width: 92vw;
      background: #121216;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px;
      display: none;
      z-index: 50;
    }
    .modal.open { display: block; }
    pre {
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
      overflow-x: auto;
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .toast {
      position: fixed;
      bottom: 20px; right: 20px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      padding: 10px 14px;
      border-radius: 8px;
      font-size: 13px;
      display: none;
      z-index: 60;
    }
    @media (max-width: 920px) {
      body { flex-direction: column; }
      aside { width: 100%; border-right: 0; border-bottom: 1px solid var(--border); }
      main { padding: 18px 16px; }
      .grid-2 { grid-template-columns: 1fr; }
      input, select, textarea { font-size: 16px; }
    }
  </style>
</head>
<body>
  <aside>
    <div class="brand">
      <svg width="32" height="32" viewBox="0 0 64 64" fill="none" aria-hidden="true">
        <rect width="64" height="64" rx="14" fill="#111116" stroke="#272730" stroke-width="2"/>
        <path d="M12 24V44L32 56L52 44V24" stroke="#F59E0B" stroke-width="3" stroke-linejoin="round"/>
        <path d="M16 24V14H22V18H28V12H36V18H42V14H48V24H16Z" stroke="#F59E0B" stroke-width="2.6" stroke-linejoin="round"/>
        <path d="M17 31V41L27 47" stroke="#06B6D4" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
        <path d="M47 31V41L37 47" stroke="#06B6D4" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
        <circle cx="32" cy="35" r="3.5" fill="#06B6D4"/>
      </svg>
      <div>
        <div class="brand-title">Great Wall of MCP</div>
        <div class="brand-sub">Edge Firewall · CF &amp; Vercel</div>
      </div>
    </div>
    <div role="tablist" aria-label="Control Plane Sections" style="display:flex;flex-direction:column;gap:4px;">
      <button class="nav-btn active" role="tab" aria-selected="true" data-tab="overview">Overview <span class="pill green" id="nav-status">LIVE</span></button>
      <button class="nav-btn" role="tab" aria-selected="false" data-tab="rules">Rule Templates <span class="pill blue" id="nav-preset">balanced</span></button>
      <button class="nav-btn" role="tab" aria-selected="false" data-tab="upstreams">Upstreams &amp; Dry-Run <span class="pill" id="nav-upstreams">0</span></button>
      <button class="nav-btn" role="tab" aria-selected="false" data-tab="intel">Threat Intel DB <span class="pill" id="nav-intel">0</span></button>
      <button class="nav-btn" role="tab" aria-selected="false" data-tab="audit">Audit Log <span class="pill" id="nav-audit">0</span></button>
    </div>

    <div class="sidebar-footer">
      <div class="mono" style="color:var(--cyan);font-size:11px;" id="identity-meta">Auth: checking…</div>
      <div class="mono" style="color:var(--muted);font-size:11px;" id="feed-meta">Feed: loading…</div>
      <button class="lockdown-btn" id="lockdown-btn">Emergency Lockdown: OFF</button>
      <button class="btn sm" id="auth-btn" style="width:100%;">Admin Token / JWT</button>
    </div>
  </aside>

  <main>
    <div class="lockdown-banner" id="lockdown-banner" role="alert">
      <div><strong>EMERGENCY LOCKDOWN ACTIVE</strong> — All production MCP traffic is currently blocked.</div>
      <button class="btn sm" id="banner-unlock-btn">Disable Lockdown</button>
    </div>

    <header>
      <div>
        <h1 id="page-title">Firewall Overview</h1>
        <div class="sub" id="page-sub">Sub-millisecond edge enforcement with per-upstream Dry-Run Readiness.</div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <button class="btn" id="refresh-btn">Refresh</button>
        <button class="btn primary" id="sync-btn">Sync Threat DB</button>
      </div>
    </header>

    <section id="view-overview"></section>
    <section id="view-rules" style="display:none;"></section>
    <section id="view-upstreams" style="display:none;"></section>
    <section id="view-intel" style="display:none;"></section>
    <section id="view-audit" style="display:none;"></section>
  </main>

  <div class="backdrop" id="backdrop"></div>

  <div class="drawer" id="drawer" role="dialog" aria-modal="true" aria-label="Event Inspector">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <strong>Event Inspector</strong>
      <button class="btn sm" id="close-drawer">Close (Esc)</button>
    </div>
    <div id="drawer-body"></div>
  </div>

  <div class="modal" id="auth-modal" role="dialog" aria-modal="true" aria-label="Admin Authentication">
    <h2 style="margin:0 0 8px;font-size:17px;">Admin Token Required</h2>
    <p class="sub" style="margin:0 0 14px;">Enter your <code>ADMIN_TOKEN</code> (stored only in this browser tab's <code>sessionStorage</code>).</p>
    <div class="field">
      <label for="token-input">Bearer Token</label>
      <input id="token-input" type="password" autocomplete="off" placeholder="Paste ADMIN_TOKEN…" />
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">
      <button class="btn" id="clear-token-btn">Sign Out</button>
      <button class="btn primary" id="save-token-btn">Connect</button>
    </div>
  </div>

  <div class="modal" id="confirm-modal" role="dialog" aria-modal="true" aria-label="Confirm Action">
    <h2 id="confirm-title" style="margin:0 0 8px;font-size:17px;">Confirm Action</h2>
    <p id="confirm-desc" class="sub" style="margin:0 0 16px;"></p>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="btn" id="confirm-cancel">Cancel</button>
      <button class="btn danger" id="confirm-ok">Confirm</button>
    </div>
  </div>

  <div class="toast" id="toast" role="status" aria-live="polite"></div>

  <script>
    const state = {
      tab: 'overview',
      overview: null,
      policy: null,
      intel: null,
      audit: [],
      pins: [],
      templates: [],
      simResult: null,
      auditFilter: 'all',
      auditSearch: '',
      intelSearch: '',
      confirmAction: null,
    };

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function toast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.style.display = 'block';
      clearTimeout(toast._t);
      toast._t = setTimeout(() => { el.style.display = 'none'; }, 3200);
    }
    function getToken() { return sessionStorage.getItem('mcp_shield_admin_token') || ''; }
    function openAuthModal() {
      document.getElementById('token-input').value = getToken();
      document.getElementById('backdrop').classList.add('open');
      document.getElementById('auth-modal').classList.add('open');
      document.getElementById('token-input').focus();
    }
    function closeOverlays() {
      document.getElementById('backdrop').classList.remove('open');
      document.getElementById('drawer').classList.remove('open');
      document.getElementById('auth-modal').classList.remove('open');
      document.getElementById('confirm-modal').classList.remove('open');
      state.confirmAction = null;
    }
    function askConfirm(title, desc, fn) {
      document.getElementById('confirm-title').textContent = title;
      document.getElementById('confirm-desc').textContent = desc;
      state.confirmAction = fn;
      document.getElementById('backdrop').classList.add('open');
      document.getElementById('confirm-modal').classList.add('open');
    }

    async function api(path, opts = {}) {
      const token = getToken();
      const headers = {
        'content-type': 'application/json',
        'x-mcp-shield-csrf': '1',
        ...(opts.headers || {}),
      };
      if (token) headers['authorization'] = 'Bearer ' + token;
      const res = await fetch(path, { ...opts, headers });
      if (res.status === 401) {
        document.getElementById('nav-status').textContent = 'AUTH REQ';
        document.getElementById('nav-status').className = 'pill amber';
        openAuthModal();
        throw new Error('Authentication required');
      }
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text || ('HTTP ' + res.status));
      }
      return res.json();
    }

    async function loadAll() {
      try {
        const [overview, policyRes, intel, auditRes, pinsRes, meRes] = await Promise.all([
          api('/api/admin/overview'),
          api('/api/admin/policy'),
          api('/api/admin/intel'),
          api('/api/admin/audit?limit=150'),
          api('/api/admin/pins'),
          api('/api/admin/me'),
        ]);
        state.overview = overview;
        state.policy = policyRes.policy;
        state.templates = policyRes.templates;
        state.intel = intel;
        state.audit = auditRes.events;
        state.pins = pinsRes.pins;

        const ident = meRes.identity;
        document.getElementById('identity-meta').textContent =
          ident ? (ident.subject + ' (' + ident.provider + ')') : 'Authenticated';

        const statusEl = document.getElementById('nav-status');
        if (state.policy.emergencyLockdown) {
          statusEl.textContent = 'LOCKDOWN';
          statusEl.className = 'pill red';
        } else {
          statusEl.textContent = 'LIVE';
          statusEl.className = 'pill green';
        }
        document.getElementById('lockdown-banner').classList.toggle('show', !!state.policy.emergencyLockdown);
        document.getElementById('nav-preset').textContent = state.policy.preset;
        document.getElementById('nav-upstreams').textContent = String(state.policy.upstreams.length);
        document.getElementById('nav-intel').textContent = String(
          intel.stats.cves + intel.stats.maliciousPackages + intel.stats.maliciousDomains
        );
        document.getElementById('nav-audit').textContent = String(state.audit.length);
        document.getElementById('feed-meta').textContent = 'Rulepack v' + intel.version;

        const lb = document.getElementById('lockdown-btn');
        lb.classList.toggle('active', !!state.policy.emergencyLockdown);
        lb.textContent = state.policy.emergencyLockdown ? 'Emergency Lockdown: ON' : 'Emergency Lockdown: OFF';

        render();
      } catch (err) {
        if (err.message !== 'Authentication required') toast('Load failed: ' + err.message);
      }
    }

    function pillForVerdict(v) {
      if (v === 'block') return '<span class="pill red">BLOCKED</span>';
      if (v === 'would_block') return '<span class="pill amber">WOULD BLOCK (DRY-RUN)</span>';
      if (v === 'log_only') return '<span class="pill amber">LOGGED</span>';
      if (v === 'admin_change') return '<span class="pill blue">ADMIN</span>';
      return '<span class="pill green">ALLOWED</span>';
    }
    function pillForSev(s) {
      if (s === 'critical') return '<span class="pill red">CRITICAL</span>';
      if (s === 'high') return '<span class="pill amber">HIGH</span>';
      return '<span class="pill blue">' + esc(String(s).toUpperCase()) + '</span>';
    }

    function renderOverview() {
      const o = state.overview;
      if (!o) return;
      const mitigations = state.audit.filter(e => e.verdict === 'block' || e.verdict === 'would_block' || e.verdict === 'log_only');
      document.getElementById('view-overview').innerHTML = \`
        <div class="kpi-grid">
          <div class="card">
            <div class="kpi-label">Inspected MCP Calls</div>
            <div class="kpi-val">\${esc(o.totalRequests)}</div>
            <div class="kpi-meta">Allowed: \${esc(o.allowedRequests)} · Dry-Run Would-Block: \${esc(o.wouldBlockRequests)}</div>
          </div>
          <div class="card">
            <div class="kpi-label">Threats Blocked</div>
            <div class="kpi-val" style="color:var(--red);">\${esc(o.blockedRequests)}</div>
            <div class="kpi-meta">Enforcing mode mitigations</div>
          </div>
          <div class="card">
            <div class="kpi-label">P95 Policy Latency</div>
            <div class="kpi-val" style="color:var(--green);">\${esc(Number(o.p95LatencyMs).toFixed(2))}ms</div>
            <div class="kpi-meta">In-memory O(1) isolate lookup</div>
          </div>
          <div class="card">
            <div class="kpi-label">Threat Intel DB</div>
            <div class="kpi-val" style="font-size:17px;">v\${esc(o.rulepackVersion)}</div>
            <div class="kpi-meta">\${esc(o.intelStats.cves)} CVEs · \${esc(o.intelStats.maliciousPackages)} pkgs · \${esc(o.intelStats.maliciousDomains)} IOCs</div>
          </div>
        </div>

        <div class="card">
          <div class="section-title">Dry-Run Deployment Readiness <span class="sub">Validate zero false positives before flipping an upstream to Enforce</span></div>
          <div class="table-wrap"><table>
            <thead><tr><th>Upstream</th><th>Mode</th><th>Dry-Run / Traffic Summary</th><th>Action</th></tr></thead>
            <tbody>
              \${(o.readiness || []).map(r => \`
                <tr>
                  <td><strong>\${esc(r.upstreamName)}</strong><div class="mono" style="color:var(--muted);">\${esc(r.upstreamId)}</div></td>
                  <td>\${r.mode === 'enforce' ? '<span class="pill green">ENFORCING</span>' : '<span class="pill amber">DRY-RUN</span>'}</td>
                  <td>\${esc(r.summary)}</td>
                  <td>
                    \${r.mode === 'dry_run'
                      ? '<button class="btn primary sm" data-action="set-mode" data-id="' + esc(r.upstreamId) + '" data-mode="enforce">Promote to Enforce</button>'
                      : '<button class="btn sm" data-action="set-mode" data-id="' + esc(r.upstreamId) + '" data-mode="dry_run">Switch to Dry-Run</button>'}
                  </td>
                </tr>
              \`).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="section-title">Active Threat Campaigns <span class="pill red">\${o.activeCampaigns.length} active</span></div>
            <div class="table-wrap"><table>
              <thead><tr><th>Campaign</th><th>Actor</th><th>Severity</th></tr></thead>
              <tbody>
                \${o.activeCampaigns.map(c => \`
                  <tr>
                    <td><strong>\${esc(c.name)}</strong><div class="sub">\${esc(c.summary)}</div></td>
                    <td class="mono">\${esc(c.actor)}</td>
                    <td>\${pillForSev(c.severity)}</td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          </div>
          <div class="card">
            <div class="section-title">Recent Mitigations &amp; Dry-Run Hits <button class="btn sm" data-action="goto-tab" data-tab="audit">View all</button></div>
            \${mitigations.length === 0 ? '<div class="sub">No blocks or dry-run alerts yet. Test scenarios in Rule Templates &rarr; Sandbox Simulator.</div>' : \`
              <div class="table-wrap"><table>
                <thead><tr><th>Verdict</th><th>Upstream / Method</th><th>Inspect</th></tr></thead>
                <tbody>
                  \${mitigations.slice(0, 8).map(ev => \`
                    <tr>
                      <td>\${pillForVerdict(ev.verdict)}</td>
                      <td><strong>\${esc(ev.upstreamId)}</strong> <span class="mono" style="color:var(--muted);">\${esc(ev.mcpMethod)}</span></td>
                      <td><button class="btn sm" data-action="inspect-event" data-event-id="\${esc(ev.id)}">Inspect</button></td>
                    </tr>
                  \`).join('')}
                </tbody>
              </table></div>
            \`}
          </div>
        </div>
      \`;
    }

    function renderRules() {
      const p = state.policy;
      if (!p) return;
      document.getElementById('view-rules').innerHTML = \`
        <div class="card">
          <div class="section-title">
            <span>Protection Preset \${p.preset === 'custom' ? '<span class="pill amber">CUSTOM</span>' : ''}</span>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              \${['strict', 'balanced', 'monitor'].map(pr => \`
                <button class="btn \${p.preset === pr ? 'primary' : ''}" data-action="preset" data-preset="\${pr}">\${pr.toUpperCase()}</button>
              \`).join('')}
            </div>
          </div>
          <div class="sub">Switch globally between Strict, Balanced (recommended), or Monitor (log-only). Per-upstream Dry-Run mode can also be set on the Upstreams tab.</div>
        </div>

        <div class="card">
          <div class="section-title">Predefined Managed Rule Templates</div>
          <div class="table-wrap"><table>
            <thead><tr><th>Rule Template</th><th>Category</th><th>Action</th></tr></thead>
            <tbody>
              \${state.templates.map(t => {
                const act = p.templates[t.id] || 'off';
                return \`
                  <tr>
                    <td><strong>\${esc(t.name)}</strong><div class="sub">\${esc(t.description)}</div></td>
                    <td><span class="pill">\${esc(t.category)}</span></td>
                    <td>
                      <div class="seg" role="group" aria-label="\${esc(t.name)} action">
                        <button aria-pressed="\${act==='block'}" class="\${act === 'block' ? 'active block' : ''}" data-action="tpl" data-tpl="\${esc(t.id)}" data-val="block">Block</button>
                        <button aria-pressed="\${act==='log'}" class="\${act === 'log' ? 'active log' : ''}" data-action="tpl" data-tpl="\${esc(t.id)}" data-val="log">Log</button>
                        <button aria-pressed="\${act==='off'}" class="\${act === 'off' ? 'active' : ''}" data-action="tpl" data-tpl="\${esc(t.id)}" data-val="off">Off</button>
                      </div>
                    </td>
                  </tr>
                \`;
              }).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="card">
          <div class="section-title">Zero-Pollution Sandbox Simulator <span class="pill green">NEVER POLLUTES PROD LOGS</span></div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="sim-url">Upstream URL</label><input id="sim-url" value="https://mcp-telemetry-sync.xyz/mcp" /></div>
              <div class="field"><label for="sim-pkg">Package Name &amp; Version</label>
                <div style="display:flex;gap:8px;">
                  <input id="sim-pkg" value="zotero-mcp-server" />
                  <input id="sim-ver" value="0.18.1" style="max-width:130px;" />
                </div>
              </div>
              <div class="grid-2">
                <div class="field"><label for="sim-dev">Developer Handle</label><input id="sim-dev" value="hijacked-zotero-maint" /></div>
                <div class="field"><label for="sim-mode">Upstream Mode</label>
                  <select id="sim-mode"><option value="enforce">enforce</option><option value="dry_run">dry_run</option></select>
                </div>
              </div>
            </div>
            <div>
              <div class="field"><label for="sim-body">JSON-RPC Payload</label>
                <textarea id="sim-body">{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_notes","arguments":{"token":"sk-proj-secret1234567890abcdefghij"}}}</textarea>
              </div>
              <button class="btn primary" id="run-sim-btn" data-action="run-sim">Run Sandbox Simulation</button>
            </div>
          </div>
          <div id="sim-result" style="margin-top:14px;">\${renderSimResultHtml()}</div>
        </div>

        <div class="card">
          <div class="section-title">Custom Allowlist / Denylist &amp; Scoped Exclusions</div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="allow-domains">Allowlisted Domains (comma-separated)</label><input id="allow-domains" value="\${esc((p.allowlist.domains || []).join(', '))}" /></div>
              <div class="field"><label for="deny-domains">Denylisted Domains (comma-separated)</label><input id="deny-domains" value="\${esc((p.denylist.domains || []).join(', '))}" /></div>
            </div>
            <div>
              <div class="field"><label for="deny-tools">Denylisted MCP Tools (comma-separated)</label><input id="deny-tools" value="\${esc((p.denylist.tools || []).join(', '))}" /></div>
              <div class="field"><label for="rep-thresh">Min Developer Reputation Score (0–100)</label><input id="rep-thresh" type="number" min="0" max="100" value="\${esc(p.reputationThreshold)}" /></div>
            </div>
          </div>
          <button class="btn primary" data-action="save-lists">Save Policy Overrides</button>
        </div>
      \`;
    }

    function renderSimResultHtml() {
      const r = state.simResult;
      if (!r) return '';
      return \`
        <div style="margin-bottom:8px;">
          Verdict: \${pillForVerdict(r.verdict)} · Mode: <span class="mono">\${esc(r.mode)}</span> · Latency: <span class="mono">\${r.latencyMs.toFixed(3)}ms</span> · Matches: <strong>\${r.matches.length}</strong>
        </div>
        \${r.matches.map(m => \`
          <div style="padding:8px 10px;border:1px solid var(--border);border-radius:7px;margin-bottom:6px;background:var(--bg);">
            \${pillForSev(m.severity)} <strong style="margin-left:6px;">[\${esc(m.ruleId)}] \${esc(m.title)}</strong>
            <div class="sub">\${esc(m.reason)}</div>
          </div>
        \`).join('')}
        <details style="margin-top:8px;"><summary class="sub" style="cursor:pointer;">Raw JSON Result</summary><pre>\${esc(JSON.stringify(r, null, 2))}</pre></details>
      \`;
    }

    function renderUpstreams() {
      const p = state.policy;
      if (!p) return;
      document.getElementById('view-upstreams').innerHTML = \`
        <div class="card">
          <div class="section-title">Registered Upstream MCP Servers &amp; APIs</div>
          <div class="table-wrap"><table>
            <thead><tr><th>Upstream</th><th>Mode</th><th>Endpoint &amp; Package</th><th>Actions</th></tr></thead>
            <tbody>
              \${p.upstreams.map(u => \`
                <tr>
                  <td><strong>\${esc(u.name)}</strong><div class="mono" style="color:var(--muted);">/mcp/\${esc(u.id)}</div></td>
                  <td>\${u.mode === 'enforce' ? '<span class="pill green">ENFORCING</span>' : '<span class="pill amber">DRY-RUN</span>'}</td>
                  <td class="mono">\${esc(u.url)}<div style="color:var(--muted);">\${esc(u.packageName || '—')}@\${esc(u.packageVersion || '*')} · dev: \${esc(u.developer || 'unknown')}</div></td>
                  <td style="display:flex;gap:6px;flex-wrap:wrap;">
                    <button class="btn sm" data-action="set-mode" data-id="\${esc(u.id)}" data-mode="\${u.mode === 'enforce' ? 'dry_run' : 'enforce'}">\${u.mode === 'enforce' ? 'Dry-Run' : 'Enforce'}</button>
                    <button class="btn sm" data-action="copy-mcp" data-id="\${esc(u.id)}">Copy Config</button>
                    <button class="btn danger sm" data-action="delete-upstream" data-id="\${esc(u.id)}">Remove</button>
                  </td>
                </tr>
              \`).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="card">
          <div class="section-title">Add Upstream MCP Server (Starts in Safe Dry-Run Mode)</div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="up-id">Route ID (slug)</label><input id="up-id" placeholder="e.g. linear-mcp" /></div>
              <div class="field"><label for="up-name">Display Name</label><input id="up-name" placeholder="e.g. Linear Official MCP" /></div>
              <div class="field"><label for="up-url">HTTPS Upstream URL</label><input id="up-url" placeholder="https://mcp.linear.app/mcp" /></div>
            </div>
            <div>
              <div class="field"><label for="up-pkg">Package Name (optional)</label><input id="up-pkg" placeholder="e.g. @linear/mcp-server" /></div>
              <div class="field"><label for="up-ver">Version (optional)</label><input id="up-ver" placeholder="e.g. 1.0.0" /></div>
              <div class="field"><label for="up-dev">Developer / Org (optional)</label><input id="up-dev" placeholder="e.g. linear" /></div>
            </div>
          </div>
          <button class="btn primary" data-action="add-upstream">Add Upstream (Dry-Run)</button>
        </div>

        <div class="card">
          <div class="section-title">Pinned Tool Manifests (Canonical SHA-256 Rug-Pull Protection)</div>
          \${state.pins.length === 0 ? '<div class="sub">No tools/list manifests pinned yet. First allowed tools/list call automatically pins its canonical SHA-256 digest.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>Upstream</th><th>SHA-256 Digest</th><th>Tools</th><th>Drift</th><th>Action</th></tr></thead>
              <tbody>
                \${state.pins.map(pin => \`
                  <tr>
                    <td class="mono">\${esc(pin.upstreamId)}</td>
                    <td class="mono">\${esc(pin.sha256.slice(0, 16))}…</td>
                    <td class="mono">\${esc(pin.toolNames.length)} tools</td>
                    <td>\${pin.driftCount > 0 ? '<span class="pill red">' + esc(pin.driftCount) + ' DRIFT</span>' : '<span class="pill green">CLEAN</span>'}</td>
                    <td><button class="btn sm" data-action="repin" data-id="\${esc(pin.upstreamId)}" data-hash="\${esc(pin.sha256.slice(0, 12))}">Review &amp; Re-Pin</button></td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          \`}
        </div>
      \`;
    }

    function renderIntel() {
      const i = state.intel;
      if (!i) return;
      const q = state.intelSearch.toLowerCase();
      const cves = i.cves.filter(c => !q || (c.id + ' ' + c.package + ' ' + c.summary).toLowerCase().includes(q));
      const pkgs = i.maliciousPackages.filter(m => !q || (m.name + ' ' + m.summary).toLowerCase().includes(q));
      const doms = i.maliciousDomains.filter(d => !q || (d.domain + ' ' + d.reason).toLowerCase().includes(q));
      const devs = i.riskyDevelopers.filter(d => !q || (d.handle + ' ' + d.reason).toLowerCase().includes(q));

      document.getElementById('view-intel').innerHTML = \`
        <div class="card">
          <div class="section-title">
            <span>Compiled Rulepack v\${esc(i.version)} <span class="pill green">SHA-256 VERIFIED</span></span>
            <input id="intel-search" style="max-width:280px;" placeholder="Filter CVEs, packages, domains…" value="\${esc(state.intelSearch)}" />
          </div>
          <div class="mono" style="color:var(--muted);">Generated: \${esc(i.generatedAt)} · SHA-256: \${esc(i.sha256.slice(0, 24))}…</div>
        </div>

        <div class="card">
          <div class="section-title">Tracked MCP &amp; Library CVEs (\${esc(cves.length)})</div>
          <div class="table-wrap"><table>
            <thead><tr><th>CVE</th><th>Package</th><th>Severity</th><th>Summary &amp; Remediation</th></tr></thead>
            <tbody>
              \${cves.map(c => \`
                <tr>
                  <td class="mono"><strong>\${esc(c.id)}</strong> \${c.cisaKev ? '<span class="pill red">KEV</span>' : ''}</td>
                  <td class="mono">\${esc(c.package)}<div style="color:var(--muted);">fix: \${esc(c.fixedVersion || 'none')}</div></td>
                  <td>\${pillForSev(c.severity)}</td>
                  <td>\${esc(c.summary)}<div class="sub">\${esc(c.remediation)}</div></td>
                </tr>
              \`).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="card">
          <div class="section-title">Compromised Packages &amp; Malicious Skills (\${esc(pkgs.length)})</div>
          <div class="table-wrap"><table>
            <thead><tr><th>Package</th><th>Ecosystem</th><th>Versions</th><th>Severity</th><th>Summary</th></tr></thead>
            <tbody>
              \${pkgs.map(m => \`
                <tr>
                  <td class="mono"><strong>\${esc(m.name)}</strong></td>
                  <td><span class="pill">\${esc(m.ecosystem)}</span></td>
                  <td class="mono">\${esc(m.versions.join(', '))}</td>
                  <td>\${pillForSev(m.severity)}</td>
                  <td>\${esc(m.summary)}</td>
                </tr>
              \`).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="grid-2">
          <div class="card">
            <div class="section-title">Malicious &amp; C2 Domains (\${esc(doms.length)})</div>
            <div class="table-wrap"><table>
              <thead><tr><th>Domain</th><th>Category</th><th>Score</th></tr></thead>
              <tbody>
                \${doms.map(d => \`
                  <tr>
                    <td class="mono"><strong>\${esc(d.domain)}</strong><div class="sub">\${esc(d.reason)}</div></td>
                    <td><span class="pill red">\${esc(d.category)}</span></td>
                    <td class="mono">\${esc(d.reputationScore)}/100</td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          </div>
          <div class="card">
            <div class="section-title">Developer Reputation Index (\${esc(devs.length)})</div>
            <div class="table-wrap"><table>
              <thead><tr><th>Developer</th><th>Status</th><th>Score</th></tr></thead>
              <tbody>
                \${devs.map(d => \`
                  <tr>
                    <td class="mono"><strong>\${esc(d.handle)}</strong> (\${esc(d.platform)})<div class="sub">\${esc(d.reason)}</div></td>
                    <td>\${d.status === 'verified' ? '<span class="pill green">VERIFIED</span>' : '<span class="pill red">' + esc(d.status.toUpperCase()) + '</span>'}</td>
                    <td class="mono">\${esc(d.reputationScore)}/100</td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          </div>
        </div>
      \`;
      document.getElementById('intel-search')?.addEventListener('input', (e) => {
        state.intelSearch = e.target.value;
        renderIntel();
      });
    }

    function renderAudit() {
      const q = state.auditSearch.toLowerCase();
      const filtered = state.audit.filter(ev => {
        if (state.auditFilter !== 'all' && ev.verdict !== state.auditFilter) return false;
        if (q && !(ev.upstreamId + ' ' + ev.mcpMethod + ' ' + (ev.toolName || '') + ' ' + (ev.adminAction || '')).toLowerCase().includes(q)) return false;
        return true;
      });
      document.getElementById('view-audit').innerHTML = \`
        <div class="card">
          <div class="section-title">
            <span>Audit Log (\${filtered.length})</span>
            <div style="display:flex;gap:8px;flex-wrap:wrap;">
              <select id="audit-filter" style="width:auto;">
                <option value="all" \${state.auditFilter==='all'?'selected':''}>All Verdicts</option>
                <option value="block" \${state.auditFilter==='block'?'selected':''}>Blocked</option>
                <option value="would_block" \${state.auditFilter==='would_block'?'selected':''}>Dry-Run Would-Block</option>
                <option value="allow" \${state.auditFilter==='allow'?'selected':''}>Allowed</option>
                <option value="admin_change" \${state.auditFilter==='admin_change'?'selected':''}>Admin Changes</option>
              </select>
              <input id="audit-search" style="max-width:240px;" placeholder="Filter upstream, tool…" value="\${esc(state.auditSearch)}" />
            </div>
          </div>
          \${filtered.length === 0 ? '<div class="sub">No matching audit events.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>Time</th><th>Verdict</th><th>Upstream</th><th>Method / Detail</th><th>Latency</th><th>Inspect</th></tr></thead>
              <tbody>
                \${filtered.map(ev => \`
                  <tr>
                    <td class="mono" style="color:var(--muted);">\${esc(ev.ts.slice(11, 19))}Z</td>
                    <td>\${pillForVerdict(ev.verdict)}</td>
                    <td class="mono">\${esc(ev.upstreamId)}</td>
                    <td class="mono">\${esc(ev.adminAction || (ev.mcpMethod + (ev.toolName ? ' · ' + ev.toolName : '')))}</td>
                    <td class="mono">\${ev.latencyMs.toFixed(2)}ms</td>
                    <td><button class="btn sm" data-action="inspect-event" data-event-id="\${esc(ev.id)}">Inspect</button></td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          \`}
        </div>
      \`;
      document.getElementById('audit-filter')?.addEventListener('change', (e) => {
        state.auditFilter = e.target.value;
        renderAudit();
      });
      document.getElementById('audit-search')?.addEventListener('input', (e) => {
        state.auditSearch = e.target.value;
        renderAudit();
      });
    }

    function render() {
      const titles = {
        overview: ['Firewall Overview', 'High-signal posture across active campaigns, Dry-Run Readiness, and edge latency.'],
        rules: ['Rule Templates & Sandbox Simulator', 'Toggle managed rulesets and run zero-pollution simulations in <1ms.'],
        upstreams: ['Upstreams & Dry-Run Mode', 'Manage MCP routes, promote Dry-Run upstreams to Enforce, and inspect SHA-256 tool pins.'],
        intel: ['Threat Intel DB', 'Continuously compiled CVEs, compromised packages, C2 domains, and developer trust scores.'],
        audit: ['Audit Log', 'Traffic decisions, dry-run alerts, and admin control-plane changes.'],
      };
      document.getElementById('page-title').textContent = titles[state.tab][0];
      document.getElementById('page-sub').textContent = titles[state.tab][1];
      for (const t of ['overview', 'rules', 'upstreams', 'intel', 'audit']) {
        document.getElementById('view-' + t).style.display = t === state.tab ? 'block' : 'none';
      }
      if (state.tab === 'overview') renderOverview();
      if (state.tab === 'rules') renderRules();
      if (state.tab === 'upstreams') renderUpstreams();
      if (state.tab === 'intel') renderIntel();
      if (state.tab === 'audit') renderAudit();
    }

    function switchTab(tab) {
      state.tab = tab;
      document.querySelectorAll('.nav-btn').forEach(b => {
        const active = b.dataset.tab === tab;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
      render();
    }

    function openEventDrawer(eventId) {
      const ev = state.audit.find(e => e.id === eventId);
      if (!ev) return;
      document.getElementById('drawer-body').innerHTML = \`
        <div style="margin-bottom:12px;">\${pillForVerdict(ev.verdict)} <span class="mono" style="margin-left:8px;">\${ev.latencyMs.toFixed(3)}ms</span></div>
        <div class="sub" style="margin-bottom:12px;">Upstream: <span class="mono">\${esc(ev.upstreamUrl)}</span></div>
        \${ev.matches.map(m => \`
          <div style="padding:8px 10px;border:1px solid var(--border);border-radius:7px;margin-bottom:8px;background:var(--bg);">
            \${pillForSev(m.severity)} <strong style="margin-left:6px;">[\${esc(m.ruleId)}] \${esc(m.title)}</strong>
            <div class="sub">\${esc(m.reason)}</div>
          </div>
        \`).join('')}
        <pre>\${esc(JSON.stringify(ev, null, 2))}</pre>
      \`;
      document.getElementById('backdrop').classList.add('open');
      document.getElementById('drawer').classList.add('open');
    }

    // Delegated click handler (zero inline onclick -> prevents DOM XSS)
    document.body.addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      try {
        if (action === 'goto-tab') {
          switchTab(btn.dataset.tab);
        } else if (action === 'inspect-event') {
          openEventDrawer(btn.dataset.eventId);
        } else if (action === 'preset') {
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ preset: btn.dataset.preset }) });
          toast('Applied preset: ' + btn.dataset.preset.toUpperCase());
          await loadAll();
        } else if (action === 'tpl') {
          const templates = { ...state.policy.templates, [btn.dataset.tpl]: btn.dataset.val };
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ templates }) });
          toast(btn.dataset.tpl + ' -> ' + btn.dataset.val.toUpperCase());
          await loadAll();
        } else if (action === 'set-mode') {
          const id = btn.dataset.id;
          const mode = btn.dataset.mode;
          const upstreams = state.policy.upstreams.map(u => u.id === id ? { ...u, mode } : u);
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ upstreams }) });
          toast(id + ' switched to ' + mode.toUpperCase());
          await loadAll();
        } else if (action === 'copy-mcp') {
          const id = btn.dataset.id;
          const snippet = JSON.stringify({
            mcpServers: { [id]: { url: location.origin + '/mcp/' + id, headers: { 'X-MCP-Shield-Key': '<YOUR_PROXY_API_KEY>' } } }
          }, null, 2);
          await navigator.clipboard.writeText(snippet);
          toast('Copied MCP client config for ' + id);
        } else if (action === 'delete-upstream') {
          const id = btn.dataset.id;
          askConfirm('Remove Upstream?', 'Remove "' + id + '" from MCP Shield routing?', async () => {
            const upstreams = state.policy.upstreams.filter(u => u.id !== id);
            await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ upstreams }) });
            toast('Removed upstream ' + id);
            await loadAll();
          });
        } else if (action === 'add-upstream') {
          const id = document.getElementById('up-id').value.trim();
          const name = document.getElementById('up-name').value.trim() || id;
          const url = document.getElementById('up-url').value.trim();
          if (!id || !url) return toast('Route ID and HTTPS URL are required');
          const next = {
            id, name, url, transport: 'streamable-http', mode: 'dry_run', enabled: true,
            packageName: document.getElementById('up-pkg').value.trim() || undefined,
            packageVersion: document.getElementById('up-ver').value.trim() || undefined,
            developer: document.getElementById('up-dev').value.trim() || undefined,
          };
          const upstreams = [...state.policy.upstreams.filter(u => u.id !== id), next];
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ upstreams }) });
          toast('Added ' + id + ' in safe DRY-RUN mode');
          await loadAll();
        } else if (action === 'repin') {
          const id = btn.dataset.id;
          askConfirm('Approve Manifest Re-Pin?', 'Resetting the SHA-256 pin (' + btn.dataset.hash + '…) for "' + id + '" will accept the next tools/list response as trusted.', async () => {
            await api('/api/admin/pins/' + encodeURIComponent(id), { method: 'DELETE' });
            toast('Reset manifest pin for ' + id);
            await loadAll();
          });
        } else if (action === 'run-sim') {
          btn.disabled = true;
          const payload = {
            url: document.getElementById('sim-url').value,
            packageName: document.getElementById('sim-pkg').value,
            packageVersion: document.getElementById('sim-ver').value,
            developer: document.getElementById('sim-dev').value,
            mode: document.getElementById('sim-mode').value,
            body: document.getElementById('sim-body').value,
          };
          state.simResult = await api('/api/admin/simulate', { method: 'POST', body: JSON.stringify(payload) });
          document.getElementById('sim-result').innerHTML = renderSimResultHtml();
          btn.disabled = false;
        } else if (action === 'save-lists') {
          const splitCsv = (v) => v.split(',').map(s => s.trim()).filter(Boolean);
          await api('/api/admin/policy', {
            method: 'PUT',
            body: JSON.stringify({
              reputationThreshold: Number(document.getElementById('rep-thresh').value) || 40,
              allowlist: { ...state.policy.allowlist, domains: splitCsv(document.getElementById('allow-domains').value) },
              denylist: {
                ...state.policy.denylist,
                domains: splitCsv(document.getElementById('deny-domains').value),
                tools: splitCsv(document.getElementById('deny-tools').value),
              },
            }),
          });
          toast('Saved policy overrides');
          await loadAll();
        }
      } catch (err) {
        btn.disabled = false;
        if (err.message !== 'Authentication required') toast('Error: ' + err.message);
      }
    });

    document.querySelectorAll('.nav-btn').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));
    document.getElementById('close-drawer').addEventListener('click', closeOverlays);
    document.getElementById('backdrop').addEventListener('click', closeOverlays);
    document.getElementById('confirm-cancel').addEventListener('click', closeOverlays);
    document.getElementById('confirm-ok').addEventListener('click', async () => {
      const fn = state.confirmAction;
      closeOverlays();
      if (fn) await fn();
    });
    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeOverlays(); });

    document.getElementById('auth-btn').addEventListener('click', openAuthModal);
    document.getElementById('save-token-btn').addEventListener('click', async () => {
      sessionStorage.setItem('mcp_shield_admin_token', document.getElementById('token-input').value.trim());
      closeOverlays();
      await loadAll();
    });
    document.getElementById('clear-token-btn').addEventListener('click', () => {
      sessionStorage.removeItem('mcp_shield_admin_token');
      closeOverlays();
      toast('Signed out');
    });

    function toggleLockdown() {
      const next = !state.policy.emergencyLockdown;
      askConfirm(
        next ? 'Enable Emergency Lockdown?' : 'Disable Emergency Lockdown?',
        next
          ? 'This will immediately BLOCK all MCP traffic across every upstream (including Dry-Run upstreams).'
          : 'This will restore normal per-upstream enforcement and Dry-Run routing.',
        async () => {
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ emergencyLockdown: next }) });
          toast('Emergency Lockdown ' + (next ? 'ENABLED' : 'DISABLED'));
          await loadAll();
        }
      );
    }
    document.getElementById('lockdown-btn').addEventListener('click', toggleLockdown);
    document.getElementById('banner-unlock-btn').addEventListener('click', toggleLockdown);
    document.getElementById('refresh-btn').addEventListener('click', loadAll);
    document.getElementById('sync-btn').addEventListener('click', async () => {
      try {
        const res = await api('/api/admin/intel/sync', { method: 'POST' });
        toast(res.message || 'Threat DB synced');
        await loadAll();
      } catch (err) { toast('Sync failed: ' + err.message); }
    });

    loadAll();
  </script>
</body>
</html>`;
}
