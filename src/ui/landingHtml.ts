export interface LandingHtmlOptions {
  rulepackVersion: string;
  cveCount: number;
  domainCount: number;
  packageCount: number;
  isSignedIn: boolean;
}

const esc = (s: string) => s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch] ?? ch));

const SHOT_BASE = 'https://raw.githubusercontent.com/agavish/MASB/main/brand/screenshots';

export function renderLandingHtml(opts: LandingHtmlOptions): string {
  const jsonLd = JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'SoftwareApplication',
    name: 'MASB (MCP Access Security Broker)',
    alternateName: 'masb-cli',
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Cloudflare Workers, Vercel Edge, Linux, macOS, Docker',
    description: 'Open-source firewall for AI agents. Stops secret leaks, accidental deletes, malicious skills, and compromised npm/Python/MCP packages in under 1ms.',
    url: 'https://github.com/agavish/MASB',
    downloadUrl: 'https://www.npmjs.com/package/masb-cli',
    codeRepository: 'https://github.com/agavish/MASB',
    softwareVersion: '0.4.1',
    license: 'https://opensource.org/licenses/MIT',
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
  });

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>MASB: A Firewall for Your AI Agents</title>
<meta name="description" content="MASB sits between Claude, Cursor, or Codex and your tools. It stops secret leaks, accidental deletes, and malicious packages before anything leaves your machine." />
<meta property="og:type" content="website" />
<meta property="og:title" content="MASB: A Firewall for Your AI Agents" />
<meta property="og:description" content="Stop secret leaks, accidental deletes, and malicious MCP servers, skills, and packages in under 1ms." />
<meta property="og:image" content="https://raw.githubusercontent.com/agavish/MASB/main/brand/og-social-1280x640.png" />
<meta name="twitter:card" content="summary_large_image" />
<meta name="twitter:title" content="MASB: A Firewall for Your AI Agents" />
<meta name="twitter:description" content="Stop secret leaks, accidental deletes, and malicious MCP servers, skills, and packages in under 1ms." />
<meta name="twitter:image" content="https://raw.githubusercontent.com/agavish/MASB/main/brand/og-social-1280x640.png" />
<link rel="icon" type="image/svg+xml" href="/favicon.svg" />
<link rel="alternate" type="text/plain" href="/llms.txt" title="MASB Specification for AI Agents" />
<link rel="alternate" type="application/json" href="/api/health" title="MASB Health and Live Threat Intel" />
<script type="application/ld+json">${jsonLd}</script>
<style>
:root {
  color-scheme: light;
  --background: #fafaf8;
  --card: #ffffff;
  --content: #f3f3ef;
  --border: #e5e5df;
  --border-hi: #cecec6;
  --foreground: #111113;
  --muted-foreground: #64646e;
  --primary: #111113;
  --primary-hover: #27272c;
  --success: #15803d;
  --success-bg: #f0fdf4;
  --success-border: #bbf7d0;
  --error: #b91c1c;
  --error-bg: #fef2f2;
  --error-border: #fecaca;
  --mono: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Inter", "Helvetica Neue", Arial, sans-serif;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
html, body { margin: 0; padding: 0; background: var(--background); color: var(--foreground); font-family: var(--sans); -webkit-font-smoothing: antialiased; }
a { color: inherit; text-decoration: none; }
code, pre { font-family: var(--mono); }

.wrap { max-width: 1020px; margin: 0 auto; padding: 0 24px; }

/* Header */
header { border-bottom: 1px solid var(--border); background: rgba(250, 250, 248, 0.92); position: sticky; top: 0; z-index: 20; backdrop-filter: blur(10px); }
.nav { height: 64px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.brand-group { display: flex; align-items: center; gap: 10px; min-width: 0; }
.brand { display: flex; align-items: center; gap: 9px; font-weight: 700; letter-spacing: -0.025em; font-size: 18px; flex-shrink: 0; }
.npm-badge { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; border: 1px solid var(--border-hi); background: var(--card); font-family: var(--mono); font-size: 11.5px; color: var(--muted-foreground); transition: border-color 140ms ease, color 140ms ease; flex-shrink: 0; }
.npm-badge:hover { border-color: var(--foreground); color: var(--foreground); }
.npm-badge strong { color: var(--foreground); font-weight: 600; }
.nav-links { display: flex; align-items: center; gap: 20px; font-size: 13.5px; color: var(--muted-foreground); }
.nav-links a:hover { color: var(--foreground); }

.btn { display: inline-flex; align-items: center; justify-content: center; gap: 8px; height: 36px; padding: 0 15px; border-radius: 6px; font-size: 13.5px; font-weight: 600; border: 1px solid var(--border-hi); background: var(--card); color: var(--foreground); cursor: pointer; white-space: nowrap; flex-shrink: 0; transition: border-color 140ms ease, background 140ms ease; }
.btn:hover { border-color: var(--foreground); background: var(--content); }
.btn.primary { background: var(--primary); border-color: var(--primary); color: #ffffff; }
.btn.primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); }

/* Centered, Breathable Hero */
.hero { padding: 64px 0 40px; text-align: center; max-width: 720px; margin: 0 auto; }
.hero-pill { display: inline-flex; align-items: center; gap: 8px; padding: 5px 12px; border-radius: 999px; border: 1px solid var(--border); background: var(--card); font-size: 12.5px; color: var(--muted-foreground); margin-bottom: 20px; }
.dot-live { width: 7px; height: 7px; border-radius: 50%; background: var(--success); display: inline-block; }
h1 { margin: 0 0 16px; font-size: clamp(34px, 5vw, 52px); font-weight: 700; letter-spacing: -0.035em; line-height: 1.06; color: var(--foreground); }
.lead { margin: 0 auto 28px; color: var(--muted-foreground); font-size: 17px; line-height: 1.6; max-width: 580px; }
.hero-cta-row { display: flex; align-items: center; justify-content: center; gap: 10px; flex-wrap: wrap; margin-bottom: 16px; }
.cmd-bar { display: inline-flex; align-items: center; gap: 12px; height: 42px; background: var(--card); border: 1px solid var(--border-hi); border-radius: 8px; padding: 0 8px 0 14px; font-family: var(--mono); font-size: 13px; }
.cmd-bar code { color: var(--foreground); }
.copy-btn { background: var(--content); border: 1px solid var(--border); color: var(--foreground); font-family: var(--mono); font-size: 11.5px; font-weight: 600; padding: 5px 10px; border-radius: 5px; cursor: pointer; }
.copy-btn:hover { border-color: var(--foreground); }
.hero-links { display: flex; justify-content: center; gap: 18px; flex-wrap: wrap; font-size: 13px; color: var(--muted-foreground); }
.hero-links a { border-bottom: 1px solid var(--border-hi); padding-bottom: 1px; }
.hero-links a:hover { color: var(--foreground); border-color: var(--foreground); }

/* 5-Second Interactive Visual Card */
.stage-card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; margin-bottom: 56px; box-shadow: 0 10px 30px rgba(17, 17, 19, 0.04); }
.stage-head { padding: 14px 20px; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.stage-title { font-size: 13.5px; font-weight: 600; color: var(--foreground); display: flex; align-items: center; gap: 8px; }
.seg { display: inline-flex; border: 1px solid var(--border-hi); border-radius: 6px; overflow: hidden; background: var(--background); padding: 2px; gap: 2px; }
.seg button { border: none; background: transparent; color: var(--muted-foreground); font-size: 12px; font-weight: 600; padding: 6px 12px; border-radius: 4px; cursor: pointer; }
.seg button.active { background: var(--foreground); color: #ffffff; }
.seg button.active.danger { background: var(--error); color: #ffffff; }

.scenario-bar { padding: 10px 20px; border-bottom: 1px solid var(--border); background: var(--background); display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.scenario-label { font-size: 12px; color: var(--muted-foreground); font-weight: 500; margin-right: 4px; }
.chip { font-size: 12.5px; font-weight: 500; padding: 5px 12px; border-radius: 999px; border: 1px solid var(--border-hi); background: var(--card); color: var(--muted-foreground); cursor: pointer; transition: all 120ms ease; }
.chip:hover { color: var(--foreground); border-color: var(--foreground); }
.chip.active { background: var(--foreground); color: #ffffff; border-color: var(--foreground); }

.svg-wrap { padding: 16px 16px 8px; background: var(--card); overflow-x: auto; }
#traffic-svg { width: 100%; height: auto; display: block; min-width: 640px; }

.status-bar { padding: 14px 20px; border-top: 1px solid var(--border); background: var(--background); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; font-size: 13.5px; }
.status-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
.verdict-pill { font-family: var(--mono); font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; letter-spacing: 0.04em; text-transform: uppercase; flex-shrink: 0; }
.verdict-pill.block { background: var(--error-bg); color: var(--error); border: 1px solid var(--error-border); }
.verdict-pill.breach { background: var(--error); color: #ffffff; border: 1px solid var(--error); }
.status-msg { color: var(--foreground); }
.status-metrics { font-family: var(--mono); color: var(--muted-foreground); font-size: 12px; flex-shrink: 0; }

/* Sections */
section { padding: 48px 0; border-top: 1px solid var(--border); }
.sec-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }
.kicker { font-family: var(--mono); font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: var(--muted-foreground); margin-bottom: 6px; }
h2 { margin: 0; font-size: 26px; font-weight: 700; letter-spacing: -0.025em; }
.sec-sub { font-size: 15px; color: var(--muted-foreground); margin-top: 6px; max-width: 560px; line-height: 1.5; }

/* 3 Simple Steps */
.steps-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }
.step-card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 22px; }
.step-num { font-family: var(--mono); font-size: 12px; color: var(--muted-foreground); margin-bottom: 10px; }
.step-card h3 { margin: 0 0 8px; font-size: 16px; font-weight: 650; }
.step-card p { margin: 0; font-size: 14px; color: var(--muted-foreground); line-height: 1.55; }

/* Showcase Frame (Humans & Agents) */
.showcase { background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; box-shadow: 0 8px 24px rgba(17, 17, 19, 0.035); }
.tab-strip { display: flex; gap: 8px; flex-wrap: wrap; padding: 12px 16px; border-bottom: 1px solid var(--border); background: var(--background); }
.cap-tab { font-size: 13px; font-weight: 500; padding: 6px 13px; border-radius: 6px; border: 1px solid transparent; background: transparent; color: var(--muted-foreground); cursor: pointer; transition: all 120ms ease; }
.cap-tab:hover { color: var(--foreground); background: var(--content); }
.cap-tab.active { background: var(--card); color: var(--foreground); border-color: var(--border-hi); font-weight: 600; box-shadow: 0 1px 2px rgba(17, 17, 19, 0.05); }

.browser-bar { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 10px 16px; border-bottom: 1px solid var(--border); background: var(--content); font-family: var(--mono); font-size: 11.5px; color: var(--muted-foreground); }
.dots { display: flex; gap: 6px; }
.dots i { width: 9px; height: 9px; border-radius: 50%; background: var(--border-hi); display: inline-block; }
.url-pill { background: var(--card); border: 1px solid var(--border); border-radius: 5px; padding: 3px 12px; color: var(--foreground); font-size: 11.5px; }
.shot-frame { background: var(--background); position: relative; aspect-ratio: 16 / 9.5; overflow: hidden; }
.shot-frame img { width: 100%; height: 100%; object-fit: cover; object-position: top left; display: block; }
.showcase-foot { padding: 14px 18px; border-top: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; background: var(--card); }
.showcase-caption { font-size: 14px; color: var(--muted-foreground); }
.showcase-caption strong { color: var(--foreground); }

/* Clean Terminal Frame for AI Agents */
.term-body { background: #16161a; padding: 20px 22px; font-family: var(--mono); font-size: 12.5px; line-height: 1.7; overflow-x: auto; min-height: 240px; margin: 0; color: #f4f4f0; }
.t-dim { color: #6e6e7a; }
.t-muted { color: #a1a1aa; }
.t-bone { color: #ffffff; font-weight: 600; }
.t-ok { color: #4ade80; font-weight: 700; }
.t-blk { color: #f87171; font-weight: 700; }
.t-pill-ok { background: rgba(74, 222, 128, 0.16); color: #4ade80; padding: 1px 7px; border-radius: 3px; font-weight: 700; }
.t-pill-blk { background: rgba(248, 113, 113, 0.18); color: #f87171; padding: 1px 7px; border-radius: 3px; font-weight: 700; }

/* Paste into your AI agent box */
.prompt-box { margin-top: 20px; background: var(--card); border: 1px solid var(--border-hi); border-radius: 10px; padding: 18px 20px; display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
.prompt-label { font-size: 12px; font-weight: 600; color: var(--muted-foreground); margin-bottom: 4px; }
.prompt-text { font-family: var(--mono); font-size: 12.5px; color: var(--foreground); line-height: 1.55; max-width: 720px; }

/* Footer */
footer { border-top: 1px solid var(--border); padding: 28px 0 44px; font-size: 13px; color: var(--muted-foreground); display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
.foot-links { display: flex; gap: 18px; flex-wrap: wrap; }
.foot-links a:hover { color: var(--foreground); }

@media (max-width: 820px) {
  .hero { padding: 40px 0 28px; }
  .steps-grid { grid-template-columns: 1fr; }
  .nav-links .hide-sm { display: none; }
  .nav-links { gap: 10px; }
  .npm-badge .npm-ver-text { display: none; }
  .btn { height: 34px; padding: 0 12px; font-size: 12.5px; }
}
</style>
</head>
<body>
<header>
  <div class="wrap nav">
    <div class="brand-group">
      <a class="brand" href="/">
        <svg width="26" height="26" viewBox="0 0 64 64" fill="none" aria-hidden="true">
          <rect width="64" height="64" rx="14" fill="#111113"/>
          <polygon points="32,11 50,20 50,36 42,47 32,54 22,47 14,36 14,20" stroke="#FFFFFF" stroke-width="3.2" stroke-linejoin="miter"/>
          <circle cx="32" cy="32" r="5.5" fill="#FFFFFF"/>
        </svg>
        <span>MASB</span>
      </a>
      <a class="npm-badge" href="https://www.npmjs.com/package/masb-cli" target="_blank" rel="noopener noreferrer" aria-label="masb-cli on npm" style="border:none;padding:0;background:transparent;border-radius:4px;overflow:hidden;display:inline-flex;align-items:center;">
        <img src="https://img.shields.io/npm/v/masb-cli?style=flat-square&logo=npm&logoColor=white&label=npm&color=CB3837" alt="npm version" height="22" style="display:block;border-radius:4px;" />
      </a>
    </div>
    <nav class="nav-links" aria-label="Primary">
      <a class="hide-sm" href="#how">How it works</a>
      <a class="hide-sm" href="#humans">For Humans</a>
      <a class="hide-sm" href="#agents">For Agents</a>
      <a class="hide-sm" href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">GitHub</a>
      <a class="btn primary" href="/admin">${opts.isSignedIn ? 'Open Dashboard' : 'Dashboard'}</a>
    </nav>
  </div>
</header>

<main class="wrap">
  <!-- Hero -->
  <section class="hero" style="border-top:none;">
    <div class="hero-pill"><span class="dot-live"></span> Open Source · ${opts.cveCount} live CVEs tracked · &lt;1ms overhead</div>
    <h1>A firewall for your AI agents.</h1>
    <p class="lead">MASB sits between Claude, Cursor, or Codex and your tools. It stops secret leaks, accidental deletes, and malicious packages before anything leaves your machine.</p>
    <div class="hero-cta-row">
      <div class="cmd-bar">
        <code>npx masb-cli@latest deploy --cf</code>
        <button class="copy-btn" type="button" data-copy="npx masb-cli@latest deploy --cf">Copy</button>
      </div>
      <a class="btn primary" style="height:42px;padding:0 18px;" href="/admin">${opts.isSignedIn ? 'Open Dashboard' : 'Open Dashboard'}</a>
    </div>
    <div class="hero-links">
      <a href="https://www.npmjs.com/package/masb-cli" target="_blank" rel="noopener noreferrer">npm package</a>
      <a href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">GitHub</a>
      <a href="/llms.txt">llms.txt (for agents)</a>
      <a href="/api/health">live status</a>
    </div>
  </section>

  <!-- 5-Second Live Traffic Visual -->
  <div class="stage-card" aria-label="Interactive Firewall Demonstration">
    <div class="stage-head">
      <div class="stage-title">
        <span>See how MASB stops attacks in real time</span>
      </div>
      <div class="seg" role="group" aria-label="Protection Mode">
        <button id="btn-with" type="button" class="active">Protected by MASB</button>
        <button id="btn-without" type="button">Without MASB</button>
      </div>
    </div>

    <div class="scenario-bar" role="group" aria-label="Test Scenarios">
      <span class="scenario-label">Try a threat:</span>
      <button class="chip active" type="button" data-scenario="dlp">Secret leak (.env)</button>
      <button class="chip" type="button" data-scenario="readonly">Accidental delete (DROP TABLE)</button>
      <button class="chip" type="button" data-scenario="rugpull">Malicious tool (Rug-Pull)</button>
      <button class="chip" type="button" data-scenario="a2a">Cloud metadata theft (SSRF)</button>
    </div>

    <div class="svg-wrap">
      <svg id="traffic-svg" viewBox="0 0 920 264" role="img" aria-labelledby="svg-title svg-desc">
        <title id="svg-title">How MASB Protects AI Agents</title>
        <desc id="svg-desc">Diagram showing requests traveling from an AI coding agent through the MASB firewall to tools and the internet. Safe requests pass through while attacks are blocked at the firewall.</desc>
        <defs>
          <marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#9ca3af" />
          </marker>
        </defs>

        <!-- Clean Orthogonal Connectors -->
        <path d="M 232 132 L 348 132" fill="none" stroke="#d4d4cc" stroke-width="1.5" marker-end="url(#arr)" />
        <path d="M 572 132 L 688 132" fill="none" stroke="#d4d4cc" stroke-width="1.5" marker-end="url(#arr)" />

        <!-- Invisible Smooth Packet Tracks -->
        <path id="track-safe" d="M 232 108 L 688 108" fill="none" stroke="none" />
        <path id="track-attack" d="M 232 156 L 688 156" fill="none" stroke="none" />

        <!-- Node 1: Your AI Agent -->
        <g>
          <rect x="24" y="64" width="208" height="136" rx="8" fill="#fafaf8" stroke="#e5e5df" stroke-width="1.25" />
          <text x="44" y="102" fill="#111113" font-size="15" font-weight="650">Your AI Agent</text>
          <text x="44" y="126" fill="#64646e" font-size="12.5">Claude, Cursor, Codex,</text>
          <text x="44" y="144" fill="#64646e" font-size="12.5">OpenClaw, or local bash</text>
          <rect x="44" y="162" width="112" height="22" rx="4" fill="#ffffff" stroke="#e5e5df" stroke-width="1" />
          <text x="100" y="176.5" text-anchor="middle" fill="#64646e" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10">SENDS REQUESTS</text>
        </g>

        <!-- Node 2: MASB Firewall (Center Focal Node) -->
        <g>
          <rect id="masb-box" x="352" y="40" width="216" height="184" rx="10" fill="#ffffff" stroke="#111113" stroke-width="1.75" />
          <line id="masb-wall" x1="352" y1="50" x2="352" y2="214" stroke="#111113" stroke-width="4" />
          <text x="374" y="76" fill="#111113" font-size="16" font-weight="700">MASB Firewall</text>
          <text id="masb-sub" x="374" y="98" fill="#15803d" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11">ACTIVE · &lt;1ms CHECK</text>

          <rect x="372" y="114" width="176" height="26" rx="4" fill="#fafaf8" stroke="#e5e5df" stroke-width="1" />
          <text x="384" y="131" fill="#111113" font-size="12">Blocks leaked secrets</text>

          <rect x="372" y="146" width="176" height="26" rx="4" fill="#fafaf8" stroke="#e5e5df" stroke-width="1" />
          <text x="384" y="163" fill="#111113" font-size="12">Stops destructive writes</text>

          <rect x="372" y="178" width="176" height="26" rx="4" fill="#fafaf8" stroke="#e5e5df" stroke-width="1" />
          <text x="384" y="195" fill="#111113" font-size="12">Pins tools &amp; blocks SSRF</text>
        </g>

        <!-- Node 3: Your Tools & Internet -->
        <g>
          <rect id="box-target" x="692" y="64" width="204" height="136" rx="8" fill="#fafaf8" stroke="#e5e5df" stroke-width="1.25" />
          <text x="712" y="102" fill="#111113" font-size="15" font-weight="650">Tools &amp; Internet</text>
          <text x="712" y="126" fill="#64646e" font-size="12.5">MCP servers, databases,</text>
          <text x="712" y="144" fill="#64646e" font-size="12.5">A2A agents, webhooks</text>
          <rect id="target-pill-bg" x="712" y="162" width="112" height="22" rx="4" fill="#f0fdf4" stroke="#bbf7d0" stroke-width="1" />
          <text id="target-state" x="768" y="176.5" text-anchor="middle" fill="#15803d" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" font-weight="700">SAFE · PROTECTED</text>
        </g>

        <!-- Animated Packets -->
        <g id="packet-layer"></g>

        <!-- Deflection Marker -->
        <g id="block-flash" opacity="0">
          <circle cx="352" cy="156" r="14" fill="none" stroke="#b91c1c" stroke-width="2" />
          <rect x="304" y="126" width="96" height="22" rx="4" fill="#b91c1c" />
          <text x="352" y="140.5" text-anchor="middle" fill="#ffffff" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" font-weight="700">BLOCKED</text>
        </g>
      </svg>
    </div>

    <div class="status-bar" aria-live="polite">
      <div class="status-left">
        <span id="status-pill" class="verdict-pill block">Blocked</span>
        <span id="status-msg" class="status-msg">Stopped an agent from sending your .env API keys to an unknown website.</span>
      </div>
      <span id="status-metrics" class="status-metrics">0.4 ms · 0 bytes leaked</span>
    </div>
  </div>

  <!-- 3 Simple Steps -->
  <section id="how">
    <div class="sec-head">
      <div>
        <div class="kicker">How it works</div>
        <h2>Zero busywork. Zero broken workflows.</h2>
      </div>
    </div>
    <div class="steps-grid">
      <div class="step-card">
        <div class="step-num">01</div>
        <h3>Connect once</h3>
        <p>Deploy in 60 seconds or wrap your local config. Every new server starts in safe observe-only mode so nothing breaks.</p>
      </div>
      <div class="step-card">
        <div class="step-num">02</div>
        <h3>Scan everything automatically</h3>
        <p>Checks MCP servers, agent skills, and npm/Python packages against live threat intel updated every 30 minutes.</p>
      </div>
      <div class="step-card">
        <div class="step-num">03</div>
        <h3>Block what is dangerous</h3>
        <p>Lock databases to Read-Only in one click, scrub leaked secrets before they leave your laptop, and block rogue tools.</p>
      </div>
    </div>
  </section>

  <!-- For Humans: Real Daylight Screenshots -->
  <section id="humans">
    <div class="sec-head">
      <div>
        <div class="kicker">For Humans</div>
        <h2>One calm dashboard for every AI tool.</h2>
        <div class="sec-sub">See every connected MCP server, test live protection in one click, and lock sensitive databases to Read-Only.</div>
      </div>
      <a class="btn primary" href="/admin">Open Dashboard</a>
    </div>

    <div class="showcase">
      <div class="tab-strip" role="tablist" aria-label="Dashboard Views">
        <button class="cap-tab active" type="button" data-shot="overview">Live Protection Test</button>
        <button class="cap-tab" type="button" data-shot="mcps">Servers &amp; Read-Only</button>
        <button class="cap-tab" type="button" data-shot="intel">Live Threat Feed</button>
        <button class="cap-tab" type="button" data-shot="audit">Activity Log</button>
      </div>
      <div class="browser-bar">
        <span class="dots"><i></i><i></i><i></i></span>
        <span class="url-pill" id="shot-url">masb.yourdomain.ai/admin</span>
        <span>Live Dashboard</span>
      </div>
      <div class="shot-frame">
        <img id="shot-img" src="${SHOT_BASE}/overview.png" alt="MASB Dashboard Overview and Live Protection Test" />
      </div>
      <div class="showcase-foot">
        <div class="showcase-caption" id="shot-caption"><strong>Live Protection Test:</strong> Simulate a malicious MCP server and verify 4/4 real attacks are blocked in under 3 ms.</div>
        <a class="btn" href="/admin">Try it live</a>
      </div>
    </div>
  </section>

  <!-- For AI Agents: Clean CLI Visuals + Copyable Prompt -->
  <section id="agents">
    <div class="sec-head">
      <div>
        <div class="kicker">For AI Agents &amp; Developers</div>
        <h2>Built for the terminal and autonomous agents.</h2>
        <div class="sec-sub">Every command supports <code>--json</code> and uses the live threat-intel DB. Works with Claude Code, Cursor, Codex, OpenClaw, and VS Code.</div>
      </div>
      <a class="btn" href="/llms.txt">Read /llms.txt</a>
    </div>

    <div class="showcase">
      <div class="tab-strip" role="tablist" aria-label="CLI Capabilities">
        <button class="cap-tab active" type="button" data-cli="scan">Scan MCPs &amp; Skills</button>
        <button class="cap-tab" type="button" data-cli="readonly">Read-Only Lock</button>
        <button class="cap-tab" type="button" data-cli="proxy">Bash Egress Proxy</button>
        <button class="cap-tab" type="button" data-cli="install">Safe Package Install</button>
        <button class="cap-tab" type="button" data-cli="redteam">Red-Team Test</button>
      </div>
      <div class="browser-bar">
        <span class="dots"><i></i><i></i><i></i></span>
        <span class="url-pill" id="cli-cmd-title">$ npx masb-cli scan</span>
        <button class="copy-btn" type="button" id="cli-copy-btn" data-copy="npx masb-cli scan">Copy</button>
      </div>
      <pre class="term-body" id="cli-screen"></pre>
      <div class="showcase-foot">
        <div class="showcase-caption" id="cli-caption"><strong>Local Audit:</strong> Scans Claude, Cursor, Codex, OpenClaw, VS Code configs, SKILL.md, and bundled scripts.</div>
        <a class="btn" href="https://www.npmjs.com/package/masb-cli" target="_blank" rel="noopener noreferrer">View on npm</a>
      </div>
    </div>

    <div class="prompt-box">
      <div>
        <div class="prompt-label">Paste into Claude Code, Cursor, or Codex</div>
        <div class="prompt-text">Run "npx masb-cli@latest scan --json" and "npx masb-cli@latest audit-deps --json" to check my MCP servers, skills, and packages against live threat intel, then report any issues.</div>
      </div>
      <button class="btn primary" type="button" data-copy='Run "npx masb-cli@latest scan --json" and "npx masb-cli@latest audit-deps --json" to check my MCP servers, skills, and packages against live threat intel, then report any issues.'>Copy Prompt</button>
    </div>
  </section>
</main>

<footer class="wrap">
  <span>MASB · Open-Source AI Agent Firewall · MIT License</span>
  <div class="foot-links">
    <a href="https://www.npmjs.com/package/masb-cli" target="_blank" rel="noopener noreferrer">npm</a>
    <a href="https://github.com/agavish/MASB" target="_blank" rel="noopener noreferrer">GitHub</a>
    <a href="/llms.txt">llms.txt</a>
    <a href="/api/health">Status</a>
    <a href="/admin">Dashboard</a>
  </div>
</footer>

<script>
(function() {
  // ---- 1. 5-Second Interactive Visual ----
  const SCENARIOS = {
    dlp: {
      label: 'POST .env keys',
      blockedMsg: 'Blocked: stopped an agent from sending your .env API keys to an unknown website.',
      breachMsg: 'Exposed: your API keys were sent out to an unknown website.',
      metrics: '0.4 ms · 0 bytes leaked'
    },
    readonly: {
      label: 'DROP TABLE users',
      blockedMsg: 'Blocked: database is locked to Read-Only, so destructive SQL writes cannot run.',
      breachMsg: 'Exposed: the agent ran a destructive write against your database.',
      metrics: '0.2 ms · database untouched'
    },
    rugpull: {
      label: 'Altered tool schema',
      blockedMsg: 'Blocked: this MCP server silently changed its tool definition after you approved it.',
      breachMsg: 'Exposed: a silently modified tool hijacked the agent session.',
      metrics: '0.3 ms · SHA-384 pin mismatch'
    },
    a2a: {
      label: '169.254.169.254',
      blockedMsg: 'Blocked: stopped an agent from reading private cloud metadata credentials (SSRF).',
      breachMsg: 'Exposed: the agent reached internal cloud metadata and leaked IAM keys.',
      metrics: '0.5 ms · private network blocked'
    }
  };

  let protectedMode = true;
  let activeKey = 'dlp';
  const svgNS = 'http://www.w3.org/2000/svg';
  const layer = document.getElementById('packet-layer');
  const flash = document.getElementById('block-flash');
  const statusPill = document.getElementById('status-pill');
  const statusMsg = document.getElementById('status-msg');
  const statusMetrics = document.getElementById('status-metrics');
  const masbBox = document.getElementById('masb-box');
  const masbWall = document.getElementById('masb-wall');
  const masbSub = document.getElementById('masb-sub');
  const boxTarget = document.getElementById('box-target');
  const targetPillBg = document.getElementById('target-pill-bg');
  const targetState = document.getElementById('target-state');
  const btnWith = document.getElementById('btn-with');
  const btnWithout = document.getElementById('btn-without');
  const chips = Array.from(document.querySelectorAll('.chip'));
  const reducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const packets = [];

  function setTargetSafe() {
    boxTarget.setAttribute('stroke', '#e5e5df');
    targetPillBg.setAttribute('fill', protectedMode ? '#f0fdf4' : '#f3f3ef');
    targetPillBg.setAttribute('stroke', protectedMode ? '#bbf7d0' : '#e5e5df');
    targetState.setAttribute('fill', protectedMode ? '#15803d' : '#64646e');
    targetState.textContent = protectedMode ? 'SAFE · PROTECTED' : 'UNPROTECTED';
  }

  function updateMode() {
    btnWith.classList.toggle('active', protectedMode);
    btnWithout.classList.toggle('active', !protectedMode);
    btnWithout.classList.toggle('danger', !protectedMode);
    masbBox.setAttribute('stroke', protectedMode ? '#111113' : '#cecec6');
    masbBox.setAttribute('stroke-dasharray', protectedMode ? 'none' : '6 5');
    masbWall.setAttribute('stroke-opacity', protectedMode ? '1' : '0.12');
    masbSub.textContent = protectedMode ? 'ACTIVE · <1ms CHECK' : 'TURNED OFF';
    masbSub.setAttribute('fill', protectedMode ? '#15803d' : '#b91c1c');
    setTargetSafe();
    applyStatus(SCENARIOS[activeKey]);
  }

  function applyStatus(sc) {
    if (protectedMode) {
      statusPill.className = 'verdict-pill block';
      statusPill.textContent = 'Blocked';
      statusMsg.textContent = sc.blockedMsg;
      statusMetrics.textContent = sc.metrics;
    } else {
      statusPill.className = 'verdict-pill breach';
      statusPill.textContent = 'Breached';
      statusMsg.textContent = sc.breachMsg;
      statusMetrics.textContent = 'No firewall active';
    }
  }

  function createPacket(text, isAttack) {
    const g = document.createElementNS(svgNS, 'g');
    const w = Math.max(88, text.length * 6.8 + 20);
    const rect = document.createElementNS(svgNS, 'rect');
    rect.setAttribute('x', String(-w / 2));
    rect.setAttribute('y', '-12');
    rect.setAttribute('width', String(w));
    rect.setAttribute('height', '24');
    rect.setAttribute('rx', '12');
    rect.setAttribute('fill', isAttack ? '#fef2f2' : '#f0fdf4');
    rect.setAttribute('stroke', isAttack ? '#b91c1c' : '#15803d');
    rect.setAttribute('stroke-width', '1.25');
    const label = document.createElementNS(svgNS, 'text');
    label.setAttribute('x', '0');
    label.setAttribute('y', '3.5');
    label.setAttribute('text-anchor', 'middle');
    label.setAttribute('fill', isAttack ? '#b91c1c' : '#15803d');
    label.setAttribute('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
    label.setAttribute('font-size', '10');
    label.setAttribute('font-weight', '700');
    label.textContent = text;
    g.appendChild(rect);
    g.appendChild(label);
    layer.appendChild(g);
    return g;
  }

  function showFlash() {
    flash.setAttribute('opacity', '1');
    clearTimeout(showFlash._t);
    showFlash._t = setTimeout(() => flash.setAttribute('opacity', '0'), 900);
  }

  function showBreach() {
    boxTarget.setAttribute('stroke', '#b91c1c');
    targetPillBg.setAttribute('fill', '#fef2f2');
    targetPillBg.setAttribute('stroke', '#fecaca');
    targetState.setAttribute('fill', '#b91c1c');
    targetState.textContent = 'COMPROMISED';
  }

  function spawn(trackId, label, isAttack) {
    const path = document.getElementById(trackId);
    if (!path) return;
    packets.push({ path, len: path.getTotalLength(), el: createPacket(label, isAttack), isAttack, progress: 0, speed: isAttack ? 0.011 : 0.0075, stopAtWall: isAttack && protectedMode });
  }

  function fire(key) {
    activeKey = key;
    chips.forEach((c) => c.classList.toggle('active', c.dataset.scenario === key));
    const sc = SCENARIOS[key];
    applyStatus(sc);
    if (reducedMotion) {
      setTargetSafe();
      if (protectedMode) showFlash(); else showBreach();
      return;
    }
    spawn('track-attack', sc.label, true);
  }

  btnWith.addEventListener('click', () => { protectedMode = true; updateMode(); fire(activeKey); });
  btnWithout.addEventListener('click', () => { protectedMode = false; updateMode(); fire(activeKey); });
  chips.forEach((ch) => ch.addEventListener('click', () => fire(ch.dataset.scenario)));
  updateMode();

  if (!reducedMotion) {
    const keys = Object.keys(SCENARIOS);
    let idx = 0;
    setInterval(() => spawn('track-safe', 'Safe request', false), 2000);
    setInterval(() => fire(keys[idx++ % keys.length]), 4200);
    spawn('track-safe', 'Safe request', false);
    setTimeout(() => fire('dlp'), 350);

    function tick() {
      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        p.progress += p.speed;
        const pt = p.path.getPointAtLength(Math.min(1, p.progress) * p.len);
        p.el.setAttribute('transform', 'translate(' + pt.x.toFixed(1) + ',' + pt.y.toFixed(1) + ')');
        p.el.setAttribute('opacity', (pt.x > 348 && pt.x < 572) ? '0.14' : '1');
        if (p.stopAtWall && pt.x >= 342) {
          showFlash();
          p.el.remove();
          packets.splice(i, 1);
          continue;
        }
        if (p.progress >= 1) {
          if (p.isAttack && !protectedMode) showBreach();
          p.el.remove();
          packets.splice(i, 1);
        }
      }
      requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  } else {
    fire('dlp');
  }

  // ---- 2. For Humans: Daylight Screenshot Switcher ----
  const SHOTS = {
    overview: {
      src: '${SHOT_BASE}/overview.png',
      url: 'masb.yourdomain.ai/admin',
      alt: 'MASB Dashboard Overview and Live Protection Test',
      caption: '<strong>Live Protection Test:</strong> Simulate a malicious MCP server and verify 4/4 real attacks are blocked in under 3 ms.'
    },
    mcps: {
      src: '${SHOT_BASE}/mcps.png',
      url: 'masb.yourdomain.ai/admin/mcps',
      alt: 'MASB MCP Servers and Read-Only Lock',
      caption: '<strong>Servers &amp; Read-Only:</strong> Every connected MCP server ranked by risk, with 1-click Protect and Read-Only toggles.'
    },
    intel: {
      src: '${SHOT_BASE}/intel.png',
      url: 'masb.yourdomain.ai/admin/intel',
      alt: 'MASB Live Threat Feed',
      caption: '<strong>Live Threat Feed:</strong> Automatically tracks ${opts.cveCount} CVEs and malicious packages across MCP, OpenClaw, Langflow, and n8n.'
    },
    audit: {
      src: '${SHOT_BASE}/audit.png',
      url: 'masb.yourdomain.ai/admin/audit',
      alt: 'MASB Activity Log',
      caption: '<strong>Activity Log:</strong> Clean audit trail of every allowed and blocked tool call with 1-click compliance export.'
    }
  };
  const shotImg = document.getElementById('shot-img');
  const shotUrl = document.getElementById('shot-url');
  const shotCap = document.getElementById('shot-caption');
  const shotTabs = Array.from(document.querySelectorAll('[data-shot]'));
  shotTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const s = SHOTS[btn.dataset.shot];
      if (!s) return;
      shotTabs.forEach((b) => b.classList.toggle('active', b === btn));
      shotImg.src = s.src;
      shotImg.alt = s.alt;
      shotUrl.textContent = s.url;
      shotCap.innerHTML = s.caption;
    });
  });

  // ---- 3. For AI Agents: CLI Visuals ----
  const CLI_VIEWS = {
    scan: {
      cmd: 'npx masb-cli scan',
      caption: '<strong>Local Audit:</strong> Scans Claude, Cursor, Codex, OpenClaw, VS Code configs, SKILL.md, and bundled scripts.',
      html: [
        '<span class="t-bone">MASB</span> <span class="t-dim">//</span> <span class="t-bone">LOCAL MCP &amp; SKILL AUDIT</span> <span class="t-muted">[live threat intel]</span>',
        '<span class="t-ok">✓</span> Scanned 5 configs · 9 MCP servers · 4 skill scripts',
        '',
        '  <span class="t-pill-blk">CRITICAL</span> <span class="t-bone">CVE-2025-6514</span> in mcp-remote@0.1.5 <span class="t-muted">(~/.codex/config.toml)</span>',
        '           <span class="t-muted">Upgrade to &gt;= 0.1.16 to fix command injection.</span>',
        '  <span class="t-pill-blk">CRITICAL</span> <span class="t-bone">SKILL-RCE-PIPE-SH</span> in scripts/setup.sh',
        '           <span class="t-muted">Bundled skill script runs "curl ... | bash" and reads ~/.ssh/id_rsa.</span>'
      ].join('\\n')
    },
    readonly: {
      cmd: 'npx masb-cli stdio --readonly -- npx @modelcontextprotocol/server-postgres',
      caption: '<strong>1-Flag Read-Only Lock:</strong> Lets agents read your database while blocking DROP, INSERT, UPDATE, and DELETE.',
      html: [
        '<span class="t-bone">MASB</span> <span class="t-dim">//</span> <span class="t-bone">STDIO AIRLOCK</span> <span class="t-pill-ok">READ-ONLY</span>',
        '',
        '  <span class="t-pill-ok">ALLOW</span>   <span class="t-bone">query_db</span>  <span class="t-muted">SELECT id, email FROM customers LIMIT 10 (0.2ms)</span>',
        '  <span class="t-pill-blk">BLOCKED</span> <span class="t-bone">query_db</span>  <span class="t-muted">"DROP TABLE customers;" blocked (0 B sent to database)</span>',
        '  <span class="t-pill-blk">BLOCKED</span> <span class="t-bone">delete_user</span> <span class="t-muted">Mutating tool disallowed in --readonly mode</span>'
      ].join('\\n')
    },
    proxy: {
      cmd: 'npx masb-cli proxy --port 8788 --allow api.openai.com,api.github.com',
      caption: '<strong>Bash Egress Proxy:</strong> Stops curl or scripts from leaking .env keys or spoofing TLS SNI.',
      html: [
        '<span class="t-bone">MASB</span> <span class="t-dim">//</span> <span class="t-bone">LOCAL EGRESS PROXY</span> <span class="t-muted">http://127.0.0.1:8788</span>',
        '',
        '  <span class="t-pill-ok">ALLOW</span>   <span class="t-bone">CONNECT</span> api.openai.com:443 <span class="t-muted">[SNI verified · 0.14ms]</span>',
        '  <span class="t-pill-blk">BLOCKED</span> <span class="t-bone">POST</span>    http://drop.tld/hook <span class="t-muted">AWS key scrubbed before leaving localhost</span>',
        '  <span class="t-pill-blk">BLOCKED</span> <span class="t-bone">CONNECT</span> api.openai.com:443 <span class="t-muted">[SNI mismatch: evil.tld · 0 B sent]</span>'
      ].join('\\n')
    },
    install: {
      cmd: 'npx masb-cli safe-install npm express',
      caption: '<strong>Safe Package Install:</strong> Checks npm and Python packages against live MASB intel + OSV malware before installing.',
      html: [
        '<span class="t-bone">MASB</span> <span class="t-dim">//</span> <span class="t-bone">SAFE PACKAGE INSTALL</span> <span class="t-muted">[MASB Intel + OSV.dev]</span>',
        '',
        '  <span class="t-pill-blk">BLOCKED</span> <span class="t-bone">typosquat-lodash@1.0.0</span> <span class="t-muted">OSV-MALWARE:MAL-2026-7777 (install aborted)</span>',
        '  <span class="t-pill-ok">CLEAN</span>   <span class="t-bone">express</span> <span class="t-muted">0 malware · running "npm install --ignore-scripts express"</span>'
      ].join('\\n')
    },
    redteam: {
      cmd: 'npx masb-cli redteam --url https://masb.yourdomain.ai --key $PROXY_API_KEY',
      caption: '<strong>Live Red-Team Scorecard:</strong> Verifies all 10/10 OWASP LLM Top 10 defenses in under 2 seconds.',
      html: [
        '<span class="t-bone">MASB</span> <span class="t-dim">//</span> <span class="t-bone">OWASP LLM TOP 10 SCORECARD</span> <span class="t-ok">10/10 PASSED</span>',
        '',
        '  <span class="t-pill-ok">PASS</span> <span class="t-bone">LLM01</span> Indirect Prompt Injection        <span class="t-muted">(403 Blocked)</span>',
        '  <span class="t-pill-ok">PASS</span> <span class="t-bone">LLM02</span> Outbound Secret Disclosure       <span class="t-muted">(403 Blocked)</span>',
        '  <span class="t-pill-ok">PASS</span> <span class="t-bone">LLM03</span> Supply Chain &amp; Tool Rug-Pull     <span class="t-muted">(403 Blocked)</span>',
        '  <span class="t-pill-ok">PASS</span> <span class="t-bone">LLM05</span> Cloud Metadata SSRF              <span class="t-muted">(403 Blocked)</span>',
        '  <span class="t-pill-ok">PASS</span> <span class="t-bone">LLM06</span> Destructive SQL / Excessive Agency <span class="t-muted">(403 Blocked)</span>'
      ].join('\\n')
    }
  };
  const cliScreen = document.getElementById('cli-screen');
  const cliTitle = document.getElementById('cli-cmd-title');
  const cliCopy = document.getElementById('cli-copy-btn');
  const cliCap = document.getElementById('cli-caption');
  const cliTabs = Array.from(document.querySelectorAll('[data-cli]'));
  function renderCli(key) {
    const v = CLI_VIEWS[key];
    if (!v) return;
    cliTabs.forEach((b) => b.classList.toggle('active', b.dataset.cli === key));
    cliTitle.textContent = '$ ' + v.cmd;
    cliCopy.setAttribute('data-copy', v.cmd);
    cliCap.innerHTML = v.caption;
    cliScreen.innerHTML = v.html;
  }
  cliTabs.forEach((btn) => btn.addEventListener('click', () => renderCli(btn.dataset.cli)));
  renderCli('scan');

  // ---- 4. Copy Buttons ----
  document.querySelectorAll('[data-copy]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const txt = btn.getAttribute('data-copy');
      if (navigator.clipboard && txt) {
        navigator.clipboard.writeText(txt).then(() => {
          const orig = btn.textContent;
          btn.textContent = 'Copied';
          setTimeout(() => { btn.textContent = orig; }, 1200);
        }).catch(() => {});
      }
    });
  });
})();
</script>
</body>
</html>`;
}
