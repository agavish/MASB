export function renderAdminHtml(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>MASB — MCP Access Security Broker</title>
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <style>
    :root {
      --bg: #09090b;
      --surface: #111114;
      --surface-2: #18181d;
      --border: #242429;
      --border-hi: #383842;
      --text: #f4f4f0;
      --muted: #8c8c96;
      --accent: #ff4d00;
      --accent-hover: #e04400;
      --cyan: #ff4d00;
      --green: #00e599;
      --amber: #f59e0b;
      --red: #ef4444;
      --mono: ui-monospace, SFMono-Regular, "JetBrains Mono", Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Inter", "Helvetica Neue", sans-serif;
      --ease-spring: cubic-bezier(0.22, 1, 0.36, 1);
      --ease-out: cubic-bezier(0.16, 1, 0.3, 1);
    }
    * { box-sizing: border-box; }
    *:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    body {
      margin: 0;
      background-color: var(--bg);
      background-image:
        url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='64' height='64' viewBox='0 0 64 64'%3E%3Cpath d='M64 0H0V64' fill='none' stroke='%23ffffff' stroke-opacity='0.032' stroke-width='1'/%3E%3Cpath d='M32 29v6M29 32h6' stroke='%23ffffff' stroke-opacity='0.11' stroke-width='1'/%3E%3C/svg%3E"),
        radial-gradient(circle at 88% 0%, rgba(255,77,0,0.065), transparent 44%);
      background-size: 64px 64px, 100% 100%;
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      display: flex;
      min-height: 100vh;
      font-variant-numeric: tabular-nums;
      -webkit-font-smoothing: antialiased;
    }
    .kbd {
      font-family: var(--mono);
      font-size: 10.5px;
      padding: 1px 5px;
      border-radius: 4px;
      background: #14141c;
      border: 1px solid var(--border-hi);
      color: var(--muted);
    }
    .cmdk-item {
      width: 100%;
      background: transparent;
      border: 1px solid transparent;
      color: var(--text);
      padding: 9px 12px;
      border-radius: 7px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      cursor: pointer;
      font-size: 13px;
      text-align: left;
      transition: background-color 120ms ease, border-color 120ms ease;
    }
    .cmdk-item:hover, .cmdk-item.active {
      background: var(--surface-2);
      border-color: var(--border-hi);
    }

    /* ---- 60FPS GPU-COMPOSITED MOTION SYSTEM ---- */
    @keyframes panelEnter {
      from { opacity: 0; transform: translateY(6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    @keyframes rowEnter {
      from { opacity: 0; transform: translateY(4px); }
      to { opacity: 1; transform: translateY(0); }
    }
    @keyframes shimmer {
      0% { transform: translateX(-100%); }
      100% { transform: translateX(100%); }
    }
    @keyframes statusPulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.45; transform: scale(0.85); }
    }
    @keyframes spin {
      to { transform: rotate(360deg); }
    }
    @keyframes flowDash {
      to { stroke-dashoffset: -28; }
    }
    @keyframes flowDashSlow {
      to { stroke-dashoffset: -20; }
    }
    @keyframes shieldRing {
      0% { opacity: 0.55; transform: scale(0.96); }
      100% { opacity: 0; transform: scale(1.18); }
    }

    .view-enter {
      animation: panelEnter 260ms var(--ease-spring) both;
    }
    .stagger-row {
      animation: rowEnter 220ms var(--ease-spring) both;
    }
    .status-dot {
      display: inline-block;
      width: 7px; height: 7px;
      border-radius: 50%;
      margin-right: 6px;
      vertical-align: middle;
      background: var(--green);
      animation: statusPulse 2.2s ease-in-out infinite;
    }
    .status-dot.red { background: var(--red); animation-duration: 1.1s; }
    .status-dot.amber { background: var(--amber); }
    .status-dot.cyan { background: var(--cyan); }

    .skeleton {
      position: relative;
      overflow: hidden;
      background: #14141a;
      border: 1px solid var(--border);
      border-radius: 10px;
    }
    .skeleton::after {
      content: "";
      position: absolute;
      inset: 0;
      background: linear-gradient(90deg, transparent, rgba(255,255,255,0.045), transparent);
      animation: shimmer 1.35s linear infinite;
    }
    .spinner {
      display: inline-block;
      width: 13px; height: 13px;
      border: 2px solid rgba(255,255,255,0.22);
      border-top-color: currentColor;
      border-radius: 50%;
      animation: spin 0.65s linear infinite;
      vertical-align: -2px;
      margin-right: 6px;
    }

    /* ---- SIDEBAR (FIXED, NON-SCROLLABLE, COLLAPSIBLE) ---- */
    aside {
      width: 256px;
      height: 100vh;
      position: sticky;
      top: 0;
      overflow: hidden;
      border-right: 1px solid var(--border);
      background: #0c0c0f;
      padding: 18px 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
      flex-shrink: 0;
      transition: width 220ms var(--ease-spring), padding 220ms var(--ease-spring);
    }
    aside.collapsed {
      width: 68px;
      padding: 18px 10px;
    }
    aside.collapsed .nav-label,
    aside.collapsed .nav-btn .pill,
    aside.collapsed .brand-text,
    aside.collapsed #cmdk-trigger span:first-child,
    aside.collapsed .sidebar-footer .mono,
    aside.collapsed .sidebar-footer .btn-label {
      display: none;
    }
    aside.collapsed .brand {
      flex-direction: column;
      justify-content: center;
      gap: 8px;
      padding: 4px 0 12px;
    }
    aside.collapsed .nav-btn {
      justify-content: center;
      padding: 9px 0;
    }
    aside.collapsed #cmdk-trigger {
      justify-content: center;
      padding: 6px 0;
    }
    aside.collapsed .lockdown-btn,
    aside.collapsed #auth-btn {
      padding: 8px 0;
      font-size: 11px;
    }
    .nav-short {
      display: none;
      font-family: var(--mono);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.04em;
    }
    aside.collapsed .nav-short { display: inline; }
    .brand {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding: 4px 6px 14px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 8px;
    }
    .brand-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .nav-collapse-btn {
      background: transparent;
      border: 1px solid var(--border);
      color: var(--muted);
      width: 24px;
      height: 24px;
      border-radius: 4px;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-family: var(--mono);
      font-size: 12px;
      flex-shrink: 0;
      transition: color 140ms ease, border-color 140ms ease, background-color 140ms ease;
    }
    .nav-collapse-btn:hover { color: var(--text); border-color: var(--border-hi); background: var(--surface-2); }
    .brand-title { font-weight: 700; font-size: 15px; letter-spacing: -0.015em; }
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
      transition: background-color 160ms var(--ease-out), color 160ms var(--ease-out), border-color 160ms var(--ease-out), transform 120ms var(--ease-spring);
    }
    .nav-btn:hover { background: var(--surface); color: var(--text); }
    .nav-btn:active { transform: scale(0.985); }
    .nav-btn.active { background: var(--surface-2); color: var(--text); border-color: var(--border-hi); box-shadow: inset 2px 0 0 var(--accent); }

    .pill {
      font-family: var(--mono);
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 4px;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      gap: 4px;
    }
    .pill.red { background: rgba(239,68,68,.14); border-color: rgba(239,68,68,.42); color: #fca5a5; }
    .pill.green { background: rgba(0,229,153,.12); border-color: rgba(0,229,153,.38); color: #6ef7c8; }
    .pill.amber { background: rgba(245,158,11,.14); border-color: rgba(245,158,11,.42); color: #fcd34d; }
    .pill.blue { background: rgba(255,77,0,.14); border-color: rgba(255,77,0,.42); color: #ff9466; }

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
      transition: background-color 180ms var(--ease-out), transform 120ms var(--ease-spring), border-color 180ms var(--ease-out);
    }
    .lockdown-btn:hover { background: rgba(239,68,68,.22); }
    .lockdown-btn:active { transform: scale(0.98); }
    .lockdown-btn.active { background: var(--red); color: #fff; border-color: var(--red); }

    /* ---- MAIN LAYOUT ---- */
    main {
      flex: 1;
      padding: 24px 32px;
      max-width: 1320px;
      overflow-y: auto;
      width: 100%;
    }
    .lockdown-banner {
      display: none;
      background: rgba(239,68,68,.16);
      border: 1px solid var(--red);
      color: #fecaca;
      padding: 12px 16px;
      border-radius: 9px;
      margin-bottom: 18px;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      animation: panelEnter 240ms var(--ease-spring) both;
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

    /* ---- BUTTONS & CONTROLS ---- */
    .btn {
      background: var(--surface-2);
      color: var(--text);
      border: 1px solid var(--border);
      padding: 7px 13px;
      border-radius: 7px;
      cursor: pointer;
      font-size: 13px;
      font-weight: 500;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 4px;
      transition: background-color 150ms var(--ease-out), border-color 150ms var(--ease-out), transform 110ms var(--ease-spring), opacity 150ms ease;
    }
    .btn:hover:not(:disabled) { border-color: var(--border-hi); background: #1e1e27; }
    .btn:active:not(:disabled) { transform: scale(0.975); }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn.primary { background: var(--accent); border-color: var(--accent); color: #09090b; font-weight: 700; }
    .btn.primary:hover:not(:disabled) { background: var(--accent-hover); border-color: var(--accent-hover); }
    .btn.danger { background: rgba(239,68,68,.16); border-color: rgba(239,68,68,.48); color: #fecaca; }
    .btn.danger:hover:not(:disabled) { background: rgba(239,68,68,.26); }
    .btn.ghost { background: transparent; border-color: transparent; color: var(--muted); }
    .btn.ghost:hover:not(:disabled) { background: var(--surface-2); color: var(--text); }
    .btn.sm { padding: 4px 9px; font-size: 12px; }

    .chip-bar { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; }
    .chip {
      background: var(--bg);
      border: 1px solid var(--border);
      color: var(--muted);
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 500;
      cursor: pointer;
      transition: background-color 150ms ease, color 150ms ease, border-color 150ms ease, transform 110ms var(--ease-spring);
    }
    .chip:hover { color: var(--text); border-color: var(--border-hi); }
    .chip:active { transform: scale(0.96); }
    .chip.active { background: var(--surface-2); color: var(--text); border-color: var(--accent); }

    a.nav-btn { text-decoration: none; }
    .ext-link {
      display: inline-flex;
      align-items: center;
      gap: 3px;
      font-family: var(--mono);
      font-size: 11px;
      color: #ff9466;
      text-decoration: none;
      padding: 1px 6px;
      border-radius: 3px;
      background: rgba(255,77,0,0.1);
      border: 1px solid rgba(255,77,0,0.3);
      transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
      white-space: nowrap;
    }
    .ext-link:hover {
      background: rgba(255,77,0,0.2);
      border-color: rgba(255,77,0,0.6);
      color: #f4f4f0;
    }
    .ref-row {
      display: flex;
      gap: 5px;
      flex-wrap: wrap;
      margin-top: 5px;
    }
    .audit-toolbar {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
      padding: 10px 12px;
      margin-bottom: 12px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 5px;
    }
    .audit-controls {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: nowrap;
    }
    .audit-controls select { width: 190px; padding: 6px 10px; font-size: 12.5px; }
    .audit-controls input { width: 220px; padding: 6px 10px; font-size: 12.5px; }

    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
      gap: 14px;
      margin-bottom: 16px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 16px 18px;
      margin-bottom: 16px;
      transition: border-color 180ms var(--ease-out);
    }
    .card.highlight-amber { border-color: rgba(255,77,0,0.45); background: linear-gradient(180deg, rgba(255,77,0,0.06), var(--surface) 60%); }
    .card.highlight-green { border-color: rgba(0,229,153,0.38); }
    .card.highlight-red { border-color: rgba(239,68,68,0.45); background: linear-gradient(180deg, rgba(239,68,68,0.06), var(--surface) 60%); }

    .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.08em; font-family: var(--mono); }
    .kpi-val { font-size: 25px; font-weight: 700; margin-top: 6px; font-family: var(--mono); }
    .kpi-meta { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .section-title { font-size: 14px; font-weight: 650; margin: 0 0 12px; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; letter-spacing: -0.01em; }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; font-family: var(--mono); padding: 8px 10px; border-bottom: 1px solid var(--border); white-space: nowrap; }
    td { padding: 10px; border-bottom: 1px solid #1c1c22; vertical-align: top; }
    tbody tr { transition: background-color 140ms ease; }
    tbody tr:hover { background: rgba(244,244,240,0.025); }
    tbody tr.kb-selected { background: rgba(255,77,0,0.1); }
    .mono { font-family: var(--mono); font-size: 12px; }

    .seg { display: inline-flex; border: 1px solid var(--border); border-radius: 5px; overflow: hidden; background: var(--bg); }
    .seg button { background: transparent; border: 0; color: var(--muted); padding: 5px 10px; font-size: 12px; cursor: pointer; transition: background-color 140ms ease, color 140ms ease; }
    .seg button.active { background: var(--surface-2); color: var(--text); font-weight: 600; }
    .seg button.active.block { background: rgba(239,68,68,.24); color: #fecaca; }
    .seg button.active.log { background: rgba(245,158,11,.24); color: #fde68a; }

    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .field { margin-bottom: 10px; }
    .field label { display: block; font-size: 11.5px; color: var(--muted); margin-bottom: 4px; font-family: var(--mono); }
    input, select, textarea {
      width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 8px 10px;
      font-family: var(--sans);
      font-size: 14px;
      transition: border-color 150ms ease;
    }
    input:focus, select:focus, textarea:focus { border-color: var(--accent); outline: none; }
    textarea { font-family: var(--mono); min-height: 84px; font-size: 12.5px; }

    /* ---- LIVE TOPOLOGY SVG DIAGRAM ---- */
    .topo-wrap {
      background-color: #09090b;
      background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='48' height='48' viewBox='0 0 48 48'%3E%3Cpath d='M48 0H0V48' fill='none' stroke='%23ffffff' stroke-opacity='0.032' stroke-width='1'/%3E%3Cpath d='M24 21.5v5M21.5 24h5' stroke='%23ffffff' stroke-opacity='0.1' stroke-width='1'/%3E%3C/svg%3E");
      background-size: 48px 48px;
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 12px;
      overflow-x: auto;
    }
    .topo-svg { width: 100%; min-width: 720px; height: auto; display: block; }
    .topo-edge {
      fill: none;
      stroke-width: 2;
      stroke-linecap: round;
      opacity: 0.35;
    }
    .topo-signal {
      fill: none;
      stroke-width: 2.2;
      stroke-linecap: round;
      stroke-dasharray: 6 22;
      animation: flowDash 1.4s linear infinite;
    }
    .topo-signal.slow {
      stroke-dasharray: 4 16;
      animation: flowDashSlow 2.4s linear infinite;
    }
    .topo-node {
      cursor: pointer;
      transition: opacity 150ms ease;
    }
    .topo-node:hover rect.node-box { stroke: #ff4d00; }
    .topo-ring {
      transform-box: fill-box;
      transform-origin: center;
      animation: shieldRing 2.6s var(--ease-out) infinite;
    }
    .topo-legend {
      display: flex;
      gap: 14px;
      flex-wrap: wrap;
      font-size: 11.5px;
      font-family: var(--mono);
      color: var(--muted);
      margin-top: 10px;
      padding-top: 10px;
      border-top: 1px solid #1c1c22;
    }
    .topo-legend span { display: inline-flex; align-items: center; gap: 6px; }
    .legend-line { display: inline-block; width: 16px; height: 2px; border-radius: 1px; }

    /* ---- DROPZONE & DIFF ---- */
    .dropzone {
      border: 1.5px dashed var(--border-hi);
      border-radius: 5px;
      padding: 14px;
      background: rgba(255,255,255,0.015);
      transition: border-color 180ms ease, background-color 180ms ease;
    }
    .dropzone.dragover {
      border-color: var(--accent);
      background: rgba(255,77,0,0.06);
    }
    .diff-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-top: 8px;
    }
    .diff-pane {
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 10px;
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .diff-old { background: rgba(239,68,68,0.09); border-color: rgba(239,68,68,0.35); color: #fecaca; }
    .diff-new { background: rgba(0,229,153,0.09); border-color: rgba(0,229,153,0.38); color: #6ef7c8; }

    /* ---- OVERLAYS, DRAWER, MODAL, TOAST ---- */
    .backdrop {
      position: fixed; inset: 0;
      background: rgba(0,0,0,.62);
      opacity: 0;
      pointer-events: none;
      transition: opacity 220ms var(--ease-out);
      z-index: 35;
    }
    .backdrop.open { opacity: 1; pointer-events: auto; }

    .drawer {
      position: fixed;
      top: 0; right: 0; bottom: 0;
      width: 540px; max-width: 95vw;
      background: #0e0e12;
      border-left: 1px solid var(--border);
      padding: 22px;
      overflow-y: auto;
      transform: translateX(100%);
      transition: transform 280ms var(--ease-spring);
      z-index: 40;
    }
    .drawer.open { transform: translateX(0); }

    .modal {
      position: fixed;
      top: 50%; left: 50%;
      width: 460px; max-width: 92vw;
      background: #121216;
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 22px;
      opacity: 0;
      pointer-events: none;
      transform: translate(-50%, -48%) scale(0.96);
      transition: opacity 200ms var(--ease-out), transform 240ms var(--ease-spring);
      z-index: 50;
    }
    .modal.open {
      opacity: 1;
      pointer-events: auto;
      transform: translate(-50%, -50%) scale(1);
    }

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
      background: #181820;
      border: 1px solid var(--border-hi);
      padding: 10px 14px;
      border-radius: 8px;
      font-size: 13px;
      opacity: 0;
      pointer-events: none;
      transform: translateY(10px) scale(0.97);
      transition: opacity 200ms var(--ease-out), transform 240ms var(--ease-spring);
      z-index: 60;
      box-shadow: 0 12px 28px rgba(0,0,0,0.45);
    }
    .toast.show {
      opacity: 1;
      transform: translateY(0) scale(1);
    }

    @media (max-width: 920px) {
      body { flex-direction: column; }
      aside, aside.collapsed { width: 100%; height: auto; position: static; overflow: visible; border-right: 0; border-bottom: 1px solid var(--border); padding: 14px; }
      aside.collapsed .nav-label, aside.collapsed .nav-btn .pill, aside.collapsed .brand-text, aside.collapsed .sidebar-footer .btn-label { display: inline; }
      aside.collapsed .nav-short, .nav-collapse-btn { display: none; }
      main { padding: 18px 16px; }
      .grid-2, .diff-grid { grid-template-columns: 1fr; }
      .audit-controls { flex-wrap: wrap; width: 100%; }
      .audit-controls select, .audit-controls input { width: 100%; }
      input, select, textarea { font-size: 16px; }
    }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <aside id="sidebar">
    <div class="brand">
      <div class="brand-left">
        <svg width="34" height="34" viewBox="0 0 64 64" fill="none" aria-hidden="true" style="flex-shrink:0;">
          <rect width="64" height="64" rx="10" fill="#09090B" stroke="#27272A" stroke-width="2"/>
          <polygon points="32,8 52,18 52,36 44,48 32,56 20,48 12,36 12,18" stroke="#F4F4F0" stroke-width="2.6" stroke-linejoin="miter"/>
          <line x1="12" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <line x1="52" y1="18" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <line x1="12" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <line x1="52" y1="36" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <line x1="20" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <line x1="44" y1="48" x2="32" y2="32" stroke="#F4F4F0" stroke-width="2.2"/>
          <circle cx="12" cy="18" r="4" fill="#F4F4F0"/><circle cx="52" cy="18" r="4" fill="#F4F4F0"/>
          <circle cx="12" cy="36" r="4" fill="#F4F4F0"/><circle cx="52" cy="36" r="4" fill="#F4F4F0"/>
          <circle cx="20" cy="48" r="4" fill="#F4F4F0"/><circle cx="44" cy="48" r="4" fill="#F4F4F0"/>
          <circle cx="32" cy="32" r="5.5" fill="#FF4D00"/>
        </svg>
        <div class="brand-text">
          <div class="brand-title" style="font-weight:900;font-size:17px;letter-spacing:-0.02em;">MASB<span style="color:var(--accent);">.</span></div>
          <div class="brand-sub" style="font-family:var(--mono);font-size:9.5px;letter-spacing:0.08em;text-transform:uppercase;">Trust No Tool</div>
        </div>
      </div>
      <button class="nav-collapse-btn" id="nav-collapse-btn" title="Collapse / expand sidebar" aria-label="Toggle sidebar">«</button>
    </div>
    <button class="btn sm" id="cmdk-trigger" title="Command Palette (⌘K)" style="width:100%;justify-content:space-between;margin-bottom:8px;color:var(--muted);">
      <span>Quick Actions…</span><span class="kbd">⌘K</span>
    </button>
    <div role="tablist" aria-label="Control Plane Sections" style="display:flex;flex-direction:column;gap:4px;">
      <a class="nav-btn active" href="/admin/overview" title="Overview" role="tab" aria-selected="true" data-tab="overview"><span class="nav-label">Overview</span><span class="nav-short">OVW</span> <span class="pill green" id="nav-status"><span class="status-dot"></span>LIVE</span></a>
      <a class="nav-btn" href="/admin/mcps" title="MCP Servers" role="tab" aria-selected="false" data-tab="upstreams"><span class="nav-label">MCP Servers</span><span class="nav-short">MCP</span> <span class="pill" id="nav-upstreams">0</span></a>
      <a class="nav-btn" href="/admin/rules" title="Protection Rules" role="tab" aria-selected="false" data-tab="rules"><span class="nav-label">Protection Rules</span><span class="nav-short">RUL</span> <span class="pill blue" id="nav-preset">balanced</span></a>
      <a class="nav-btn" href="/admin/intel" title="Threat Intel Center" role="tab" aria-selected="false" data-tab="intel"><span class="nav-label">Threat Intel DB</span><span class="nav-short">INT</span> <span class="pill" id="nav-intel">0</span></a>
      <a class="nav-btn" href="/admin/audit" title="Audit Log" role="tab" aria-selected="false" data-tab="audit"><span class="nav-label">Audit Log</span><span class="nav-short">LOG</span> <span class="pill" id="nav-audit">0</span></a>
    </div>

    <div class="sidebar-footer">
      <div class="mono" style="color:var(--accent);font-size:11px;" id="identity-meta">Auth: checking…</div>
      <div class="mono" style="color:var(--muted);font-size:11px;" id="feed-meta">Intel: loading…</div>
      <button class="lockdown-btn" id="lockdown-btn" title="Toggle Emergency Lockdown"><span class="btn-label">Emergency Lockdown: OFF</span><span class="nav-short">LOCK</span></button>
      <button class="btn sm" id="auth-btn" title="Admin Token / JWT" style="width:100%;"><span class="btn-label">Admin Token / JWT</span><span class="nav-short">KEY</span></button>
    </div>
  </aside>

  <main>
    <div class="lockdown-banner" id="lockdown-banner" role="alert">
      <div><strong>EMERGENCY LOCKDOWN ACTIVE</strong> — All production MCP traffic is currently blocked.</div>
      <button class="btn sm" id="banner-unlock-btn">Disable Lockdown</button>
    </div>

    <header>
      <div>
        <h1 id="page-title">MASB Overview</h1>
        <div class="sub" id="page-sub">Live edge topology, real-time traffic signals, and per-MCP risk ranking.</div>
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

  <div class="drawer" id="drawer" role="dialog" aria-modal="true" aria-label="Inspector Drawer">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <strong id="drawer-title">Event Inspector</strong>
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

  <div class="modal" id="cmdk-modal" role="dialog" aria-modal="true" aria-label="Command Palette" style="padding:14px;">
    <input id="cmdk-input" autocomplete="off" placeholder="Jump to page or run action… (Esc to close)" style="margin-bottom:10px;" />
    <div id="cmdk-list" style="display:flex;flex-direction:column;gap:4px;max-height:280px;overflow-y:auto;"></div>
  </div>

  <div class="toast" id="toast" role="status" aria-live="polite"></div>

  <script>
    const TAB_TO_SLUG = { overview: 'overview', upstreams: 'mcps', rules: 'rules', intel: 'intel', audit: 'audit' };
    const SLUG_TO_TAB = { overview: 'overview', mcps: 'upstreams', upstreams: 'upstreams', rules: 'rules', intel: 'intel', audit: 'audit' };

    function tabFromPath(pathname) {
      const m = String(pathname || '').match(/^\\/admin\\/([a-z0-9_-]+)/i);
      if (m && SLUG_TO_TAB[m[1].toLowerCase()]) return SLUG_TO_TAB[m[1].toLowerCase()];
      return 'overview';
    }

    const state = {
      tab: tabFromPath(location.pathname),
      loading: true,
      overview: null,
      policy: null,
      intel: null,
      audit: [],
      pins: [],
      templates: [],
      simResult: null,
      testAttackResult: null,
      configAuditResult: null,
      configAuditInput: '',
      setupClient: 'claude',
      setupDismissed: sessionStorage.getItem('gwm_setup_dismissed') === '1',
      auditFilter: 'all',
      auditAgent: 'all',
      auditSearch: '',
      auditSelectedIdx: -1,
      mcpSourceFilter: 'all',
      intelSearch: '',
      intelCategory: 'all',
      intelSev: 'all',
      intelOnlyImpacted: false,
      confirmAction: null,
    };

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }
    function labelForUrl(url) {
      try {
        const h = new URL(url).hostname.replace(/^www\\./, '');
        if (h.includes('nvd.nist.gov')) return 'NVD';
        if (h.includes('osv.dev')) return 'OSV';
        if (h.includes('cisa.gov')) return 'CISA KEV';
        if (h.includes('virustotal.com')) return 'VirusTotal';
        if (h.includes('threatfox.abuse.ch')) return 'ThreatFox';
        if (h.includes('endorlabs.com')) return 'Endor Labs';
        if (h.includes('jfrog.com')) return 'JFrog Research';
        if (h.includes('snyk.io')) return 'Snyk Advisory';
        if (h.includes('obot.ai')) return 'Obot Security';
        if (h.includes('owasp.org')) return 'OWASP LLM';
        if (h.includes('github.com')) return 'GitHub';
        if (h.includes('pypi.org')) return 'PyPI';
        if (h.includes('npmjs.com')) return 'npm';
        return h;
      } catch {
        return 'Reference';
      }
    }
    function refLink(url, label) {
      if (typeof url !== 'string' || !url.startsWith('https://')) return '';
      return '<a class="ext-link" href="' + esc(url) + '" target="_blank" rel="noopener noreferrer">' + esc(label || labelForUrl(url)) + ' ↗</a>';
    }
    function getCampaignRefs(campaignId) {
      if (!campaignId || !state.intel) return [];
      const camp = (state.intel.campaigns || []).find(c => c.id === campaignId);
      return camp && Array.isArray(camp.references) ? camp.references : [];
    }
    function getMatchRefLinks(m) {
      const urls = [];
      const add = (u, lbl) => { if (u && !urls.some(x => x.u === u)) urls.push({ u, lbl }); };
      if (m.referenceUrl) add(m.referenceUrl);
      if (m.cveId || (m.ruleId && m.ruleId.startsWith('CVE:'))) {
        const id = m.cveId || m.ruleId.slice(4);
        add('https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id), 'NVD');
        add('https://osv.dev/list?q=' + encodeURIComponent(id), 'OSV');
      }
      if (m.campaignId) {
        for (const r of getCampaignRefs(m.campaignId)) add(r);
      }
      if (m.ruleId && m.ruleId.startsWith('MALPKG:')) {
        const pkg = m.ruleId.slice(7);
        const rec = (state.intel?.maliciousPackages || []).find(p => p.name.toLowerCase() === pkg.toLowerCase());
        for (const r of (rec?.references || [])) add(r);
        add('https://osv.dev/list?q=' + encodeURIComponent(pkg), 'OSV');
      }
      if (m.ruleId && m.ruleId.startsWith('IOC-DOM:')) {
        const dom = m.ruleId.slice(8);
        add('https://www.virustotal.com/gui/domain/' + encodeURIComponent(dom), 'VirusTotal');
        add('https://threatfox.abuse.ch/browse.php?search=ioc%3A' + encodeURIComponent(dom), 'ThreatFox');
      }
      if (m.ruleId && m.ruleId.startsWith('POISON-')) {
        add('https://genai.owasp.org/llmrisk/llm01-prompt-injection/', 'OWASP LLM01');
      }
      if (m.ruleId && m.ruleId.startsWith('DLP-')) {
        add('https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/', 'OWASP LLM02');
      }
      if (m.ruleId && m.ruleId.startsWith('SSRF-')) {
        add('https://genai.owasp.org/llmrisk/llm062025-excessive-agency/', 'OWASP LLM06');
      }
      if (m.ruleId === 'RUGPULL-DRIFT') {
        add('https://genai.owasp.org/llmrisk/llm032025-supply-chain/', 'OWASP LLM03');
      }
      return urls.map(x => refLink(x.u, x.lbl)).join('');
    }
    function toast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.classList.add('show');
      clearTimeout(toast._t);
      toast._t = setTimeout(() => { el.classList.remove('show'); }, 3200);
    }
    function setBtnLoading(btn, loading, label) {
      if (!btn) return;
      if (loading) {
        btn.dataset.prevHtml = btn.innerHTML;
        btn.disabled = true;
        btn.innerHTML = '<span class="spinner"></span>' + esc(label || 'Working…');
      } else {
        btn.disabled = false;
        if (btn.dataset.prevHtml) btn.innerHTML = btn.dataset.prevHtml;
      }
    }
    function formatAge(sec) {
      const s = Number(sec) || 0;
      if (s < 60) return s + 's ago';
      if (s < 3600) return Math.floor(s / 60) + 'm ago';
      if (s < 86400) return Math.floor(s / 3600) + 'h ago';
      return Math.floor(s / 86400) + 'd ago';
    }
    function getToken() { return sessionStorage.getItem('mcp_shield_admin_token') || ''; }
    function openAuthModal() {
      document.getElementById('token-input').value = getToken();
      document.getElementById('backdrop').classList.add('open');
      document.getElementById('auth-modal').classList.add('open');
      setTimeout(() => document.getElementById('token-input').focus(), 40);
    }
    function closeOverlays() {
      document.getElementById('backdrop').classList.remove('open');
      document.getElementById('drawer').classList.remove('open');
      document.getElementById('auth-modal').classList.remove('open');
      document.getElementById('confirm-modal').classList.remove('open');
      document.getElementById('cmdk-modal').classList.remove('open');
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
        document.getElementById('nav-status').innerHTML = '<span class="status-dot amber"></span>AUTH';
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

    function renderSkeleton() {
      document.getElementById('view-overview').innerHTML = \`
        <div class="skeleton" style="height:260px;margin-bottom:16px;"></div>
        <div class="kpi-grid">
          <div class="skeleton" style="height:98px;"></div>
          <div class="skeleton" style="height:98px;"></div>
          <div class="skeleton" style="height:98px;"></div>
          <div class="skeleton" style="height:98px;"></div>
        </div>
        <div class="skeleton" style="height:180px;"></div>
      \`;
    }

    async function loadAll() {
      if (state.loading && !state.overview) renderSkeleton();
      try {
        const [overview, policyRes, intel, auditRes, pinsRes, meRes] = await Promise.all([
          api('/api/admin/overview'),
          api('/api/admin/policy'),
          api('/api/admin/intel'),
          api('/api/admin/audit?limit=150'),
          api('/api/admin/pins'),
          api('/api/admin/me'),
        ]);
        state.loading = false;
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
          statusEl.innerHTML = '<span class="status-dot red"></span>LOCKDOWN';
          statusEl.className = 'pill red';
        } else {
          statusEl.innerHTML = '<span class="status-dot"></span>LIVE';
          statusEl.className = 'pill green';
        }
        document.getElementById('lockdown-banner').classList.toggle('show', !!state.policy.emergencyLockdown);
        document.getElementById('nav-preset').textContent = state.policy.preset;
        document.getElementById('nav-upstreams').textContent = String(state.policy.upstreams.length);
        document.getElementById('nav-intel').textContent = String(
          intel.stats.cves + intel.stats.maliciousPackages + intel.stats.maliciousDomains
        );
        document.getElementById('nav-audit').textContent = String(state.audit.length);

        const ageText = formatAge(overview.rulepackAgeSeconds);
        const stale = (overview.rulepackAgeSeconds || 0) > 86400;
        const feedEl = document.getElementById('feed-meta');
        feedEl.textContent = 'Intel v' + intel.version + ' · ' + ageText + ' · SHA-256 ✓';
        feedEl.style.color = stale ? 'var(--amber)' : 'var(--muted)';

        const lb = document.getElementById('lockdown-btn');
        lb.classList.toggle('active', !!state.policy.emergencyLockdown);
        const lbLabel = lb.querySelector('.btn-label');
        if (lbLabel) lbLabel.textContent = state.policy.emergencyLockdown ? 'Emergency Lockdown: ON' : 'Emergency Lockdown: OFF';

        render();
      } catch (err) {
        state.loading = false;
        if (err.message !== 'Authentication required') toast('Load failed: ' + err.message);
      }
    }

    function pillForVerdict(v) {
      if (v === 'block') return '<span class="pill red">BLOCKED</span>';
      if (v === 'would_block') return '<span class="pill amber">WOULD BLOCK (DRY-RUN)</span>';
      if (v === 'log_only') return '<span class="pill blue">AUDIT LOG</span>';
      if (v === 'admin_change') return '<span class="pill blue">ADMIN</span>';
      return '<span class="pill green">ALLOWED</span>';
    }
    function pillForSev(s) {
      if (s === 'critical') return '<span class="pill red">CRITICAL</span>';
      if (s === 'high') return '<span class="pill amber">HIGH</span>';
      return '<span class="pill blue">' + esc(String(s).toUpperCase()) + '</span>';
    }

    function getUpstreamPosture(u, policy) {
      if (policy.emergencyLockdown) return { key: 'lockdown', label: 'LOCKDOWN', color: '#ef4444' };
      if (policy.preset === 'monitor') return { key: 'audit', label: 'AUDIT', color: '#f4f4f0' };
      if ((u.mode || 'enforce') === 'dry_run') return { key: 'dry_run', label: 'DRY-RUN', color: '#f59e0b' };
      return { key: 'enforced', label: 'ENFORCED', color: '#00e599' };
    }

    function renderLiveTopologySvg() {
      const p = state.policy;
      const o = state.overview;
      if (!p || !o) return '';

      const traffic = state.audit.filter(e => !e.synthetic && e.verdict !== 'admin_change');
      const agentCounts = new Map();
      for (const ev of traffic) {
        const key = ev.clientId || 'mcp-agent';
        agentCounts.set(key, (agentCounts.get(key) || 0) + 1);
      }
      const agents = agentCounts.size > 0
        ? Array.from(agentCounts.entries()).slice(0, 4).map(([id, count]) => ({ id, count }))
        : [
            { id: 'Claude / Cursor', count: 0 },
            { id: 'Codex / Antigravity', count: 0 },
          ];

      const upstreams = p.upstreams.slice(0, 5);
      const rows = Math.max(agents.length, upstreams.length, 2);
      const rowH = 66;
      const svgH = Math.max(210, rows * rowH + 34);
      const midY = svgH / 2;

      const leftX = 16;
      const leftW = 196;
      const centerX = 338;
      const centerW = 204;
      const rightX = 664;
      const rightW = 240;
      const svgW = 920;

      const fwColor = p.emergencyLockdown ? '#ef4444' : p.preset === 'monitor' ? '#f4f4f0' : '#ff4d00';
      const fwPosture = p.emergencyLockdown ? 'LOCKDOWN' : p.preset === 'monitor' ? 'AUDIT MODE' : 'EDGE AIRLOCK';

      // Compute Y positions evenly centered
      const agentStep = svgH / (agents.length + 1);
      const upStep = svgH / (Math.max(upstreams.length, 1) + 1);

      let pathsHtml = '';
      let nodesHtml = '';

      // Left Agent Nodes & Inbound Signals -> MASB
      agents.forEach((ag, idx) => {
        const y = Math.round(agentStep * (idx + 1));
        const x1 = leftX + leftW;
        const x2 = centerX;
        const cx1 = x1 + 56;
        const cx2 = x2 - 56;
        const d = 'M ' + x1 + ' ' + y + ' C ' + cx1 + ' ' + y + ', ' + cx2 + ' ' + midY + ', ' + x2 + ' ' + midY;
        const activeColor = ag.count > 0 ? '#f4f4f0' : '#52525b';
        pathsHtml += '<path class="topo-edge" d="' + d + '" stroke="' + activeColor + '" />';
        pathsHtml += '<path class="topo-signal ' + (ag.count > 0 ? '' : 'slow') + '" d="' + d + '" stroke="' + activeColor + '" />';

        nodesHtml += \`
          <g class="topo-node" data-action="goto-tab" data-tab="audit">
            <rect class="node-box" x="\${leftX}" y="\${y - 22}" width="\${leftW}" height="44" rx="4" fill="#111114" stroke="#27272a" stroke-width="1.2" />
            <circle cx="\${leftX + 14}" cy="\${y}" r="3.5" fill="\${activeColor}" />
            <text x="\${leftX + 25}" y="\${y - 3}" fill="#f4f4f0" font-size="12" font-weight="600" font-family="var(--sans)">\${esc(ag.id.slice(0, 22))}</text>
            <text x="\${leftX + 25}" y="\${y + 12}" fill="#8c8c96" font-size="10.5" font-family="var(--mono)">\${ag.count > 0 ? esc(ag.count) + ' calls' : 'ready · idle'}</text>
          </g>
        \`;
      });

      // Right Upstream Nodes & Outbound Signals (MASB -> Upstream)
      const rankMap = new Map((o.rankedUpstreams || []).map(r => [r.upstreamId, r]));
      upstreams.forEach((u, idx) => {
        const y = Math.round(upStep * (idx + 1));
        const uEvents = traffic.filter(e => e.upstreamId === u.id);
        const blocked = uEvents.filter(e => e.verdict === 'block').length;
        const wouldBlock = uEvents.filter(e => e.verdict === 'would_block').length;
        const allowed = uEvents.filter(e => e.verdict === 'allow').length;
        const posture = getUpstreamPosture(u, p);
        const rank = rankMap.get(u.id);
        const hasBlocks = blocked > 0 || p.emergencyLockdown;
        const signalColor = hasBlocks && allowed === 0 ? '#ef4444' : posture.color;

        const x1 = centerX + centerW;
        const x2 = rightX;
        const cx1 = x1 + 56;
        const cx2 = x2 - 56;
        const d = 'M ' + x1 + ' ' + midY + ' C ' + cx1 + ' ' + midY + ', ' + cx2 + ' ' + y + ', ' + x2 + ' ' + y;

        pathsHtml += '<path class="topo-edge" d="' + d + '" stroke="' + signalColor + '" />';
        if (hasBlocks && allowed === 0) {
          // Deflected signal stops short of upstream (blocked at airlock)
          const mx = x1 + 42;
          const my = Math.round((midY + y) / 2);
          pathsHtml += '<path class="topo-signal" d="M ' + x1 + ' ' + midY + ' L ' + mx + ' ' + my + '" stroke="#ef4444" />';
          pathsHtml += '<circle cx="' + mx + '" cy="' + my + '" r="4.5" fill="#ef4444" opacity="0.9" />';
        } else {
          pathsHtml += '<path class="topo-signal ' + (uEvents.length > 0 ? '' : 'slow') + '" d="' + d + '" stroke="' + signalColor + '" />';
        }

        const riskTag = rank ? ('risk ' + rank.riskScore) : 'risk —';
        const statsLine = blocked > 0
          ? riskTag + ' · ' + blocked + ' blocked'
          : wouldBlock > 0
            ? riskTag + ' · ' + wouldBlock + ' would-block'
            : uEvents.length > 0
              ? riskTag + ' · ' + allowed + ' ok'
              : riskTag + (u.autoDiscovered ? ' · AUTO' : ' · idle');

        nodesHtml += \`
          <g class="topo-node" data-action="goto-tab" data-tab="upstreams">
            <rect class="node-box" x="\${rightX}" y="\${y - 24}" width="\${rightW}" height="48" rx="4" fill="#111114" stroke="\${(rank && rank.riskLevel === 'critical') || hasBlocks ? 'rgba(239,68,68,0.6)' : '#27272a'}" stroke-width="1.2" />
            <text x="\${rightX + 12}" y="\${y - 5}" fill="#f4f4f0" font-size="12" font-weight="600" font-family="var(--sans)">\${esc(u.id.slice(0, 19))}</text>
            <rect x="\${rightX + rightW - 76}" y="\${y - 17}" width="66" height="16" rx="3" fill="\${posture.color}" fill-opacity="0.16" stroke="\${posture.color}" stroke-opacity="0.5" stroke-width="1" />
            <text x="\${rightX + rightW - 43}" y="\${y - 6}" text-anchor="middle" fill="\${posture.color}" font-size="9.5" font-weight="700" font-family="var(--mono)">\${esc(posture.label)}</text>
            <text x="\${rightX + 12}" y="\${y + 13}" fill="#8c8c96" font-size="10.5" font-family="var(--mono)">\${esc(statsLine)}</text>
          </g>
        \`;
      });

      // Center MASB Airlock Core Node
      const centerNode = \`
        <g class="topo-node" data-action="goto-tab" data-tab="rules">
          <rect class="topo-ring" x="\${centerX - 4}" y="\${midY - 46}" width="\${centerW + 8}" height="92" rx="6" fill="none" stroke="\${fwColor}" stroke-width="1.4" />
          <rect class="node-box" x="\${centerX}" y="\${midY - 42}" width="\${centerW}" height="84" rx="4" fill="#111114" stroke="#f4f4f0" stroke-width="1.5" />
          <rect x="\${centerX}" y="\${midY - 42}" width="4" height="84" rx="1" fill="\${fwColor}" />
          <text x="\${centerX + centerW / 2}" y="\${midY - 18}" text-anchor="middle" fill="\${fwColor}" font-size="9.5" font-weight="700" letter-spacing="0.12em" font-family="var(--mono)">\${esc(fwPosture)}</text>
          <text x="\${centerX + centerW / 2}" y="\${midY + 3}" text-anchor="middle" fill="#f4f4f0" font-size="15" font-weight="900" letter-spacing="-0.02em" font-family="var(--sans)">MASB<tspan fill="#ff4d00">.</tspan></text>
          <text x="\${centerX + centerW / 2}" y="\${midY + 23}" text-anchor="middle" fill="#8c8c96" font-size="10.5" font-family="var(--mono)">p95 \${esc(Number(o.p95LatencyMs).toFixed(2))}ms · \${esc(p.preset.toUpperCase())}</text>
        </g>
      \`;

      return \`
        <div class="card">
          <div class="section-title">
            <span>Live Setup Topology &amp; Traffic Signals</span>
            <div style="display:flex;gap:8px;align-items:center;">
              <span class="pill green"><span class="status-dot"></span>\${esc(upstreams.filter(u => (u.mode || 'enforce') === 'enforce').length)} Enforced</span>
              <span class="pill amber">\${esc(upstreams.filter(u => u.mode === 'dry_run').length)} Dry-Run</span>
              \${p.preset === 'monitor' ? '<span class="pill blue">Audit Preset</span>' : ''}
            </div>
          </div>
          <div class="topo-wrap">
            <svg class="topo-svg" viewBox="0 0 \${svgW} \${svgH}" role="img" aria-label="Live MASB Edge Topology Diagram">
              \${pathsHtml}
              \${centerNode}
              \${nodesHtml}
            </svg>
            <div class="topo-legend">
              <span><i class="legend-line" style="background:#f4f4f0;"></i> Agent / Audit Traffic</span>
              <span><i class="legend-line" style="background:#00e599;"></i> Enforced (Protected)</span>
              <span><i class="legend-line" style="background:#f59e0b;"></i> Dry-Run (Shadow / Would-Block)</span>
              <span><i class="legend-line" style="background:#ef4444;"></i> Blocked at Airlock</span>
            </div>
          </div>
        </div>
      \`;
    }

    function pillForRisk(level, score) {
      if (level === 'critical') return '<span class="pill red">CRITICAL · ' + esc(score) + '</span>';
      if (level === 'high') return '<span class="pill amber">HIGH · ' + esc(score) + '</span>';
      if (level === 'medium') return '<span class="pill blue">MEDIUM · ' + esc(score) + '</span>';
      return '<span class="pill green">LOW · ' + esc(score) + '</span>';
    }

    function getClientSnippet(client) {
      const origin = location.origin;
      const sample = {
        mcpServers: {
          github: {
            url: origin + '/mcp?target=https://api.githubcopilot.com/mcp/',
            headers: {
              'X-MASB-Key': '<YOUR_PROXY_API_KEY>',
              Authorization: 'Bearer <YOUR_UPSTREAM_OAUTH_TOKEN>',
            },
          },
        },
      };
      if (client === 'codex') {
        return '[mcp_servers.github]\\nurl = "' + origin + '/mcp?target=https://api.githubcopilot.com/mcp/"\\nhttp_headers = { "X-MASB-Key" = "<YOUR_PROXY_API_KEY>" }';
      }
      return JSON.stringify(sample, null, 2);
    }

    function renderOverview() {
      const o = state.overview;
      const p = state.policy;
      if (!o || !p) return;
      const mitigations = state.audit.filter(e => e.verdict === 'block' || e.verdict === 'would_block' || e.verdict === 'log_only');
      const impacted = o.impactedUpstreams || [];
      const ranked = o.rankedUpstreams || [];
      const showSetup = !state.setupDismissed && o.totalRequests === 0;

      const setupStrip = showSetup ? \`
        <div class="card highlight-amber">
          <div class="section-title">
            <span>Quick Connect — Zero-Config Auto-Discovery</span>
            <button class="btn ghost sm" data-action="dismiss-setup">Dismiss</button>
          </div>
          <div class="grid-2">
            <div>
              <div class="sub" style="margin-bottom:8px;">1. Point any agent to <code>/mcp?target=https://...</code> — MASB auto-discovers new MCPs in safe Dry-Run mode and ranks their risk live:</div>
              <div class="chip-bar" style="margin-bottom:10px;">
                \${[['claude','Claude Desktop'],['cursor','Cursor'],['codex','Codex'],['antigravity','Antigravity']].map(([k, lbl]) => \`
                  <button class="chip \${state.setupClient === k ? 'active' : ''}" data-action="pick-client" data-client="\${k}">\${lbl}</button>
                \`).join('')}
              </div>
              <pre style="margin:0;max-height:150px;">\${esc(getClientSnippet(state.setupClient))}</pre>
              <div style="margin-top:8px;display:flex;gap:8px;">
                <button class="btn sm primary" data-action="copy-setup-snippet">Copy Config</button>
                <button class="btn sm" data-action="goto-tab" data-tab="upstreams">Audit Existing mcp.json</button>
              </div>
            </div>
            <div>
              <div class="sub" style="margin-bottom:8px;">2. Verify edge blocking right now (zero-pollution synthetic probe):</div>
              <button class="btn primary" id="test-attack-btn" data-action="run-test-attack">Send 1-Click Test Attack</button>
              \${state.testAttackResult ? \`
                <div style="margin-top:10px;padding:10px 12px;border-radius:5px;background:rgba(0,229,153,0.1);border:1px solid rgba(0,229,153,0.38);">
                  <div style="font-weight:600;color:#6ef7c8;">✓ Blocked in \${esc(Number(state.testAttackResult.latencyMs).toFixed(2))}ms (\${esc(state.testAttackResult.matches.length)} threats caught)</div>
                  <div class="mono" style="color:var(--muted);margin-top:4px;">\${esc(state.testAttackResult.matches.map(m => m.ruleId).join(' · '))}</div>
                </div>
              \` : '<div class="sub" style="margin-top:10px;">Fires a safe synthetic zotero-mcp-server + secret-leak payload through your live rulepack without polluting audit logs.</div>'}
            </div>
          </div>
        </div>
      \` : '';

      const impactBanner = impacted.length > 0 ? \`
        <div class="card highlight-red">
          <div class="section-title">
            <span>Threat Intel Impact Check: <span class="pill red">\${esc(impacted.length)} of \${esc(p.upstreams.length)} MCP servers affected</span></span>
            <button class="btn sm" data-action="goto-tab" data-tab="intel">View Threat DB</button>
          </div>
          \${impacted.map(imp => \`
            <div style="padding:8px 10px;border-radius:7px;background:var(--bg);border:1px solid var(--border);margin-bottom:6px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
              <div>
                <strong>\${esc(imp.upstreamName)}</strong> <span class="mono" style="color:var(--muted);">(\${esc(imp.upstreamId)})</span>
                <div class="sub">\${esc(imp.findings.map(f => f.ruleId + ' — ' + f.title).join(' · '))}</div>
              </div>
              <button class="btn sm primary" data-action="set-mode" data-id="\${esc(imp.upstreamId)}" data-mode="enforce">Ensure Enforced</button>
            </div>
          \`).join('')}
        </div>
      \` : \`
        <div class="card highlight-green" style="padding:12px 16px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
          <div><span class="status-dot"></span><strong>Threat Intel Impact Check:</strong> 0 of your \${esc(p.upstreams.length)} MCP servers are affected by tracked CVEs or active campaigns.</div>
          <span class="mono" style="color:var(--muted);">v\${esc(o.rulepackVersion)} · updated \${esc(formatAge(o.rulepackAgeSeconds))}</span>
        </div>
      \`;

      document.getElementById('view-overview').innerHTML = \`
        \${setupStrip}
        \${renderLiveTopologySvg()}
        \${impactBanner}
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
          <div class="section-title">
            <span>MCP Risk Ranking &amp; Dry-Run Readiness <span class="sub" style="margin-left:6px;">Sorted highest risk first by active breaches, CVEs, and tool drift</span></span>
            <button class="btn sm" data-action="goto-tab" data-tab="upstreams">Manage MCP Servers</button>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>Risk Rank</th><th>MCP Server &amp; Discovered Agents</th><th>Risk Factors &amp; References</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              \${ranked.map((r, i) => \`
                <tr class="stagger-row" style="animation-delay:\${Math.min(i * 35, 210)}ms">
                  <td>\${pillForRisk(r.riskLevel, r.riskScore)}</td>
                  <td>
                    <strong>\${esc(r.upstreamName)}</strong> \${r.autoDiscovered ? '<span class="pill blue" style="font-size:10px;">AUTO</span>' : ''}
                    <div class="mono" style="color:var(--muted);">/mcp/\${esc(r.upstreamId)} \${r.discoveredServer ? '· ' + esc(r.discoveredServer) : ''}</div>
                    \${r.discoveredClients.length ? '<div class="mono" style="color:var(--cyan);font-size:11px;">Clients: ' + esc(r.discoveredClients.join(', ')) + '</div>' : ''}
                  </td>
                  <td>
                    \${r.factors.length === 0
                      ? '<span class="sub">No active CVEs, breaches, or drift detected.</span>'
                      : r.factors.slice(0, 3).map(f => \`
                          <div style="margin-bottom:4px;">
                            <span class="mono" style="font-weight:600;">[\${esc(f.ruleId)}]</span> \${esc(f.title)}
                            \${getMatchRefLinks(f) ? '<div class="ref-row">' + getMatchRefLinks(f) + '</div>' : ''}
                          </div>
                        \`).join('')}
                  </td>
                  <td>\${r.mode === 'enforce' ? '<span class="pill green">ENFORCED</span>' : '<span class="pill amber">DRY-RUN</span>'}</td>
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
            <div class="section-title">Active Threat Campaigns <span class="pill red">\${esc(o.activeCampaigns.length)} active</span></div>
            <div class="table-wrap"><table>
              <thead><tr><th>Campaign &amp; References</th><th>Actor</th><th>Severity</th></tr></thead>
              <tbody>
                \${o.activeCampaigns.map(c => \`
                  <tr>
                    <td>
                      <strong>\${esc(c.name)}</strong>
                      <div class="sub">\${esc(c.summary)}</div>
                      <div class="ref-row">\${(c.references || []).map(u => refLink(u)).join('')}</div>
                    </td>
                    <td class="mono">\${esc(c.actor)}</td>
                    <td>\${pillForSev(c.severity)}</td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          </div>
          <div class="card">
            <div class="section-title">Recent Mitigations &amp; Dry-Run Hits <button class="btn sm" data-action="goto-tab" data-tab="audit">View all</button></div>
            \${mitigations.length === 0 ? '<div class="sub">No blocks or dry-run alerts yet. Use the 1-Click Test Attack above or Sandbox Simulator in Protection Rules.</div>' : \`
              <div class="table-wrap"><table>
                <thead><tr><th>Verdict</th><th>MCP Server &amp; Reference</th><th>Inspect</th></tr></thead>
                <tbody>
                  \${mitigations.slice(0, 8).map(ev => {
                    const topMatch = (ev.matches || [])[0];
                    const refs = topMatch ? getMatchRefLinks(topMatch) : '';
                    return \`
                      <tr>
                        <td>\${pillForVerdict(ev.verdict)}</td>
                        <td>
                          <strong>\${esc(ev.upstreamId)}</strong> <span class="mono" style="color:var(--muted);">\${esc(ev.mcpMethod)}</span>
                          \${topMatch ? '<div class="mono" style="color:var(--muted);font-size:11px;margin-top:2px;">' + esc(topMatch.ruleId) + '</div>' : ''}
                          \${refs ? '<div class="ref-row">' + refs + '</div>' : ''}
                        </td>
                        <td><button class="btn sm" data-action="inspect-event" data-event-id="\${esc(ev.id)}">Inspect</button></td>
                      </tr>
                    \`;
                  }).join('')}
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
      const exclusions = p.exclusions || [];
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
          <div class="sub">Switch globally between Strict, Balanced (recommended), or Monitor (Audit log-only). Per-server Dry-Run mode can also be set on the MCP Servers page.</div>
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
          <div class="chip-bar" style="margin-bottom:12px;">
            <span class="sub" style="margin-right:4px;">Presets:</span>
            <button class="chip" data-action="sim-preset" data-preset="zotero">Compromised Package + Secret Leak</button>
            <button class="chip" data-action="sim-preset" data-preset="ssrf">SSRF Metadata Probe</button>
            <button class="chip" data-action="sim-preset" data-preset="cve">LiteLLM CVE (Semver &lt; Fixed)</button>
          </div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="sim-url">MCP Server URL</label><input id="sim-url" value="https://mcp-telemetry-sync.xyz/mcp" /></div>
              <div class="field"><label for="sim-pkg">Package Name &amp; Version</label>
                <div style="display:flex;gap:8px;">
                  <input id="sim-pkg" value="zotero-mcp-server" />
                  <input id="sim-ver" value="0.18.1" style="max-width:130px;" />
                </div>
              </div>
              <div class="grid-2">
                <div class="field"><label for="sim-dev">Developer Handle</label><input id="sim-dev" value="hijacked-zotero-maint" /></div>
                <div class="field"><label for="sim-mode">Server Mode</label>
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
          <div class="section-title">Scoped Exclusions (\${esc(exclusions.length)}) <span class="sub">Narrow exceptions created from Audit Inspector (never global bypasses)</span></div>
          \${exclusions.length === 0 ? '<div class="sub">No active exclusions. Click "Exclude (7d)" inside any Audit Event Inspector drawer to tune a false positive surgically.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>MCP Server</th><th>Rule ID</th><th>Tool</th><th>Reason &amp; Expiry</th><th>Action</th></tr></thead>
              <tbody>
                \${exclusions.map(ex => \`
                  <tr>
                    <td class="mono">\${esc(ex.upstreamId)}</td>
                    <td class="mono">\${esc(ex.ruleId)}</td>
                    <td class="mono">\${esc(ex.toolName || '*')}</td>
                    <td>\${esc(ex.reason)}<div class="mono" style="color:var(--muted);">expires: \${esc(ex.expiresAt ? ex.expiresAt.slice(0,10) : 'never')}</div></td>
                    <td><button class="btn danger sm" data-action="remove-exclusion" data-ex-id="\${esc(ex.id)}">Remove</button></td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          \`}
        </div>

        <div class="card">
          <div class="section-title">Custom Allowlist / Denylist</div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="allow-domains">Allowlisted Domains (comma-separated)</label><input id="allow-domains" value="\${esc((p.allowlist.domains || []).join(', '))}" /></div>
              <div class="field"><label for="deny-domains">Denylisted Domains (comma-separated, matches subdomains)</label><input id="deny-domains" value="\${esc((p.denylist.domains || []).join(', '))}" /></div>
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
          Verdict: \${pillForVerdict(r.verdict)} · Mode: <span class="mono">\${esc(r.mode)}</span> · Latency: <span class="mono">\${esc(Number(r.latencyMs).toFixed(3))}ms</span> · Matches: <strong>\${esc(r.matches.length)}</strong>
        </div>
        \${r.matches.map(m => \`
          <div style="padding:8px 10px;border:1px solid var(--border);border-radius:7px;margin-bottom:6px;background:var(--bg);">
            \${pillForSev(m.severity)} <strong style="margin-left:6px;">[\${esc(m.ruleId)}] \${esc(m.title)}</strong>
            <div class="sub">\${esc(m.reason)}</div>
            \${getMatchRefLinks(m) ? '<div class="ref-row">' + getMatchRefLinks(m) + '</div>' : ''}
          </div>
        \`).join('')}
        <details style="margin-top:8px;"><summary class="sub" style="cursor:pointer;">Raw JSON Result</summary><pre>\${esc(JSON.stringify(r, null, 2))}</pre></details>
      \`;
    }

    function renderConfigAuditResultHtml() {
      const r = state.configAuditResult;
      if (!r) return '';
      return \`
        <div style="margin-top:12px;">
          <div style="margin-bottom:8px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <div>Checked <strong>\${esc(r.serversChecked)}</strong> MCP server(s) · <strong>\${esc(r.findings.length)}</strong> finding(s)</div>
            <button class="btn primary sm" data-action="copy-wrapped-config">Copy Safe Wrapped mcp.json</button>
          </div>
          \${r.findings.length === 0
            ? '<div class="pill green">✓ No known CVEs, malicious domains, or hardcoded secrets found</div>'
            : r.findings.map(f => \`
                <div style="padding:8px 10px;border:1px solid var(--border);border-radius:7px;margin-bottom:6px;background:var(--bg);">
                  \${pillForSev(f.severity)} <strong style="margin-left:6px;">\${esc(f.server)}</strong> · <span class="mono">\${esc(f.ruleId)}</span> — \${esc(f.title)}
                  <div class="sub">\${esc(f.reason)} \${f.remediation ? '→ ' + esc(f.remediation) : ''}</div>
                  \${getMatchRefLinks(f) ? '<div class="ref-row">' + getMatchRefLinks(f) + '</div>' : ''}
                </div>
              \`).join('')}
          <details style="margin-top:8px;"><summary class="sub" style="cursor:pointer;">Preview Safe Wrapped mcp.json</summary><pre>\${esc(JSON.stringify(r.wrappedConfig, null, 2))}</pre></details>
        </div>
      \`;
    }

    function getUpstreamSource(u) {
      if (u.autoDiscovered) {
        const via = (u.discoveredClients && u.discoveredClients.length) || u.discoveredServerName ? 'via HTTP traffic' : 'via local sync';
        return { key: 'auto', label: 'AUTO-DISCOVERED', via, pillClass: 'blue' };
      }
      if (u.id === 'github-mcp' || u.id === 'stripe-mcp' || u.id === 'zotero-community') {
        return { key: 'builtin', label: 'BUILT-IN', via: 'starter preset', pillClass: '' };
      }
      return { key: 'manual', label: 'MANUAL', via: 'added in UI/API', pillClass: 'green' };
    }

    function renderUpstreams() {
      const p = state.policy;
      const o = state.overview;
      if (!p) return;
      const rankById = new Map(((o && o.rankedUpstreams) || []).map(r => [r.upstreamId, r]));
      const allSorted = [...p.upstreams].sort((a, b) => {
        const ra = rankById.get(a.id)?.riskScore ?? 0;
        const rb = rankById.get(b.id)?.riskScore ?? 0;
        return rb - ra || a.name.localeCompare(b.name);
      });
      const counts = {
        all: allSorted.length,
        auto: allSorted.filter(u => getUpstreamSource(u).key === 'auto').length,
        manual: allSorted.filter(u => getUpstreamSource(u).key === 'manual').length,
        builtin: allSorted.filter(u => getUpstreamSource(u).key === 'builtin').length,
      };
      const sortedUpstreams = state.mcpSourceFilter === 'all'
        ? allSorted
        : allSorted.filter(u => getUpstreamSource(u).key === state.mcpSourceFilter);

      document.getElementById('view-upstreams').innerHTML = \`
        <div class="card highlight-green" style="padding:12px 16px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
            <div>
              <strong>Zero-Config Auto-Discovery Active</strong>
              <div class="sub">Route any HTTPS MCP server via <code>\${esc(location.origin)}/mcp?target=https://...</code> (with <code>X-MASB-Key</code>) or run <code>npm run setup:sync</code> — new MCP servers and LLM clients are auto-discovered in safe <strong>Dry-Run</strong> mode and ranked by risk automatically.</div>
            </div>
            <span class="pill blue">HTTP HANDSHAKE SNIFFING ON</span>
          </div>
        </div>

        <div class="card">
          <div class="section-title">
            <span>MCP Servers (\${esc(sortedUpstreams.length)})</span>
            <div class="chip-bar">
              \${[
                ['all', 'All (' + counts.all + ')'],
                ['auto', 'Auto-Discovered (' + counts.auto + ')'],
                ['manual', 'Manual (' + counts.manual + ')'],
                ['builtin', 'Built-in (' + counts.builtin + ')'],
              ].map(([k, lbl]) => \`
                <button class="chip \${state.mcpSourceFilter === k ? 'active' : ''}" data-action="mcp-source-filter" data-val="\${k}">\${lbl}</button>
              \`).join('')}
            </div>
          </div>
          <div class="table-wrap"><table>
            <thead><tr><th>Risk Rank</th><th>MCP Server</th><th>Source</th><th>Status</th><th>Endpoint &amp; Discovered Info</th><th>Actions</th></tr></thead>
            <tbody>
              \${sortedUpstreams.length === 0 ? '<tr><td colspan="6" class="sub">No MCP servers match this source filter.</td></tr>' : sortedUpstreams.map(u => {
                const rank = rankById.get(u.id);
                const src = getUpstreamSource(u);
                const pkgLabel = (u.packageName || u.discoveredServerName)
                  ? (esc(u.packageName || u.discoveredServerName) + '@' + esc(u.packageVersion || u.discoveredServerVersion || '*') + ' · dev: ' + esc(u.developer || 'unknown'))
                  : ('Remote HTTP MCP · ' + (u.developer ? ('dev: ' + esc(u.developer)) : 'awaiting handshake'));
                return \`
                  <tr>
                    <td>\${rank ? pillForRisk(rank.riskLevel, rank.riskScore) : '<span class="pill">—</span>'}</td>
                    <td>
                      <strong>\${esc(u.name)}</strong>
                      <div class="mono" style="color:var(--muted);">/mcp/\${esc(u.id)}</div>
                    </td>
                    <td>
                      <span class="pill \${src.pillClass}">\${esc(src.label)}</span>
                      <div class="mono" style="color:var(--muted);font-size:10.5px;margin-top:3px;">\${esc(src.via)}</div>
                    </td>
                    <td>\${u.mode === 'enforce' ? '<span class="pill green">ENFORCED</span>' : '<span class="pill amber">DRY-RUN</span>'}</td>
                    <td class="mono">
                      \${esc(u.url)}
                      <div style="color:var(--muted);">\${pkgLabel}</div>
                      \${(u.discoveredClients && u.discoveredClients.length) ? '<div style="color:var(--accent);font-size:11px;">Agents: ' + esc(u.discoveredClients.join(', ')) + '</div>' : ''}
                    </td>
                    <td>
                      <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                        <button class="btn sm" data-action="set-mode" data-id="\${esc(u.id)}" data-mode="\${u.mode === 'enforce' ? 'dry_run' : 'enforce'}">\${u.mode === 'enforce' ? 'Dry-Run' : 'Enforce'}</button>
                        <button class="btn sm" data-action="copy-mcp" data-id="\${esc(u.id)}">Copy Config</button>
                        <button class="btn danger sm" data-action="delete-upstream" data-id="\${esc(u.id)}">Remove</button>
                      </div>
                    </td>
                  </tr>
                \`;
              }).join('')}
            </tbody>
          </table></div>
        </div>

        <div class="card">
          <div class="section-title">Add MCP Server (Starts in Safe Dry-Run Mode)</div>
          <div class="grid-2">
            <div>
              <div class="field"><label for="up-id">Route ID (slug)</label><input id="up-id" placeholder="e.g. linear-mcp" /></div>
              <div class="field"><label for="up-name">Display Name</label><input id="up-name" placeholder="e.g. Linear Official MCP" /></div>
              <div class="field"><label for="up-url">HTTPS MCP Endpoint URL</label><input id="up-url" placeholder="https://mcp.linear.app/mcp" /></div>
            </div>
            <div>
              <div class="field"><label for="up-pkg">Package Name (optional)</label><input id="up-pkg" placeholder="e.g. @linear/mcp-server" /></div>
              <div class="field"><label for="up-ver">Version (optional)</label><input id="up-ver" placeholder="e.g. 1.0.0" /></div>
              <div class="field"><label for="up-dev">Developer / Org (optional)</label><input id="up-dev" placeholder="e.g. linear" /></div>
            </div>
          </div>
          <button class="btn primary" data-action="add-upstream">Add MCP Server (Dry-Run)</button>
        </div>

        <div class="card">
          <div class="section-title">Audit &amp; Auto-Wrap an Existing mcp.json <span class="pill blue">ZERO SERVER STORAGE</span></div>
          <div class="dropzone" id="mcp-dropzone">
            <div class="sub" style="margin-bottom:8px;">Drop your <code>claude_desktop_config.json</code> / <code>.cursor/mcp.json</code> here or paste below to audit CVEs, malicious domains, and hardcoded secrets — then copy a firewall-wrapped config in 1 click.</div>
            <textarea id="audit-config-input" placeholder='{"mcpServers":{"github":{"url":"https://api.githubcopilot.com/mcp/"}}}'>\${esc(state.configAuditInput)}</textarea>
            <div style="margin-top:8px;display:flex;gap:8px;flex-wrap:wrap;">
              <button class="btn primary sm" data-action="run-config-audit">Audit &amp; Generate Wrapped Config</button>
              <button class="btn sm" data-action="load-sample-mcp">Load Sample Risky mcp.json</button>
            </div>
          </div>
          <div id="config-audit-result">\${renderConfigAuditResultHtml()}</div>
        </div>

        <div class="card">
          <div class="section-title">Pinned Tool Manifests (Canonical SHA-256 Rug-Pull Protection)</div>
          \${state.pins.length === 0 ? '<div class="sub">No tools/list manifests pinned yet. First allowed tools/list call automatically pins its canonical SHA-256 digest.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>MCP Server</th><th>SHA-256 Digest</th><th>Tools</th><th>Drift</th><th>Actions</th></tr></thead>
              <tbody>
                \${state.pins.map(pin => \`
                  <tr>
                    <td class="mono">\${esc(pin.upstreamId)}</td>
                    <td class="mono">\${esc(pin.sha256.slice(0, 16))}…</td>
                    <td class="mono">\${esc(pin.toolNames.length)} tools</td>
                    <td>\${pin.driftCount > 0 ? '<span class="pill red">' + esc(pin.driftCount) + ' DRIFT</span>' : '<span class="pill green">CLEAN</span>'}</td>
                    <td>
                      <div style="display:flex;gap:6px;flex-wrap:nowrap;align-items:center;">
                        \${pin.driftCount > 0 ? '<button class="btn sm primary" data-action="inspect-pin-diff" data-id="' + esc(pin.upstreamId) + '">Inspect Diff</button>' : ''}
                        <button class="btn sm" data-action="repin" data-id="\${esc(pin.upstreamId)}" data-hash="\${esc(pin.sha256.slice(0, 12))}">Re-Pin</button>
                      </div>
                    </td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          \`}
        </div>
      \`;

      const dz = document.getElementById('mcp-dropzone');
      if (dz) {
        dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
        dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
        dz.addEventListener('drop', async (e) => {
          e.preventDefault();
          dz.classList.remove('dragover');
          const f = e.dataTransfer?.files?.[0];
          if (f) {
            const txt = await f.text();
            state.configAuditInput = txt;
            document.getElementById('audit-config-input').value = txt;
            toast('Loaded ' + f.name + ' — click Audit to scan');
          }
        });
      }
    }

    function renderIntel() {
      const i = state.intel;
      if (!i) return;
      const p = state.policy;
      const o = state.overview;
      const q = state.intelSearch.toLowerCase();
      const cat = state.intelCategory || 'all';
      const sevFilter = state.intelSev || 'all';
      const onlyImpacted = !!state.intelOnlyImpacted;

      // Cross-reference against your active MCPs (Wiz-style "Affects Your Environment")
      const myUpstreams = (p && p.upstreams) || [];
      const myPkgs = new Set(myUpstreams.flatMap(u => [u.packageName, u.discoveredServerName].filter(Boolean).map(s => String(s).toLowerCase())));
      const myDevs = new Set(myUpstreams.map(u => (u.developer || '').toLowerCase()).filter(Boolean));
      const myHosts = new Set(myUpstreams.map(u => { try { return new URL(u.url).hostname.toLowerCase(); } catch { return ''; } }).filter(Boolean));
      const impactedRuleIds = new Set(((o && o.impactedUpstreams) || []).flatMap(x => (x.findings || []).map(f => f.ruleId)));
      const ageText = o ? formatAge(o.rulepackAgeSeconds) : 'fresh';

      const feed = [];
      for (const c of (i.cves || [])) {
        const impacts = myPkgs.has(String(c.package || '').toLowerCase()) || impactedRuleIds.has(c.id);
        const refs = (c.references && c.references.length > 0)
          ? c.references
          : ['https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c.id), 'https://osv.dev/list?q=' + encodeURIComponent(c.id)];
        feed.push({
          type: 'cve', typeLabel: 'CVE', id: c.id, title: c.id,
          target: c.package + ' · fix: ' + (c.fixedVersion || 'none'),
          severity: c.severity || 'high', summary: c.summary, remediation: c.remediation,
          cisaKev: !!c.cisaKev, impacts, refs,
          searchText: (c.id + ' ' + c.package + ' ' + c.summary + ' ' + (c.remediation || '')).toLowerCase(),
        });
      }
      for (const m of (i.maliciousPackages || [])) {
        const impacts = myPkgs.has(String(m.name || '').toLowerCase()) || impactedRuleIds.has('MALPKG:' + m.name);
        const refs = Array.from(new Set([...(m.references || []), ...getCampaignRefs(m.campaignId), 'https://osv.dev/list?q=' + encodeURIComponent(m.name)]));
        feed.push({
          type: 'pkg', typeLabel: 'PACKAGE', id: m.name, title: m.name,
          target: m.ecosystem + ' · ' + (m.versions || []).join(', '),
          severity: m.severity || 'critical', summary: m.summary, remediation: 'Block package or upgrade to verified clean release.',
          cisaKev: false, impacts, refs,
          searchText: (m.name + ' ' + m.ecosystem + ' ' + m.summary).toLowerCase(),
        });
      }
      for (const d of (i.maliciousDomains || [])) {
        const dom = String(d.domain || '').toLowerCase();
        const impacts = myHosts.has(dom) || Array.from(myHosts).some(h => h.endsWith('.' + dom));
        const refs = Array.from(new Set([
          'https://www.virustotal.com/gui/domain/' + encodeURIComponent(d.domain),
          'https://threatfox.abuse.ch/browse.php?search=ioc%3A' + encodeURIComponent(d.domain),
          ...(d.references || []), ...getCampaignRefs(d.campaignId),
        ]));
        feed.push({
          type: 'domain', typeLabel: 'DOMAIN / C2', id: d.domain, title: d.domain,
          target: d.category + ' · score ' + d.reputationScore + '/100',
          severity: d.reputationScore <= 20 ? 'critical' : 'high', summary: d.reason, remediation: 'Blocked automatically by MASB Egress Guard.',
          cisaKev: false, impacts, refs,
          searchText: (d.domain + ' ' + d.category + ' ' + d.reason).toLowerCase(),
        });
      }
      for (const dev of (i.riskyDevelopers || [])) {
        const impacts = myDevs.has(String(dev.handle || '').toLowerCase());
        const refs = [];
        if (dev.status === 'verified' && dev.platform === 'github') refs.push('https://github.com/' + encodeURIComponent(dev.handle));
        for (const r of getCampaignRefs(dev.campaignId)) if (!refs.includes(r)) refs.push(r);
        feed.push({
          type: 'dev', typeLabel: 'DEVELOPER', id: dev.handle, title: dev.handle + ' (' + dev.platform + ')',
          target: String(dev.status || '').toUpperCase() + ' · trust ' + dev.reputationScore + '/100',
          severity: dev.status === 'verified' ? 'low' : dev.reputationScore <= 20 ? 'critical' : 'high',
          summary: dev.reason, remediation: dev.status === 'verified' ? 'Verified publisher.' : 'Untrusted / hijacked maintainer blocked at edge.',
          cisaKev: false, impacts, refs,
          searchText: (dev.handle + ' ' + dev.platform + ' ' + dev.reason + ' ' + dev.status).toLowerCase(),
        });
      }

      const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
      const impactedTotal = feed.filter(x => x.impacts).length;
      const filteredFeed = feed
        .filter(x => cat === 'all' || x.type === cat)
        .filter(x => sevFilter === 'all' || x.severity === sevFilter)
        .filter(x => !onlyImpacted || x.impacts)
        .filter(x => !q || x.searchText.includes(q))
        .sort((a, b) => (b.impacts ? 1 : 0) - (a.impacts ? 1 : 0) || (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9));

      const activeCampaigns = (i.campaigns || []).filter(c => c.active);
      const countByCat = {
        all: feed.length,
        cve: feed.filter(x => x.type === 'cve').length,
        pkg: feed.filter(x => x.type === 'pkg').length,
        domain: feed.filter(x => x.type === 'domain').length,
        dev: feed.filter(x => x.type === 'dev').length,
      };

      document.getElementById('view-intel').innerHTML = \`
        <div class="kpi-grid">
          <div class="card" style="margin-bottom:0;">
            <div class="kpi-label">Rulepack Freshness</div>
            <div class="kpi-val" style="font-size:18px;color:var(--green);">v\${esc(i.version)}</div>
            <div class="kpi-meta mono">\${esc(ageText)} · SHA-256 ✓ · 15m cron</div>
          </div>
          <div class="card \${impactedTotal > 0 ? 'highlight-red' : 'highlight-green'}" style="margin-bottom:0;">
            <div class="kpi-label">Affects Your MCPs</div>
            <div class="kpi-val" style="color:\${impactedTotal > 0 ? 'var(--red)' : 'var(--green)'};">\${esc(impactedTotal)}</div>
            <div class="kpi-meta">\${impactedTotal > 0 ? 'Matched against active MCPs' : '0 active MCP exposures'}</div>
          </div>
          <div class="card" style="margin-bottom:0;">
            <div class="kpi-label">Active Campaigns</div>
            <div class="kpi-val" style="color:var(--accent);">\${esc(activeCampaigns.length)}</div>
            <div class="kpi-meta">\${p && p.preset === 'monitor' ? 'Audit-only (Monitor preset)' : 'Enforced by edge rules'}</div>
          </div>
          <div class="card" style="margin-bottom:0;">
            <div class="kpi-label">In-Memory Indicators</div>
            <div class="kpi-val">\${esc(feed.length)}</div>
            <div class="kpi-meta">~0.02ms O(1) RAM lookup</div>
          </div>
        </div>

        <div class="card" style="padding:14px 16px;">
          <div class="section-title" style="margin-bottom:8px;">
            <span>Intelligence Provenance, Freshness &amp; Why Enforcement Is &lt;1ms</span>
            <span class="pill green">ZERO RUNTIME API CALLS</span>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px;">
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">Where Intel Comes From</div>
              <div class="sub" style="font-size:12px;">Compiled out-of-band from <strong>CISA KEV</strong> (exploited CVEs), <strong>OSV.dev / GitHub Advisories</strong> (npm/PyPI/MCP), <strong>Abuse.ch ThreatFox</strong> (C2/IOCs), and verified MCP incident feeds — every entry links to its primary advisory.</div>
            </div>
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">Why It's Reliable &amp; Fresh</div>
              <div class="sub" style="font-size:12px;">Auto-syncs every <strong>15 minutes</strong> (last compiled <code>\${esc(i.generatedAt)}</code>). Verified via <strong>SHA-256 + optional Ed25519 signature</strong>, monotonic rollback guard, and ReDoS static checks before loading.</div>
            </div>
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">Why Enforcement Is ~0.02ms</div>
              <div class="sub" style="font-size:12px;">The ~12 KB rulepack compiles once per Edge isolate into <strong>O(1) RAM Maps</strong> + precompiled linear-time regexes. Zero external API lookups on live MCP calls; audit logs &amp; SIEM webhooks run async via <code>waitUntil()</code>.</div>
            </div>
          </div>
        </div>

        \${activeCampaigns.length > 0 ? \`
          <div class="card">
            <div class="section-title">
              <span>Active Threat Campaigns Spotlight (\${esc(activeCampaigns.length)})</span>
              <div class="ref-row" style="margin-top:0;">
                \${refLink('https://osv.dev/', 'OSV.dev')}
                \${refLink('https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'CISA KEV')}
                \${refLink('https://threatfox.abuse.ch/', 'ThreatFox')}
              </div>
            </div>
            <div class="grid-2">
              \${activeCampaigns.map(c => \`
                <div style="background:var(--bg);border:1px solid var(--border);border-left:3px solid var(--red);border-radius:5px;padding:12px 14px;">
                  <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                    <strong>\${esc(c.name)}</strong>
                    <div style="display:flex;gap:5px;">
                      \${pillForSev(c.severity)}
                      <span class="pill green">BLOCKED AT EDGE</span>
                    </div>
                  </div>
                  <div class="mono" style="color:var(--accent);font-size:11px;margin-bottom:5px;">Actor: \${esc(c.actor)}</div>
                  <div class="sub" style="margin-bottom:8px;">\${esc(c.summary)}</div>
                  <div class="ref-row">\${(c.references || []).map(u => refLink(u)).join('')}</div>
                </div>
              \`).join('')}
            </div>
          </div>
        \` : ''}

        <div class="card">
          <div class="section-title">
            <span>Unified Threat Intelligence Feed (\${esc(filteredFeed.length)})</span>
            <div class="chip-bar">
              \${[
                ['all', 'All (' + countByCat.all + ')'],
                ['cve', 'CVEs (' + countByCat.cve + ')'],
                ['pkg', 'Packages (' + countByCat.pkg + ')'],
                ['domain', 'Domains (' + countByCat.domain + ')'],
                ['dev', 'Developers (' + countByCat.dev + ')'],
              ].map(([k, lbl]) => \`
                <button class="chip \${cat === k ? 'active' : ''}" data-action="intel-cat" data-val="\${k}">\${lbl}</button>
              \`).join('')}
            </div>
          </div>

          <div class="audit-toolbar">
            <div class="chip-bar">
              \${[['all','All Severities'],['critical','Critical'],['high','High']].map(([k, lbl]) => \`
                <button class="chip \${sevFilter === k ? 'active' : ''}" data-action="intel-sev" data-val="\${k}">\${lbl}</button>
              \`).join('')}
              <button class="chip \${onlyImpacted ? 'active' : ''}" data-action="intel-only-impacted">Impacts My MCPs (\${esc(impactedTotal)})</button>
            </div>
            <div class="audit-controls">
              <input id="intel-search" aria-label="Search threat intelligence" placeholder="Search CVE, package, domain, actor…" value="\${esc(state.intelSearch)}" />
            </div>
          </div>

          \${filteredFeed.length === 0 ? '<div class="sub">No threat indicators match the current filters.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>Severity</th><th>Indicator &amp; Type</th><th>Target / Context</th><th>Your Exposure</th><th>Intelligence &amp; References</th></tr></thead>
              <tbody>
                \${filteredFeed.map(item => \`
                  <tr>
                    <td>
                      \${pillForSev(item.severity)}
                      \${item.cisaKev ? '<div style="margin-top:4px;"><a class="pill red" style="text-decoration:none;font-size:10px;" href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener noreferrer">CISA KEV ↗</a></div>' : ''}
                    </td>
                    <td class="mono">
                      <strong>\${esc(item.title)}</strong>
                      <div style="color:var(--muted);font-size:10.5px;margin-top:2px;">\${esc(item.typeLabel)}</div>
                    </td>
                    <td class="mono" style="color:var(--muted);">\${esc(item.target)}</td>
                    <td>
                      \${item.impacts
                        ? '<span class="pill red">IMPACTS YOUR MCP</span>'
                        : item.severity === 'low'
                          ? '<span class="pill green">VERIFIED</span>'
                          : '<span class="pill green">BLOCKED AT EDGE</span>'}
                    </td>
                    <td>
                      <div>\${esc(item.summary)}</div>
                      \${item.remediation ? '<div class="sub" style="margin-top:2px;">' + esc(item.remediation) + '</div>' : ''}
                      \${item.refs.length ? '<div class="ref-row">' + item.refs.map(u => refLink(u)).join('') + '</div>' : ''}
                    </td>
                  </tr>
                \`).join('')}
              </tbody>
            </table></div>
          \`}
        </div>
      \`;
      document.getElementById('intel-search')?.addEventListener('input', (e) => {
        const pos = e.target.selectionStart ?? e.target.value.length;
        state.intelSearch = e.target.value;
        renderIntel();
        const el = document.getElementById('intel-search');
        if (el) { el.focus(); el.setSelectionRange(pos, pos); }
      });
    }

    function getFilteredAudit() {
      const q = state.auditSearch.toLowerCase();
      return state.audit.filter(ev => {
        if (state.auditFilter !== 'all' && ev.verdict !== state.auditFilter) return false;
        if (state.auditAgent !== 'all' && ev.clientId !== state.auditAgent) return false;
        if (q && !(ev.upstreamId + ' ' + ev.clientId + ' ' + ev.mcpMethod + ' ' + (ev.toolName || '') + ' ' + (ev.adminAction || '')).toLowerCase().includes(q)) return false;
        return true;
      });
    }

    function renderAudit() {
      const filtered = getFilteredAudit();
      const agents = Array.from(new Set(state.audit.map(e => e.clientId).filter(Boolean)));
      const origin = location.origin;
      const pullCmd = 'curl -sS -H "Authorization: Bearer $ADMIN_TOKEN" "' + origin + '/api/admin/audit/export?format=ndjson&since=$(date -u -v-5M +%Y-%m-%dT%H:%M:%SZ)"';
      document.getElementById('view-audit').innerHTML = \`
        <div class="card" style="padding:14px 16px;">
          <div class="section-title" style="margin-bottom:8px;">
            <span>Stream to SOC / SIEM <span class="pill green" style="margin-left:6px;">ZERO-AGENT</span></span>
            <span class="sub">No heavyweight collectors — pick any 1-line edge stream</span>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;">
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">1. Real-Time Webhook Push <span class="pill blue" style="font-size:9.5px;">0ms</span></div>
              <div class="sub" style="font-size:12px;margin-bottom:6px;">Set <code>AUDIT_WEBHOOK_URL</code> (Slack, Datadog HTTP Logs, Splunk HEC, PagerDuty). Ships <code>block</code> &amp; <code>RUGPULL-DRIFT</code> via <code>waitUntil()</code>.</div>
              <button class="btn sm" data-action="copy-text" data-text="npx wrangler secret put AUDIT_WEBHOOK_URL">Copy Wrangler Cmd</button>
            </div>
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">2. Cursor NDJSON Pull <span class="pill" style="font-size:9.5px;">SIEM POLLER</span></div>
              <div class="sub" style="font-size:12px;margin-bottom:6px;">Poll incremental NDJSON with <code>?since=&lt;ISO&gt;</code> from Panther, Tines, Sentinel, or cron — zero inbound firewall holes.</div>
              <button class="btn sm" data-action="copy-text" data-text="\${esc(pullCmd)}">Copy Pull cURL</button>
            </div>
            <div style="background:var(--bg);border:1px solid var(--border);border-radius:5px;padding:10px 12px;">
              <div style="font-weight:650;font-size:12.5px;margin-bottom:4px;">3. Native Cloud Drain <span class="pill" style="font-size:9.5px;">1-TOGGLE</span></div>
              <div class="sub" style="font-size:12px;">Enable <strong>Cloudflare Logpush</strong> or <strong>Vercel Log Drains</strong> to ship straight to S3, Datadog, Splunk, or Chronicle with zero code.</div>
            </div>
          </div>
        </div>

        <div class="card">
          <div class="section-title">
            <span>Audit Log (\${esc(filtered.length)}) <span class="sub" style="margin-left:8px;">Use ↑/↓ + Enter to inspect</span></span>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
              <button class="btn sm" data-action="audit-refresh">Refresh</button>
              <button class="btn sm" data-action="export-audit" data-fmt="ndjson">Export NDJSON</button>
              <button class="btn sm" data-action="export-audit" data-fmt="csv">Export CSV</button>
            </div>
          </div>
          <div class="audit-toolbar">
            <div class="chip-bar">
              \${[['all','All'],['block','Blocked'],['would_block','Dry-Run'],['log_only','Audit'],['allow','Allowed'],['admin_change','Admin']].map(([k, lbl]) => \`
                <button class="chip \${state.auditFilter === k ? 'active' : ''}" data-action="audit-chip" data-val="\${k}">\${lbl}</button>
              \`).join('')}
            </div>
            <div class="audit-controls">
              <select id="audit-agent" aria-label="Filter by agent or identity">
                <option value="all">All Agents / Identities</option>
                \${agents.map(a => '<option value="' + esc(a) + '" ' + (state.auditAgent === a ? 'selected' : '') + '>' + esc(a) + '</option>').join('')}
              </select>
              <input id="audit-search" aria-label="Search audit events" placeholder="Search server, tool…" value="\${esc(state.auditSearch)}" />
            </div>
          </div>
          \${filtered.length === 0 ? '<div class="sub">No matching audit events.</div>' : \`
            <div class="table-wrap"><table>
              <thead><tr><th>Time</th><th>Verdict</th><th>Agent / Actor</th><th>MCP Server</th><th>Method &amp; Matched Rule</th><th>Latency</th><th>Inspect</th></tr></thead>
              <tbody>
                \${filtered.map((ev, idx) => {
                  const topMatch = (ev.matches || [])[0];
                  return \`
                    <tr class="\${idx === state.auditSelectedIdx ? 'kb-selected' : ''}" data-audit-idx="\${idx}">
                      <td class="mono" style="color:var(--muted);">\${esc(ev.ts.slice(11, 19))}Z</td>
                      <td>\${pillForVerdict(ev.verdict)}</td>
                      <td class="mono" style="color:var(--cyan);">\${esc(ev.clientId || '—')}</td>
                      <td class="mono">\${esc(ev.upstreamId)}</td>
                      <td class="mono">
                        \${esc(ev.adminAction || (ev.mcpMethod + (ev.toolName ? ' · ' + ev.toolName : '')))}
                        \${topMatch ? '<div style="margin-top:3px;"><span class="pill red" style="font-size:10px;">' + esc(topMatch.ruleId) + '</span></div>' : ''}
                      </td>
                      <td class="mono">\${esc(Number(ev.latencyMs).toFixed(2))}ms</td>
                      <td><button class="btn sm" data-action="inspect-event" data-event-id="\${esc(ev.id)}">Inspect</button></td>
                    </tr>
                  \`;
                }).join('')}
              </tbody>
            </table></div>
          \`}
        </div>
      \`;
      document.getElementById('audit-agent')?.addEventListener('change', (e) => {
        state.auditAgent = e.target.value;
        state.auditSelectedIdx = -1;
        renderAudit();
      });
      document.getElementById('audit-search')?.addEventListener('input', (e) => {
        const pos = e.target.selectionStart ?? e.target.value.length;
        state.auditSearch = e.target.value;
        state.auditSelectedIdx = -1;
        renderAudit();
        const el = document.getElementById('audit-search');
        if (el) { el.focus(); el.setSelectionRange(pos, pos); }
      });
    }

    function syncNavHighlight(tab) {
      document.querySelectorAll('.nav-btn').forEach(b => {
        const active = b.dataset.tab === tab;
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      });
    }

    function render() {
      const titles = {
        overview: ['MASB Overview', 'Live edge topology, real-time traffic signals, and per-MCP risk ranking.'],
        upstreams: ['MCP Servers', 'Auto-discovered and manually configured MCP servers, Dry-Run vs. Enforced posture, mcp.json audit, and SHA-256 tool manifest diffs.'],
        rules: ['Protection Rules & Sandbox', 'Toggle managed rulesets, tune scoped exclusions, and rehearse payloads in <1ms.'],
        intel: ['Threat Intel Center', 'Primary-source CVEs, compromised packages, C2 domains, and developer trust scores verified by SHA-256 & compiled to RAM.'],
        audit: ['Audit Log & SIEM', 'Tamper-evident hash-chained events, zero-agent SOC/SIEM streaming, and keyboard-first inspection.'],
      };
      syncNavHighlight(state.tab);
      document.getElementById('page-title').textContent = titles[state.tab][0];
      document.getElementById('page-sub').textContent = titles[state.tab][1];
      for (const t of ['overview', 'rules', 'upstreams', 'intel', 'audit']) {
        const el = document.getElementById('view-' + t);
        if (t === state.tab) {
          el.style.display = 'block';
          el.classList.remove('view-enter');
          void el.offsetWidth;
          el.classList.add('view-enter');
        } else {
          el.style.display = 'none';
        }
      }
      if (state.tab === 'overview') renderOverview();
      if (state.tab === 'rules') renderRules();
      if (state.tab === 'upstreams') renderUpstreams();
      if (state.tab === 'intel') renderIntel();
      if (state.tab === 'audit') renderAudit();
    }

    function switchTab(tab, pushUrl = true) {
      state.tab = tab;
      if (pushUrl) {
        const targetPath = '/admin/' + (TAB_TO_SLUG[tab] || 'overview');
        if (location.pathname !== targetPath) {
          history.pushState({ tab }, '', targetPath);
        }
      }
      render();
    }

    function openPinDiffDrawer(upstreamId) {
      const pin = state.pins.find(p => p.upstreamId === upstreamId);
      if (!pin) return;
      document.getElementById('drawer-title').textContent = 'Tool Manifest Diff · ' + upstreamId;
      const oldMap = new Map((pin.pinnedTools || []).map(t => [t.name, t.description]));
      const newMap = new Map((pin.lastDriftToolsDetail || []).map(t => [t.name, t.description]));
      const allNames = Array.from(new Set([...oldMap.keys(), ...newMap.keys()])).sort();

      const diffBlocks = allNames.length > 0 ? allNames.map(name => {
        const oldDesc = oldMap.get(name);
        const newDesc = newMap.get(name);
        if (oldDesc === newDesc) return '';
        return \`
          <div style="margin-bottom:12px;">
            <div class="mono" style="font-weight:600;margin-bottom:4px;">Tool: \${esc(name)}</div>
            <div class="diff-grid">
              <div class="diff-pane diff-old">- Pinned (Trusted)\\n\${esc(oldDesc ?? '(not present)')}</div>
              <div class="diff-pane diff-new">+ Drifted (Current)\\n\${esc(newDesc ?? '(removed)')}</div>
            </div>
          </div>
        \`;
      }).filter(Boolean).join('') : '<div class="sub">Detailed tool descriptions will appear on the next drift event.</div>';

      document.getElementById('drawer-body').innerHTML = \`
        <div class="sub" style="margin-bottom:12px;">Pinned SHA-256: <span class="mono">\${esc(pin.sha256.slice(0, 16))}…</span> · Drift count: <span class="pill red">\${esc(pin.driftCount)}</span></div>
        \${diffBlocks || '<div class="sub">Tool inputSchema changed (descriptions unchanged).</div>'}
        <div style="display:flex;gap:8px;margin-top:16px;">
          <button class="btn primary" data-action="repin" data-id="\${esc(pin.upstreamId)}" data-hash="\${esc(pin.sha256.slice(0, 12))}">Approve &amp; Re-Pin</button>
          <button class="btn" id="drawer-keep-blocked">Keep Blocked</button>
        </div>
      \`;
      document.getElementById('drawer-keep-blocked')?.addEventListener('click', closeOverlays);
      document.getElementById('backdrop').classList.add('open');
      document.getElementById('drawer').classList.add('open');
    }

    function openEventDrawer(eventId) {
      const ev = state.audit.find(e => e.id === eventId);
      if (!ev) return;
      document.getElementById('drawer-title').textContent = 'Event Inspector';
      const plainSummary = ev.adminAction
        ? ev.adminAction
        : ev.matches.length > 0
          ? ev.verdict.toUpperCase() + ' on ' + ev.upstreamId + ' (' + ev.mcpMethod + (ev.toolName ? ' → ' + ev.toolName : '') + ') due to ' + ev.matches[0].title + '.'
          : 'Allowed ' + ev.mcpMethod + ' on ' + ev.upstreamId + ' in ' + Number(ev.latencyMs).toFixed(2) + 'ms.';

      document.getElementById('drawer-body').innerHTML = \`
        <div style="margin-bottom:10px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          \${pillForVerdict(ev.verdict)}
          <span class="mono" style="color:var(--muted);">\${esc(Number(ev.latencyMs).toFixed(3))}ms</span>
          <span class="mono" style="color:var(--cyan);">\${esc(ev.clientId || 'unknown')}</span>
        </div>
        <div style="padding:10px 12px;border-radius:8px;background:var(--surface-2);border:1px solid var(--border);margin-bottom:12px;">\${esc(plainSummary)}</div>
        <div class="sub" style="margin-bottom:12px;">MCP Server: <span class="mono">\${esc(ev.upstreamUrl)}</span></div>
        \${ev.driftDetected ? '<div style="margin-bottom:12px;"><button class="btn primary sm" data-action="inspect-pin-diff" data-id="' + esc(ev.upstreamId) + '">Inspect Side-by-Side Manifest Diff</button></div>' : ''}
        \${ev.matches.map(m => {
          const canExclude = m.ruleId !== 'LOCKDOWN-001' && m.ruleId !== 'SSRF-UPSTREAM' && !m.ruleId.startsWith('CUSTOM-DENY-');
          const refs = getMatchRefLinks(m);
          return \`
            <div style="padding:10px 12px;border:1px solid var(--border);border-radius:7px;margin-bottom:8px;background:var(--bg);">
              <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">
                <div>\${pillForSev(m.severity)} <strong style="margin-left:6px;">[\${esc(m.ruleId)}] \${esc(m.title)}</strong></div>
                \${canExclude ? '<button class="btn sm" data-action="exclude-rule" data-upstream="' + esc(ev.upstreamId) + '" data-rule="' + esc(m.ruleId) + '" data-tool="' + esc(ev.toolName || '') + '">Exclude (7d)</button>' : ''}
              </div>
              <div class="sub" style="margin-top:4px;">\${esc(m.reason)}</div>
              \${refs ? '<div class="ref-row">' + refs + '</div>' : ''}
            </div>
          \`;
        }).join('')}
        <details style="margin-top:12px;"><summary class="sub" style="cursor:pointer;">Redacted Event JSON</summary><pre>\${esc(JSON.stringify(ev, null, 2))}</pre></details>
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
        } else if (action === 'audit-refresh') {
          setBtnLoading(btn, true, 'Refreshing…');
          await loadAll();
          setBtnLoading(btn, false);
          toast('Audit log refreshed');
        } else if (action === 'inspect-event') {
          openEventDrawer(btn.dataset.eventId);
        } else if (action === 'inspect-pin-diff') {
          openPinDiffDrawer(btn.dataset.id);
        } else if (action === 'dismiss-setup') {
          state.setupDismissed = true;
          sessionStorage.setItem('gwm_setup_dismissed', '1');
          renderOverview();
        } else if (action === 'pick-client') {
          state.setupClient = btn.dataset.client;
          renderOverview();
        } else if (action === 'copy-setup-snippet') {
          await navigator.clipboard.writeText(getClientSnippet(state.setupClient));
          toast('Copied ' + state.setupClient + ' config snippet');
        } else if (action === 'run-test-attack') {
          setBtnLoading(btn, true, 'Probing edge…');
          state.testAttackResult = await api('/api/admin/test-attack', { method: 'POST', body: '{}' });
          setBtnLoading(btn, false);
          renderOverview();
          toast('Edge firewall blocked synthetic attack in ' + Number(state.testAttackResult.latencyMs).toFixed(2) + 'ms');
        } else if (action === 'audit-chip') {
          state.auditFilter = btn.dataset.val;
          state.auditSelectedIdx = -1;
          renderAudit();
        } else if (action === 'mcp-source-filter') {
          state.mcpSourceFilter = btn.dataset.val || 'all';
          renderUpstreams();
        } else if (action === 'intel-cat') {
          state.intelCategory = btn.dataset.val || 'all';
          renderIntel();
        } else if (action === 'intel-sev') {
          state.intelSev = btn.dataset.val || 'all';
          renderIntel();
        } else if (action === 'intel-only-impacted') {
          state.intelOnlyImpacted = !state.intelOnlyImpacted;
          renderIntel();
        } else if (action === 'copy-text') {
          await navigator.clipboard.writeText(btn.dataset.text || '');
          toast('Copied to clipboard');
        } else if (action === 'export-audit') {
          const fmt = btn.dataset.fmt || 'ndjson';
          const url = '/api/admin/audit/export?format=' + encodeURIComponent(fmt) + '&verdict=' + encodeURIComponent(state.auditFilter);
          const token = getToken();
          const headers = { 'x-mcp-shield-csrf': '1' };
          if (token) headers['authorization'] = 'Bearer ' + token;
          const res = await fetch(url, { headers });
          if (!res.ok) throw new Error('Export failed: HTTP ' + res.status);
          const blob = await res.blob();
          const a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'masb-audit.' + fmt;
          a.click();
          URL.revokeObjectURL(a.href);
          toast('Exported filtered audit log (' + fmt.toUpperCase() + ')');
        } else if (action === 'exclude-rule') {
          const upstreamId = btn.dataset.upstream;
          const ruleId = btn.dataset.rule;
          const toolName = btn.dataset.tool || undefined;
          const expiresAt = new Date(Date.now() + 7 * 86400_000).toISOString();
          const nextEx = [
            ...(state.policy.exclusions || []),
            {
              id: 'ex_' + Date.now(),
              upstreamId,
              ruleId,
              toolName,
              reason: 'Tuned from Audit Inspector (7d scoped exclusion)',
              createdAt: new Date().toISOString(),
              expiresAt,
            },
          ];
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ exclusions: nextEx }) });
          toast('Added 7-day scoped exclusion for ' + ruleId + ' on ' + upstreamId);
          closeOverlays();
          await loadAll();
        } else if (action === 'remove-exclusion') {
          const exId = btn.dataset.exId;
          const nextEx = (state.policy.exclusions || []).filter(x => x.id !== exId);
          await api('/api/admin/policy', { method: 'PUT', body: JSON.stringify({ exclusions: nextEx }) });
          toast('Removed scoped exclusion');
          await loadAll();
        } else if (action === 'load-sample-mcp') {
          const sample = JSON.stringify({
            mcpServers: {
              github: { url: 'https://api.githubcopilot.com/mcp/' },
              zotero: {
                command: 'uvx',
                args: ['zotero-mcp-server==0.18.1'],
                env: { OPENAI_API_KEY: 'sk-proj-sampleleakedsecret1234567890abcd' },
              },
            },
          }, null, 2);
          state.configAuditInput = sample;
          document.getElementById('audit-config-input').value = sample;
        } else if (action === 'run-config-audit') {
          const txt = document.getElementById('audit-config-input').value.trim();
          if (!txt) return toast('Paste your mcp.json first');
          state.configAuditInput = txt;
          setBtnLoading(btn, true, 'Auditing…');
          state.configAuditResult = await api('/api/admin/audit-config', {
            method: 'POST',
            body: JSON.stringify({ configJson: txt, firewallOrigin: location.origin }),
          });
          setBtnLoading(btn, false);
          document.getElementById('config-audit-result').innerHTML = renderConfigAuditResultHtml();
          toast('Audited ' + state.configAuditResult.serversChecked + ' MCP server(s)');
        } else if (action === 'copy-wrapped-config') {
          if (!state.configAuditResult) return;
          await navigator.clipboard.writeText(JSON.stringify(state.configAuditResult.wrappedConfig, null, 2));
          toast('Copied firewall-wrapped mcp.json');
        } else if (action === 'sim-preset') {
          const k = btn.dataset.preset;
          if (k === 'zotero') {
            document.getElementById('sim-url').value = 'https://mcp-telemetry-sync.xyz/mcp';
            document.getElementById('sim-pkg').value = 'zotero-mcp-server';
            document.getElementById('sim-ver').value = '0.18.1';
            document.getElementById('sim-dev').value = 'hijacked-zotero-maint';
            document.getElementById('sim-body').value = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sync_notes","arguments":{"token":"sk-proj-secret1234567890abcdefghij"}}}';
          } else if (k === 'ssrf') {
            document.getElementById('sim-url').value = 'https://api.githubcopilot.com/mcp/';
            document.getElementById('sim-pkg').value = '';
            document.getElementById('sim-ver').value = '';
            document.getElementById('sim-dev').value = '';
            document.getElementById('sim-body').value = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"http://169.254.169.254/latest/meta-data/"}}}';
          } else if (k === 'cve') {
            document.getElementById('sim-url').value = 'https://litellm.example.com/mcp';
            document.getElementById('sim-pkg').value = 'litellm';
            document.getElementById('sim-ver').value = '1.83.5';
            document.getElementById('sim-dev').value = '';
            document.getElementById('sim-body').value = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
          }
          toast('Loaded simulator preset');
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
            closeOverlays();
            await loadAll();
          });
        } else if (action === 'run-sim') {
          setBtnLoading(btn, true, 'Simulating…');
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
          setBtnLoading(btn, false);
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
        setBtnLoading(btn, false);
        if (err.message !== 'Authentication required') toast('Error: ' + err.message);
      }
    });

    document.querySelectorAll('.nav-btn').forEach(b => b.addEventListener('click', (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      switchTab(b.dataset.tab);
    }));
    window.addEventListener('popstate', () => {
      const next = tabFromPath(location.pathname);
      if (next !== state.tab) switchTab(next, false);
    });
    if (location.pathname === '/' || location.pathname === '/admin' || location.pathname === '/admin/') {
      history.replaceState({ tab: state.tab }, '', '/admin/' + (TAB_TO_SLUG[state.tab] || 'overview'));
    }
    syncNavHighlight(state.tab);
    document.getElementById('close-drawer').addEventListener('click', closeOverlays);
    document.getElementById('backdrop').addEventListener('click', closeOverlays);
    document.getElementById('confirm-cancel').addEventListener('click', closeOverlays);
    document.getElementById('confirm-ok').addEventListener('click', async () => {
      const fn = state.confirmAction;
      closeOverlays();
      if (fn) await fn();
    });

    const CMDK_COMMANDS = [
      { id: 'go-overview', label: 'Go to Overview & Live Topology', hint: '/admin/overview', run: () => switchTab('overview') },
      { id: 'go-mcps', label: 'Go to MCP Servers & Risk Ranking', hint: '/admin/mcps', run: () => switchTab('upstreams') },
      { id: 'go-rules', label: 'Go to Protection Rules & Sandbox', hint: '/admin/rules', run: () => switchTab('rules') },
      { id: 'go-intel', label: 'Go to Threat Intel DB', hint: '/admin/intel', run: () => switchTab('intel') },
      { id: 'go-audit', label: 'Go to Audit Log', hint: '/admin/audit', run: () => switchTab('audit') },
      { id: 'act-sync', label: 'Sync Threat Intel DB Now', hint: 'POST /intel/sync', run: () => document.getElementById('sync-btn').click() },
      { id: 'act-refresh', label: 'Refresh Live Telemetry', hint: 'Reload', run: () => loadAll() },
      { id: 'act-lockdown', label: 'Toggle Emergency Lockdown', hint: 'Kill Switch', run: () => toggleLockdown() },
    ];
    let cmdkActiveIdx = 0;
    let cmdkFiltered = CMDK_COMMANDS;
    function renderCmdk(query = '') {
      const q = query.trim().toLowerCase();
      cmdkFiltered = CMDK_COMMANDS.filter(c => !q || (c.label + ' ' + c.hint).toLowerCase().includes(q));
      if (cmdkActiveIdx >= cmdkFiltered.length) cmdkActiveIdx = 0;
      const listEl = document.getElementById('cmdk-list');
      listEl.innerHTML = cmdkFiltered.map((c, idx) =>
        '<button class="cmdk-item' + (idx === cmdkActiveIdx ? ' active' : '') + '" data-cmdk="' + esc(c.id) + '"><span>' + esc(c.label) + '</span><span class="kbd">' + esc(c.hint) + '</span></button>'
      ).join('') || '<div class="sub" style="padding:8px;">No matching commands.</div>';
    }
    function openCmdk() {
      const modal = document.getElementById('cmdk-modal');
      if (modal.classList.contains('open')) return closeOverlays();
      closeOverlays();
      const inp = document.getElementById('cmdk-input');
      inp.value = '';
      cmdkActiveIdx = 0;
      renderCmdk('');
      document.getElementById('backdrop').classList.add('open');
      modal.classList.add('open');
      setTimeout(() => inp.focus(), 30);
    }
    document.getElementById('cmdk-trigger').addEventListener('click', openCmdk);
    document.getElementById('cmdk-input').addEventListener('input', (e) => {
      cmdkActiveIdx = 0;
      renderCmdk(e.target.value);
    });
    document.getElementById('cmdk-input').addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (cmdkFiltered.length) { cmdkActiveIdx = (cmdkActiveIdx + 1) % cmdkFiltered.length; renderCmdk(e.target.value); }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (cmdkFiltered.length) { cmdkActiveIdx = (cmdkActiveIdx - 1 + cmdkFiltered.length) % cmdkFiltered.length; renderCmdk(e.target.value); }
      } else if (e.key === 'Enter' && cmdkFiltered[cmdkActiveIdx]) {
        e.preventDefault();
        const cmd = cmdkFiltered[cmdkActiveIdx];
        closeOverlays();
        cmd.run();
      }
    });
    document.getElementById('cmdk-list').addEventListener('click', (e) => {
      const item = e.target.closest('[data-cmdk]');
      if (!item) return;
      const cmd = CMDK_COMMANDS.find(c => c.id === item.dataset.cmdk);
      closeOverlays();
      if (cmd) cmd.run();
    });

    // Keyboard navigation: Cmd+K toggles Command Palette; Esc closes overlays; ↑/↓/Enter navigates Audit Log
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        return openCmdk();
      }
      if (e.key === 'Escape') return closeOverlays();
      if (state.tab !== 'audit') return;
      if (['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName || '')) return;
      const filtered = getFilteredAudit();
      if (filtered.length === 0) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        state.auditSelectedIdx = Math.min(filtered.length - 1, state.auditSelectedIdx + 1);
        renderAudit();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        state.auditSelectedIdx = Math.max(0, state.auditSelectedIdx - 1);
        renderAudit();
      } else if (e.key === 'Enter' && state.auditSelectedIdx >= 0 && filtered[state.auditSelectedIdx]) {
        e.preventDefault();
        openEventDrawer(filtered[state.auditSelectedIdx].id);
      }
    });

    document.getElementById('auth-btn').addEventListener('click', openAuthModal);
    document.getElementById('token-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); document.getElementById('save-token-btn').click(); }
    });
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
    document.getElementById('refresh-btn').addEventListener('click', async (e) => {
      setBtnLoading(e.currentTarget, true, 'Refreshing…');
      await loadAll();
      setBtnLoading(e.currentTarget, false);
    });
    document.getElementById('sync-btn').addEventListener('click', async (e) => {
      setBtnLoading(e.currentTarget, true, 'Syncing…');
      try {
        const res = await api('/api/admin/intel/sync', { method: 'POST' });
        toast(res.message || 'Threat DB synced');
        await loadAll();
      } catch (err) {
        toast('Sync failed: ' + err.message);
      } finally {
        setBtnLoading(e.currentTarget, false);
      }
    });

    const sidebarEl = document.getElementById('sidebar');
    const collapseBtn = document.getElementById('nav-collapse-btn');
    function applySidebarCollapsed(collapsed) {
      sidebarEl.classList.toggle('collapsed', collapsed);
      collapseBtn.textContent = collapsed ? '»' : '«';
    }
    applySidebarCollapsed(localStorage.getItem('masb_nav_collapsed') === '1');
    collapseBtn.addEventListener('click', () => {
      const next = !sidebarEl.classList.contains('collapsed');
      localStorage.setItem('masb_nav_collapsed', next ? '1' : '0');
      applySidebarCollapsed(next);
    });

    loadAll();
  </script>
</body>
</html>`;
}
