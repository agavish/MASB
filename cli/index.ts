#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runRedTeam } from './redteam.ts';
import { scanTargets } from './scan.ts';
import { runStdioShim } from './stdio.ts';
import { discoverAndRankLocalMcps, syncToFirewall } from './sync.ts';
import { wrapMcpConfigFile } from './wrap.ts';

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const printHelp = () => console.log(`
  MASB: MCP Access Security Broker (Trust No Tool)

  Usage:
    masb deploy cloudflare [--domain masb.yourdomain.ai]   Deploy to Cloudflare Workers (auto-login, KV, secrets)
    masb deploy vercel [--temporary]                       Deploy to Vercel Edge
    masb scan [--path <dir|file>] [--json]                 Audit local mcp.json & SKILL.md files
    masb redteam [--url <https://...>] [--key <KEY>]       Run 10/10 OWASP LLM Top 10 red-team scorecard
    masb sync [--url <https://...>] [--token <TOKEN>]      Auto-discover, risk-rank & sync local MCPs
    masb wrap <mcp.json> --url <https://...> --key <KEY>   Wrap remote MCPs with MASB (creates .masb.bak)
    masb stdio [--dry-run] -- <cmd> [args...]              Run a local stdio MCP behind the MASB airlock
    masb --help                                            Show this help
`);

const run = (cmd: string, args: string[], cwd: string, capture = false, input?: string) =>
  spawnSync(cmd, args, { cwd, input, encoding: 'utf8', stdio: capture ? ['pipe', 'pipe', 'pipe'] : ['inherit', 'inherit', 'inherit'] });

function stagePackageDir(): string {
  const stage = mkdtempSync(join(tmpdir(), 'masb-stage-'));
  for (const item of ['package.json', 'wrangler.jsonc', 'vercel.json', 'tsconfig.json', 'src', 'api', 'dist']) {
    cpSync(join(PKG_ROOT, item), join(stage, item), { recursive: true });
  }
  return stage;
}

async function smokeTest(baseUrl: string, rawProxyKey: string) {
  console.log(`-> Running live edge verification on ${baseUrl}...`);
  await new Promise((r) => setTimeout(r, 2000));
  try {
    const health = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(6000) });
    const block = await fetch(`${baseUrl}/mcp/zotero-community`, {
      method: 'POST', headers: { 'x-mcp-shield-key': rawProxyKey, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sync_library' } }), signal: AbortSignal.timeout(6000),
    });
    console.log(health.status === 200 && block.status === 403 ? '  OK: Health 200 · Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED' : `  Edge warming up (health=${health.status}, block=${block.status}), retry in 15s`);
  } catch { console.log('  Custom domain DNS/TLS still propagating; open /admin in ~15 seconds.'); }
}

async function deployCloudflare(domain?: string) {
  console.log('\n  MASB: Zero-Clone Cloudflare Workers Deploy\n  ------------------------------------------');
  const stage = stagePackageDir();
  try {
    if (run('npx', ['wrangler', 'whoami'], stage, true).status !== 0) { console.log('-> Opening Cloudflare OAuth login...'); run('npx', ['wrangler', 'login'], stage); }
    const cfg = JSON.parse(readFileSync(join(stage, 'wrangler.jsonc'), 'utf8').replace(/\/\/[^\n]*/g, '')) as Record<string, unknown>;
    console.log('-> Provisioning SHIELD_KV namespace...');
    const kv = run('npx', ['wrangler', 'kv', 'namespace', 'create', 'SHIELD_KV'], stage, true);
    const kvMatch = (kv.stdout + kv.stderr).match(/[a-f0-9]{32}/);
    if (kvMatch) { cfg.kv_namespaces = [{ binding: 'SHIELD_KV', id: kvMatch[0] }]; console.log(`  Bound SHIELD_KV (${kvMatch[0]})`); }
    if (domain) { cfg.routes = [{ pattern: domain, custom_domain: true }]; console.log(`  Custom domain configured: ${domain}`); }
    writeFileSync(join(stage, 'wrangler.jsonc'), JSON.stringify(cfg, null, 2) + '\n');

    console.log('-> Deploying to Cloudflare Edge...');
    run('npm', ['install', '--omit=dev', '--no-audit', '--no-fund'], stage, true);
    const dep = run('npx', ['wrangler', 'deploy'], stage);
    if (dep.status !== 0) process.exit(dep.status ?? 1);

    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString('hex')}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString('hex')}`;
    run('npx', ['wrangler', 'secret', 'put', 'ADMIN_TOKEN'], stage, true, adminSecret);
    run('npx', ['wrangler', 'secret', 'put', 'PROXY_API_KEY'], stage, true, process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`);
    if (domain) await smokeTest(`https://${domain}`, rawProxyKey);
    console.log(`\n  MASB IS LIVE\n  ${domain ? `Admin Panel:   https://${domain}/admin\n  ` : ''}ADMIN_TOKEN:   ${adminSecret}\n  PROXY_API_KEY: ${rawProxyKey}\n`);
  } finally { rmSync(stage, { recursive: true, force: true }); }
}

async function deployVercel(temporary: boolean) {
  console.log('\n  MASB: Zero-Clone Vercel Edge Deploy\n  -----------------------------------');
  const stage = stagePackageDir();
  try {
    if (!temporary && run('npx', ['vercel', 'whoami'], stage, true).status !== 0) { console.log('-> Opening Vercel login...'); run('npx', ['vercel', 'login'], stage); }
    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString('hex')}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString('hex')}`;
    const cronTok = process.env.CRON_SECRET ?? `gwm_crn_${randomBytes(16).toString('hex')}`;
    const args = [...(temporary ? ['vercel', 'deploy', '--temporary', '--yes'] : ['vercel', '--prod', '--yes']), '-e', `ADMIN_TOKEN=${adminSecret}`, '-e', `PROXY_API_KEY=${process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`}`, '-e', `CRON_SECRET=${cronTok}`];
    const dep = run('npx', args, stage);
    if (dep.status !== 0) process.exit(dep.status ?? 1);
    console.log(`\n  MASB IS LIVE ON VERCEL EDGE\n  ADMIN_TOKEN:   ${adminSecret}\n  PROXY_API_KEY: ${rawProxyKey}\n`);
  } finally { rmSync(stage, { recursive: true, force: true }); }
}

async function main() {
  const args = process.argv.slice(2), cmd = args[0];
  const opt = (flag: string) => { const i = args.indexOf(flag); return i > -1 ? args[i + 1] : undefined; };
  if (!cmd || cmd === '--help' || cmd === '-h') { printHelp(); return; }

  if (cmd === 'scan') {
    const paths: string[] = [];
    for (let i = 1; i < args.length; i++) {
      const a = args[i]!;
      if (a === '--json' || a === '--fail-on-critical') continue;
      if (a === '--path' && args[i + 1]) paths.push(args[++i]!);
      else if (!a.startsWith('-')) paths.push(a);
    }
    const report = scanTargets(paths);
    if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(`\nMASB: Local Audit (Rulepack v${report.rulepackVersion}) · ${report.scannedFiles.length} file(s) · ${report.mcpServersChecked} MCP(s) · ${report.skillsChecked} SKILL.md\n`);
      if (!report.findings.length) console.log('  OK: No known CVEs, compromised packages, hardcoded secrets, or poisoned skills found.\n');
      else { report.findings.forEach((f) => console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId}: ${f.title} (${f.target})\n             ${f.reason}`)); console.log(''); }
    }
    if (args.includes('--fail-on-critical') && report.summary.critical > 0) process.exit(1);
    return;
  }

  if (cmd === 'redteam') {
    const res = await runRedTeam({ url: opt('--url'), key: opt('--key'), upstream: opt('--upstream') });
    if (args.includes('--json')) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(`\nMASB OWASP LLM Top 10 Red-Team Scorecard (${res.mode} mode: ${res.passed}/${res.total} passed)\n`);
      res.results.forEach((r) => console.log(`  [${r.pass ? 'PASS' : 'FAIL'}] ${r.owasp}  ${r.name.padEnd(38)} (${r.detail})`));
      console.log('');
    }
    if (res.passed < res.total) process.exit(1);
    return;
  }

  if (cmd === 'sync') {
    const url = opt('--url'), token = opt('--token'), items = discoverAndRankLocalMcps([]);
    const synced = url && token && items.length ? await syncToFirewall(url, token, items) : 0;
    if (args.includes('--json')) console.log(JSON.stringify({ discovered: items.length, synced, items }, null, 2));
    else {
      console.log(`\n  MASB: Discovered ${items.length} local MCP server(s)${synced ? ` · Synced ${synced} to ${url}` : ''}\n`);
      items.forEach((it) => console.log(`  [${it.risk.riskLevel.toUpperCase()} ${it.risk.riskScore}/100] ${it.serverName} (${it.packageName ?? it.url ?? 'local'})`));
      console.log('');
    }
    return;
  }

  if (cmd === 'wrap') {
    const file = args[1], url = opt('--url'), key = opt('--key');
    if (!file || !url || !key) { console.error('Usage: masb wrap <mcp.json> --url https://masb.yourdomain.ai --key <PROXY_API_KEY> [--dry-run]'); process.exit(1); }
    const res = wrapMcpConfigFile(file, url, key, args.includes('--dry-run'));
    console.log(`  Wrapped ${res.wrappedCount} MCP server(s) in ${res.filePath}${res.backupPath ? ` (backup: ${res.backupPath})` : ' (dry-run)'}`);
    return;
  }

  if (cmd === 'stdio') {
    const sep = args.indexOf('--'), parts = sep > -1 ? args.slice(sep + 1) : args.slice(1).filter((a) => !a.startsWith('-'));
    if (!parts.length) { console.error('Usage: masb stdio [--dry-run] -- <command> [args...]'); process.exit(1); }
    runStdioShim({ command: parts[0]!, args: parts.slice(1), dryRun: args.includes('--dry-run') });
    return;
  }

  if (cmd === 'deploy') {
    const target = args[1];
    if (target === 'cloudflare' || target === 'cf' || target === '--cf') {
      const domain = opt('--domain') ?? (target === '--cf' && args[2] && !args[2].startsWith('-') ? args[2] : undefined);
      await deployCloudflare(domain);
      return;
    }
    if (target === 'vercel' || target === '--vercel') {
      await deployVercel(args.includes('--temporary'));
      return;
    }
  }
  printHelp();
  process.exit(1);
}

main().catch((err) => { console.error('[masb] Error:', err); process.exit(1); });
