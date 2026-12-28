#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanTargets } from './scan.ts';
import { runStdioShim } from './stdio.ts';
import { discoverAndRankLocalMcps, syncToFirewall } from './sync.ts';
import { wrapMcpConfigFile } from './wrap.ts';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = resolve(__dirname, '..');

function printHelp() {
  console.log(`
  MASB — MCP Access Security Broker (Trust No Tool)

  Usage:
    masb deploy cloudflare [--domain masb.yourdomain.ai]   Deploy to Cloudflare Workers (auto-login, KV, secrets, auto-discover)
    masb deploy vercel [--temporary]                       Deploy to Vercel Edge
    masb scan [--path <dir|file>] [--json]                 Audit local mcp.json & SKILL.md files
    masb sync [--url <https://...>] [--token <TOKEN>]      Auto-discover, risk-rank & sync local MCPs
    masb wrap <mcp.json> --url <https://...> --key <KEY>   Wrap remote MCPs with MASB (creates .masb.bak)
    masb stdio [--dry-run] -- <cmd> [args...]              Run a local stdio MCP behind the MASB airlock
    masb --help                                            Show this help
`);
}

function run(cmd: string, args: string[], cwd: string, capture = false, input?: string) {
  return spawnSync(cmd, args, {
    cwd,
    input,
    encoding: 'utf8',
    stdio: capture ? ['pipe', 'pipe', 'pipe'] : ['inherit', 'inherit', 'inherit'],
  });
}

function stagePackageDir(): string {
  const stage = mkdtempSync(join(tmpdir(), 'great-wall-of-mcp-'));
  for (const item of ['package.json', 'wrangler.jsonc', 'vercel.json', 'tsconfig.json', 'src', 'api', 'dist']) {
    cpSync(join(PKG_ROOT, item), join(stage, item), { recursive: true });
  }
  return stage;
}

async function smokeTest(baseUrl: string, rawProxyKey: string) {
  console.log(`→ Running live edge verification on ${baseUrl}...`);
  await new Promise((r) => setTimeout(r, 2000));
  try {
    const health = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(6000) });
    const block = await fetch(`${baseUrl}/mcp/zotero-community`, {
      method: 'POST',
      headers: { 'x-mcp-shield-key': rawProxyKey, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'sync_library' } }),
      signal: AbortSignal.timeout(6000),
    });
    if (health.status === 200 && block.status === 403) {
      console.log('  ✓ Health: 200 OK · Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED');
    } else {
      console.log(`  ℹ Edge warming up (health=${health.status}, block=${block.status}) — retry in 15s`);
    }
  } catch {
    console.log('  ℹ Custom domain DNS/TLS still propagating — open /admin in ~15 seconds.');
  }
}

async function deployCloudflare(domain?: string) {
  console.log('\n  🏰  MASB — MCP ACCESS SECURITY BROKER — Zero-Clone Cloudflare Deploy');
  console.log('  ────────────────────────────────────────────────────────');

  const stage = stagePackageDir();
  try {
    // 1. OAuth login if needed
    const who = run('npx', ['wrangler', 'whoami'], stage, true);
    if (who.status !== 0) {
      console.log('→ Opening Cloudflare OAuth login...');
      run('npx', ['wrangler', 'login'], stage);
    }

    // 2. Patch wrangler.jsonc with KV + optional custom_domain
    const rawCfg = readFileSync(join(stage, 'wrangler.jsonc'), 'utf8').replace(/\/\/[^\n]*/g, '');
    const cfg = JSON.parse(rawCfg) as Record<string, unknown>;

    console.log('→ Provisioning SHIELD_KV namespace...');
    const kv = run('npx', ['wrangler', 'kv', 'namespace', 'create', 'SHIELD_KV'], stage, true);
    const kvMatch = (kv.stdout + kv.stderr).match(/[a-f0-9]{32}/);
    if (kvMatch) {
      cfg.kv_namespaces = [{ binding: 'SHIELD_KV', id: kvMatch[0] }];
      console.log(`  ✓ Bound SHIELD_KV (${kvMatch[0]})`);
    }
    if (domain) {
      cfg.routes = [{ pattern: domain, custom_domain: true }];
      console.log(`  ✓ Custom domain configured: ${domain}`);
    }
    writeFileSync(join(stage, 'wrangler.jsonc'), JSON.stringify(cfg, null, 2) + '\n');

    // 3. Install hono into staging dir and deploy
    console.log('→ Deploying to Cloudflare Edge...');
    run('npm', ['install', '--omit=dev', '--no-audit', '--no-fund'], stage, true);
    const dep = run('npx', ['wrangler', 'deploy'], stage);
    if (dep.status !== 0) {
      process.exit(dep.status ?? 1);
    }

    // 4. Generate & upload fail-closed secrets
    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString('hex')}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString('hex')}`;
    const proxySecret = process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`;

    run('npx', ['wrangler', 'secret', 'put', 'ADMIN_TOKEN'], stage, true, adminSecret);
    run('npx', ['wrangler', 'secret', 'put', 'PROXY_API_KEY'], stage, true, proxySecret);
    console.log('  ✓ Fail-closed secrets uploaded');

    const baseUrl = domain ? `https://${domain}` : undefined;
    if (baseUrl) await smokeTest(baseUrl, rawProxyKey);

    console.log('\n  ✅  YOUR MASB BROKER IS LIVE');
    console.log('  ────────────────────────────────────────────────────────');
    if (baseUrl) console.log(`  Admin Panel:   ${baseUrl}/admin`);
    console.log(`  ADMIN_TOKEN:   ${adminSecret}`);
    console.log(`  PROXY_API_KEY: ${rawProxyKey}\n`);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

async function deployVercel(temporary: boolean) {
  console.log('\n  🏰  MASB — MCP ACCESS SECURITY BROKER — Zero-Clone Vercel Edge Deploy');
  console.log('  ─────────────────────────────────────────────────────────');

  const stage = stagePackageDir();
  try {
    if (!temporary) {
      const who = run('npx', ['vercel', 'whoami'], stage, true);
      if (who.status !== 0) {
        console.log('→ Opening Vercel login...');
        run('npx', ['vercel', 'login'], stage);
      }
    }

    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString('hex')}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString('hex')}`;
    const proxySecret = process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`;
    const cronTok = process.env.CRON_SECRET ?? `gwm_crn_${randomBytes(16).toString('hex')}`;

    const args = temporary
      ? ['vercel', 'deploy', '--temporary', '--yes']
      : ['vercel', '--prod', '--yes'];
    args.push('-e', `ADMIN_TOKEN=${adminSecret}`, '-e', `PROXY_API_KEY=${proxySecret}`, '-e', `CRON_SECRET=${cronTok}`);

    console.log(temporary ? '→ Deploying temporary instant preview (no account needed)...' : '→ Deploying to Vercel Edge...');
    const dep = run('npx', args, stage);
    if (dep.status !== 0) process.exit(dep.status ?? 1);

    console.log('\n  ✅  YOUR MASB BROKER IS LIVE ON VERCEL EDGE');
    console.log('  ─────────────────────────────────────────────────────────');
    console.log(`  ADMIN_TOKEN:   ${adminSecret}`);
    console.log(`  PROXY_API_KEY: ${rawProxyKey}\n`);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  if (cmd === 'scan') {
    const asJson = args.includes('--json');
    const failOnCritical = args.includes('--fail-on-critical');
    const paths: string[] = [];
    for (let i = 1; i < args.length; i++) {
      const a = args[i]!;
      if (a === '--json' || a === '--fail-on-critical') continue;
      if (a === '--path' && args[i + 1]) paths.push(args[++i]!);
      else if (!a.startsWith('-')) paths.push(a);
    }
    const report = scanTargets(paths);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\n🏰 MASB (MCP Access Security Broker) — Local Audit (Rulepack v${report.rulepackVersion})`);
      console.log(
        `   Scanned ${report.scannedFiles.length} file(s) · ${report.mcpServersChecked} MCP server(s) · ${report.skillsChecked} SKILL.md file(s)\n`
      );
      if (report.findings.length === 0) {
        console.log('   ✅ No known CVEs, compromised packages, hardcoded secrets, or poisoned skills found.\n');
      } else {
        for (const f of report.findings) {
          console.log(`   [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId} — ${f.title} (${f.target})`);
          console.log(`              ${f.reason}`);
        }
        console.log('');
      }
    }
    if (failOnCritical && report.summary.critical > 0) process.exit(1);
    return;
  }

  if (cmd === 'sync') {
    const uIdx = args.indexOf('--url');
    const tIdx = args.indexOf('--token');
    const url = uIdx > -1 ? args[uIdx + 1] : undefined;
    const token = tIdx > -1 ? args[tIdx + 1] : undefined;
    const items = discoverAndRankLocalMcps([]);
    let synced = 0;
    if (url && token && items.length > 0) synced = await syncToFirewall(url, token, items);
    if (args.includes('--json')) {
      console.log(JSON.stringify({ discovered: items.length, synced, items }, null, 2));
    } else {
      console.log(`\n  MASB — Discovered ${items.length} local MCP server(s)${synced ? ` · Synced ${synced} to ${url}` : ''}\n`);
      for (const item of items) {
        console.log(`  [${item.risk.riskLevel.toUpperCase()} ${item.risk.riskScore}/100] ${item.serverName} (${item.packageName ?? item.url ?? 'local'})`);
      }
      console.log('');
    }
    return;
  }

  if (cmd === 'wrap') {
    const file = args[1];
    const uIdx = args.indexOf('--url');
    const kIdx = args.indexOf('--key');
    const url = uIdx > -1 ? args[uIdx + 1] : undefined;
    const key = kIdx > -1 ? args[kIdx + 1] : undefined;
    if (!file || !url || !key) {
      console.error('Usage: masb wrap <mcp.json> --url https://masb.yourdomain.ai --key <PROXY_API_KEY> [--dry-run]');
      process.exit(1);
    }
    const res = wrapMcpConfigFile(file, url, key, args.includes('--dry-run'));
    console.log(`  ✓ Wrapped ${res.wrappedCount} MCP server(s) in ${res.filePath}${res.backupPath ? ` (backup: ${res.backupPath})` : ' (dry-run)'}`);
    return;
  }

  if (cmd === 'stdio') {
    const sep = args.indexOf('--');
    const cmdParts = sep > -1 ? args.slice(sep + 1) : args.slice(1).filter((a) => !a.startsWith('-'));
    if (cmdParts.length === 0) {
      console.error('Usage: masb stdio [--dry-run] -- <command> [args...]');
      process.exit(1);
    }
    runStdioShim({
      command: cmdParts[0]!,
      args: cmdParts.slice(1),
      dryRun: args.includes('--dry-run'),
    });
    return;
  }

  if (cmd === 'deploy') {
    const target = args[1];
    if (target === 'cloudflare' || target === 'cf') {
      const dIdx = args.indexOf('--domain');
      const domain = dIdx > -1 ? args[dIdx + 1] : undefined;
      await deployCloudflare(domain);
      return;
    }
    if (target === 'vercel') {
      await deployVercel(args.includes('--temporary'));
      return;
    }
  }

  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error('[masb] Error:', err);
  process.exit(1);
});
