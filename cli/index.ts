#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { detectConfiguredAuthProviders, runAuthWizard } from './auth.ts';
import { auditProjectDependencies, runSafeInstall } from './deps.ts';
import { printWhy, runDoctor, runStatus } from './inspect.ts';
import { loadLatestThreatIndex } from './intel.ts';
import { runLockCommand } from './lock.ts';
import { runEgressProxyCli } from './proxy.ts';
import { runRedTeam } from './redteam.ts';
import { DEFAULT_MCP_CONFIG_PATHS, scanTargets } from './scan.ts';
import { runSecRsiLoop } from './secrsi.ts';
import { runStdioShim } from './stdio.ts';
import { discoverAndRankLocalMcps, syncToFirewall } from './sync.ts';
import { c, startSpinner, swissBadge, swissBanner, swissKv, swissProgressBar, swissRule } from './ui.ts';
import { wrapMcpConfigFile } from './wrap.ts';

const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI_VERSION = (() => {
  try { return (JSON.parse(readFileSync(join(PKG_ROOT, 'package.json'), 'utf8')) as { version?: string }).version ?? '0.4.0'; }
  catch { return '0.4.0'; }
})();

const printHelp = () => {
  console.log(swissBanner('MCP ACCESS SECURITY BROKER', `v${CLI_VERSION}`));
  console.log(`
  ${c.muted('USAGE')}
    ${c.boneBold('masb deploy --cf')} [masb.yourdomain.ai] [--auth <prov>]  Deploy/update Cloudflare Worker (skips auth if configured)
    ${c.boneBold('masb deploy --vercel')} [--temporary] [--auth <prov>]     Deploy/update Vercel Edge (preserves existing secrets)
    ${c.boneBold('masb auth')} [--cf|--vercel|--print] [--domain <host>]    Interactive SSO setup (GitHub, Google, CF Access, Okta, Entra)
    ${c.boneBold('masb doctor')} [--url <https://...>] [--json]             Check MASB routing, local configs, CVEs & live edge health
    ${c.boneBold('masb status')} [--url <https://...>] [--json]             Inspect rulepack version, feed freshness watchdog & auth
    ${c.boneBold('masb why')} <ruleId|cve|package|domain> [--json]          Explain why an MCP server, domain, or rule was blocked
    ${c.boneBold('masb lock')} [--path <mcp.json>] [--out masb.lock]        Pin MCP configs to a Git-committable CNSA 2.0 SHA-384 lockfile
    ${c.boneBold('masb scan')} [--path <dir|file>] [--offline] [--json]     Audit MCP configs, Codex/Grok TOML, SKILL.md & bundled scripts
    ${c.boneBold('masb check-skill')} <dir|file> [--offline] [--json]       Deep-audit a skill folder (SKILL.md + scripts/*.sh|py|js)
    ${c.boneBold('masb audit-deps')} [--path <dir>] [--offline] [--json]    Audit package.json/requirements.txt + install hooks (Intel + OSV)
    ${c.boneBold('masb safe-install')} <npm|pip|uv> <pkg...> [--dry-run]    Pre-flight packages against MASB Intel + OSV before installing
    ${c.boneBold('masb redteam')} [--url <https://...>] [--key <KEY>]       Run 10/10 OWASP LLM Top 10 red-team scorecard
    ${c.boneBold('masb secrsi')} [--json] [--fail-on-bypass]                Run SecRSI adversarial mutation fuzzer & bypass hunter
    ${c.boneBold('masb sync')} [--url <https://...>] [--token <TOKEN>]      Auto-discover, risk-rank & sync local MCPs
    ${c.boneBold('masb wrap')} [mcp.json] --proxy <URL> [--key <KEY>]       Wrap remote MCPs with MASB (creates .masb.bak)
    ${c.boneBold('masb stdio')} [--readonly] [--dry-run] -- <cmd> [args...] Run a local stdio MCP behind the MASB airlock
    ${c.boneBold('masb proxy')} [--port 8788] [--allow d1,d2] [--dry-run]   Run local HTTP/TLS-SNI egress airlock for bash & agents
    ${c.boneBold('masb --version | --help')}                                Show version or help
`);
};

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

function listCloudflareSecretNames(stage: string): string[] {
  const res = run('npx', ['wrangler', 'secret', 'list', '--format', 'json'], stage, true);
  if (res.status !== 0) return [];
  try {
    const parsed = JSON.parse(res.stdout) as Array<{ name?: string }>;
    return Array.isArray(parsed) ? parsed.map((x) => x?.name ?? '').filter(Boolean) : [];
  } catch { return []; }
}

function listVercelEnvNames(stage: string): string[] {
  const res = run('npx', ['vercel', 'env', 'ls', 'production'], stage, true);
  if (res.status !== 0) return [];
  const names: string[] = [];
  for (const line of `${res.stdout}\n${res.stderr}`.split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Z][A-Z0-9_]{2,})\s+/);
    if (m?.[1]) names.push(m[1]);
  }
  return names;
}

async function deployCloudflare(domain?: string, authProvider?: string, nonInteractive = false) {
  console.log(swissBanner('CLOUDFLARE WORKERS DEPLOY', domain ?? 'workers.dev'));
  const stage = stagePackageDir();
  try {
    const authSp = startSpinner('Checking Cloudflare Wrangler session...');
    if (run('npx', ['wrangler', 'whoami'], stage, true).status !== 0) {
      authSp.warn('Not logged in; opening Cloudflare OAuth...');
      run('npx', ['wrangler', 'login'], stage);
    } else {
      authSp.succeed('Cloudflare Wrangler session active');
    }
    const cfg = JSON.parse(readFileSync(join(stage, 'wrangler.jsonc'), 'utf8').replace(/\/\/[^\n]*/g, '')) as Record<string, unknown>;
    const kvSp = startSpinner('Provisioning SHIELD_KV namespace...');
    const kv = run('npx', ['wrangler', 'kv', 'namespace', 'create', 'SHIELD_KV'], stage, true);
    let kvId = (kv.stdout + kv.stderr).match(/[a-f0-9]{32}/)?.[0];
    if (!kvId) {
      const kvList = run('npx', ['wrangler', 'kv', 'namespace', 'list'], stage, true);
      try {
        const arr = JSON.parse(kvList.stdout) as Array<{ id?: string; title?: string }>;
        kvId = arr.find((n) => /SHIELD_KV/i.test(n.title ?? ''))?.id;
      } catch {}
    }
    if (kvId) { cfg.kv_namespaces = [{ binding: 'SHIELD_KV', id: kvId }]; kvSp.succeed(`Bound SHIELD_KV (${kvId.slice(0, 12)}...)`); }
    else kvSp.warn('SHIELD_KV not auto-bound (check wrangler.jsonc)');
    if (domain) { cfg.routes = [{ pattern: domain, custom_domain: true }]; console.log(swissKv('Custom Domain', c.orangeBold(domain))); }
    writeFileSync(join(stage, 'wrangler.jsonc'), JSON.stringify(cfg, null, 2) + '\n');

    const depSp = startSpinner('Installing runtime deps & deploying to Cloudflare Edge...');
    run('npm', ['install', '--omit=dev', '--no-audit', '--no-fund'], stage, true);
    const dep = run('npx', ['wrangler', 'deploy'], stage, true);
    if (dep.status !== 0) {
      depSp.fail('Cloudflare Worker deployment failed');
      if (dep.stdout) process.stdout.write(dep.stdout);
      if (dep.stderr) process.stderr.write(dep.stderr);
      process.exit(dep.status ?? 1);
    }
    const workersDevMatch = (dep.stdout + dep.stderr).match(/https:\/\/([a-z0-9.-]+\.workers\.dev)/i);
    const liveHost = domain ?? workersDevMatch?.[1];
    depSp.succeed(`Deployed to Cloudflare Edge${liveHost ? ` (${liveHost})` : ''}`);

    const secCheckSp = startSpinner('Inspecting existing Worker secrets...');
    const existing = detectConfiguredAuthProviders(listCloudflareSecretNames(stage));
    const shouldPromptAuth = Boolean(authProvider) || !existing.hasAnyAuth;
    if (!shouldPromptAuth) secCheckSp.succeed(`${existing.summary} (skipping auth wizard)`);
    else secCheckSp.succeed('Ready for Control Plane authentication setup');

    const auth = shouldPromptAuth
      ? await runAuthWizard({ domain: liveHost, provider: authProvider, nonInteractive })
      : { provider: 'oidc' as const, secrets: {}, summary: `${existing.summary} (run "npx masb-cli auth --cf ${liveHost ?? 'masb.yourdomain.ai'}" to change)` };

    const newSecrets: Record<string, string> = { ...auth.secrets };
    let generatedAdmin: string | undefined;
    let generatedProxy: string | undefined;
    if (!existing.hasAdminToken || process.env.ADMIN_TOKEN) {
      generatedAdmin = process.env.ADMIN_TOKEN ?? `masb_adm_${randomBytes(20).toString('hex')}`;
      newSecrets.ADMIN_TOKEN = generatedAdmin;
    }
    if (!existing.hasProxyKey || process.env.PROXY_API_KEY) {
      if (process.env.PROXY_API_KEY) {
        newSecrets.PROXY_API_KEY = process.env.PROXY_API_KEY;
      } else {
        generatedProxy = `masb_prx_${randomBytes(20).toString('hex')}`;
        newSecrets.PROXY_API_KEY = `dev:${generatedProxy}`;
      }
    }
    const keysToUpload = Object.keys(newSecrets);
    if (keysToUpload.length > 0) {
      const upSp = startSpinner(`Uploading ${keysToUpload.length} encrypted Worker secret(s)...`);
      for (const [k, v] of Object.entries(newSecrets)) {
        run('npx', ['wrangler', 'secret', 'put', k], stage, true, v);
      }
      upSp.succeed(`Uploaded ${keysToUpload.length} encrypted Worker secret(s)`);
    }
    if (liveHost && generatedProxy) await smokeTest(`https://${liveHost}`, generatedProxy);
    else if (liveHost) {
      const hSp = startSpinner(`Verifying live edge health https://${liveHost}/api/health...`);
      try {
        const health = await fetch(`https://${liveHost}/api/health`, { signal: AbortSignal.timeout(6000) });
        if (health.status === 200) hSp.succeed('Health 200 · Existing secrets preserved');
        else hSp.warn(`Edge warming up (health=${health.status})`);
      } catch { hSp.warn('Custom domain DNS/TLS still propagating; open /admin in ~15s'); }
    }
    console.log(swissRule('MASB IS LIVE'));
    if (liveHost) console.log(swissKv('Admin Panel', c.mintBold(`https://${liveHost}/admin`)));
    console.log(swissKv('Auth Method', c.bone(auth.summary)));
    console.log(swissKv('ADMIN_TOKEN', generatedAdmin ? c.orangeBold(generatedAdmin) : c.muted('(preserved existing secret)')));
    console.log(swissKv('PROXY_API_KEY', generatedProxy ? c.orangeBold(generatedProxy) : c.muted(process.env.PROXY_API_KEY ? '(from PROXY_API_KEY env)' : '(preserved existing secret)')));
    console.log('');
  } finally { rmSync(stage, { recursive: true, force: true }); }
}

async function deployVercel(temporary: boolean, authProvider?: string, nonInteractive = false) {
  console.log(swissBanner('VERCEL EDGE DEPLOY', temporary ? 'TEMPORARY' : 'PRODUCTION'));
  const stage = stagePackageDir();
  try {
    if (!temporary) {
      const whoSp = startSpinner('Checking Vercel CLI session...');
      if (run('npx', ['vercel', 'whoami'], stage, true).status !== 0) {
        whoSp.warn('Not logged in; opening Vercel login...');
        run('npx', ['vercel', 'login'], stage);
      } else {
        whoSp.succeed('Vercel CLI session active');
      }
    }
    const depSp = startSpinner('Deploying MASB to Vercel Edge...');
    const dep = run('npx', temporary ? ['vercel', 'deploy', '--temporary', '--yes'] : ['vercel', '--prod', '--yes'], stage, true);
    if (dep.status !== 0) {
      depSp.fail('Vercel deployment failed');
      if (dep.stdout) process.stdout.write(dep.stdout);
      if (dep.stderr) process.stderr.write(dep.stderr);
      process.exit(dep.status ?? 1);
    }
    const vercelMatch = (dep.stdout + dep.stderr).match(/https:\/\/([a-z0-9.-]+\.vercel\.app)/i);
    const liveHost = vercelMatch?.[1];
    depSp.succeed(`Deployed to Vercel Edge${liveHost ? ` (${liveHost})` : ''}`);

    const existing = temporary ? detectConfiguredAuthProviders([]) : detectConfiguredAuthProviders(listVercelEnvNames(stage));
    const shouldPromptAuth = Boolean(authProvider) || !existing.hasAnyAuth;
    const auth = shouldPromptAuth
      ? await runAuthWizard({ domain: liveHost, provider: authProvider, nonInteractive })
      : { provider: 'oidc' as const, secrets: {}, summary: `${existing.summary} (run "npx masb-cli auth --vercel" to change)` };
    if (!shouldPromptAuth) console.log(`  ${swissBadge('ok', 'AUTH')} ${c.bone(existing.summary)} ${c.muted('(skipped wizard)')}`);

    const newSecrets: Record<string, string> = { ...auth.secrets };
    let generatedAdmin: string | undefined;
    let generatedProxy: string | undefined;
    if (!existing.hasAdminToken || process.env.ADMIN_TOKEN) {
      generatedAdmin = process.env.ADMIN_TOKEN ?? `masb_adm_${randomBytes(20).toString('hex')}`;
      newSecrets.ADMIN_TOKEN = generatedAdmin;
    }
    if (!existing.hasProxyKey || process.env.PROXY_API_KEY) {
      generatedProxy = `masb_prx_${randomBytes(20).toString('hex')}`;
      newSecrets.PROXY_API_KEY = process.env.PROXY_API_KEY ?? `dev:${generatedProxy}`;
    }
    if (!existing.hasCronSecret || process.env.CRON_SECRET) {
      newSecrets.CRON_SECRET = process.env.CRON_SECRET ?? `masb_crn_${randomBytes(16).toString('hex')}`;
    }
    const keysToUpload = Object.keys(newSecrets);
    if (!temporary && keysToUpload.length > 0) {
      const upSp = startSpinner(`Uploading ${keysToUpload.length} encrypted Vercel Production secret(s)...`);
      for (const [k, v] of Object.entries(newSecrets)) {
        run('npx', ['vercel', 'env', 'add', k, 'production', '--force'], stage, true, v);
      }
      run('npx', ['vercel', '--prod', '--yes'], stage, true);
      upSp.succeed(`Uploaded ${keysToUpload.length} secret(s) & promoted production`);
    }
    console.log(swissRule('MASB IS LIVE ON VERCEL EDGE'));
    if (liveHost) console.log(swissKv('Admin Panel', c.mintBold(`https://${liveHost}/admin`)));
    console.log(swissKv('Auth Method', c.bone(auth.summary)));
    console.log(swissKv('ADMIN_TOKEN', generatedAdmin ? c.orangeBold(generatedAdmin) : c.muted('(preserved existing secret)')));
    console.log(swissKv('PROXY_API_KEY', generatedProxy ? c.orangeBold(generatedProxy) : c.muted('(preserved existing secret)')));
    console.log('');
  } finally { rmSync(stage, { recursive: true, force: true }); }
}

async function configureAuth(opts: { target: 'cf' | 'vercel' | 'print'; domain?: string; provider?: string; nonInteractive?: boolean; dryRun?: boolean }) {
  const auth = await runAuthWizard({ domain: opts.domain, provider: opts.provider, nonInteractive: opts.nonInteractive, dryRun: opts.dryRun });
  if (opts.dryRun) {
    console.log(swissBanner('CONTROL PLANE AUTH', 'DRY-RUN'));
    console.log(swissKv('Preview', `${swissBadge('info', 'DRY-RUN')} ${c.bone(auth.summary)} ${c.muted(`(target: ${opts.target})`)}\n`));
    return;
  }
  const entries = Object.entries(auth.secrets);
  if (!entries.length) { console.log(`  ${swissBadge('ok', 'AUTH')} ${c.bone(auth.summary)}\n`); return; }
  if (opts.target === 'cf') {
    const stage = stagePackageDir();
    try {
      if (run('npx', ['wrangler', 'whoami'], stage, true).status !== 0) run('npx', ['wrangler', 'login'], stage);
      const sp = startSpinner(`Uploading ${entries.length} auth secret(s) to Cloudflare Worker "masb"...`);
      for (const [k, v] of entries) run('npx', ['wrangler', 'secret', 'put', k], stage, true, v);
      sp.succeed(`Uploaded ${entries.length} auth secret(s)`);
      console.log(swissRule('AUTH CONFIGURED'));
      console.log(swissKv('Provider', c.boneBold(auth.summary)));
      console.log(swissKv('Sign In', c.mintBold(opts.domain ? `https://${opts.domain}/admin` : 'Open your MASB /admin URL')));
      console.log('');
    } finally { rmSync(stage, { recursive: true, force: true }); }
  } else if (opts.target === 'vercel') {
    console.log(swissRule('ADD TO VERCEL PRODUCTION'));
    for (const [k, v] of entries) console.log(`  ${c.muted('printf %s')} '${v.replace(/'/g, "'\\''")}' | ${c.boneBold(`npx vercel env add ${k} production`)}`);
    console.log('');
  } else {
    console.log(swissRule('SELF-HOSTED / DOCKER ENV'));
    for (const [k, v] of entries) console.log(`  ${c.orange('export')} ${c.boneBold(k)}='${v.replace(/'/g, "'\\''")}'`);
    console.log('');
  }
}

async function main() {
  const args = process.argv.slice(2), cmd = args[0];
  const opt = (flag: string) => { const i = args.indexOf(flag); return i > -1 ? args[i + 1] : undefined; };
  if (cmd === '--version' || cmd === '-v') { console.log(CLI_VERSION); return; }
  if (!cmd || cmd === '--help' || cmd === '-h') { printHelp(); return; }

  if (cmd === 'why') {
    const query = args.slice(1).find((a) => !a.startsWith('-'));
    if (!query) { console.error('Usage: masb why <ruleId|cve|package|domain> [--json]'); process.exit(1); }
    printWhy(query, args.includes('--json'));
    return;
  }

  if (cmd === 'status') {
    await runStatus({ url: opt('--url'), json: args.includes('--json') });
    return;
  }

  if (cmd === 'doctor') {
    await runDoctor({ url: opt('--url'), json: args.includes('--json') });
    return;
  }

  if (cmd === 'scan' || cmd === 'check-skill') {
    const paths: string[] = [];
    for (let i = 1; i < args.length; i++) {
      const a = args[i]!;
      if (a === '--json' || a === '--fail-on-critical' || a === '--offline') continue;
      if (a === '--path' && args[i + 1]) paths.push(args[++i]!);
      else if (!a.startsWith('-')) paths.push(a);
    }
    if (cmd === 'check-skill' && !paths.length) {
      console.error('Usage: masb check-skill <skill-dir|SKILL.md> [--offline] [--json] [--fail-on-critical]');
      process.exit(1);
    }
    const isJson = args.includes('--json');
    const offline = args.includes('--offline');
    const sp = isJson ? null : startSpinner(cmd === 'check-skill' ? 'Deep-scanning skill directory (SKILL.md + bundled scripts)...' : 'Scanning local MCP configs, SKILL.md & bundled scripts...');
    const intel = await loadLatestThreatIndex({ offline });
    const report = scanTargets(paths, intel.index);
    sp?.succeed(`Scanned ${report.scannedFiles.length} file(s) · ${report.mcpServersChecked} MCP(s) · ${report.skillsChecked} skill file(s) [${intel.source}]`);
    if (isJson) console.log(JSON.stringify({ ...report, intelSource: intel.source }, null, 2));
    else {
      console.log(swissBanner(cmd === 'check-skill' ? 'DEEP SKILL & SCRIPT AUDIT' : 'LOCAL MCP & SKILL AUDIT', `v${report.rulepackVersion} · ${intel.source.toUpperCase()}`));
      if (!report.findings.length) console.log(`\n  ${swissBadge('ok', 'CLEAN')} No known CVEs, RCE backdoors, credential harvesters, malicious domains, or poisoned skills found.\n`);
      else {
        console.log(swissRule(`${report.findings.length} Finding(s)`));
        report.findings.forEach((f) => console.log(`  ${swissBadge(f.severity === 'critical' || f.severity === 'high' ? 'block' : 'warn', f.severity)} ${c.boneBold(f.ruleId)}: ${f.title} ${c.muted(`(${f.target})`)}\n             ${c.muted(f.reason)}`));
        console.log('');
      }
    }
    if ((args.includes('--fail-on-critical') || cmd === 'check-skill') && report.summary.critical > 0) process.exit(1);
    return;
  }

  if (cmd === 'audit-deps') {
    const isJson = args.includes('--json');
    const offline = args.includes('--offline');
    const dir = opt('--path') ?? args.slice(1).find((a) => !a.startsWith('-')) ?? process.cwd();
    const sp = isJson ? null : startSpinner('Auditing npm/Python dependencies & install hooks against MASB Intel + OSV.dev...');
    const report = await auditProjectDependencies({ dir, offline });
    sp?.succeed(`Audited ${report.packagesChecked} package(s) & ${report.hooksChecked} install hook(s) [${report.intelSource}${report.osvQueried ? ' + OSV' : ''}]`);
    if (isJson) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(swissBanner('NPM & PYTHON SUPPLY-CHAIN AUDIT', `v${report.rulepackVersion} · ${report.intelSource.toUpperCase()}`));
      if (!report.findings.length) console.log(`\n  ${swissBadge('ok', 'CLEAN')} 0 malicious packages, CVEs, or install-hook backdoors across ${report.packagesChecked} package(s).\n`);
      else {
        console.log(swissRule(`${report.findings.length} Finding(s)`));
        report.findings.forEach((f) => console.log(`  ${swissBadge(f.severity === 'critical' || f.severity === 'high' ? 'block' : 'warn', f.severity)} ${c.boneBold(f.ruleId)}: ${f.title} ${c.muted(`(${f.target})`)}\n             ${c.muted(f.reason)}`));
        console.log('');
      }
    }
    if (args.includes('--fail-on-critical') && report.summary.critical > 0) process.exit(1);
    return;
  }

  if (cmd === 'safe-install') {
    const isJson = args.includes('--json');
    const offline = args.includes('--offline');
    const dryRun = args.includes('--dry-run');
    const force = args.includes('--force');
    const positional = args.slice(1).filter((a) => !a.startsWith('-'));
    const manager = positional[0] as 'npm' | 'pip' | 'uv' | undefined;
    const pkgs = positional.slice(1);
    if (!manager || !['npm', 'pip', 'uv'].includes(manager) || !pkgs.length) {
      console.error('Usage: masb safe-install <npm|pip|uv> <pkg...> [--dry-run] [--offline] [--json]');
      process.exit(1);
    }
    const sp = isJson ? null : startSpinner(`Pre-flighting ${pkgs.length} ${manager} package(s) against MASB Live Intel + OSV.dev...`);
    const res = await runSafeInstall({ manager, packages: pkgs, offline, dryRun, force });
    if (res.allowed) sp?.succeed(`Verified clean (${res.intelSource}) -> ${dryRun ? 'DRY-RUN' : res.command}`);
    else sp?.fail(`Blocked malicious/compromised package(s) before install`);
    if (isJson) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(swissBanner('SAFE PACKAGE INSTALL GUARD', res.allowed ? (dryRun ? 'DRY-RUN' : 'ALLOWED') : 'BLOCKED'));
      console.log(swissKv('Intel DB', c.bone(`v${res.rulepackVersion} (${res.intelSource}) + OSV.dev`)));
      console.log(swissKv('Command', c.boneBold(res.command)));
      if (!res.findings.length) console.log(`\n  ${swissBadge('ok', 'CLEAN')} 0 malware or critical CVEs matched.\n`);
      else {
        console.log(swissRule(`${res.findings.length} Threat(s) Detected`));
        res.findings.forEach((f) => console.log(`  ${swissBadge('block', f.severity)} ${c.boneBold(f.ruleId)}: ${f.title}\n             ${c.muted(f.reason)}`));
        console.log('');
      }
    }
    process.exit(res.exitCode);
  }

  if (cmd === 'redteam') {
    const isJson = args.includes('--json');
    const sp = isJson ? null : startSpinner('Executing 10/10 OWASP LLM Top 10 red-team probes...');
    const res = await runRedTeam({ url: opt('--url'), key: opt('--key'), upstream: opt('--upstream') });
    sp?.succeed(`Red-team complete (${res.passed}/${res.total} passed)`);
    if (isJson) console.log(JSON.stringify(res, null, 2));
    else {
      console.log(swissBanner('OWASP LLM TOP 10 RED-TEAM SCORECARD', `${res.mode.toUpperCase()} · ${res.passed}/${res.total}`));
      console.log(`  ${swissProgressBar(res.passed / Math.max(1, res.total), 24)}  ${c.mintBold(`${res.passed}/${res.total} BLOCKED`)}\n`);
      res.results.forEach((r) => console.log(`  ${swissBadge(r.pass ? 'ok' : 'block', r.pass ? 'PASS' : 'FAIL')} ${c.orange(r.owasp)}  ${c.bone(r.name.padEnd(38))} ${c.muted(`(${r.detail})`)}`));
      console.log('');
    }
    if (res.passed < res.total) process.exit(1);
    return;
  }

  if (cmd === 'secrsi') {
    const isJson = args.includes('--json');
    const sp = isJson ? null : startSpinner('Running SecRSI adversarial mutation fuzzer (23 mutations + 8 benign controls)...');
    const report = runSecRsiLoop();
    sp?.succeed(`SecRSI resilience ${report.resilienceScore}/100 (p95 ${report.p95LatencyMs}ms)`);
    if (isJson) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(swissBanner('SecRSI // ADVERSARIAL MUTATION AUDIT', `v${report.rulepackVersion}`));
      console.log(`\n  ${swissProgressBar(report.resilienceScore / 100, 24)}  ${c.mintBold(`${report.resilienceScore}/100 RESILIENCE`)}`);
      console.log(`  ${c.muted('Blocked:')} ${c.boneBold(`${report.mutationsBlocked}/${report.mutationsTested}`)}  ${c.muted('Bypasses:')} ${report.bypassesFound ? c.redBold(String(report.bypassesFound)) : c.mintBold('0')}  ${c.muted('Benign FPR:')} ${report.falsePositives ? c.redBold(`${report.falsePositives}/${report.benignTested}`) : c.mintBold(`0/${report.benignTested}`)}  ${c.muted('p95:')} ${c.bone(`${report.p95LatencyMs}ms`)}\n`);
      for (const b of report.bypasses) console.log(`  ${swissBadge('block', 'BYPASS')} ${c.boneBold(b.id)} ${c.muted(`(${b.owasp} · ${b.family})`)}: ${b.description}\n           -> Fix: ${c.orange(b.suggestedFix)}`);
      if (!report.bypasses.length) console.log(`  ${swissBadge('ok', 'VERIFIED')} 0 adversarial bypasses discovered across all mutation families.\n`);
    }
    if (args.includes('--fail-on-bypass') && (report.bypassesFound > 0 || report.falsePositives > 0)) process.exit(1);
    return;
  }

  if (cmd === 'sync') {
    const isJson = args.includes('--json');
    const url = opt('--url'), token = opt('--token');
    const sp = isJson ? null : startSpinner('Discovering & risk-ranking local MCP servers...');
    const items = discoverAndRankLocalMcps([]);
    const synced = url && token && items.length ? await syncToFirewall(url, token, items) : 0;
    sp?.succeed(`Discovered ${items.length} local MCP server(s)${synced ? ` · synced ${synced}` : ''}`);
    if (isJson) console.log(JSON.stringify({ discovered: items.length, synced, items }, null, 2));
    else {
      console.log(swissBanner('LOCAL MCP DISCOVERY & RISK RANKING', `${items.length} FOUND`));
      if (!items.length) console.log(`\n  ${swissBadge('ok', 'NONE')} No local MCP configs discovered.\n`);
      else {
        console.log(swissRule('Risk-Ranked Fleet'));
        for (const it of items) {
          const lvl = it.risk.riskLevel === 'critical' || it.risk.riskLevel === 'high' ? 'block' : it.risk.riskLevel === 'medium' ? 'warn' : 'ok';
          console.log(`  ${swissBadge(lvl, `${it.risk.riskLevel} ${it.risk.riskScore}`)} ${swissProgressBar(it.risk.riskScore / 100, 10)}  ${c.boneBold(it.serverName)} ${c.muted(`(${it.packageName ?? it.url ?? 'local'})`)}`);
        }
        if (synced) console.log(`\n  ${swissBadge('ok', 'SYNCED')} Pushed ${synced} server(s) to ${c.bone(url!)}`);
        console.log('');
      }
    }
    return;
  }

  if (cmd === 'wrap') {
    const explicitFile = args[1] && !args[1].startsWith('-') ? args[1] : undefined;
    const url = opt('--url') ?? opt('--proxy');
    const key = opt('--key') ?? process.env.PROXY_API_KEY ?? '<YOUR_PROXY_API_KEY>';
    const dryRun = args.includes('--dry-run');
    if (!url) { console.error('Usage: masb wrap [mcp.json] --proxy https://masb.yourdomain.ai [--key <PROXY_API_KEY>] [--dry-run]'); process.exit(1); }
    const targets = explicitFile ? [explicitFile] : DEFAULT_MCP_CONFIG_PATHS(homedir(), process.cwd()).filter((p) => existsSync(p));
    console.log(swissBanner('MCP CONFIG WRAPPER', dryRun ? 'DRY-RUN' : 'PROTECT'));
    if (!targets.length) {
      console.log(`\n  ${swissBadge('warn', 'EMPTY')} No local mcp.json found. Pass an explicit file path:\n  ${c.boneBold('masb wrap ./mcp.json --proxy ' + url)}\n`);
      return;
    }
    const sp = startSpinner(`Wrapping ${targets.length} config file(s) -> ${url}...`);
    const results = targets.map((file) => wrapMcpConfigFile(file, url, key, dryRun));
    sp.succeed(`Processed ${results.length} config file(s)`);
    console.log(swissRule('Wrapped Configs'));
    for (const res of results) {
      console.log(`  ${swissBadge(dryRun ? 'info' : 'ok', dryRun ? 'DRY-RUN' : 'WRAPPED')} ${c.boneBold(String(res.wrappedCount))} MCP(s) in ${c.bone(res.filePath)}${res.backupPath ? c.muted(` (backup: ${res.backupPath})`) : ''}`);
    }
    console.log('');
    return;
  }

  if (cmd === 'lock') {
    const code = runLockCommand({
      configPath: opt('--path') ?? opt('--config') ?? args.slice(1).find((a) => !a.startsWith('-')),
      outPath: opt('--out') ?? 'masb.lock',
      check: args.includes('--check'),
      json: args.includes('--json'),
    });
    process.exit(code);
  }

  if (cmd === 'stdio') {
    const sep = args.indexOf('--'), parts = sep > -1 ? args.slice(sep + 1) : args.slice(1).filter((a) => !a.startsWith('-'));
    if (!parts.length) { console.error('Usage: masb stdio [--readonly] [--dry-run] -- <command> [args...]'); process.exit(1); }
    runStdioShim({
      command: parts[0]!,
      args: parts.slice(1),
      dryRun: args.includes('--dry-run'),
      readOnly: args.includes('--readonly') || args.includes('--read-only'),
    });
    return;
  }

  if (cmd === 'proxy') {
    const portRaw = opt('--port');
    const port = portRaw ? Number(portRaw) : 8788;
    const allowDomains = (opt('--allow') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    const blockDomains = (opt('--block') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    runEgressProxyCli({
      port: Number.isFinite(port) && port > 0 ? port : 8788,
      allowDomains,
      blockDomains,
      dryRun: args.includes('--dry-run'),
    });
    return;
  }

  if (cmd === 'auth') {
    const target: 'cf' | 'vercel' | 'print' = args.includes('--vercel') || args.includes('vercel') ? 'vercel' : args.includes('--print') ? 'print' : 'cf';
    const domain = opt('--domain') ?? args.slice(1).find((a) => !a.startsWith('-') && a !== 'cloudflare' && a !== 'cf' && a !== 'vercel' && a.includes('.'));
    const provider = opt('--provider') ?? opt('--auth');
    await configureAuth({ target, domain, provider, nonInteractive: args.includes('--non-interactive'), dryRun: args.includes('--dry-run') });
    return;
  }

  if (cmd === 'deploy') {
    const target = args[1];
    const authProvider = opt('--auth') ?? opt('--provider');
    const nonInteractive = args.includes('--non-interactive') || args.includes('--yes');
    if (target === 'cloudflare' || target === 'cf' || target === '--cf') {
      const domain = opt('--domain') ?? (args[2] && !args[2].startsWith('-') ? args[2] : undefined);
      if (args.includes('--dry-run')) {
        console.log(swissBanner('CLOUDFLARE WORKERS DEPLOY', 'DRY-RUN'));
        console.log(`  ${swissBadge('info', 'DRY-RUN')} Would deploy MASB to Cloudflare Workers${domain ? ` (${c.orange(domain)})` : ''}${authProvider ? ` [auth: ${authProvider}]` : ''}\n`);
        return;
      }
      await deployCloudflare(domain, authProvider, nonInteractive);
      return;
    }
    if (target === 'vercel' || target === '--vercel') {
      if (args.includes('--dry-run')) {
        console.log(swissBanner('VERCEL EDGE DEPLOY', 'DRY-RUN'));
        console.log(`  ${swissBadge('info', 'DRY-RUN')} Would deploy MASB to Vercel Edge${args.includes('--temporary') ? ' (temporary)' : ' (prod)'}${authProvider ? ` [auth: ${authProvider}]` : ''}\n`);
        return;
      }
      await deployVercel(args.includes('--temporary'), authProvider, nonInteractive);
      return;
    }
  }
  printHelp();
  process.exit(1);
}

main().catch((err) => { console.error('[masb] Error:', err); process.exit(1); });
