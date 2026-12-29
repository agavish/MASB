import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { classifyMcpTaxonomy, evaluateFeedWatchdog } from '../src/engine/index.ts';
import { DEFAULT_MCP_CONFIG_PATHS, scanTargets } from './scan.ts';
import { c, startSpinner, swissBadge, swissBanner, swissKv, swissProgressBar, swissRule } from './ui.ts';

export interface WhyMatch {
  category: 'cve' | 'malicious_package' | 'malicious_domain' | 'risky_developer' | 'campaign' | 'signature' | 'taxonomy_rule';
  id: string;
  severity: string;
  title: string;
  reason: string;
  remediation?: string;
  taxonomy: { owaspMcpId: string; weaknessTag: string; cweId?: string };
  references?: string[];
}

export function explainWhy(query: string): { query: string; rulepackVersion: string; matches: WhyMatch[] } {
  const q = query.trim().toLowerCase();
  const matches: WhyMatch[] = [];
  if (!q) return { query, rulepackVersion: BUNDLED_RULEPACK.version, matches };

  for (const cv of BUNDLED_RULEPACK.cves) {
    if (cv.id.toLowerCase().includes(q) || cv.package.toLowerCase().includes(q) || cv.summary.toLowerCase().includes(q)) {
      matches.push({
        category: 'cve',
        id: cv.id,
        severity: cv.severity,
        title: `${cv.id} (${cv.package})`,
        reason: cv.summary,
        remediation: cv.remediation,
        taxonomy: classifyMcpTaxonomy({ ruleId: cv.id, templateId: 'mcp_cve_shield', title: cv.id, reason: cv.summary }),
        references: cv.references,
      });
    }
  }

  for (const mp of BUNDLED_RULEPACK.maliciousPackages) {
    if (mp.name.toLowerCase().includes(q) || (mp.campaignId ?? '').toLowerCase().includes(q)) {
      matches.push({
        category: 'malicious_package',
        id: `MALPKG:${mp.name}`,
        severity: mp.severity,
        title: `Compromised ${mp.ecosystem} package: ${mp.name}`,
        reason: mp.summary,
        remediation: `Remove ${mp.name} immediately and rotate any credentials exposed to its process.`,
        taxonomy: classifyMcpTaxonomy({ ruleId: `MALPKG:${mp.name}`, templateId: 'threat_campaigns', title: mp.name, reason: mp.summary }),
        references: mp.references,
      });
    }
  }

  for (const dm of BUNDLED_RULEPACK.maliciousDomains) {
    if (dm.domain.toLowerCase().includes(q) || q.endsWith(`.${dm.domain.toLowerCase()}`)) {
      matches.push({
        category: 'malicious_domain',
        id: `IOC-DOM:${dm.domain}`,
        severity: dm.severity,
        title: `Malicious ${dm.category.toUpperCase()} domain: ${dm.domain}`,
        reason: dm.reason,
        remediation: `Block egress to ${dm.domain} and audit any agent session that contacted it.`,
        taxonomy: classifyMcpTaxonomy({ ruleId: `IOC-DOM:${dm.domain}`, templateId: 'threat_campaigns', title: dm.domain, reason: dm.reason }),
        references: dm.references,
      });
    }
  }

  for (const dev of BUNDLED_RULEPACK.riskyDevelopers) {
    if (dev.handle.toLowerCase().includes(q)) {
      matches.push({
        category: 'risky_developer',
        id: `DEV-${dev.handle}`,
        severity: dev.status === 'compromised' || dev.status === 'malicious' ? 'critical' : 'high',
        title: `Risky developer handle: ${dev.handle} (${dev.status}, score ${dev.reputationScore}/100)`,
        reason: dev.reason,
        remediation: `Verify maintainer provenance before trusting packages owned by ${dev.handle}.`,
        taxonomy: classifyMcpTaxonomy({ ruleId: `DEV-${dev.handle}`, templateId: 'developer_domain_reputation', title: dev.handle, reason: dev.reason }),
      });
    }
  }

  for (const sig of [...BUNDLED_RULEPACK.poisoningSignatures, ...BUNDLED_RULEPACK.dlpPatterns]) {
    if (sig.id.toLowerCase().includes(q) || sig.name.toLowerCase().includes(q)) {
      const isDlp = sig.id.toUpperCase().startsWith('DLP-');
      matches.push({
        category: 'signature',
        id: sig.id,
        severity: sig.severity,
        title: `${sig.id}: ${sig.name}`,
        reason: sig.reason,
        taxonomy: classifyMcpTaxonomy({ ruleId: sig.id, templateId: isDlp ? 'outbound_dlp_ssrf' : 'tool_integrity_rugpull', title: sig.name, reason: sig.reason }),
      });
    }
  }

  if (matches.length === 0 && /^[a-z0-9_-]+$/i.test(query.trim())) {
    const ruleId = query.trim().toUpperCase();
    const tax = classifyMcpTaxonomy({ ruleId, templateId: 'excessive_agency_guard', title: ruleId, reason: ruleId });
    if (tax.weaknessTag !== 'POLICY-VIOLATION') {
      matches.push({
        category: 'taxonomy_rule',
        id: ruleId,
        severity: 'high',
        title: `Built-in MASB Rule Family: ${ruleId}`,
        reason: `Mapped to OWASP MCP Security Taxonomy ${tax.owaspMcpId} (${tax.weaknessTag}${tax.cweId ? ` · ${tax.cweId}` : ''}).`,
        taxonomy: tax,
      });
    }
  }

  return { query, rulepackVersion: BUNDLED_RULEPACK.version, matches: matches.slice(0, 12) };
}

export function printWhy(query: string, json = false): void {
  const res = explainWhy(query);
  if (json) { console.log(JSON.stringify(res, null, 2)); return; }
  console.log(swissBanner('WHY WAS IT BLOCKED?', `v${res.rulepackVersion}`));
  console.log(swissKv('Query', c.boneBold(query)));
  if (!res.matches.length) {
    console.log(`\n  ${swissBadge('ok', 'CLEAN')} No matching CVE, malware package, C2 domain, or rule ID in bundled rulepack.\n`);
    return;
  }
  console.log(swissRule(`${res.matches.length} Match(es) Found`));
  for (const m of res.matches) {
    const lvl = m.severity === 'critical' || m.severity === 'high' ? 'block' : 'warn';
    const tax = `${m.taxonomy.owaspMcpId} · ${m.taxonomy.weaknessTag}${m.taxonomy.cweId ? ` · ${m.taxonomy.cweId}` : ''}`;
    console.log(`\n  ${swissBadge(lvl, m.severity)} ${c.boneBold(m.title)}`);
    console.log(swissKv('  Taxonomy', c.orange(tax)));
    console.log(swissKv('  Reason', c.muted(m.reason)));
    if (m.remediation) console.log(swissKv('  Fix', c.mint(m.remediation)));
    if (m.references?.[0]) console.log(swissKv('  Advisory', c.dim(m.references[0])));
  }
  console.log('');
}

export async function runStatus(opts: { url?: string; json?: boolean } = {}): Promise<void> {
  const watchdog = evaluateFeedWatchdog(BUNDLED_RULEPACK);
  let liveHealth: Record<string, unknown> | null = null;
  let liveError: string | undefined;

  if (opts.url) {
    const target = `${opts.url.replace(/\/+$/, '')}/api/health`;
    const sp = opts.json ? null : startSpinner(`Probing live edge ${target}`, false);
    try {
      const res = await fetch(target, { signal: AbortSignal.timeout(6000) });
      if (res.ok) {
        liveHealth = (await res.json()) as Record<string, unknown>;
        sp?.succeed(`Edge healthy (${res.status}) -> ${target}`);
      } else {
        liveError = `HTTP ${res.status}`;
        sp?.warn(`Edge returned HTTP ${res.status}`);
      }
    } catch (err) {
      liveError = (err as Error).message;
      sp?.fail(`Edge unreachable: ${liveError}`);
    }
  }

  const out = {
    bundledRulepack: { version: BUNDLED_RULEPACK.version, generatedAt: BUNDLED_RULEPACK.generatedAt, stats: BUNDLED_RULEPACK.stats, watchdog },
    ...(opts.url ? { liveEdge: liveHealth ?? { ok: false, error: liveError } } : {}),
  };

  if (opts.json) { console.log(JSON.stringify(out, null, 2)); return; }

  console.log(swissBanner('STATUS // THREAT-INTEL & EDGE HEALTH', `v${BUNDLED_RULEPACK.version}`));
  console.log(swissRule('Bundled Rulepack'));
  console.log(swissKv('Version', c.boneBold(BUNDLED_RULEPACK.version)));
  console.log(swissKv('Indicators', `${c.orangeBold(String(BUNDLED_RULEPACK.stats.cves))} CVEs · ${c.orangeBold(String(BUNDLED_RULEPACK.stats.maliciousPackages))} malware pkgs · ${c.orangeBold(String(BUNDLED_RULEPACK.stats.maliciousDomains))} C2 domains`));
  console.log(swissKv('Watchdog', `${swissBadge(watchdog.status === 'healthy' ? 'ok' : watchdog.status === 'degraded' ? 'warn' : 'block', watchdog.status)} ${c.muted(`age=${watchdog.rulepackAgeMinutes}m`)}`));

  if (liveHealth) {
    const lw = (liveHealth.intelWatchdog as { status?: string; rulepackAgeMinutes?: number; staleFeeds?: string[] } | undefined);
    const auth = (liveHealth.authEnforced as { admin?: boolean; sso?: boolean; proxy?: boolean } | undefined);
    console.log(swissRule('Live Edge Airlock'));
    console.log(swissKv('Endpoint', c.boneBold(opts.url!)));
    console.log(swissKv('Rulepack', `${c.bone(String(liveHealth.rulepackVersion ?? 'unknown'))} ${c.muted(`(${liveHealth.rulepackAgeSeconds ?? 0}s old)`)}`));
    if (lw) console.log(swissKv('Feed Watchdog', `${swissBadge(lw.status === 'healthy' ? 'ok' : lw.status === 'degraded' ? 'warn' : 'block', lw.status ?? 'unknown')}${lw.staleFeeds?.length ? c.red(` stale: ${lw.staleFeeds.join(', ')}`) : ''}`));
    if (auth) console.log(swissKv('Auth Posture', `Admin=${auth.admin ? c.mint('ON') : c.red('OFF')} · SSO=${auth.sso ? c.mint('ON') : c.amber('TOKEN')} · Proxy=${auth.proxy ? c.mint('ON') : c.red('OFF')}`));
  }
  console.log('');
}

export async function runDoctor(opts: { url?: string; json?: boolean } = {}): Promise<void> {
  const sp = opts.json ? null : startSpinner('Running MASB diagnostic checks...', false);
  const configPaths = DEFAULT_MCP_CONFIG_PATHS(homedir(), process.cwd()).filter((p) => existsSync(p));
  let remoteTotal = 0, remoteViaMasb = 0, stdioCount = 0;
  const unwrapped: Array<{ file: string; server: string; url: string }> = [];

  for (const file of configPaths) {
    try {
      const json = JSON.parse(readFileSync(file, 'utf8')) as { mcpServers?: Record<string, { url?: string; command?: string }> };
      for (const [name, cfg] of Object.entries(json.mcpServers ?? {})) {
        if (cfg.url && /^https?:\/\//i.test(cfg.url)) {
          remoteTotal++;
          if (/\/mcp(\/|\?target=)/i.test(cfg.url)) remoteViaMasb++;
          else unwrapped.push({ file, server: name, url: cfg.url });
        } else if (cfg.command) {
          stdioCount++;
        }
      }
    } catch {}
  }

  const scan = scanTargets(configPaths);
  const watchdog = evaluateFeedWatchdog(BUNDLED_RULEPACK);
  let liveOk: boolean | null = null;
  if (opts.url) {
    try {
      const res = await fetch(`${opts.url.replace(/\/+$/, '')}/api/health`, { signal: AbortSignal.timeout(5000) });
      liveOk = res.status === 200;
    } catch { liveOk = false; }
  }
  sp?.succeed('Diagnostic sweep complete');

  const summary = {
    rulepackVersion: BUNDLED_RULEPACK.version,
    watchdogStatus: watchdog.status,
    configsFound: configPaths.length,
    remoteTotal,
    remoteViaMasb,
    unwrappedCount: unwrapped.length,
    unwrapped,
    stdioCount,
    scanFindings: scan.summary,
    ...(opts.url ? { liveEdgeUrl: opts.url, liveEdgeReachable: liveOk } : {}),
  };

  if (opts.json) { console.log(JSON.stringify(summary, null, 2)); return; }

  console.log(swissBanner('DOCTOR // ROUTING & POSTURE CHECK', `v${BUNDLED_RULEPACK.version}`));
  console.log(swissRule('Diagnostic Checks'));
  console.log(swissKv('1. Threat Intel', `${swissBadge(watchdog.status === 'healthy' ? 'ok' : 'warn', watchdog.status)} ${c.muted(`${BUNDLED_RULEPACK.stats.cves} CVEs · ${BUNDLED_RULEPACK.stats.maliciousPackages} MAL-*`)}`));
  const coverage = remoteTotal ? remoteViaMasb / remoteTotal : 1;
  console.log(swissKv('2. MASB Routing', `${swissProgressBar(coverage, 16)} ${c.boneBold(`${remoteViaMasb}/${remoteTotal}`)} remote MCPs routed via MASB`));
  console.log(swissKv('3. Local Scan', scan.summary.critical + scan.summary.high === 0
    ? `${swissBadge('ok', 'CLEAN')} ${c.muted(`${scan.mcpServersChecked} MCP(s), ${scan.skillsChecked} SKILL.md`)}`
    : `${swissBadge('block', `${scan.summary.critical} CRIT / ${scan.summary.high} HIGH`)} ${c.muted('run "npx masb-cli scan" for details')}`));
  if (stdioCount > 0) {
    console.log(swissKv('4. Local stdio', `${swissBadge('warn', `${stdioCount} LOCAL`)} ${c.muted('wrap with "npx masb-cli stdio -- <cmd>"')}`));
  }
  if (opts.url) {
    console.log(swissKv('5. Live Edge', liveOk ? `${swissBadge('ok', '200 OK')} ${c.bone(opts.url)}` : `${swissBadge('block', 'UNREACHABLE')} ${c.red(opts.url)}`));
  }

  if (unwrapped.length > 0) {
    console.log(swissRule('Bypassing MASB Directly'));
    for (const u of unwrapped.slice(0, 8)) {
      console.log(`  ${swissBadge('warn', 'DIRECT')} ${c.boneBold(u.server)} -> ${c.muted(u.url)}`);
    }
    console.log(`\n  ${c.orange('Fix:')} run ${c.boneBold(`npx masb-cli wrap --proxy ${opts.url ?? 'https://masb.yourdomain.ai'}`)}`);
  }
  console.log('');
}
