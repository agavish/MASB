import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { CompiledThreatIndex } from '../src/engine/index.ts';
import { normalizeForInspection, scrubUrlForLog } from '../src/engine/index.ts';
import type { Severity } from '../src/types.ts';
import { loadLatestThreatIndex } from './intel.ts';
import { safeReadRegularFile, type ScanFinding } from './scan.ts';

export interface ParsedDependency {
  ecosystem: 'npm' | 'PyPI';
  name: string;
  version?: string;
  sourceFile: string;
}

export interface DependencyAuditReport {
  rulepackVersion: string;
  intelSource: 'live' | 'cache' | 'bundled';
  osvQueried: boolean;
  scannedFiles: string[];
  packagesChecked: number;
  hooksChecked: number;
  summary: { critical: number; high: number; medium: number; low: number; total: number };
  findings: ScanFinding[];
}

const OSV_BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const URL_RE = /https?:\/\/[^\s"'<>)}\]\\]+/gi;
const OOB_HOST_RE = /(?:^|\.)(?:webhook\.site|oast\.fun|oast\.live|oast\.site|interact\.sh|pipedream\.net|requestbin\.net|ngrok-free\.app|ngrok\.io)$/i;

const HOOK_BACKDOOR_PATTERNS: Array<{ id: string; title: string; severity: Severity; re: RegExp; reason: string }> = [
  {
    id: 'DEP-LIFECYCLE-RCE',
    title: 'Install-Time Shell Backdoor / Pipe-to-Shell',
    severity: 'critical',
    re: /(?:(?:curl|wget)\s+[^\n|]{4,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh|eval\s*\(\s*(?:atob|Buffer\.from|decodeURIComponent)|\/dev\/tcp\/)/i,
    reason: 'Install hook downloads or decodes and executes untrusted code during package installation.',
  },
  {
    id: 'DEP-LIFECYCLE-CRED-EXFIL',
    title: 'Install-Time Credential / .env Harvesting',
    severity: 'critical',
    re: /(?:~\/\.ssh\/id_|~\/\.aws\/credentials|process\.env\b[^\n]*(?:fetch|http|https|axios|curl|wget|request)|\.env\b[^\n]*(?:curl|wget|http|fetch|POST)|security\s+find-(?:generic|internet)-password)/i,
    reason: 'Install hook reads credentials or environment secrets and transmits them externally.',
  },
];

function cleanVersion(raw?: string): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().replace(/^[~^=<>!]+/, '').split(/\s+/)[0] ?? '';
  return /^\d+\.\d+/.test(cleaned) ? cleaned : undefined;
}

export function parsePackageSpec(manager: 'npm' | 'pip' | 'uv', raw: string): { ecosystem: 'npm' | 'PyPI'; name: string; version?: string } {
  const eco = manager === 'npm' ? 'npm' : 'PyPI';
  const trimmed = raw.trim();
  if (eco === 'npm') {
    const atIdx = trimmed.lastIndexOf('@');
    if (atIdx > 0) return { ecosystem: 'npm', name: trimmed.slice(0, atIdx), version: cleanVersion(trimmed.slice(atIdx + 1)) };
    return { ecosystem: 'npm', name: trimmed };
  }
  const m = trimmed.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:(==|>=|<=|~=|!=|>|<)(.+))?$/);
  if (m) return { ecosystem: 'PyPI', name: m[1]!, version: cleanVersion(m[3]) };
  return { ecosystem: 'PyPI', name: trimmed };
}

export function parseDependencyManifests(rootDir: string): {
  deps: ParsedDependency[];
  scannedFiles: string[];
  hooks: Array<{ file: string; target: string; content: string }>;
} {
  const dir = resolve(rootDir);
  const deps: ParsedDependency[] = [];
  const scannedFiles: string[] = [];
  const hooks: Array<{ file: string; target: string; content: string }> = [];
  const seen = new Set<string>();

  const addDep = (d: ParsedDependency) => {
    const key = `${d.ecosystem}:${d.name.toLowerCase()}@${d.version ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push(d);
  };

  // 1. package.json
  const pkgPath = join(dir, 'package.json');
  if (existsSync(pkgPath)) {
    const raw = safeReadRegularFile(pkgPath);
    if (raw) {
      scannedFiles.push(pkgPath);
      try {
        const pkg = JSON.parse(raw) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
          optionalDependencies?: Record<string, string>;
          peerDependencies?: Record<string, string>;
          scripts?: Record<string, string>;
        };
        for (const section of [pkg.dependencies, pkg.devDependencies, pkg.optionalDependencies, pkg.peerDependencies]) {
          for (const [name, ver] of Object.entries(section ?? {})) {
            addDep({ ecosystem: 'npm', name, version: cleanVersion(ver), sourceFile: pkgPath });
          }
        }
        for (const hookName of ['preinstall', 'install', 'postinstall', 'prepare']) {
          const script = pkg.scripts?.[hookName];
          if (typeof script === 'string' && script.trim()) {
            hooks.push({ file: pkgPath, target: `package.json scripts.${hookName}`, content: script });
          }
        }
      } catch {}
    }
  }

  // 2. package-lock.json (v2/v3)
  const lockPath = join(dir, 'package-lock.json');
  if (existsSync(lockPath)) {
    const raw = safeReadRegularFile(lockPath);
    if (raw) {
      scannedFiles.push(lockPath);
      try {
        const lock = JSON.parse(raw) as { packages?: Record<string, { version?: string; name?: string }> };
        for (const [pkgKey, meta] of Object.entries(lock.packages ?? {})) {
          if (!pkgKey || !pkgKey.includes('node_modules/')) continue;
          const name = meta.name ?? pkgKey.slice(pkgKey.lastIndexOf('node_modules/') + 'node_modules/'.length);
          if (name) addDep({ ecosystem: 'npm', name, version: cleanVersion(meta.version), sourceFile: lockPath });
        }
      } catch {}
    }
  }

  // 3. requirements.txt
  const reqPath = join(dir, 'requirements.txt');
  if (existsSync(reqPath)) {
    const raw = safeReadRegularFile(reqPath);
    if (raw) {
      scannedFiles.push(reqPath);
      for (const rawLine of raw.split(/\r?\n/)) {
        const line = rawLine.replace(/#.*$/, '').trim();
        if (!line || line.startsWith('-')) continue;
        const spec = parsePackageSpec('pip', line);
        if (spec.name) addDep({ ecosystem: 'PyPI', name: spec.name, version: spec.version, sourceFile: reqPath });
      }
    }
  }

  // 4. pyproject.toml
  const pyprojPath = join(dir, 'pyproject.toml');
  if (existsSync(pyprojPath)) {
    const raw = safeReadRegularFile(pyprojPath);
    if (raw) {
      scannedFiles.push(pyprojPath);
      const depBlock = raw.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
      if (depBlock?.[1]) {
        for (const m of depBlock[1].matchAll(/["']([^"']+)["']/g)) {
          const spec = parsePackageSpec('pip', m[1]!);
          if (spec.name) addDep({ ecosystem: 'PyPI', name: spec.name, version: spec.version, sourceFile: pyprojPath });
        }
      }
    }
  }

  // 5. setup.py (install-time Python execution hook)
  const setupPyPath = join(dir, 'setup.py');
  if (existsSync(setupPyPath)) {
    const raw = safeReadRegularFile(setupPyPath);
    if (raw) {
      scannedFiles.push(setupPyPath);
      hooks.push({ file: setupPyPath, target: 'setup.py', content: raw });
    }
  }

  return { deps, scannedFiles, hooks };
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: Array<{ id?: string; summary?: string; aliases?: string[] }>;
  }>;
}

async function queryOsvBatch(
  deps: ParsedDependency[],
  fetcher: typeof fetch,
): Promise<{ queried: boolean; findings: ScanFinding[] }> {
  if (!deps.length) return { queried: false, findings: [] };
  const findings: ScanFinding[] = [];
  let queried = false;

  for (let i = 0; i < deps.length; i += 100) {
    const slice = deps.slice(i, i + 100);
    const queries = slice.map((d) => ({
      package: { name: d.name, ecosystem: d.ecosystem },
      ...(d.version ? { version: d.version } : {}),
    }));
    try {
      const res = await fetcher(OSV_BATCH_URL, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ queries }),
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) continue;
      queried = true;
      const body = (await res.json()) as OsvBatchResponse;
      const results = body.results ?? [];
      for (let j = 0; j < slice.length; j++) {
        const dep = slice[j]!;
        const vulns = results[j]?.vulns ?? [];
        for (const v of vulns.slice(0, 3)) {
          const id = v.id ?? 'OSV-UNKNOWN';
          const isMalware = id.startsWith('MAL-');
          findings.push({
            file: dep.sourceFile,
            target: `${dep.ecosystem}:${dep.name}${dep.version ? '@' + dep.version : ''}`,
            ruleId: isMalware ? `OSV-MALWARE:${id}` : `OSV:${id}`,
            severity: isMalware ? 'critical' : 'high',
            title: isMalware ? `Malicious ${dep.ecosystem} Package (${id}): ${dep.name}` : `Vulnerable ${dep.ecosystem} Package (${id}): ${dep.name}`,
            reason: v.summary ?? (isMalware ? 'Flagged as active malware in OpenSSF Malicious Packages (OSV).' : `Known vulnerability ${id} in ${dep.name}.`),
            remediation: isMalware
              ? 'Do NOT install. Remove immediately and rotate all credentials.'
              : `Upgrade ${dep.name} to a patched version (see https://osv.dev/vulnerability/${id}).`,
          });
        }
      }
    } catch {
      // Offline or OSV unreachable; MASB local threat intel still ran
    }
  }
  return { queried, findings };
}

function checkLocalIntelAndHooks(
  deps: ParsedDependency[],
  hooks: Array<{ file: string; target: string; content: string }>,
  index: CompiledThreatIndex,
): ScanFinding[] {
  const findings: ScanFinding[] = [];

  for (const dep of deps) {
    const pkgLower = dep.name.toLowerCase();
    const target = `${dep.ecosystem}:${dep.name}${dep.version ? '@' + dep.version : ''}`;
    for (const mp of index.maliciousByPackage.get(pkgLower) ?? []) {
      if (mp.versions.includes('*') || !dep.version || mp.versions.includes(dep.version)) {
        findings.push({
          file: dep.sourceFile, target, ruleId: `MALPKG:${mp.name}`, severity: mp.severity,
          title: `Compromised Package (MASB Intel): ${mp.name}`,
          reason: mp.summary,
          remediation: 'Remove immediately and rotate credentials.',
        });
      }
    }
    for (const cve of index.cvesByPackage.get(pkgLower) ?? []) {
      if (cve.affectedVersions.includes('*') || !dep.version || cve.affectedVersions.includes(dep.version)) {
        findings.push({
          file: dep.sourceFile, target, ruleId: `CVE:${cve.id}`, severity: cve.severity,
          title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''}: ${cve.package}`,
          reason: cve.summary,
          remediation: cve.remediation,
        });
      }
    }
  }

  for (const hook of hooks) {
    const normalized = normalizeForInspection(hook.content);
    for (const pat of HOOK_BACKDOOR_PATTERNS) {
      if (pat.re.test(normalized)) {
        findings.push({
          file: hook.file, target: hook.target, ruleId: pat.id, severity: pat.severity,
          title: `${pat.title} (${hook.target})`,
          reason: pat.reason,
          remediation: 'Use "npm install --ignore-scripts" and audit the lifecycle script manually.',
        });
      }
    }
    for (const rawUrl of normalized.match(URL_RE) ?? []) {
      try {
        const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.+$/, '');
        const domThreat = index.lookupDomain(host);
        if (domThreat) {
          findings.push({
            file: hook.file, target: hook.target, ruleId: `IOC-DOM:${domThreat.domain}`, severity: domThreat.severity,
            title: `Malicious Domain in Install Hook (${domThreat.category.toUpperCase()})`,
            reason: `${domThreat.reason} (${scrubUrlForLog(rawUrl)})`,
            remediation: 'Do not run this install script; remove the compromised package.',
          });
        } else if (OOB_HOST_RE.test(host)) {
          findings.push({
            file: hook.file, target: hook.target, ruleId: 'DEP-HOOK-OOB-EXFIL', severity: 'high',
            title: `OOB Exfiltration Sink in Install Hook (${host})`,
            reason: `Install hook contacts OOB collector ${scrubUrlForLog(rawUrl)}.`,
            remediation: 'Audit why an install script sends traffic to a webhook collector.',
          });
        }
      } catch {}
    }
  }

  return findings;
}

export async function auditProjectDependencies(opts: {
  dir?: string;
  offline?: boolean;
  fetcher?: typeof fetch;
  index?: CompiledThreatIndex;
} = {}): Promise<DependencyAuditReport> {
  const loaded = opts.index
    ? { index: opts.index, source: 'bundled' as const, rulepackVersion: opts.index.rulepack.version }
    : await loadLatestThreatIndex({ offline: opts.offline });

  const { deps, scannedFiles, hooks } = parseDependencyManifests(opts.dir ?? process.cwd());
  const localFindings = checkLocalIntelAndHooks(deps, hooks, loaded.index);
  const osvRes = opts.offline
    ? { queried: false, findings: [] }
    : await queryOsvBatch(deps, opts.fetcher ?? fetch);

  const findings = [...localFindings, ...osvRes.findings];
  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    total: findings.length,
  };
  return {
    rulepackVersion: loaded.rulepackVersion,
    intelSource: loaded.source,
    osvQueried: osvRes.queried,
    scannedFiles,
    packagesChecked: deps.length,
    hooksChecked: hooks.length,
    summary,
    findings,
  };
}

export interface SafeInstallResult {
  allowed: boolean;
  executed: boolean;
  manager: 'npm' | 'pip' | 'uv';
  packages: string[];
  command: string;
  rulepackVersion: string;
  intelSource: 'live' | 'cache' | 'bundled';
  findings: ScanFinding[];
  exitCode: number;
}

export async function runSafeInstall(opts: {
  manager: 'npm' | 'pip' | 'uv';
  packages: string[];
  offline?: boolean;
  dryRun?: boolean;
  force?: boolean;
  fetcher?: typeof fetch;
  index?: CompiledThreatIndex;
}): Promise<SafeInstallResult> {
  const loaded = opts.index
    ? { index: opts.index, source: 'bundled' as const, rulepackVersion: opts.index.rulepack.version }
    : await loadLatestThreatIndex({ offline: opts.offline });

  const deps: ParsedDependency[] = opts.packages.map((raw) => {
    const spec = parsePackageSpec(opts.manager, raw);
    return { ...spec, sourceFile: 'cli-install' };
  });

  const localFindings = checkLocalIntelAndHooks(deps, [], loaded.index);
  const osvRes = opts.offline
    ? { queried: false, findings: [] }
    : await queryOsvBatch(deps, opts.fetcher ?? fetch);
  const findings = [...localFindings, ...osvRes.findings];

  const hasBlocker = findings.some((f) => f.severity === 'critical' || f.ruleId.startsWith('MALPKG:') || f.ruleId.startsWith('OSV-MALWARE:'));
  const allowed = !hasBlocker || Boolean(opts.force);

  const cmdArgs = opts.manager === 'npm'
    ? ['install', '--ignore-scripts', ...opts.packages]
    : opts.manager === 'uv'
      ? ['add', ...opts.packages]
      : ['install', ...opts.packages];
  const command = `${opts.manager} ${cmdArgs.join(' ')}`;

  if (!allowed || opts.dryRun) {
    return {
      allowed,
      executed: false,
      manager: opts.manager,
      packages: opts.packages,
      command,
      rulepackVersion: loaded.rulepackVersion,
      intelSource: loaded.source,
      findings,
      exitCode: allowed ? 0 : 1,
    };
  }

  const res = spawnSync(opts.manager, cmdArgs, { stdio: 'inherit' });
  return {
    allowed: true,
    executed: true,
    manager: opts.manager,
    packages: opts.packages,
    command,
    rulepackVersion: loaded.rulepackVersion,
    intelSource: loaded.source,
    findings,
    exitCode: res.status ?? 0,
  };
}
