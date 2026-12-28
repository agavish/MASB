#!/usr/bin/env node
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import {
  CompiledThreatIndex,
  isPrivateOrUnsafeUrl,
  normalizeForInspection,
  scrubUrlForLog,
} from '../src/engine/index.ts';
import type { Severity } from '../src/types.ts';

const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

function safeReadRegularFile(file: string): string | null {
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_SCAN_FILE_BYTES) return null;
    return readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

export interface ScanFinding {
  file: string;
  target: string;
  ruleId: string;
  severity: Severity;
  title: string;
  reason: string;
  remediation?: string;
}

export interface ScanReport {
  rulepackVersion: string;
  scannedFiles: string[];
  mcpServersChecked: number;
  skillsChecked: number;
  summary: { critical: number; high: number; medium: number; low: number; total: number };
  findings: ScanFinding[];
}

interface McpServerEntry {
  command?: string;
  args?: string[];
  url?: string;
  env?: Record<string, string>;
}

const DEFAULT_CONFIG_CANDIDATES = (home: string, cwd: string): string[] => [
  join(cwd, 'mcp.json'),
  join(cwd, '.mcp.json'),
  join(cwd, '.cursor', 'mcp.json'),
  join(cwd, '.vscode', 'mcp.json'),
  join(home, '.claude.json'),
  join(home, '.cursor', 'mcp.json'),
  join(home, '.codeium', 'windsurf', 'mcp_config.json'),
  join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
  join(home, '.config', 'Claude', 'claude_desktop_config.json'),
];

const DEFAULT_SKILL_DIRS = (home: string, cwd: string): string[] => [
  join(cwd, '.agents', 'skills'),
  join(cwd, '.claude', 'skills'),
  join(home, '.claude', 'skills'),
  join(home, '.cursor', 'skills'),
];

function extractPackageSpec(entry: McpServerEntry): { name?: string; version?: string } {
  const tokens = [entry.command ?? '', ...(entry.args ?? [])].filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith('-') || ['npx', 'uvx', 'node', 'python', 'python3', 'docker', 'run'].includes(tok)) {
      continue;
    }
    // Handle scoped npm (@scope/pkg@1.2.3) or plain pkg@1.2.3 / pkg==1.2.3
    const eqIdx = tok.indexOf('==');
    if (eqIdx > 0) {
      return { name: tok.slice(0, eqIdx), version: tok.slice(eqIdx + 2) };
    }
    const atIdx = tok.lastIndexOf('@');
    if (atIdx > 0) {
      return { name: tok.slice(0, atIdx), version: tok.slice(atIdx + 1) };
    }
    if (!tok.includes('/') || tok.startsWith('@')) {
      return { name: tok };
    }
  }
  return {};
}

function walkSkillFiles(dir: string, out: string[], depth = 0): void {
  if (depth > 4 || !existsSync(dir)) return;
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (name === 'node_modules' || name === '.git') continue;
    const full = join(dir, name);
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walkSkillFiles(full, out, depth + 1);
      } else if (st.isFile() && name.toUpperCase() === 'SKILL.MD') {
        out.push(full);
      }
    } catch {
      // ignore unreadable paths
    }
  }
}

export function scanTargets(explicitPaths: string[] = []): ScanReport {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const home = homedir();
  const cwd = process.cwd();

  const mcpFiles = new Set<string>();
  const skillFiles = new Set<string>();

  if (explicitPaths.length > 0) {
    for (const raw of explicitPaths) {
      const full = resolve(cwd, raw);
      if (!existsSync(full)) continue;
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        const foundSkills: string[] = [];
        walkSkillFiles(full, foundSkills);
        for (const s of foundSkills) skillFiles.add(s);
        for (const cand of ['mcp.json', '.mcp.json']) {
          const p = join(full, cand);
          if (existsSync(p)) mcpFiles.add(p);
        }
      } else if (st.isFile() && basename(full).toUpperCase() === 'SKILL.MD') {
        skillFiles.add(full);
      } else if (st.isFile() && full.endsWith('.json')) {
        mcpFiles.add(full);
      }
    }
  } else {
    for (const cand of DEFAULT_CONFIG_CANDIDATES(home, cwd)) {
      if (existsSync(cand)) mcpFiles.add(cand);
    }
    for (const dir of DEFAULT_SKILL_DIRS(home, cwd)) {
      const found: string[] = [];
      walkSkillFiles(dir, found);
      for (const s of found) skillFiles.add(s);
    }
  }

  const findings: ScanFinding[] = [];
  let mcpServersChecked = 0;
  let skillsChecked = 0;

  // 1. Audit MCP JSON configs
  for (const file of mcpFiles) {
    const raw = safeReadRegularFile(file);
    if (raw === null) continue;
    let parsed: { mcpServers?: Record<string, McpServerEntry>; servers?: Record<string, McpServerEntry> };
    try {
      parsed = JSON.parse(raw) as typeof parsed;
    } catch {
      continue;
    }

    const servers = parsed.mcpServers ?? parsed.servers ?? {};
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      mcpServersChecked++;

      // Check package name & version against CVEs and malicious packages
      const spec = extractPackageSpec(cfg);
      if (spec.name) {
        const pkgLower = spec.name.toLowerCase();
        for (const cve of index.cvesByPackage.get(pkgLower) ?? []) {
          if (cve.affectedVersions.includes('*') || !spec.version || cve.affectedVersions.includes(spec.version)) {
            findings.push({
              file,
              target: `${serverName} (${spec.name}${spec.version ? '@' + spec.version : ''})`,
              ruleId: `CVE:${cve.id}`,
              severity: cve.severity,
              title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''} — ${cve.package}`,
              reason: cve.summary,
              remediation: cve.remediation,
            });
          }
        }
        for (const mp of index.maliciousByPackage.get(pkgLower) ?? []) {
          if (mp.versions.includes('*') || !spec.version || mp.versions.includes(spec.version)) {
            findings.push({
              file,
              target: `${serverName} (${spec.name}${spec.version ? '@' + spec.version : ''})`,
              ruleId: `MALPKG:${mp.name}`,
              severity: mp.severity,
              title: `Compromised Package: ${mp.name}`,
              reason: mp.summary,
              remediation: 'Remove immediately and rotate any credentials accessible to this MCP server.',
            });
          }
        }
      }

      // Check remote URL for malicious domains or SSRF/cleartext HTTP
      if (cfg.url) {
        try {
          const host = new URL(cfg.url).hostname.toLowerCase();
          const domThreat = index.lookupDomain(host);
          if (domThreat) {
            findings.push({
              file,
              target: `${serverName} (${scrubUrlForLog(cfg.url)})`,
              ruleId: `IOC-DOM:${domThreat.domain}`,
              severity: domThreat.severity,
              title: `Malicious Domain (${domThreat.category.toUpperCase()})`,
              reason: domThreat.reason,
            });
          }
        } catch {
          // handled below
        }
        const ssrf = isPrivateOrUnsafeUrl(cfg.url);
        if (ssrf.unsafe) {
          findings.push({
            file,
            target: `${serverName} (${scrubUrlForLog(cfg.url)})`,
            ruleId: 'SSRF-UPSTREAM',
            severity: 'high',
            title: 'Unsafe / Non-HTTPS MCP URL',
            reason: ssrf.reason ?? 'Unsafe URL in MCP config.',
          });
        }
      }

      // Check hardcoded plaintext secrets in env blocks (never print raw values!)
      if (cfg.env && typeof cfg.env === 'object') {
        const envText = normalizeForInspection(JSON.stringify(cfg.env));
        for (const dlp of index.dlpRegexes) {
          if (dlp.regex.test(envText)) {
            findings.push({
              file,
              target: `${serverName} (env)`,
              ruleId: dlp.id,
              severity: dlp.severity,
              title: `Hardcoded Secret in MCP Config: ${dlp.name}`,
              reason: 'Plaintext secret found in mcp.json env block.',
              remediation: 'Move secret to OS Keychain / Cloudflare Secrets / Vercel Env.',
            });
          }
        }
      }
    }
  }

  // 2. Audit SKILL.md files for prompt injection & exfil directives
  for (const file of skillFiles) {
    const content = safeReadRegularFile(file);
    if (content === null) continue;
    skillsChecked++;
    const normalized = normalizeForInspection(content);
    for (const sig of index.poisoningRegexes) {
      if (sig.regex.test(normalized)) {
        findings.push({
          file,
          target: basename(file),
          ruleId: sig.id,
          severity: sig.severity,
          title: `Suspicious Skill Instruction: ${sig.name}`,
          reason: sig.reason,
        });
      }
    }
  }

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    total: findings.length,
  };

  return {
    rulepackVersion: BUNDLED_RULEPACK.version,
    scannedFiles: [...mcpFiles, ...skillFiles],
    mcpServersChecked,
    skillsChecked,
    summary,
    findings,
  };
}

function runCli() {
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');
  const failOnCritical = args.includes('--fail-on-critical');

  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === 'scan' || a === '--json' || a === '--fail-on-critical') continue;
    if (a === '--path' && args[i + 1]) {
      paths.push(args[++i]!);
    } else if (!a.startsWith('-')) {
      paths.push(a);
    }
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
        const tag = f.severity.toUpperCase().padEnd(8);
        console.log(`   [${tag}] ${f.ruleId} — ${f.title}`);
        console.log(`              Target: ${f.target} (${f.file})`);
        console.log(`              Reason: ${f.reason}`);
        if (f.remediation) console.log(`              Fix:    ${f.remediation}`);
        console.log('');
      }
      console.log(
        `   Summary: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium\n`
      );
    }
  }

  if (failOnCritical && report.summary.critical > 0) {
    process.exit(1);
  }
}

if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith('scan.ts')) {
  runCli();
}
