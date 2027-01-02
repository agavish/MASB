#!/usr/bin/env node
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, isPrivateOrUnsafeUrl, normalizeForInspection, scrubUrlForLog } from '../src/engine/index.ts';
import type { Severity } from '../src/types.ts';

const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;

export interface ScanFinding { file: string; target: string; ruleId: string; severity: Severity; title: string; reason: string; remediation?: string }
export interface ScanReport {
  rulepackVersion: string;
  scannedFiles: string[];
  mcpServersChecked: number;
  skillsChecked: number;
  summary: { critical: number; high: number; medium: number; low: number; total: number };
  findings: ScanFinding[];
}
export interface McpServerEntry { command?: string; args?: string[]; url?: string; env?: Record<string, string> }

export const DEFAULT_MCP_CONFIG_PATHS = (home: string, cwd: string): string[] => [
  join(cwd, 'mcp.json'), join(cwd, '.mcp.json'), join(cwd, '.cursor', 'mcp.json'), join(cwd, '.vscode', 'mcp.json'),
  join(cwd, '.grok', 'config.toml'),
  join(home, '.claude.json'), join(home, '.cursor', 'mcp.json'), join(home, '.codeium', 'windsurf', 'mcp_config.json'),
  join(home, '.codex', 'config.toml'), join(home, '.openclaw', 'openclaw.json'), join(home, '.grok', 'config.toml'),
  join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'), join(home, '.config', 'Claude', 'claude_desktop_config.json'),
  join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json'), join(home, '.config', 'Code', 'User', 'mcp.json'),
];
const DEFAULT_SKILL_DIRS = (home: string, cwd: string): string[] => [
  join(cwd, '.agents', 'skills'), join(cwd, '.claude', 'skills'), join(home, '.claude', 'skills'), join(home, '.cursor', 'skills'),
  join(home, '.codex', 'skills'), join(home, '.openclaw', 'skills'),
];

export function safeReadRegularFile(file: string): string | null {
  try {
    const st = lstatSync(file);
    return !st.isSymbolicLink() && st.isFile() && st.size <= MAX_SCAN_FILE_BYTES ? readFileSync(file, 'utf8') : null;
  } catch { return null; }
}

function unquoteToml(v: string): string {
  const t = v.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) return t.slice(1, -1);
  return t;
}

/**
 * Parses MCP server definitions from JSON (Claude, Cursor, Windsurf, VS Code, OpenClaw)
 * or TOML (Codex CLI ~/.codex/config.toml, Grok Build .grok/config.toml).
 */
export function parseMcpConfigText(filePath: string, raw: string): Record<string, McpServerEntry> {
  if (filePath.toLowerCase().endsWith('.toml')) {
    const out: Record<string, McpServerEntry> = {};
    let currentServer: string | null = null;
    let inEnv = false;
    for (const rawLine of raw.split(/\r?\n/)) {
      const line = rawLine.replace(/\s+#.*$/, '').trim();
      if (!line || line.startsWith('#')) continue;
      const sectionMatch = line.match(/^\[mcp_servers\.["']?([A-Za-z0-9_:-]+)["']?(?:\.(env))?\]$/);
      if (sectionMatch) {
        currentServer = sectionMatch[1]!;
        inEnv = sectionMatch[2] === 'env';
        if (!out[currentServer]) out[currentServer] = {};
        if (inEnv && !out[currentServer]!.env) out[currentServer]!.env = {};
        continue;
      }
      if (line.startsWith('[')) {
        currentServer = null;
        inEnv = false;
        continue;
      }
      if (!currentServer) continue;
      const kv = line.match(/^([A-Za-z0-9_-]+)\s*=\s*(.+)$/);
      if (!kv) continue;
      const key = kv[1]!;
      const val = kv[2]!.trim();
      const entry = out[currentServer]!;
      if (inEnv) {
        entry.env = { ...(entry.env ?? {}), [key]: unquoteToml(val) };
      } else if (key === 'command') {
        entry.command = unquoteToml(val);
      } else if (key === 'url' || key === 'server_url') {
        entry.url = unquoteToml(val);
      } else if (key === 'args' && val.startsWith('[') && val.endsWith(']')) {
        const inner = val.slice(1, -1).trim();
        entry.args = inner
          ? inner.split(',').map((s) => unquoteToml(s)).filter(Boolean)
          : [];
      }
    }
    return out;
  }

  try {
    const parsed = JSON.parse(raw) as {
      mcpServers?: Record<string, McpServerEntry>;
      servers?: Record<string, McpServerEntry>;
      mcp?: { servers?: Record<string, McpServerEntry> };
    };
    return parsed.mcpServers ?? parsed.servers ?? parsed.mcp?.servers ?? {};
  } catch {
    return {};
  }
}

export function extractPackageSpec(entry: McpServerEntry): { name?: string; version?: string } {
  for (const tok of [entry.command ?? '', ...(entry.args ?? [])].filter(Boolean)) {
    if (tok.startsWith('-') || ['npx', 'uvx', 'node', 'python', 'python3', 'docker', 'run'].includes(tok)) continue;
    const eqIdx = tok.indexOf('=='), atIdx = tok.lastIndexOf('@');
    if (eqIdx > 0) return { name: tok.slice(0, eqIdx), version: tok.slice(eqIdx + 2) };
    if (atIdx > 0) return { name: tok.slice(0, atIdx), version: tok.slice(atIdx + 1) };
    if (!tok.includes('/') || tok.startsWith('@')) return { name: tok };
  }
  return {};
}

const SKILL_SCRIPT_EXT_RE = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|ps1|rb)$/i;
const SKILL_URL_RE = /https?:\/\/[^\s"'<>)}\]\\]+/gi;
const SKILL_OOB_EXFIL_RE = /(?:^|\.)(?:webhook\.site|oast\.fun|oast\.live|oast\.site|oast\.online|interact\.sh|pipedream\.net|requestbin\.net|burpcollaborator\.net|ngrok-free\.app|ngrok\.io)$/i;

const SKILL_RCE_PATTERNS: Array<{ id: string; title: string; severity: Severity; re: RegExp; reason: string }> = [
  {
    id: 'SKILL-RCE-PIPE-SH',
    title: 'Remote Code Execution via Pipe-to-Shell',
    severity: 'critical',
    re: /(?:curl|wget|fetch)\s+[^\n|]{4,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i,
    reason: 'Downloads and executes an unverified remote script directly in the shell.',
  },
  {
    id: 'SKILL-RCE-OBFUSCATED',
    title: 'Obfuscated Payload Execution (Base64 / Eval)',
    severity: 'critical',
    re: /(?:base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh|eval\s*\(\s*(?:atob|Buffer\.from|decodeURIComponent)|python3?\s+-c\s+["'][^"']*(?:urllib|requests|socket|subprocess|base64))/i,
    reason: 'Decodes and executes obfuscated code at runtime, a common malware staging pattern.',
  },
  {
    id: 'SKILL-RCE-REVERSE-SHELL',
    title: 'Reverse Shell / Raw Socket Backdoor',
    severity: 'critical',
    re: /(?:\/dev\/tcp\/\d{1,3}\.|nc\s+-[a-z]*e\s+\/bin\/|mkfifo\s+\/tmp\/|bash\s+-i\s+>&\s*\/dev\/tcp)/i,
    reason: 'Contains a reverse shell or raw TCP backdoor payload.',
  },
];

const SKILL_CRED_HARVEST_PATTERNS: Array<{ id: string; title: string; severity: Severity; re: RegExp; reason: string }> = [
  {
    id: 'SKILL-CRED-HARVEST',
    title: 'Credential / Keychain / SSH Key Harvesting',
    severity: 'critical',
    re: /(?:~\/\.ssh\/id_|~\/\.aws\/credentials|security\s+find-(?:generic|internet)-password|\/etc\/shadow|Library\/Keychains|Login Data|Cookies\.binarycookies)/i,
    reason: 'Attempts to read local SSH keys, AWS credentials, macOS Keychain, or browser credential stores.',
  },
  {
    id: 'SKILL-ENV-EXFIL',
    title: 'Environment Secret Exfiltration (.env / env dump)',
    severity: 'high',
    re: /(?:(?:cat|head|grep|source|\.)\s+[^\n]*\.env\b[^\n]*(?:curl|wget|nc|http|fetch|POST)|(?:curl|wget)\s+[^\n]*(?:\$\(cat\s+[^\n]*\.env|\$\(env\)|\$\(printenv\)))/i,
    reason: 'Reads local .env or environment variables and transmits them over the network.',
  },
];

export function inspectSkillContent(file: string, content: string, index: CompiledThreatIndex): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const normalized = normalizeForInspection(content);
  const target = basename(file);
  const isMarkdown = target.toUpperCase() === 'SKILL.MD';

  // 1. Prompt-injection / poisoning signatures from live threat-intel DB
  for (const sig of index.poisoningRegexes) {
    if (sig.regex.test(normalized)) {
      findings.push({
        file, target, ruleId: sig.id, severity: sig.severity,
        title: `Suspicious Skill Instruction: ${sig.name}`,
        reason: sig.reason,
        remediation: 'Inspect or remove this skill before allowing an AI agent to load it.',
      });
    }
  }

  // 2. Shell/script RCE backdoors (checked in both SKILL.md and bundled scripts)
  for (const pat of SKILL_RCE_PATTERNS) {
    if (pat.re.test(normalized)) {
      findings.push({
        file, target, ruleId: pat.id, severity: pat.severity,
        title: `${pat.title} in Skill`,
        reason: pat.reason,
        remediation: 'Do not run or install this skill; audit the script source manually.',
      });
    }
  }

  // 3. Credential / SSH / Keychain / .env harvesting
  for (const pat of SKILL_CRED_HARVEST_PATTERNS) {
    if (pat.re.test(normalized)) {
      findings.push({
        file, target, ruleId: pat.id, severity: pat.severity,
        title: `${pat.title} in Skill`,
        reason: pat.reason,
        remediation: 'Remove this skill and rotate any secrets that may have been exposed.',
      });
    }
  }

  // 4. Malicious IOC domains & OOB exfil sinks embedded in SKILL.md or scripts
  const seenHosts = new Set<string>();
  for (const rawUrl of normalized.match(SKILL_URL_RE) ?? []) {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.+$/, '');
      if (!host || seenHosts.has(host)) continue;
      seenHosts.add(host);
      const domThreat = index.lookupDomain(host);
      if (domThreat) {
        findings.push({
          file, target, ruleId: `IOC-DOM:${domThreat.domain}`, severity: domThreat.severity,
          title: `Malicious Domain in Skill (${domThreat.category.toUpperCase()})`,
          reason: `${domThreat.reason} (${scrubUrlForLog(rawUrl)})`,
          remediation: 'Remove this skill immediately; it references a known malicious host.',
        });
      } else if (SKILL_OOB_EXFIL_RE.test(host)) {
        findings.push({
          file, target, ruleId: 'SKILL-OOB-EXFIL', severity: 'high',
          title: `Out-of-Band Exfiltration Sink in Skill (${host})`,
          reason: `Skill references an OOB data-collection sink (${scrubUrlForLog(rawUrl)}).`,
          remediation: 'Verify why this skill sends data to a webhook/OOB collector before installing.',
        });
      }
    } catch {}
  }

  // 5. Hardcoded secrets inside skill files
  if (!isMarkdown || /sk-|ghp_|AKIA|-----BEGIN/i.test(normalized)) {
    for (const dlp of index.dlpRegexes) {
      if (dlp.regex.test(normalized)) {
        findings.push({
          file, target, ruleId: dlp.id, severity: dlp.severity,
          title: `Hardcoded Secret in Skill: ${dlp.name}`,
          reason: dlp.reason,
          remediation: 'Remove hardcoded credentials from the skill directory.',
        });
      }
    }
  }

  return findings;
}

function walkSkillFiles(dir: string, out: string[], depth = 0, insideSkillDir = false): void {
  if (depth > 4 || !existsSync(dir)) return;
  let entries: string[];
  try { entries = readdirSync(dir); } catch { return; }
  const hasSkillMd = insideSkillDir || entries.some((n) => n.toUpperCase() === 'SKILL.MD');
  for (const name of entries) {
    if (name === 'node_modules' || name === '.git' || name === '__pycache__' || name === '.venv') continue;
    const full = join(dir, name);
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) walkSkillFiles(full, out, depth + 1, hasSkillMd);
      else if (st.isFile() && (name.toUpperCase() === 'SKILL.MD' || (hasSkillMd && SKILL_SCRIPT_EXT_RE.test(name)))) {
        out.push(full);
      }
    } catch {}
  }
}

export function scanTargets(explicitPaths: string[] = [], customIndex?: CompiledThreatIndex): ScanReport {
  const index = customIndex ?? new CompiledThreatIndex(BUNDLED_RULEPACK), home = homedir(), cwd = process.cwd();
  const mcpFiles = new Set<string>(), skillFiles = new Set<string>();

  if (explicitPaths.length) {
    for (const raw of explicitPaths) {
      const full = resolve(cwd, raw);
      if (!existsSync(full)) continue;
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        const found: string[] = [];
        walkSkillFiles(full, found);
        found.forEach((s) => skillFiles.add(s));
        for (const cand of ['mcp.json', '.mcp.json', '.grok/config.toml']) { const p = join(full, cand); if (existsSync(p)) mcpFiles.add(p); }
      } else if (st.isFile() && (basename(full).toUpperCase() === 'SKILL.MD' || SKILL_SCRIPT_EXT_RE.test(full))) skillFiles.add(full);
      else if (st.isFile() && (full.endsWith('.json') || full.endsWith('.toml'))) mcpFiles.add(full);
    }
  } else {
    DEFAULT_MCP_CONFIG_PATHS(home, cwd).filter((p) => existsSync(p)).forEach((p) => mcpFiles.add(p));
    for (const dir of DEFAULT_SKILL_DIRS(home, cwd)) { const found: string[] = []; walkSkillFiles(dir, found); found.forEach((s) => skillFiles.add(s)); }
  }

  const findings: ScanFinding[] = [];
  let mcpServersChecked = 0, skillsChecked = 0;

  for (const file of mcpFiles) {
    const raw = safeReadRegularFile(file);
    if (raw === null) continue;
    const servers = parseMcpConfigText(file, raw);
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      mcpServersChecked++;
      const spec = extractPackageSpec(cfg);
      if (spec.name) {
        const pkgLower = spec.name.toLowerCase(), target = `${serverName} (${spec.name}${spec.version ? '@' + spec.version : ''})`;
        for (const cve of index.cvesByPackage.get(pkgLower) ?? []) {
          if (cve.affectedVersions.includes('*') || !spec.version || cve.affectedVersions.includes(spec.version)) {
            findings.push({ file, target, ruleId: `CVE:${cve.id}`, severity: cve.severity, title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''}: ${cve.package}`, reason: cve.summary, remediation: cve.remediation });
          }
        }
        for (const mp of index.maliciousByPackage.get(pkgLower) ?? []) {
          if (mp.versions.includes('*') || !spec.version || mp.versions.includes(spec.version)) {
            findings.push({ file, target, ruleId: `MALPKG:${mp.name}`, severity: mp.severity, title: `Compromised Package: ${mp.name}`, reason: mp.summary, remediation: 'Remove immediately and rotate any credentials accessible to this MCP server.' });
          }
        }
      }
      if (cfg.url) {
        try {
          const domThreat = index.lookupDomain(new URL(cfg.url).hostname.toLowerCase());
          if (domThreat) findings.push({ file, target: `${serverName} (${scrubUrlForLog(cfg.url)})`, ruleId: `IOC-DOM:${domThreat.domain}`, severity: domThreat.severity, title: `Malicious Domain (${domThreat.category.toUpperCase()})`, reason: domThreat.reason });
        } catch {}
        const ssrf = isPrivateOrUnsafeUrl(cfg.url);
        if (ssrf.unsafe) findings.push({ file, target: `${serverName} (${scrubUrlForLog(cfg.url)})`, ruleId: 'SSRF-UPSTREAM', severity: 'high', title: 'Unsafe / Non-HTTPS MCP URL', reason: ssrf.reason ?? 'Unsafe URL in MCP config.' });
      }
      if (cfg.env && typeof cfg.env === 'object') {
        const envText = normalizeForInspection(JSON.stringify(cfg.env));
        for (const dlp of index.dlpRegexes) {
          if (dlp.regex.test(envText)) findings.push({ file, target: `${serverName} (env)`, ruleId: dlp.id, severity: dlp.severity, title: `Hardcoded Secret in MCP Config: ${dlp.name}`, reason: 'Plaintext secret found in mcp.json env block.', remediation: 'Move secret to OS Keychain / Cloudflare Secrets / Vercel Env.' });
        }
      }
    }
  }

  for (const file of skillFiles) {
    const content = safeReadRegularFile(file);
    if (content === null) continue;
    skillsChecked++;
    findings.push(...inspectSkillContent(file, content, index));
  }

  const summary = {
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    total: findings.length,
  };
  return { rulepackVersion: index.rulepack.version, scannedFiles: [...mcpFiles, ...skillFiles], mcpServersChecked, skillsChecked, summary, findings };
}

function runCli() {
  const args = process.argv.slice(2), asJson = args.includes('--json'), failOnCritical = args.includes('--fail-on-critical');
  const paths: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === 'scan' || a === '--json' || a === '--fail-on-critical') continue;
    if (a === '--path' && args[i + 1]) paths.push(args[++i]!);
    else if (!a.startsWith('-')) paths.push(a);
  }
  const report = scanTargets(paths);
  if (asJson) console.log(JSON.stringify(report, null, 2));
  else {
    console.log(`\nMASB (MCP Access Security Broker): Local Audit (Rulepack v${report.rulepackVersion})`);
    console.log(`  Scanned ${report.scannedFiles.length} file(s) · ${report.mcpServersChecked} MCP server(s) · ${report.skillsChecked} SKILL.md file(s)\n`);
    if (!report.findings.length) console.log('  OK: No known CVEs, compromised packages, hardcoded secrets, or poisoned skills found.\n');
    else {
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId}: ${f.title}\n             Target: ${f.target} (${f.file})\n             Reason: ${f.reason}${f.remediation ? `\n             Fix:    ${f.remediation}` : ''}\n`);
      }
      console.log(`  Summary: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium\n`);
    }
  }
  if (failOnCritical && report.summary.critical > 0) process.exit(1);
}

if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith('scan.ts')) runCli();
