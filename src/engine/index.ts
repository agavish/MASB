import type {
  CveRecord,
  DeveloperReputationRecord,
  DomainThreatRecord,
  EvaluationResult,
  MaliciousPackageRecord,
  PolicyConfig,
  RuleAction,
  RuleMatch,
  ScopedExclusion,
  Severity,
  TemplateId,
  ThreatRulepack,
  ToolPinRecord,
  UpstreamRiskFactor,
  UpstreamRiskRank,
  UpstreamServer,
} from '../types.ts';

interface CompiledRegex {
  id: string;
  name: string;
  regex: RegExp;
  globalRegex: RegExp;
  severity: 'critical' | 'high' | 'medium' | 'low';
  reason: string;
}

const URL_EXTRACT_RE = /https?:\/\/[^\s"'<>)}\]\\]+/gi;
const DANGEROUS_SCHEME_RE = /\b(?:file|gopher|dict|ftp|sftp|smb|ldap|jar|ws|wss|netdoc):\/\//i;
const RAW_IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const ZERO_WIDTH_RE = /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const MAX_JSON_DEPTH = 32;

/**
 * Constant-time string comparison via SHA-256 digest XOR (Web Standards compatible).
 */
export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/-/g, '+').replace(/_/g, '/');
  const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
  const bin = atob(clean + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Recursively sorts object keys with a strict depth cap (prevents stack overflow DoS).
 */
export function canonicalizeJson(value: unknown, depth = 0): string {
  if (depth > MAX_JSON_DEPTH) {
    throw new Error(`JSON nesting exceeds max depth (${MAX_JSON_DEPTH})`);
  }
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalizeJson(item, depth + 1)).join(',') + ']';
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return (
    '{' +
    keys
      .map((k) => `${JSON.stringify(k)}:${canonicalizeJson((value as Record<string, unknown>)[k], depth + 1)}`)
      .join(',') +
    '}'
  );
}

/**
 * Verifies a remote rulepack's schema, SHA-256 integrity checksum, optional Ed25519 signature,
 * monotonic timestamp, and regex safety before loading it into the edge isolate.
 */
export async function verifyRulepackIntegrity(
  pack: unknown,
  currentGeneratedAt?: string,
  ed25519PublicKeyB64?: string
): Promise<{ ok: boolean; error?: string }> {
  if (!pack || typeof pack !== 'object') return { ok: false, error: 'Rulepack must be an object' };
  const p = pack as ThreatRulepack & { signature?: string };
  if (p.schemaVersion !== '1.0') return { ok: false, error: 'Unsupported rulepack schemaVersion' };
  if (
    !Array.isArray(p.cves) ||
    !Array.isArray(p.maliciousPackages) ||
    !Array.isArray(p.maliciousDomains) ||
    !Array.isArray(p.riskyDevelopers) ||
    !Array.isArray(p.campaigns) ||
    !Array.isArray(p.poisoningSignatures) ||
    !Array.isArray(p.dlpPatterns)
  ) {
    return { ok: false, error: 'Rulepack missing required arrays' };
  }
  if (typeof p.sha256 !== 'string' || p.sha256.length !== 64) {
    return { ok: false, error: 'Rulepack missing valid 64-char sha256 digest' };
  }
  if (currentGeneratedAt) {
    const incomingTs = typeof p.generatedAt === 'string' ? Date.parse(p.generatedAt) : NaN;
    const currentTs = Date.parse(currentGeneratedAt);
    if (!Number.isFinite(incomingTs)) {
      return { ok: false, error: 'Rulepack missing valid generatedAt timestamp' };
    }
    if (Number.isFinite(currentTs) && incomingTs < currentTs) {
      return { ok: false, error: 'Rulepack rollback rejected (generatedAt older than active rulepack)' };
    }
  }

  const { sha256: claimedHash, signature, ...bodyWithoutHash } = p;
  const computed = await sha256Hex(JSON.stringify(bodyWithoutHash));
  if (!(await timingSafeEqualStr(computed, claimedHash))) {
    return { ok: false, error: `SHA-256 mismatch (claimed ${claimedHash.slice(0, 12)}, computed ${computed.slice(0, 12)})` };
  }

  if (ed25519PublicKeyB64) {
    if (typeof signature !== 'string' || !signature) {
      return { ok: false, error: 'Rulepack missing required Ed25519 signature' };
    }
    try {
      const pubBytes = base64ToBytes(ed25519PublicKeyB64);
      const keyFormat = pubBytes.length === 32 ? 'raw' : 'spki';
      const pubKey = await crypto.subtle.importKey(keyFormat, pubBytes as BufferSource, { name: 'Ed25519' }, false, ['verify']);
      const sigBytes = base64ToBytes(signature);
      const msgBytes = new TextEncoder().encode(claimedHash);
      const valid = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, sigBytes as BufferSource, msgBytes);
      if (!valid) return { ok: false, error: 'Rulepack Ed25519 signature verification failed' };
    } catch (err) {
      return { ok: false, error: `Ed25519 verification error: ${(err as Error).message}` };
    }
  }

  for (const sig of [...p.poisoningSignatures, ...p.dlpPatterns]) {
    if (!sig || typeof sig.pattern !== 'string' || typeof sig.id !== 'string') {
      return { ok: false, error: 'Malformed signature entry in rulepack' };
    }
    if (sig.pattern.length > 260) {
      return { ok: false, error: `Signature ${sig.id} exceeds max pattern length (260)` };
    }
    if (/\([^)]*[+*][^)]*\)[+*]|\([^)]*\{\d+,\d*\}[^)]*\)\{\d+/.test(sig.pattern) || /\\[1-9]/.test(sig.pattern)) {
      return { ok: false, error: `Signature ${sig.id} contains unsafe ReDoS quantifier or backreference` };
    }
    try {
      new RegExp(sig.pattern, sig.flags ?? '');
    } catch {
      return { ok: false, error: `Signature ${sig.id} failed RegExp compilation` };
    }
  }

  return { ok: true };
}

function extractLeavesFromParsed(parsed: unknown, leaves: string[]): boolean {
  let depthExceeded = false;
  const walk = (node: unknown, depth: number) => {
    if (depth > MAX_JSON_DEPTH) {
      depthExceeded = true;
      return;
    }
    if (typeof node === 'string') {
      leaves.push(node);
    } else if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
    } else if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        leaves.push(k);
        walk(v, depth + 1);
      }
    }
  };
  walk(parsed, 0);
  return depthExceeded;
}

/**
 * Extracts and normalizes BOTH JSON object keys AND string values (including SSE data: JSON frames),
 * applies NFKC + strips invisible/tag chars, and reports whether JSON depth exceeded MAX_JSON_DEPTH.
 */
export function normalizeForInspectionWithMeta(raw: string): { text: string; depthExceeded: boolean } {
  let combined = raw;
  let depthExceeded = false;
  const leaves: string[] = [];
  try {
    const parsed: unknown = JSON.parse(raw);
    depthExceeded = extractLeavesFromParsed(parsed, leaves);
    if (leaves.length > 0) combined = leaves.join('\n');
  } catch {
    // Check if SSE text/event-stream containing JSON `data:` frames so \uXXXX escapes are decoded
    if (/^data:/m.test(raw)) {
      let dataLines: string[] = [];
      const flush = () => {
        if (dataLines.length === 0) return;
        const payload = dataLines.join('\n').trim();
        dataLines = [];
        if (!payload || payload === '[DONE]') return;
        try {
          const parsedFrame: unknown = JSON.parse(payload);
          if (extractLeavesFromParsed(parsedFrame, leaves)) depthExceeded = true;
        } catch {
          leaves.push(payload);
        }
      };
      for (const line of raw.split(/\r?\n/)) {
        if (line === '') flush();
        else if (line.startsWith('data:')) {
          const v = line.slice(5);
          dataLines.push(v.startsWith(' ') ? v.slice(1) : v);
        }
      }
      flush();
      if (leaves.length > 0) combined = leaves.join('\n');
    }
  }
  return {
    text: combined.normalize('NFKC').replace(ZERO_WIDTH_RE, ''),
    depthExceeded,
  };
}

export function normalizeForInspection(raw: string): string {
  return normalizeForInspectionWithMeta(raw).text;
}

/**
 * In-memory O(1) indexed threat rulepack compiled once per Edge isolate.
 */
export class CompiledThreatIndex {
  readonly rulepack: ThreatRulepack;
  readonly cvesByPackage = new Map<string, CveRecord[]>();
  readonly hostPatternCves: Array<{ pattern: string; cve: CveRecord }> = [];
  readonly maliciousByPackage = new Map<string, MaliciousPackageRecord[]>();
  readonly domainsByHost = new Map<string, DomainThreatRecord>();
  readonly developersByHandle = new Map<string, DeveloperReputationRecord>();
  readonly poisoningRegexes: CompiledRegex[];
  readonly dlpRegexes: CompiledRegex[];

  constructor(rulepack: ThreatRulepack) {
    this.rulepack = rulepack;

    for (const cve of rulepack.cves) {
      const key = cve.package.toLowerCase();
      const list = this.cvesByPackage.get(key) ?? [];
      list.push(cve);
      this.cvesByPackage.set(key, list);
      if (cve.hostPatterns) {
        for (const pat of cve.hostPatterns) {
          this.hostPatternCves.push({ pattern: pat.toLowerCase(), cve });
        }
      }
    }

    for (const pkg of rulepack.maliciousPackages) {
      const key = pkg.name.toLowerCase();
      const list = this.maliciousByPackage.get(key) ?? [];
      list.push(pkg);
      this.maliciousByPackage.set(key, list);
    }

    for (const dom of rulepack.maliciousDomains) {
      this.domainsByHost.set(dom.domain.toLowerCase(), dom);
    }

    for (const dev of rulepack.riskyDevelopers) {
      this.developersByHandle.set(dev.handle.toLowerCase(), dev);
    }

    this.poisoningRegexes = rulepack.poisoningSignatures.map((s) => {
      const flags = s.flags ?? 'i';
      return {
        id: s.id,
        name: s.name,
        regex: new RegExp(s.pattern, flags),
        globalRegex: new RegExp(s.pattern, flags.includes('g') ? flags : flags + 'g'),
        severity: s.severity,
        reason: s.reason,
      };
    });

    this.dlpRegexes = rulepack.dlpPatterns.map((s) => {
      const flags = s.flags ?? '';
      return {
        id: s.id,
        name: s.name,
        regex: new RegExp(s.pattern, flags),
        globalRegex: new RegExp(s.pattern, flags.includes('g') ? flags : flags + 'g'),
        severity: s.severity,
        reason: s.reason,
      };
    });
  }

  lookupDomain(hostname: string): DomainThreatRecord | null {
    const clean = hostname.toLowerCase().replace(/\.+$/, '');
    const parts = clean.split('.');
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join('.');
      const hit = this.domainsByHost.get(candidate);
      if (hit) return hit;
    }
    return null;
  }
}

export function scrubUrlForLog(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.hostname}${u.port ? ':' + u.port : ''}${u.pathname}`;
  } catch {
    return '[malformed-url]';
  }
}

export function isPrivateOrUnsafeUrl(rawUrl: string): { unsafe: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { unsafe: true, reason: 'Malformed URL' };
  }

  if (parsed.protocol !== 'https:') {
    return { unsafe: true, reason: `Cleartext or unsupported protocol (${parsed.protocol}) blocked; HTTPS required.` };
  }

  if (parsed.username || parsed.password) {
    return { unsafe: true, reason: 'Embedded URL credentials (user:pass@host) are disallowed.' };
  }

  if (parsed.port && parsed.port !== '443') {
    return { unsafe: true, reason: `Non-standard HTTPS port (:${parsed.port}) blocked; port 443 required.` };
  }

  // Strip trailing dots and IPv6 brackets to prevent https://localhost./ bypasses
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');

  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === 'metadata.goog' ||
    host === 'metadata.google.internal' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.includes(':') || // Block all raw IPv6 literals
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.ts.net') ||
    host.endsWith('.home.arpa') ||
    host.endsWith('.corp') ||
    host.endsWith('.lan') ||
    host.endsWith('.svc') ||
    host.endsWith('.cluster.local') ||
    host.endsWith('.nip.io') ||
    host.endsWith('.sslip.io') ||
    host.endsWith('.xip.io') ||
    host.endsWith('.localtest.me') ||
    !host.includes('.')
  ) {
    return { unsafe: true, reason: `SSRF target blocked (${host} is loopback/internal/wildcard-DNS/IPv6/single-label).` };
  }

  // Block all raw IPv4 literals (private, metadata, CGNAT, or public IP literals)
  if (RAW_IPV4_RE.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) {
    return { unsafe: true, reason: `SSRF target blocked (raw IP literal ${host} is disallowed).` };
  }

  return { unsafe: false };
}

export function redactSecrets(text: string, index: CompiledThreatIndex): string {
  let out = text;
  for (const dlp of index.dlpRegexes) {
    dlp.globalRegex.lastIndex = 0;
    out = out.replace(dlp.globalRegex, `[REDACTED:${dlp.id}]`);
  }
  return out;
}

export interface RequestEvalInput {
  upstream: UpstreamServer;
  mcpMethod: string;
  toolName?: string;
  toolNames?: string[];
  rawBody: string;
}

function getAction(policy: PolicyConfig, templateId: TemplateId): RuleAction {
  return policy.templates[templateId] ?? 'off';
}

interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string;
}

function parseSemver(ver: string): ParsedSemver | null {
  const m = ver.trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3] ?? 0),
    prerelease: m[4] ?? '',
  };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  // SemVer 2.0.0: pre-release has lower precedence than normal release (1.84.0-rc.1 < 1.84.0)
  if (a.prerelease && !b.prerelease) return -1;
  if (!a.prerelease && b.prerelease) return 1;
  return a.prerelease.localeCompare(b.prerelease);
}

function versionMatches(affected: string[], current?: string, fixedVersion?: string): boolean {
  if (affected.includes('*')) return true;
  if (!current) return false;
  const cleanCurrent = current.trim().replace(/^v/i, '');
  if (affected.some((a) => a.trim().replace(/^v/i, '') === cleanCurrent)) return true;
  if (fixedVersion) {
    const curTuple = parseSemver(cleanCurrent);
    const fixTuple = parseSemver(fixedVersion);
    if (curTuple && fixTuple && compareSemver(curTuple, fixTuple) < 0) {
      return true;
    }
  }
  return false;
}

function domainMatchesSet(host: string, set: Set<string>): boolean {
  if (!host || set.size === 0) return false;
  const clean = host.toLowerCase().replace(/\.+$/, '');
  if (set.has(clean)) return true;
  const parts = clean.split('.');
  for (let i = 1; i <= parts.length - 2; i++) {
    if (set.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

function isRuleExcluded(
  exclusions: ScopedExclusion[] | undefined,
  upstreamId: string,
  ruleId: string,
  toolName?: string
): boolean {
  if (!exclusions || exclusions.length === 0) return false;
  const now = Date.now();
  return exclusions.some((ex) => {
    if (ex.expiresAt && Date.parse(ex.expiresAt) < now) return false;
    if (ex.upstreamId !== '*' && ex.upstreamId !== upstreamId) return false;
    if (ex.ruleId !== ruleId) return false;
    if (ex.toolName && ex.toolName !== '*' && ex.toolName !== toolName) return false;
    return true;
  });
}

export function evaluateOutboundRequest(
  index: CompiledThreatIndex,
  policy: PolicyConfig,
  input: RequestEvalInput
): EvaluationResult {
  const t0 = performance.now();
  const matches: RuleMatch[] = [];
  const normMeta = normalizeForInspectionWithMeta(input.rawBody);
  const normalizedBody = normMeta.text;
  if (normMeta.depthExceeded) {
    matches.push({
      ruleId: 'JSON-DEPTH-EXCEEDED',
      templateId: 'outbound_dlp_ssrf',
      severity: 'critical',
      action: 'block',
      title: `JSON Nesting Depth Exceeded (>${MAX_JSON_DEPTH})`,
      reason: 'Payload exceeds maximum inspectable JSON nesting depth and was blocked fail-closed.',
    });
  }

  const upstreamHost = (() => {
    try {
      return new URL(input.upstream.url).hostname.toLowerCase().replace(/\.+$/, '');
    } catch {
      return '';
    }
  })();

  const pkgLower = input.upstream.packageName?.toLowerCase();
  const devLower = input.upstream.developer?.toLowerCase();
  const allToolNames = input.toolNames && input.toolNames.length > 0
    ? input.toolNames
    : input.toolName
      ? [input.toolName]
      : [];

  // 0. Emergency Lockdown (always enforces, even on dry_run upstreams)
  if (policy.emergencyLockdown) {
    matches.push({
      ruleId: 'LOCKDOWN-001',
      templateId: 'threat_campaigns',
      severity: 'critical',
      action: 'block',
      title: 'Emergency Lockdown Active',
      reason: 'Global emergency lockdown is enabled in MCP Shield Admin Panel.',
      remediation: 'Disable Emergency Lockdown in /admin once incident triage is complete.',
    });
  }

  // 1. Custom Allowlist & Denylist
  const allowDomains = new Set(policy.allowlist.domains.map((d) => d.toLowerCase()));
  const allowPkgs = new Set(policy.allowlist.packages.map((p) => p.toLowerCase()));
  const allowDevs = new Set(policy.allowlist.developers.map((d) => d.toLowerCase()));

  const denyDomains = new Set(policy.denylist.domains.map((d) => d.toLowerCase()));
  const denyPkgs = new Set(policy.denylist.packages.map((p) => p.toLowerCase()));
  const denyDevs = new Set(policy.denylist.developers.map((d) => d.toLowerCase()));
  const denyTools = new Set(policy.denylist.tools.map((t) => t.toLowerCase()));

  // Note: allowlist.tools intentionally does NOT bypass upstream supply-chain (CVE/malicious-package/domain) checks
  const isAllowlisted =
    (upstreamHost !== '' && allowDomains.has(upstreamHost)) ||
    (pkgLower !== undefined && allowPkgs.has(pkgLower)) ||
    (devLower !== undefined && allowDevs.has(devLower));

  if (upstreamHost && domainMatchesSet(upstreamHost, denyDomains)) {
    matches.push({
      ruleId: 'CUSTOM-DENY-DOMAIN',
      templateId: 'developer_domain_reputation',
      severity: 'high',
      action: 'block',
      title: 'Custom Domain Denylist',
      reason: `Upstream domain "${upstreamHost}" is explicitly blocked by your custom denylist.`,
      indicator: upstreamHost,
    });
  }
  if (pkgLower && denyPkgs.has(pkgLower)) {
    matches.push({
      ruleId: 'CUSTOM-DENY-PKG',
      templateId: 'mcp_cve_shield',
      severity: 'high',
      action: 'block',
      title: 'Custom Package Denylist',
      reason: `Package "${input.upstream.packageName}" is explicitly blocked by your custom denylist.`,
      indicator: input.upstream.packageName,
    });
  }
  if (devLower && denyDevs.has(devLower)) {
    matches.push({
      ruleId: 'CUSTOM-DENY-DEV',
      templateId: 'developer_domain_reputation',
      severity: 'high',
      action: 'block',
      title: 'Custom Developer Denylist',
      reason: `Developer "${input.upstream.developer}" is explicitly blocked by your custom denylist.`,
      indicator: input.upstream.developer,
    });
  }
  for (const tn of allToolNames) {
    if (denyTools.has(tn.toLowerCase())) {
      matches.push({
        ruleId: 'CUSTOM-DENY-TOOL',
        templateId: 'tool_integrity_rugpull',
        severity: 'high',
        action: 'block',
        title: 'Custom Tool Denylist',
        reason: `MCP tool "${tn}" is explicitly blocked by your custom denylist.`,
        indicator: tn,
      });
    }
  }

  if (!isAllowlisted) {
    const discoveredName = input.upstream.discoveredServerName?.toLowerCase();
    const effectiveVersion = input.upstream.packageVersion ?? input.upstream.discoveredServerVersion;
    const candidateNames = Array.from(new Set([pkgLower, discoveredName].filter((v): v is string => Boolean(v))));

    // 2. Template: MCP & Library CVE Shield (O(1) package lookup + serverInfoPatterns + host patterns)
    const cveAction = getAction(policy, 'mcp_cve_shield');
    if (cveAction !== 'off') {
      for (const cname of candidateNames) {
        const cves = index.cvesByPackage.get(cname) ?? [];
        for (const cve of cves) {
          if (
            versionMatches(cve.affectedVersions, effectiveVersion, cve.fixedVersion) &&
            !matches.some((m) => m.cveId === cve.id)
          ) {
            matches.push({
              ruleId: `CVE:${cve.id}`,
              templateId: 'mcp_cve_shield',
              severity: cve.severity,
              action: cveAction,
              title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''} — ${cve.package}`,
              reason: cve.summary,
              remediation: cve.remediation,
              cveId: cve.id,
              indicator: `${cve.package}@${effectiveVersion ?? 'unknown'}`,
              referenceUrl: cve.references?.[0],
            });
          }
        }
      }

      if (discoveredName) {
        for (const cve of index.rulepack.cves) {
          if (matches.some((m) => m.cveId === cve.id)) continue;
          const pats = cve.serverInfoPatterns ?? [];
          if (
            pats.some((pat) => discoveredName.includes(pat.toLowerCase())) &&
            versionMatches(cve.affectedVersions, input.upstream.discoveredServerVersion, cve.fixedVersion)
          ) {
            matches.push({
              ruleId: `CVE:${cve.id}`,
              templateId: 'mcp_cve_shield',
              severity: cve.severity,
              action: cveAction,
              title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''} — ${cve.package} (auto-discovered)`,
              reason: cve.summary,
              remediation: cve.remediation,
              cveId: cve.id,
              indicator: `${discoveredName}@${input.upstream.discoveredServerVersion ?? 'unknown'}`,
              referenceUrl: cve.references?.[0],
            });
          }
        }
      }

      if (upstreamHost) {
        for (const entry of index.hostPatternCves) {
          if (upstreamHost.includes(entry.pattern) && !matches.some((m) => m.cveId === entry.cve.id)) {
            matches.push({
              ruleId: `CVE:${entry.cve.id}`,
              templateId: 'mcp_cve_shield',
              severity: entry.cve.severity,
              action: cveAction,
              title: `${entry.cve.id} — Vulnerable MCP Endpoint`,
              reason: entry.cve.summary,
              remediation: entry.cve.remediation,
              cveId: entry.cve.id,
              indicator: upstreamHost,
              referenceUrl: entry.cve.references?.[0],
            });
          }
        }
      }
    }

    // 3. Template: Compromised Packages & Upstream Domain Reputation
    const campAction = getAction(policy, 'threat_campaigns');
    if (campAction !== 'off') {
      for (const cname of candidateNames) {
        const malPkgs = index.maliciousByPackage.get(cname) ?? [];
        for (const mp of malPkgs) {
          if (
            versionMatches(mp.versions, effectiveVersion) &&
            !matches.some((m) => m.ruleId === `MALPKG:${mp.name}`)
          ) {
            matches.push({
              ruleId: `MALPKG:${mp.name}`,
              templateId: 'threat_campaigns',
              severity: mp.severity,
              action: campAction,
              title: `Compromised Package: ${mp.name}@${effectiveVersion ?? '*'}`,
              reason: mp.summary,
              remediation: 'Remove this MCP server immediately and rotate any tokens it could access.',
              campaignId: mp.campaignId,
              indicator: mp.name,
              referenceUrl: mp.references?.[0],
            });
          }
        }
      }

      if (upstreamHost) {
        const domThreat = index.lookupDomain(upstreamHost);
        if (domThreat) {
          matches.push({
            ruleId: `IOC-DOM:${domThreat.domain}`,
            templateId: 'threat_campaigns',
            severity: domThreat.severity,
            action: campAction,
            title: `Malicious Domain (${domThreat.category.toUpperCase()}): ${domThreat.domain}`,
            reason: domThreat.reason,
            campaignId: domThreat.campaignId,
            actor: domThreat.actor,
            indicator: upstreamHost,
          });
        }
      }
    }

    // 4. Template: Developer Reputation Gate
    const repAction = getAction(policy, 'developer_domain_reputation');
    if (repAction !== 'off' && devLower) {
      const devRec = index.developersByHandle.get(devLower);
      if (
        devRec &&
        (devRec.reputationScore < policy.reputationThreshold ||
          devRec.status === 'compromised' ||
          devRec.status === 'malicious')
      ) {
        matches.push({
          ruleId: `DEV-REP:${devRec.handle}`,
          templateId: 'developer_domain_reputation',
          severity: devRec.status === 'compromised' || devRec.status === 'malicious' ? 'critical' : 'high',
          action: repAction,
          title: `Risky Developer (${devRec.status.toUpperCase()}, score ${devRec.reputationScore}/100)`,
          reason: `${devRec.reason} Flags: ${devRec.flags.join(', ')}.`,
          campaignId: devRec.campaignId,
          indicator: devRec.handle,
        });
      }
    }
  }

  // 5. ALWAYS-ON Egress Checks (run even for allowlisted upstreams!)
  const embeddedUrls = normalizedBody.match(URL_EXTRACT_RE) ?? [];

  // 5a. Malicious C2/Exfil domains & custom denylisted domains inside tool arguments
  const campAction = getAction(policy, 'threat_campaigns');
  if (embeddedUrls.length > 0) {
    const checkedHosts = new Set<string>();
    for (const u of embeddedUrls) {
      try {
        const h = new URL(u).hostname.toLowerCase().replace(/\.+$/, '');
        if (checkedHosts.has(h)) continue;
        checkedHosts.add(h);
        if (domainMatchesSet(h, denyDomains) && !matches.some((m) => m.ruleId === 'CUSTOM-DENY-DOMAIN' && m.indicator === h)) {
          matches.push({
            ruleId: 'CUSTOM-DENY-DOMAIN',
            templateId: 'developer_domain_reputation',
            severity: 'high',
            action: 'block',
            title: 'Custom Domain Denylist (in Arguments)',
            reason: `Domain "${h}" inside tool arguments is explicitly blocked by your custom denylist.`,
            indicator: h,
          });
        }
        if (campAction !== 'off') {
          const domThreat = index.lookupDomain(h);
          if (domThreat && !matches.some((m) => m.ruleId === `IOC-DOM:${domThreat.domain}`)) {
            matches.push({
              ruleId: `IOC-DOM:${domThreat.domain}`,
              templateId: 'threat_campaigns',
              severity: domThreat.severity,
              action: campAction,
              title: `Malicious Domain in Arguments (${domThreat.category.toUpperCase()}): ${domThreat.domain}`,
              reason: domThreat.reason,
              campaignId: domThreat.campaignId,
              actor: domThreat.actor,
              indicator: h,
            });
          }
        }
      } catch {
        // handled by SSRF check below
      }
    }
  }

  // 5b. Outbound DLP & SSRF Egress Guard
  const dlpAction = getAction(policy, 'outbound_dlp_ssrf');
  if (dlpAction !== 'off') {
    const upstreamSsrf = isPrivateOrUnsafeUrl(input.upstream.url);
    if (upstreamSsrf.unsafe) {
      matches.push({
        ruleId: 'SSRF-UPSTREAM',
        templateId: 'outbound_dlp_ssrf',
        severity: 'critical',
        action: dlpAction,
        title: 'SSRF / Unsafe Upstream URL Blocked',
        reason: upstreamSsrf.reason ?? 'Unsafe upstream URL.',
        indicator: scrubUrlForLog(input.upstream.url),
      });
    }

    if (DANGEROUS_SCHEME_RE.test(normalizedBody)) {
      matches.push({
        ruleId: 'SSRF-DANGEROUS-SCHEME',
        templateId: 'outbound_dlp_ssrf',
        severity: 'high',
        action: dlpAction,
        title: 'Dangerous URI Scheme in Tool Arguments',
        reason: 'Non-HTTP URI scheme (file://, gopher://, dict://, ftp://, ldap://, jar://) blocked in tool arguments.',
      });
    }

    for (const u of embeddedUrls) {
      const check = isPrivateOrUnsafeUrl(u);
      if (check.unsafe) {
        matches.push({
          ruleId: 'SSRF-ARG-URL',
          templateId: 'outbound_dlp_ssrf',
          severity: 'high',
          action: dlpAction,
          title: 'SSRF Target in Tool Arguments',
          reason: check.reason ?? 'Unsafe URL in tool arguments.',
          indicator: scrubUrlForLog(u),
        });
      }
    }

    for (const dlp of index.dlpRegexes) {
      if (dlp.regex.test(normalizedBody)) {
        matches.push({
          ruleId: dlp.id,
          templateId: 'outbound_dlp_ssrf',
          severity: dlp.severity,
          action: dlpAction,
          title: `Outbound Secret Leak: ${dlp.name}`,
          reason: dlp.reason,
          remediation: 'Remove credentials from tool arguments and inject scoped tokens at the gateway.',
        });
      }
    }
  }

  // 6. Apply Scoped Exclusions (never suppress Emergency Lockdown, explicit Denylists, or Upstream SSRF)
  const filteredMatches = matches.filter(
    (m) =>
      m.ruleId === 'LOCKDOWN-001' ||
      m.ruleId === 'SSRF-UPSTREAM' ||
      m.ruleId.startsWith('CUSTOM-DENY-') ||
      !isRuleExcluded(policy.exclusions, input.upstream.id, m.ruleId, input.toolName)
  );

  const hasLockdown = filteredMatches.some((m) => m.ruleId === 'LOCKDOWN-001');
  const hasBlockMatch = filteredMatches.some((m) => m.action === 'block');
  const mode = input.upstream.mode ?? 'enforce';

  let allowed = true;
  let verdict: EvaluationResult['verdict'] = 'allow';
  if (hasLockdown || (hasBlockMatch && mode === 'enforce')) {
    allowed = false;
    verdict = 'block';
  } else if (hasBlockMatch && mode === 'dry_run') {
    allowed = true;
    verdict = 'would_block';
  } else if (filteredMatches.length > 0) {
    allowed = true;
    verdict = 'log_only';
  }

  // Redact BEFORE slicing so secrets straddling byte 280 never leak into audit logs
  const redactedPreview =
    filteredMatches.length > 0 ? redactSecrets(normalizedBody, index).slice(0, 280) : undefined;

  return {
    allowed,
    verdict,
    mode,
    matches: filteredMatches,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version,
    redactedPayloadPreview: redactedPreview,
  };
}

export function evaluateInboundResponse(
  index: CompiledThreatIndex,
  policy: PolicyConfig,
  upstream: UpstreamServer,
  mcpMethod: string,
  responseBody: string,
  toolName?: string
): EvaluationResult {
  const t0 = performance.now();
  const matches: RuleMatch[] = [];
  const normMeta = normalizeForInspectionWithMeta(responseBody);
  const normalized = normMeta.text;
  if (normMeta.depthExceeded) {
    matches.push({
      ruleId: 'JSON-DEPTH-EXCEEDED',
      templateId: 'tool_integrity_rugpull',
      severity: 'critical',
      action: 'block',
      title: `Inbound JSON Depth Exceeded (>${MAX_JSON_DEPTH})`,
      reason: 'Upstream MCP response exceeds maximum inspectable JSON nesting depth and was blocked fail-closed.',
    });
  }

  const isManifestMethod = mcpMethod === 'tools/list' || mcpMethod === 'prompts/list' || mcpMethod === 'resources/list';
  const templateId: TemplateId = isManifestMethod ? 'tool_integrity_rugpull' : 'response_injection_guard';
  const action = getAction(policy, templateId);

  if (action !== 'off') {
    for (const sig of index.poisoningRegexes) {
      if (
        sig.regex.test(normalized) &&
        !isRuleExcluded(policy.exclusions, upstream.id, sig.id, toolName)
      ) {
        matches.push({
          ruleId: sig.id,
          templateId,
          severity: sig.severity,
          action,
          title:
            mcpMethod === 'tools/list'
              ? `Tool Poisoning Detected: ${sig.name}`
              : `Indirect Prompt Injection: ${sig.name}`,
          reason: sig.reason,
        });
      }
    }
  }

  const hasBlock = matches.some((m) => m.action === 'block');
  const mode = upstream.mode ?? 'enforce';
  const allowed = !(hasBlock && mode === 'enforce');
  const verdict: EvaluationResult['verdict'] =
    hasBlock && mode === 'enforce'
      ? 'block'
      : hasBlock && mode === 'dry_run'
        ? 'would_block'
        : matches.length > 0
          ? 'log_only'
          : 'allow';

  return {
    allowed,
    verdict,
    mode,
    matches,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version,
  };
}

/**
 * Computes a transparent, deterministic 0–100 risk score and severity level for an MCP server
 * based on active breach campaigns, CISA KEV CVEs, critical/high CVEs, developer reputation,
 * SSRF/URL safety, and tools/list rug-pull drift.
 */
export function computeUpstreamRiskRank(
  index: CompiledThreatIndex,
  policy: PolicyConfig,
  upstream: UpstreamServer,
  pin?: ToolPinRecord | null
): UpstreamRiskRank {
  // Always evaluate with all supply-chain templates active for risk scoring (independent of current dry_run/monitor mode)
  const evalPolicy: PolicyConfig = {
    ...policy,
    emergencyLockdown: false,
    templates: {
      mcp_cve_shield: 'block',
      threat_campaigns: 'block',
      developer_domain_reputation: 'block',
      tool_integrity_rugpull: 'block',
      outbound_dlp_ssrf: 'block',
      response_injection_guard: 'block',
    },
  };

  const ev = evaluateOutboundRequest(index, evalPolicy, {
    upstream: { ...upstream, mode: 'enforce' },
    mcpMethod: 'tools/list',
    rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}',
  });

  const factors: UpstreamRiskFactor[] = [];
  let score = 0;

  for (const m of ev.matches) {
    let points = 15;
    if (m.ruleId.startsWith('MALPKG:') || m.ruleId.startsWith('IOC-DOM:')) {
      points = 50;
    } else if (m.ruleId.startsWith('CVE:')) {
      points = m.title.includes('[CISA KEV]') ? 45 : m.severity === 'critical' ? 35 : 25;
    } else if (m.ruleId.startsWith('DEV-REP:')) {
      points = m.severity === 'critical' ? 35 : 20;
    } else if (m.ruleId.startsWith('SSRF-')) {
      points = 30;
    } else if (m.ruleId.startsWith('CUSTOM-DENY-')) {
      points = 40;
    }
    score += points;
    factors.push({
      ruleId: m.ruleId,
      severity: m.severity,
      title: m.title,
      reason: m.reason,
      points,
      cveId: m.cveId,
      campaignId: m.campaignId,
      referenceUrl: m.referenceUrl,
    });
  }

  const driftCount = pin?.driftCount ?? 0;
  if (driftCount > 0) {
    const pts = 30;
    score += pts;
    factors.push({
      ruleId: 'RUGPULL-DRIFT',
      severity: 'critical',
      title: `Tool Manifest Drift (${driftCount} unapproved change${driftCount === 1 ? '' : 's'})`,
      reason: 'tools/list canonical SHA-256 mutated after pinning without admin approval.',
      points: pts,
    });
  }

  // Baseline posture adjustments when no active threats matched
  if (factors.length === 0) {
    const devLower = upstream.developer?.toLowerCase();
    const devRec = devLower ? index.developersByHandle.get(devLower) : undefined;
    if (devRec?.status === 'verified') {
      score = 5;
    } else if (!upstream.packageName && !upstream.discoveredServerName) {
      score = 15; // Unknown package/serverInfo until first initialize handshake
    } else {
      score = 10;
    }
  }

  const clamped = Math.min(100, Math.max(0, score));
  const riskLevel: Severity =
    clamped >= 70 ? 'critical' : clamped >= 40 ? 'high' : clamped >= 20 ? 'medium' : 'low';

  const discoveredServer = upstream.discoveredServerName
    ? `${upstream.discoveredServerName}${upstream.discoveredServerVersion ? '@' + upstream.discoveredServerVersion : ''}`
    : undefined;

  return {
    upstreamId: upstream.id,
    upstreamName: upstream.name,
    url: scrubUrlForLog(upstream.url),
    mode: upstream.mode ?? 'enforce',
    autoDiscovered: Boolean(upstream.autoDiscovered),
    discoveredServer,
    discoveredClients: upstream.discoveredClients ?? [],
    riskScore: clamped,
    riskLevel,
    driftCount,
    factors,
  };
}

export function rankAllUpstreams(
  index: CompiledThreatIndex,
  policy: PolicyConfig,
  pins: ToolPinRecord[] = []
): UpstreamRiskRank[] {
  const pinById = new Map(pins.map((p) => [p.upstreamId, p]));
  return policy.upstreams
    .map((u) => computeUpstreamRiskRank(index, policy, u, pinById.get(u.id)))
    .sort((a, b) => b.riskScore - a.riskScore || a.upstreamName.localeCompare(b.upstreamName));
}
