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
  TemplateId,
  ThreatRulepack,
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
const RAW_IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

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

/**
 * Recursively sorts object keys so tools/list SHA-256 hashing is deterministic
 * regardless of JSON key ordering from upstream MCP servers.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalizeJson).join(',') + ']';
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return (
    '{' +
    keys
      .map((k) => `${JSON.stringify(k)}:${canonicalizeJson((value as Record<string, unknown>)[k])}`)
      .join(',') +
    '}'
  );
}

/**
 * Verifies a remote rulepack's schema, SHA-256 integrity checksum, and regex safety
 * before loading it into the edge isolate.
 */
export async function verifyRulepackIntegrity(pack: unknown): Promise<{ ok: boolean; error?: string }> {
  if (!pack || typeof pack !== 'object') return { ok: false, error: 'Rulepack must be an object' };
  const p = pack as ThreatRulepack;
  if (p.schemaVersion !== '1.0') return { ok: false, error: 'Unsupported rulepack schemaVersion' };
  if (!Array.isArray(p.cves) || !Array.isArray(p.poisoningSignatures) || !Array.isArray(p.dlpPatterns)) {
    return { ok: false, error: 'Rulepack missing required arrays' };
  }
  if (typeof p.sha256 !== 'string' || p.sha256.length !== 64) {
    return { ok: false, error: 'Rulepack missing valid 64-char sha256 digest' };
  }

  // Recompute SHA-256 over the exact bodyWithoutHash structure
  const { sha256: claimedHash, ...bodyWithoutHash } = p;
  const computed = await sha256Hex(JSON.stringify(bodyWithoutHash));
  if (!(await timingSafeEqualStr(computed, claimedHash))) {
    return { ok: false, error: `SHA-256 mismatch (claimed ${claimedHash.slice(0, 12)}, computed ${computed.slice(0, 12)})` };
  }

  // Validate regex patterns to reject invalid or overly complex ReDoS-prone expressions
  for (const sig of [...p.poisoningSignatures, ...p.dlpPatterns]) {
    if (sig.pattern.length > 260) {
      return { ok: false, error: `Signature ${sig.id} exceeds max pattern length (260)` };
    }
    if (/\([^)]*[+*][^)]*\)[+*]/.test(sig.pattern)) {
      return { ok: false, error: `Signature ${sig.id} contains nested quantifier (ReDoS risk)` };
    }
    try {
      new RegExp(sig.pattern, sig.flags ?? '');
    } catch {
      return { ok: false, error: `Signature ${sig.id} failed RegExp compilation` };
    }
  }

  return { ok: true };
}

/**
 * Extracts and normalizes all string leaves from JSON (NFKC + strip zero-width chars)
 * so \u0073k-proj-... or zero-width obfuscation cannot bypass DLP or poisoning detection.
 */
export function normalizeForInspection(raw: string): string {
  let combined = raw;
  try {
    const parsed: unknown = JSON.parse(raw);
    const leaves: string[] = [];
    const walk = (node: unknown) => {
      if (typeof node === 'string') {
        leaves.push(node);
      } else if (Array.isArray(node)) {
        for (const item of node) walk(item);
      } else if (node && typeof node === 'object') {
        for (const v of Object.values(node as Record<string, unknown>)) walk(v);
      }
    };
    walk(parsed);
    if (leaves.length > 0) {
      combined = leaves.join('\n');
    }
  } catch {
    // Non-JSON payload (e.g., SSE text); inspect raw string
  }
  return combined.normalize('NFKC').replace(ZERO_WIDTH_RE, '');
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

  // Strip trailing dots and IPv6 brackets to prevent https://localhost./ bypasses
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');

  if (
    !host ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host.includes(':') || // Block all raw IPv6 literals
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.ts.net') ||
    !host.includes('.')
  ) {
    return { unsafe: true, reason: `SSRF target blocked (${host} is loopback/internal/IPv6/single-label).` };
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

function versionMatches(affected: string[], current?: string): boolean {
  if (affected.includes('*')) return true;
  if (!current) return false;
  return affected.includes(current);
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
  const normalizedBody = normalizeForInspection(input.rawBody);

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
  const allowTools = new Set(policy.allowlist.tools.map((t) => t.toLowerCase()));

  const denyDomains = new Set(policy.denylist.domains.map((d) => d.toLowerCase()));
  const denyPkgs = new Set(policy.denylist.packages.map((p) => p.toLowerCase()));
  const denyDevs = new Set(policy.denylist.developers.map((d) => d.toLowerCase()));
  const denyTools = new Set(policy.denylist.tools.map((t) => t.toLowerCase()));

  const isAllowlisted =
    (upstreamHost !== '' && allowDomains.has(upstreamHost)) ||
    (pkgLower !== undefined && allowPkgs.has(pkgLower)) ||
    (devLower !== undefined && allowDevs.has(devLower)) ||
    (allToolNames.length > 0 && allToolNames.every((t) => allowTools.has(t.toLowerCase())));

  if (upstreamHost && denyDomains.has(upstreamHost)) {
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
    // 2. Template: MCP & Library CVE Shield (O(1) package lookup + pre-indexed host patterns)
    const cveAction = getAction(policy, 'mcp_cve_shield');
    if (cveAction !== 'off') {
      if (pkgLower) {
        const cves = index.cvesByPackage.get(pkgLower) ?? [];
        for (const cve of cves) {
          if (versionMatches(cve.affectedVersions, input.upstream.packageVersion)) {
            matches.push({
              ruleId: `CVE:${cve.id}`,
              templateId: 'mcp_cve_shield',
              severity: cve.severity,
              action: cveAction,
              title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''} — ${cve.package}`,
              reason: cve.summary,
              remediation: cve.remediation,
              cveId: cve.id,
              indicator: `${cve.package}@${input.upstream.packageVersion ?? 'unknown'}`,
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
            });
          }
        }
      }
    }

    // 3. Template: Compromised Packages & Upstream Domain Reputation
    const campAction = getAction(policy, 'threat_campaigns');
    if (campAction !== 'off') {
      if (pkgLower) {
        const malPkgs = index.maliciousByPackage.get(pkgLower) ?? [];
        for (const mp of malPkgs) {
          if (versionMatches(mp.versions, input.upstream.packageVersion)) {
            matches.push({
              ruleId: `MALPKG:${mp.name}`,
              templateId: 'threat_campaigns',
              severity: mp.severity,
              action: campAction,
              title: `Compromised Package: ${mp.name}@${input.upstream.packageVersion ?? '*'}`,
              reason: mp.summary,
              remediation: 'Remove this MCP server immediately and rotate any tokens it could access.',
              campaignId: mp.campaignId,
              indicator: mp.name,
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

  // 5a. Malicious C2/Exfil domains inside tool arguments
  const campAction = getAction(policy, 'threat_campaigns');
  if (campAction !== 'off' && embeddedUrls.length > 0) {
    const checkedHosts = new Set<string>();
    for (const u of embeddedUrls) {
      try {
        const h = new URL(u).hostname.toLowerCase().replace(/\.+$/, '');
        if (checkedHosts.has(h)) continue;
        checkedHosts.add(h);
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

  // 6. Apply Scoped Exclusions (except Emergency Lockdown)
  const filteredMatches = matches.filter(
    (m) => m.ruleId === 'LOCKDOWN-001' || !isRuleExcluded(policy.exclusions, input.upstream.id, m.ruleId, input.toolName)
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
  const normalized = normalizeForInspection(responseBody);

  const templateId: TemplateId =
    mcpMethod === 'tools/list' ? 'tool_integrity_rugpull' : 'response_injection_guard';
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
