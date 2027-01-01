import { pqcVerifyMlDsa87, sha384Hex } from '../crypto/pqc.ts';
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
import { enrichMatchesWithTaxonomy } from './taxonomy.ts';
export { classifyMcpTaxonomy, enrichMatchesWithTaxonomy, evaluateFeedWatchdog } from './taxonomy.ts';
export type { FeedWatchdogReport } from './taxonomy.ts';

interface CompiledRegex {
  id: string;
  name: string;
  regex: RegExp;
  globalRegex: RegExp;
  severity: Severity;
  reason: string;
}

const URL_EXTRACT_RE = /https?:\/\/[^\s"'<>)}\]\\]+/gi;
const DANGEROUS_SCHEME_RE = /\b(?:file|gopher|dict|ftp|sftp|smb|ldap|jar|ws|wss|netdoc):\/\//i;
const RAW_IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const ZERO_WIDTH_RE = /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
const MAX_JSON_DEPTH = 32;
const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.ts.net', '.home.arpa', '.corp', '.lan', '.svc', '.cluster.local', '.nip.io', '.sslip.io', '.xip.io', '.localtest.me'];
const BLOCKED_HOSTS = new Set(['', 'localhost', 'metadata.goog', 'metadata.google.internal', '0.0.0.0', '::1']);

/** Constant-time string comparison via SHA-256 digest XOR (Web Standards). */
export async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  return diff === 0;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(clean + (clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4))));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function canonicalizeJson(value: unknown, depth = 0): string {
  if (depth > MAX_JSON_DEPTH) throw new Error(`JSON nesting exceeds max depth (${MAX_JSON_DEPTH})`);
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map((item) => canonicalizeJson(item, depth + 1)).join(',') + ']';
  const obj = value as Record<string, unknown>;
  return '{' + Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k], depth + 1)}`).join(',') + '}';
}

/** Verifies rulepack schema, SHA-256/SHA-384 checksum, optional Ed25519 + ML-DSA-87 (NSA CNSA 2.0) signatures, monotonic timestamp, and ReDoS safety. */
export async function verifyRulepackIntegrity(
  pack: unknown,
  currentGeneratedAt?: string,
  ed25519PublicKeyB64?: string,
  mlDsa87PublicKeyB64?: string,
): Promise<{ ok: boolean; error?: string }> {
  if (!pack || typeof pack !== 'object') return { ok: false, error: 'Rulepack must be an object' };
  const p = pack as ThreatRulepack & { signature?: string; signatureMlDsa87?: string; sha384?: string };
  if (p.schemaVersion !== '1.0') return { ok: false, error: 'Unsupported rulepack schemaVersion' };
  const arrays = [p.cves, p.maliciousPackages, p.maliciousDomains, p.riskyDevelopers, p.campaigns, p.poisoningSignatures, p.dlpPatterns];
  if (!arrays.every(Array.isArray)) return { ok: false, error: 'Rulepack missing required arrays' };
  if (typeof p.sha256 !== 'string' || p.sha256.length !== 64) return { ok: false, error: 'Rulepack missing valid 64-char sha256 digest' };

  if (currentGeneratedAt) {
    const incomingTs = typeof p.generatedAt === 'string' ? Date.parse(p.generatedAt) : NaN;
    const currentTs = Date.parse(currentGeneratedAt);
    if (!Number.isFinite(incomingTs)) return { ok: false, error: 'Rulepack missing valid generatedAt timestamp' };
    if (Number.isFinite(currentTs) && incomingTs < currentTs) return { ok: false, error: 'Rulepack rollback rejected (generatedAt older than active rulepack)' };
  }

  const { sha256: claimedHash, sha384: claimedSha384, signature, signatureMlDsa87, ...bodyWithoutHash } = p;
  const canonicalBody = JSON.stringify(bodyWithoutHash);
  const computed = await sha256Hex(canonicalBody);
  if (!(await timingSafeEqualStr(computed, claimedHash))) {
    return { ok: false, error: `SHA-256 mismatch (claimed ${claimedHash.slice(0, 12)}, computed ${computed.slice(0, 12)})` };
  }
  if (typeof claimedSha384 === 'string' && claimedSha384.length > 0) {
    const computed384 = await sha384Hex(canonicalBody);
    if (!(await timingSafeEqualStr(computed384, claimedSha384))) {
      return { ok: false, error: `CNSA 2.0 SHA-384 mismatch (claimed ${claimedSha384.slice(0, 12)}, computed ${computed384.slice(0, 12)})` };
    }
  }

  if (ed25519PublicKeyB64) {
    if (typeof signature !== 'string' || !signature) return { ok: false, error: 'Rulepack missing required Ed25519 signature' };
    try {
      const pubBytes = base64ToBytes(ed25519PublicKeyB64);
      const pubKey = await crypto.subtle.importKey(pubBytes.length === 32 ? 'raw' : 'spki', pubBytes as BufferSource, { name: 'Ed25519' }, false, ['verify']);
      const valid = await crypto.subtle.verify({ name: 'Ed25519' }, pubKey, base64ToBytes(signature) as BufferSource, new TextEncoder().encode(claimedHash));
      if (!valid) return { ok: false, error: 'Rulepack Ed25519 signature verification failed' };
    } catch (err) {
      return { ok: false, error: `Ed25519 verification error: ${(err as Error).message}` };
    }
  }

  if (mlDsa87PublicKeyB64) {
    if (typeof signatureMlDsa87 !== 'string' || !signatureMlDsa87) return { ok: false, error: 'Rulepack missing required CNSA 2.0 ML-DSA-87 signature' };
    const signedDigest = claimedSha384 || claimedHash;
    if (!pqcVerifyMlDsa87(signedDigest, signatureMlDsa87, mlDsa87PublicKeyB64)) {
      return { ok: false, error: 'Rulepack CNSA 2.0 ML-DSA-87 signature verification failed' };
    }
  }

  for (const sig of [...p.poisoningSignatures, ...p.dlpPatterns]) {
    if (!sig || typeof sig.pattern !== 'string' || typeof sig.id !== 'string') return { ok: false, error: 'Malformed signature entry in rulepack' };
    if (sig.pattern.length > 260) return { ok: false, error: `Signature ${sig.id} exceeds max pattern length (260)` };
    if (/\([^)]*[+*][^)]*\)[+*]|\([^)]*\{\d+,\d*\}[^)]*\)\{\d+/.test(sig.pattern) || /\\[1-9]/.test(sig.pattern)) {
      return { ok: false, error: `Signature ${sig.id} contains unsafe ReDoS quantifier or backreference` };
    }
    try { new RegExp(sig.pattern, sig.flags ?? ''); } catch { return { ok: false, error: `Signature ${sig.id} failed RegExp compilation` }; }
  }
  return { ok: true };
}

function extractLeavesFromParsed(parsed: unknown, leaves: string[]): boolean {
  let depthExceeded = false;
  const walk = (node: unknown, depth: number) => {
    if (depth > MAX_JSON_DEPTH) { depthExceeded = true; return; }
    if (typeof node === 'string') leaves.push(node);
    else if (Array.isArray(node)) for (const item of node) walk(item, depth + 1);
    else if (node && typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) { leaves.push(k); walk(v, depth + 1); }
    }
  };
  walk(parsed, 0);
  return depthExceeded;
}

const CONFUSABLE_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
  '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K', '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T', '\u0425': 'X',
};
const CONFUSABLE_RE = /[\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425]/g;
const BIDI_CTRL_RE = /[\u00ad\u202a-\u202e\u2066-\u2069]/g;

/** Extracts JSON keys/strings (including SSE data: frames), applies NFKC + strips zero-width/bidi/Unicode Tag chars + confusables + encoded URLs/base64. */
export function normalizeForInspectionWithMeta(raw: string): { text: string; depthExceeded: boolean } {
  let combined = raw;
  let depthExceeded = false;
  const leaves: string[] = [];
  try {
    depthExceeded = extractLeavesFromParsed(JSON.parse(raw), leaves);
    if (leaves.length > 0) combined = leaves.join('\n');
  } catch {
    if (/^data:/m.test(raw)) {
      let dataLines: string[] = [];
      const flush = () => {
        if (dataLines.length === 0) return;
        const payload = dataLines.join('\n').trim();
        dataLines = [];
        if (!payload || payload === '[DONE]') return;
        try { if (extractLeavesFromParsed(JSON.parse(payload), leaves)) depthExceeded = true; } catch { leaves.push(payload); }
      };
      for (const line of raw.split(/\r?\n/)) {
        if (line === '') flush();
        else if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''));
      }
      flush();
      if (leaves.length > 0) combined = leaves.join('\n');
    }
  }
  let text = combined.normalize('NFKC').replace(ZERO_WIDTH_RE, '').replace(BIDI_CTRL_RE, '').replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] ?? ch);
  // Decode percent-encoded URLs (e.g. http%3A%2F%2F169.254.169.254)
  if (/https?%3a%2f%2f/i.test(text)) {
    try { text += '\n' + decodeURIComponent(text); } catch {}
  }
  // Decode short base64 snippets when paired with decode/base64 cues
  if (/base64|decode/i.test(text)) {
    const b64Matches = text.match(/[A-Za-z0-9+/]{24,400}={0,2}/g);
    if (b64Matches) {
      for (const tok of b64Matches.slice(0, 4)) {
        try {
          const decoded = atob(tok);
          if (/^[\x09\x0a\x0d\x20-\x7e]{12,}$/.test(decoded)) text += '\n' + decoded;
        } catch {}
      }
    }
  }
  return { text, depthExceeded };
}

export const normalizeForInspection = (raw: string): string => normalizeForInspectionWithMeta(raw).text;

const compileSigs = (list: ThreatRulepack['poisoningSignatures'], defaultFlags: string): CompiledRegex[] =>
  list.map((s) => {
    const flags = s.flags ?? defaultFlags;
    return { id: s.id, name: s.name, regex: new RegExp(s.pattern, flags), globalRegex: new RegExp(s.pattern, flags.includes('g') ? flags : flags + 'g'), severity: s.severity, reason: s.reason };
  });

/** In-memory O(1) indexed threat rulepack compiled once per Edge isolate. */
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
      const k = cve.package.toLowerCase();
      (this.cvesByPackage.get(k) ?? this.cvesByPackage.set(k, []).get(k)!).push(cve);
      for (const pat of cve.hostPatterns ?? []) this.hostPatternCves.push({ pattern: pat.toLowerCase(), cve });
    }
    for (const pkg of rulepack.maliciousPackages) {
      const k = pkg.name.toLowerCase();
      (this.maliciousByPackage.get(k) ?? this.maliciousByPackage.set(k, []).get(k)!).push(pkg);
    }
    for (const dom of rulepack.maliciousDomains) this.domainsByHost.set(dom.domain.toLowerCase(), dom);
    for (const dev of rulepack.riskyDevelopers) this.developersByHandle.set(dev.handle.toLowerCase(), dev);
    this.poisoningRegexes = compileSigs(rulepack.poisoningSignatures, 'i');
    this.dlpRegexes = compileSigs(rulepack.dlpPatterns, '');
  }

  lookupDomain(hostname: string): DomainThreatRecord | null {
    const parts = hostname.toLowerCase().replace(/\.+$/, '').split('.');
    for (let i = 0; i <= parts.length - 2; i++) {
      const hit = this.domainsByHost.get(parts.slice(i).join('.'));
      if (hit) return hit;
    }
    return null;
  }
}

export function scrubUrlForLog(rawUrl: string): string {
  try { const u = new URL(rawUrl); return `${u.protocol}//${u.hostname}${u.port ? ':' + u.port : ''}${u.pathname}`; }
  catch { return '[malformed-url]'; }
}

export function isPrivateOrUnsafeUrl(rawUrl: string): { unsafe: boolean; reason?: string } {
  let parsed: URL;
  try { parsed = new URL(rawUrl); } catch { return { unsafe: true, reason: 'Malformed URL' }; }
  if (parsed.protocol !== 'https:') return { unsafe: true, reason: `Cleartext or unsupported protocol (${parsed.protocol}) blocked; HTTPS required.` };
  if (parsed.username || parsed.password) return { unsafe: true, reason: 'Embedded URL credentials (user:pass@host) are disallowed.' };
  if (parsed.port && parsed.port !== '443') return { unsafe: true, reason: `Non-standard HTTPS port (:${parsed.port}) blocked; port 443 required.` };
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (BLOCKED_HOSTS.has(host) || host.includes(':') || !host.includes('.') || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return { unsafe: true, reason: `SSRF target blocked (${host} is loopback/internal/wildcard-DNS/IPv6/single-label).` };
  }
  if (RAW_IPV4_RE.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) {
    return { unsafe: true, reason: `SSRF target blocked (raw IP literal ${host} is disallowed).` };
  }
  return { unsafe: false };
}

export function redactSecrets(text: string, index: CompiledThreatIndex): string {
  let out = text;
  for (const dlp of index.dlpRegexes) { dlp.globalRegex.lastIndex = 0; out = out.replace(dlp.globalRegex, `[REDACTED:${dlp.id}]`); }
  return out;
}

export interface RequestEvalInput {
  upstream: UpstreamServer;
  mcpMethod: string;
  toolName?: string;
  toolNames?: string[];
  rawBody: string;
  agentName?: string;
  sessionTainted?: boolean;
  sessionTaintReason?: string;
  pinnedTool?: { name: string; inputSchema?: { required?: string[]; properties?: Record<string, unknown>; additionalProperties?: boolean } };
  sessionEntities?: Set<string>;
}

const getAction = (policy: PolicyConfig, templateId: TemplateId): RuleAction => policy.templates[templateId] ?? 'off';

function fnv1aHex(str: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(16).padStart(8, '0');
}

export function fingerprintPromptShingles(prompt: string, windowSize = 6): string[] {
  const words = prompt.toLowerCase().replace(/[^a-z0-9\s]+/g, ' ').trim().split(/\s+/).filter(Boolean);
  if (words.length < windowSize) return words.length ? [fnv1aHex(words.join(' '))] : [];
  const out = new Set<string>();
  for (let i = 0; i <= words.length - windowSize; i++) out.add(fnv1aHex(words.slice(i, i + windowSize).join(' ')));
  return [...out];
}

export function detectPromptLeakage(text: string, policy: PolicyConfig): RuleMatch[] {
  const action = getAction(policy, 'system_prompt_guard');
  const cfg = policy.promptGuard;
  if (action === 'off' || !cfg) return [];
  const matches: RuleMatch[] = [];
  const norm = normalizeForInspection(text);
  const normLower = norm.toLowerCase();
  for (const canary of cfg.canaryTokens ?? []) {
    if (canary && normLower.includes(canary.toLowerCase())) {
      matches.push({ ruleId: 'LLM07-CANARY-LEAK', templateId: 'system_prompt_guard', severity: 'critical', action, title: 'System Prompt Leakage: Canary Token Exposed', reason: 'A registered system-prompt canary token was detected in outbound/response text.', remediation: 'Block prompt extraction attempts and rotate the canary token.', indicator: canary.slice(0, 12) });
      break;
    }
  }
  if ((cfg.promptShingles?.length ?? 0) > 0) {
    const targetSet = new Set(cfg.promptShingles);
    const candidateShingles = fingerprintPromptShingles(norm);
    const hits = candidateShingles.filter((s) => targetSet.has(s));
    const minHits = cfg.minShingleMatches ?? 2;
    if (hits.length >= minHits) {
      matches.push({ ruleId: 'LLM07-PROMPT-LEAK', templateId: 'system_prompt_guard', severity: 'high', action, title: 'System Prompt Leakage: Shingle Fingerprint Match', reason: `Text matched ${hits.length} hashed 6-gram shingles from the protected system prompt (threshold ${minHits}).`, remediation: 'Prevent agents from echoing system instructions into tool arguments or user outputs.', indicator: `${hits.length} shingles` });
    }
  }
  return matches;
}

function parseSemver(ver: string): [number, number, number, string] | null {
  const m = ver.trim().replace(/^v/i, '').match(/^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3] ?? 0), m[4] ?? ''] : null;
}

function compareSemver(a: [number, number, number, string], b: [number, number, number, string]): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] - b[1];
  if (a[2] !== b[2]) return a[2] - b[2];
  if (a[3] && !b[3]) return -1;
  if (!a[3] && b[3]) return 1;
  return a[3].localeCompare(b[3]);
}

function versionMatches(affected: string[], current?: string, fixedVersion?: string): boolean {
  if (affected.includes('*')) return true;
  if (!current) return false;
  const clean = current.trim().replace(/^v/i, '');
  if (affected.some((a) => a.trim().replace(/^v/i, '') === clean)) return true;
  if (fixedVersion) {
    const curT = parseSemver(clean);
    const fixT = parseSemver(fixedVersion);
    if (curT && fixT && compareSemver(curT, fixT) < 0) return true;
  }
  return false;
}

function domainMatchesSet(host: string, set: Set<string>): boolean {
  if (!host || set.size === 0) return false;
  const clean = host.toLowerCase().replace(/\.+$/, '');
  if (set.has(clean)) return true;
  const parts = clean.split('.');
  for (let i = 1; i <= parts.length - 2; i++) if (set.has(parts.slice(i).join('.'))) return true;
  return false;
}

function isRuleExcluded(exclusions: ScopedExclusion[] | undefined, upstreamId: string, ruleId: string, toolName?: string): boolean {
  if (!exclusions || exclusions.length === 0) return false;
  const now = Date.now();
  return exclusions.some(
    (ex) =>
      !(ex.expiresAt && Date.parse(ex.expiresAt) < now) &&
      (ex.upstreamId === '*' || ex.upstreamId === upstreamId) &&
      ex.ruleId === ruleId &&
      (!ex.toolName || ex.toolName === '*' || ex.toolName === toolName)
  );
}

const toLowerSet = (arr: string[]) => new Set(arr.map((x) => x.toLowerCase()));

export function evaluateOutboundRequest(index: CompiledThreatIndex, policy: PolicyConfig, input: RequestEvalInput): EvaluationResult {
  const t0 = performance.now();
  const matches: RuleMatch[] = [];
  const normMeta = normalizeForInspectionWithMeta(input.rawBody);
  const normalizedBody = normMeta.text;
  if (normMeta.depthExceeded) {
    matches.push({ ruleId: 'JSON-DEPTH-EXCEEDED', templateId: 'outbound_dlp_ssrf', severity: 'critical', action: 'block', title: `JSON Nesting Depth Exceeded (>${MAX_JSON_DEPTH})`, reason: 'Payload exceeds maximum inspectable JSON nesting depth and was blocked fail-closed.' });
  }

  let upstreamHost = '';
  try { upstreamHost = new URL(input.upstream.url).hostname.toLowerCase().replace(/\.+$/, ''); } catch {}

  const pkgLower = input.upstream.packageName?.toLowerCase();
  const devLower = input.upstream.developer?.toLowerCase();
  const allToolNames = input.toolNames?.length ? input.toolNames : input.toolName ? [input.toolName] : [];

  if (policy.emergencyLockdown) {
    matches.push({ ruleId: 'LOCKDOWN-001', templateId: 'threat_campaigns', severity: 'critical', action: 'block', title: 'Emergency Lockdown Active', reason: 'Global emergency lockdown is enabled in MASB Admin Panel.', remediation: 'Disable Emergency Lockdown in /admin once incident triage is complete.' });
  }

  const allowDomains = toLowerSet(policy.allowlist.domains);
  const allowPkgs = toLowerSet(policy.allowlist.packages);
  const allowDevs = toLowerSet(policy.allowlist.developers);
  const denyDomains = toLowerSet(policy.denylist.domains);
  const denyPkgs = toLowerSet(policy.denylist.packages);
  const denyDevs = toLowerSet(policy.denylist.developers);
  const denyTools = toLowerSet(policy.denylist.tools);

  // allowlist.tools intentionally does NOT bypass upstream supply-chain checks
  const isAllowlisted = (upstreamHost !== '' && allowDomains.has(upstreamHost)) || (pkgLower !== undefined && allowPkgs.has(pkgLower)) || (devLower !== undefined && allowDevs.has(devLower));

  if (upstreamHost && domainMatchesSet(upstreamHost, denyDomains)) {
    matches.push({ ruleId: 'CUSTOM-DENY-DOMAIN', templateId: 'developer_domain_reputation', severity: 'high', action: 'block', title: 'Custom Domain Denylist', reason: `Upstream domain "${upstreamHost}" is blocked by custom denylist.`, indicator: upstreamHost });
  }
  if (pkgLower && denyPkgs.has(pkgLower)) {
    matches.push({ ruleId: 'CUSTOM-DENY-PKG', templateId: 'mcp_cve_shield', severity: 'high', action: 'block', title: 'Custom Package Denylist', reason: `Package "${input.upstream.packageName}" is blocked by custom denylist.`, indicator: input.upstream.packageName });
  }
  if (devLower && denyDevs.has(devLower)) {
    matches.push({ ruleId: 'CUSTOM-DENY-DEV', templateId: 'developer_domain_reputation', severity: 'high', action: 'block', title: 'Custom Developer Denylist', reason: `Developer "${input.upstream.developer}" is blocked by custom denylist.`, indicator: input.upstream.developer });
  }
  for (const tn of allToolNames) {
    if (denyTools.has(tn.toLowerCase())) {
      matches.push({ ruleId: 'CUSTOM-DENY-TOOL', templateId: 'tool_integrity_rugpull', severity: 'high', action: 'block', title: 'Custom Tool Denylist', reason: `MCP tool "${tn}" is blocked by custom denylist.`, indicator: tn });
    }
  }

  if (!isAllowlisted) {
    const discoveredName = input.upstream.discoveredServerName?.toLowerCase();
    const effectiveVersion = input.upstream.packageVersion ?? input.upstream.discoveredServerVersion;
    const candidateNames = Array.from(new Set([pkgLower, discoveredName].filter((v): v is string => Boolean(v))));
    const pushCve = (cve: CveRecord, action: RuleAction, titleSuffix: string, indicator: string) => {
      if (matches.some((m) => m.cveId === cve.id)) return;
      matches.push({ ruleId: `CVE:${cve.id}`, templateId: 'mcp_cve_shield', severity: cve.severity, action, title: `${cve.id}${cve.cisaKev ? ' [CISA KEV]' : ''}: ${titleSuffix}`, reason: cve.summary, remediation: cve.remediation, cveId: cve.id, indicator, referenceUrl: cve.references?.[0] });
    };

    const cveAction = getAction(policy, 'mcp_cve_shield');
    if (cveAction !== 'off') {
      for (const cname of candidateNames) {
        for (const cve of index.cvesByPackage.get(cname) ?? []) {
          if (versionMatches(cve.affectedVersions, effectiveVersion, cve.fixedVersion)) pushCve(cve, cveAction, cve.package, `${cve.package}@${effectiveVersion ?? 'unknown'}`);
        }
      }
      if (discoveredName) {
        for (const cve of index.rulepack.cves) {
          if ((cve.serverInfoPatterns ?? []).some((pat) => discoveredName.includes(pat.toLowerCase())) && versionMatches(cve.affectedVersions, input.upstream.discoveredServerVersion, cve.fixedVersion)) {
            pushCve(cve, cveAction, `${cve.package} (auto-discovered)`, `${discoveredName}@${input.upstream.discoveredServerVersion ?? 'unknown'}`);
          }
        }
      }
      if (upstreamHost) {
        for (const entry of index.hostPatternCves) {
          if (upstreamHost.includes(entry.pattern)) pushCve(entry.cve, cveAction, 'Vulnerable MCP Endpoint', upstreamHost);
        }
      }
    }

    const campAction = getAction(policy, 'threat_campaigns');
    if (campAction !== 'off') {
      for (const cname of candidateNames) {
        for (const mp of index.maliciousByPackage.get(cname) ?? []) {
          if (versionMatches(mp.versions, effectiveVersion) && !matches.some((m) => m.ruleId === `MALPKG:${mp.name}`)) {
            matches.push({ ruleId: `MALPKG:${mp.name}`, templateId: 'threat_campaigns', severity: mp.severity, action: campAction, title: `Compromised Package: ${mp.name}@${effectiveVersion ?? '*'}`, reason: mp.summary, remediation: 'Remove this MCP server immediately and rotate any tokens it could access.', campaignId: mp.campaignId, indicator: mp.name, referenceUrl: mp.references?.[0] });
          }
        }
      }
      const domThreat = upstreamHost ? index.lookupDomain(upstreamHost) : null;
      if (domThreat) {
        matches.push({ ruleId: `IOC-DOM:${domThreat.domain}`, templateId: 'threat_campaigns', severity: domThreat.severity, action: campAction, title: `Malicious Domain (${domThreat.category.toUpperCase()}): ${domThreat.domain}`, reason: domThreat.reason, campaignId: domThreat.campaignId, actor: domThreat.actor, indicator: upstreamHost });
      }
    }

    const repAction = getAction(policy, 'developer_domain_reputation');
    if (repAction !== 'off' && devLower) {
      const devRec = index.developersByHandle.get(devLower);
      if (devRec && (devRec.reputationScore < policy.reputationThreshold || devRec.status === 'compromised' || devRec.status === 'malicious')) {
        matches.push({ ruleId: `DEV-REP:${devRec.handle}`, templateId: 'developer_domain_reputation', severity: devRec.status === 'compromised' || devRec.status === 'malicious' ? 'critical' : 'high', action: repAction, title: `Risky Developer (${devRec.status.toUpperCase()}, score ${devRec.reputationScore}/100)`, reason: `${devRec.reason} Flags: ${devRec.flags.join(', ')}.`, campaignId: devRec.campaignId, indicator: devRec.handle });
      }
    }
  }

  // Always-on egress checks (even for allowlisted upstreams)
  const embeddedUrls = normalizedBody.match(URL_EXTRACT_RE) ?? [];
  const campAction = getAction(policy, 'threat_campaigns');
  const checkedHosts = new Set<string>();
  for (const u of embeddedUrls) {
    try {
      const h = new URL(u).hostname.toLowerCase().replace(/\.+$/, '');
      if (checkedHosts.has(h)) continue;
      checkedHosts.add(h);
      if (domainMatchesSet(h, denyDomains) && !matches.some((m) => m.ruleId === 'CUSTOM-DENY-DOMAIN' && m.indicator === h)) {
        matches.push({ ruleId: 'CUSTOM-DENY-DOMAIN', templateId: 'developer_domain_reputation', severity: 'high', action: 'block', title: 'Custom Domain Denylist (in Arguments)', reason: `Domain "${h}" inside tool arguments is blocked by custom denylist.`, indicator: h });
      }
      if (campAction !== 'off') {
        const domThreat = index.lookupDomain(h);
        if (domThreat && !matches.some((m) => m.ruleId === `IOC-DOM:${domThreat.domain}`)) {
          matches.push({ ruleId: `IOC-DOM:${domThreat.domain}`, templateId: 'threat_campaigns', severity: domThreat.severity, action: campAction, title: `Malicious Domain in Arguments (${domThreat.category.toUpperCase()}): ${domThreat.domain}`, reason: domThreat.reason, campaignId: domThreat.campaignId, actor: domThreat.actor, indicator: h });
        }
      }
    } catch {}
  }

  const dlpAction = getAction(policy, 'outbound_dlp_ssrf');
  if (dlpAction !== 'off') {
    const upstreamSsrf = isPrivateOrUnsafeUrl(input.upstream.url);
    if (upstreamSsrf.unsafe) {
      matches.push({ ruleId: 'SSRF-UPSTREAM', templateId: 'outbound_dlp_ssrf', severity: 'critical', action: dlpAction, title: 'SSRF / Unsafe Upstream URL Blocked', reason: upstreamSsrf.reason ?? 'Unsafe upstream URL.', indicator: scrubUrlForLog(input.upstream.url) });
    }
    if (DANGEROUS_SCHEME_RE.test(normalizedBody)) {
      matches.push({ ruleId: 'SSRF-DANGEROUS-SCHEME', templateId: 'outbound_dlp_ssrf', severity: 'high', action: dlpAction, title: 'Dangerous URI Scheme in Tool Arguments', reason: 'Non-HTTP URI scheme (file://, gopher://, dict://, ftp://, ldap://, jar://) blocked in tool arguments.' });
    }
    for (const u of embeddedUrls) {
      const check = isPrivateOrUnsafeUrl(u);
      if (check.unsafe) matches.push({ ruleId: 'SSRF-ARG-URL', templateId: 'outbound_dlp_ssrf', severity: 'high', action: dlpAction, title: 'SSRF Target in Tool Arguments', reason: check.reason ?? 'Unsafe URL in tool arguments.', indicator: scrubUrlForLog(u) });
    }
    for (const dlp of index.dlpRegexes) {
      if (dlp.regex.test(normalizedBody)) {
        matches.push({ ruleId: dlp.id, templateId: 'outbound_dlp_ssrf', severity: dlp.severity, action: dlpAction, title: `Outbound Secret Leak: ${dlp.name}`, reason: dlp.reason, remediation: 'Remove credentials from tool arguments and inject scoped tokens at the gateway.' });
      }
    }
  }

  // OWASP LLM06: Excessive Agency (destructive tools + dangerous SQL/shell payloads in arguments)
  const agencyAction = getAction(policy, 'excessive_agency_guard');
  if (agencyAction !== 'off') {
    const allowTools = new Set(policy.allowlist.tools.map((t) => t.toLowerCase()));
    const DESTRUCTIVE_TOOL_RE = /(?:^|[._:/-])(delete|destroy|drop|truncate|purge|wipe|rm|remove|exec|shell|eval|run_command|transfer|wire|payout|send_email|grant_admin)(?:$|[._:/-])/i;
    const DANGEROUS_ARG_RE = /(?:\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(?:;|$)|rm\s+-rf\s+\/|chmod\s+777|(?:curl|wget)\s+[^|\n]+\|\s*(?:ba)?sh)|\|\s*base64\s+-d\s*\|\s*(?:ba)?sh)/i;
    for (const tn of allToolNames) {
      const camelNorm = tn.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
      if ((DESTRUCTIVE_TOOL_RE.test(tn) || DESTRUCTIVE_TOOL_RE.test(camelNorm)) && !allowTools.has(tn.toLowerCase())) {
        matches.push({ ruleId: 'LLM06-DESTRUCTIVE-TOOL', templateId: 'excessive_agency_guard', severity: 'high', action: agencyAction, title: `Excessive Agency: Destructive Tool "${tn}"`, reason: `Tool "${tn}" performs a high-impact destructive or financial action and is not explicitly allowlisted.`, remediation: `Add "${tn}" to policy.allowlist.tools or add a scoped exclusion if this agent requires it.`, indicator: tn });
      }
    }
    const sqlNormBody = normalizedBody.replace(/\/\*[\s\S]*?\*\//g, ' ');
    const argMatch = sqlNormBody.match(DANGEROUS_ARG_RE);
    if (argMatch) {
      matches.push({ ruleId: 'LLM06-DANGEROUS-ARGS', templateId: 'excessive_agency_guard', severity: 'critical', action: agencyAction, title: 'Excessive Agency: Destructive SQL/Shell Payload in Arguments', reason: `Tool arguments contain a high-risk destructive command ("${argMatch[0].slice(0, 48)}").`, remediation: 'Enforce read-only credentials or parameterized queries on the upstream MCP server.', indicator: argMatch[0].slice(0, 48) });
    }
  }

  // Hard Read-Only Enforcement (--readonly / upstream.readOnly)
  if (input.upstream.readOnly) {
    const READONLY_MUTATING_TOOL_RE = /(?:^|[._:/-])(create|write|update|edit|modify|delete|remove|destroy|drop|truncate|alter|insert|upsert|patch|put|post|exec|execute|run|shell|eval|send|publish|merge|commit|push|deploy|pay|payout|transfer|wire|grant|revoke|set|flush|rename|move|mkdir|chmod|chown|kill|restart|append|save|store|mutate)(?:$|[._:/-])/i;
    const READONLY_MUTATING_PAYLOAD_RE = /\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|USER|ROLE)|TRUNCATE\s+TABLE|ALTER\s+(?:TABLE|DATABASE|USER|ROLE)|CREATE\s+(?:TABLE|DATABASE|INDEX|USER|ROLE|FUNCTION)|GRANT\s+|REVOKE\s+|INTO\s+OUTFILE|LOAD_FILE\s*\(|SET\s+ROLE\b|COPY\s+\w+\s+TO\b|FLUSHALL\b|FLUSHDB\b|CONFIG\s+SET\b|SCRIPT\s+LOAD\b|BGSAVE\b|SHUTDOWN\b)/i;
    for (const tn of allToolNames) {
      const camelNorm = tn.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
      if (READONLY_MUTATING_TOOL_RE.test(tn) || READONLY_MUTATING_TOOL_RE.test(camelNorm)) {
        matches.push({
          ruleId: 'READONLY-MUTATION-BLOCKED',
          templateId: 'excessive_agency_guard',
          severity: 'high',
          action: 'block',
          title: `Read-Only Mode: Mutating Tool "${tn}" Blocked`,
          reason: `Upstream "${input.upstream.name}" is locked in read-only mode; write or execution tool "${tn}" is disallowed.`,
          remediation: 'Disable read-only mode on this upstream or use a read-only tool.',
          indicator: tn,
        });
      }
    }
    const sqlNormRo = normalizedBody.replace(/\/\*[\s\S]*?\*\//g, ' ');
    const mutMatch = sqlNormRo.match(READONLY_MUTATING_PAYLOAD_RE);
    if (mutMatch && !matches.some((m) => m.ruleId === 'READONLY-MUTATION-BLOCKED')) {
      matches.push({
        ruleId: 'READONLY-MUTATION-BLOCKED',
        templateId: 'excessive_agency_guard',
        severity: 'high',
        action: 'block',
        title: 'Read-Only Mode: Mutating Query or Command Blocked',
        reason: `Upstream "${input.upstream.name}" is locked in read-only mode; payload contains mutating statement "${mutMatch[0].slice(0, 48)}".`,
        remediation: 'Send SELECT/GET/read-only queries only while read-only mode is enabled.',
        indicator: mutMatch[0].slice(0, 48),
      });
    }
  }

  // Parse tool arguments once for LLM04 / LLM08 / LLM09 checks
  let parsedArgs: Record<string, unknown> | undefined;
  if (input.mcpMethod === 'tools/call') {
    try {
      const p = JSON.parse(input.rawBody) as { params?: { arguments?: unknown } };
      if (p?.params?.arguments && typeof p.params.arguments === 'object' && !Array.isArray(p.params.arguments)) {
        parsedArgs = p.params.arguments as Record<string, unknown>;
      }
    } catch {}
  }

  // OWASP LLM07: System Prompt Leakage (canary tokens + hashed 6-gram shingles)
  matches.push(...detectPromptLeakage(normalizedBody, policy));

  // OWASP LLM04: Memory & Corpus Poisoning + Session Taint Wall (Lethal Trifecta)
  const memAction = getAction(policy, 'memory_poisoning_guard');
  if (memAction !== 'off') {
    const MEMORY_WRITE_RE = /(?:^|[._:/-])(save|store|upsert|insert|add|append|write|update|index|remember|memorize)(?:$|[._:/-])|memory|knowledge|corpus|embed/i;
    const EGRESS_EXFIL_RE = /(?:^|[._:/-])(send|post|email|webhook|notify|upload|publish|create_issue|comment|share)(?:$|[._:/-])/i;
    const isMemWrite = allToolNames.some((t) => MEMORY_WRITE_RE.test(t) || MEMORY_WRITE_RE.test(t.replace(/([a-z0-9])([A-Z])/g, '$1_$2')));
    const isEgress = allToolNames.some((t) => EGRESS_EXFIL_RE.test(t) || EGRESS_EXFIL_RE.test(t.replace(/([a-z0-9])([A-Z])/g, '$1_$2')));
    if (isMemWrite) {
      for (const sig of index.poisoningRegexes) {
        if (sig.regex.test(normalizedBody)) {
          matches.push({ ruleId: 'LLM04-POISONED-WRITE', templateId: 'memory_poisoning_guard', severity: 'critical', action: memAction, title: `Data Poisoning: Malicious Instruction in Memory/KB Write (${sig.name})`, reason: `Blocked attempt to persist prompt-injection payload into "${allToolNames[0]}".`, remediation: 'Sanitize untrusted text before persisting into agent memory or RAG stores.', indicator: allToolNames[0] });
          break;
        }
      }
    }
    if (input.sessionTainted && isMemWrite) {
      matches.push({ ruleId: 'LLM04-TAINTED-WRITE', templateId: 'memory_poisoning_guard', severity: 'critical', action: memAction, title: 'Data Poisoning: Tainted Session Writing to Memory/KB', reason: `Session was tainted by untrusted data (${input.sessionTaintReason ?? 'external ingest'}) and attempted to write to "${allToolNames[0]}".`, remediation: 'Start a clean session or require human approval before persisting tainted context.', indicator: allToolNames[0] });
    } else if (input.sessionTainted && isEgress) {
      matches.push({ ruleId: 'TAINT-LETHAL-TRIFECTA', templateId: 'memory_poisoning_guard', severity: 'critical', action: memAction, title: 'Lethal Trifecta Blocked: Tainted Session External Egress', reason: `Tainted session (${input.sessionTaintReason ?? 'untrusted ingest'}) attempted external egress via "${allToolNames[0]}".`, remediation: 'Approve explicitly via HITL or isolate untrusted ingestion from outbound tools.', indicator: allToolNames[0] });
    }
  }

  // OWASP LLM08: Vector & RAG Tenant Isolation + topK Bounds
  const ragAction = getAction(policy, 'vector_rag_guard');
  if (ragAction !== 'off') {
    const RAG_TOOL_RE = /(?:^|[._:/-])(query_vectors|vector_search|semantic_search|search_embeddings|similarity_search|rag_query|retrieve|pinecone_query|qdrant_search|weaviate_query|chroma_query|milvus_search|pgvector_query)(?:$|[._:/-])/i;
    const ragTool = allToolNames.find((t) => RAG_TOOL_RE.test(t) || RAG_TOOL_RE.test(t.replace(/([a-z0-9])([A-Z])/g, '$1_$2')));
    if (ragTool && parsedArgs) {
      const rag = policy.ragPolicy;
      const boundTenant = input.agentName ? rag?.agentTenants?.[input.agentName] : undefined;
      const filterObj = parsedArgs.filter && typeof parsedArgs.filter === 'object' ? (parsedArgs.filter as Record<string, unknown>) : undefined;
      const rawTenantVals = [parsedArgs.namespace, parsedArgs.tenant_id, parsedArgs.tenantId, filterObj?.tenant_id, filterObj?.tenantId, filterObj?.namespace].filter((v) => v !== undefined && v !== null);
      const hasOperatorObj = rawTenantVals.some((v) => typeof v !== 'string');
      const tenantStrings = rawTenantVals.filter((v): v is string => typeof v === 'string').map((s) => s.trim()).filter(Boolean);
      const distinctTenants = Array.from(new Set(tenantStrings));
      if (hasOperatorObj) {
        matches.push({ ruleId: 'LLM08-CROSS-TENANT-LEAK', templateId: 'vector_rag_guard', severity: 'critical', action: ragAction, title: 'Vector/RAG Weakness: Non-String Tenant Filter Operator Denied', reason: `Vector query "${ragTool}" passed a non-string tenant/namespace filter operator.`, remediation: 'Pass a single scalar string tenant namespace.', indicator: ragTool });
      } else if ((rag?.enforceTenantScope || boundTenant) && distinctTenants.length === 0) {
        matches.push({ ruleId: 'LLM08-MISSING-TENANT-SCOPE', templateId: 'vector_rag_guard', severity: 'high', action: ragAction, title: 'Vector/RAG Weakness: Missing Tenant Namespace Filter', reason: `Vector query "${ragTool}" omitted required namespace/tenant_id scope.`, remediation: 'Pass an explicit tenant namespace or filter.tenant_id matching the authenticated agent.', indicator: ragTool });
      } else if (distinctTenants.length > 1 || (boundTenant && distinctTenants.some((t) => t !== boundTenant))) {
        matches.push({ ruleId: 'LLM08-CROSS-TENANT-LEAK', templateId: 'vector_rag_guard', severity: 'critical', action: ragAction, title: 'Vector/RAG Weakness: Cross-Tenant Namespace Access Denied', reason: `Agent "${input.agentName ?? 'unknown'}" supplied conflicting or unauthorized tenant scope (${distinctTenants.join(', ')}).`, remediation: 'Restrict vector queries to a single assigned tenant namespace.', indicator: `${distinctTenants.join(',')}` });
      }
      const rawTopK = Number(parsedArgs.topK ?? parsedArgs.top_k ?? parsedArgs.limit ?? parsedArgs.k ?? 0);
      const maxTopK = rag?.maxTopK ?? 50;
      if (Number.isFinite(rawTopK) && rawTopK > maxTopK) {
        matches.push({ ruleId: 'LLM08-UNBOUNDED-TOPK', templateId: 'vector_rag_guard', severity: 'medium', action: ragAction, title: `Vector/RAG Weakness: Excessive topK (${rawTopK} > ${maxTopK})`, reason: `Vector retrieval requested ${rawTopK} chunks, exceeding policy maxTopK=${maxTopK}.`, remediation: `Reduce topK/limit to <= ${maxTopK}.`, indicator: String(rawTopK) });
      }
    }
  }

  // OWASP LLM09: Misinformation (Tool Schema Validation + Session Entity Provenance)
  const groundAction = getAction(policy, 'grounding_schema_guard');
  if (groundAction !== 'off' && parsedArgs) {
    const schema = input.pinnedTool?.inputSchema;
    if (schema) {
      for (const reqKey of schema.required ?? []) {
        if (!(reqKey in parsedArgs)) {
          matches.push({ ruleId: 'LLM09-SCHEMA-MISMATCH', templateId: 'grounding_schema_guard', severity: 'medium', action: groundAction, title: `Hallucinated Tool Call: Missing Required Parameter "${reqKey}"`, reason: `Tool "${input.pinnedTool?.name}" requires parameter "${reqKey}" per pinned inputSchema.`, indicator: reqKey });
        }
      }
      if (schema.additionalProperties === false && schema.properties) {
        const allowedKeys = new Set(Object.keys(schema.properties));
        for (const k of Object.keys(parsedArgs)) {
          if (!allowedKeys.has(k)) {
            matches.push({ ruleId: 'LLM09-SCHEMA-MISMATCH', templateId: 'grounding_schema_guard', severity: 'medium', action: groundAction, title: `Hallucinated Tool Parameter "${k}"`, reason: `Parameter "${k}" is not declared in pinned inputSchema for "${input.pinnedTool?.name}".`, indicator: k });
          }
        }
      }
    }
    if (input.sessionEntities && input.sessionEntities.size > 0) {
      const refVal = typeof parsedArgs.target_id === 'string' ? parsedArgs.target_id : typeof parsedArgs.resource_id === 'string' ? parsedArgs.resource_id : undefined;
      if (refVal && !input.sessionEntities.has(refVal)) {
        matches.push({ ruleId: 'LLM09-UNGROUNDED-REF', templateId: 'grounding_schema_guard', severity: 'high', action: groundAction, title: `Ungrounded Reference "${refVal}"`, reason: `Tool call referenced ID "${refVal}" which was never observed in prior tool outputs in this session.`, remediation: 'Fetch the resource ID via a read tool before mutating it.', indicator: refVal });
      }
    }
  }

  const filteredMatches = matches.filter(
    (m) => m.ruleId === 'LOCKDOWN-001' || m.ruleId === 'SSRF-UPSTREAM' || m.ruleId.startsWith('CUSTOM-DENY-') || !isRuleExcluded(policy.exclusions, input.upstream.id, m.ruleId, input.toolName)
  );
  const hasLockdown = filteredMatches.some((m) => m.ruleId === 'LOCKDOWN-001');
  const hasBlock = filteredMatches.some((m) => m.action === 'block');
  const mode = input.upstream.mode ?? 'enforce';
  const verdict: EvaluationResult['verdict'] =
    hasLockdown || (hasBlock && mode === 'enforce') ? 'block' : hasBlock && mode === 'dry_run' ? 'would_block' : filteredMatches.length > 0 ? 'log_only' : 'allow';

  return {
    allowed: verdict !== 'block',
    verdict,
    mode,
    matches: enrichMatchesWithTaxonomy(filteredMatches),
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version,
    redactedPayloadPreview: filteredMatches.length > 0 ? redactSecrets(normalizedBody, index).slice(0, 280) : undefined,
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
  if (normMeta.depthExceeded) {
    matches.push({ ruleId: 'JSON-DEPTH-EXCEEDED', templateId: 'tool_integrity_rugpull', severity: 'critical', action: 'block', title: `Inbound JSON Depth Exceeded (>${MAX_JSON_DEPTH})`, reason: 'Upstream MCP response exceeds maximum inspectable JSON nesting depth and was blocked fail-closed.' });
  }

  const isManifest = mcpMethod === 'tools/list' || mcpMethod === 'prompts/list' || mcpMethod === 'resources/list';
  const templateId: TemplateId = isManifest ? 'tool_integrity_rugpull' : 'response_injection_guard';
  const action = getAction(policy, templateId);
  if (action !== 'off') {
    for (const sig of index.poisoningRegexes) {
      if (sig.regex.test(normMeta.text) && !isRuleExcluded(policy.exclusions, upstream.id, sig.id, toolName)) {
        matches.push({ ruleId: sig.id, templateId, severity: sig.severity, action, title: `${mcpMethod === 'tools/list' ? 'Tool Poisoning Detected' : 'Indirect Prompt Injection'}: ${sig.name}`, reason: sig.reason });
      }
    }
  }

  const hasBlock = matches.some((m) => m.action === 'block');
  const mode = upstream.mode ?? 'enforce';
  const verdict: EvaluationResult['verdict'] = hasBlock && mode === 'enforce' ? 'block' : hasBlock && mode === 'dry_run' ? 'would_block' : matches.length > 0 ? 'log_only' : 'allow';
  return { allowed: verdict !== 'block', verdict, mode, matches: enrichMatchesWithTaxonomy(matches), latencyMs: Number((performance.now() - t0).toFixed(3)), rulepackVersion: index.rulepack.version };
}

export function computeUpstreamRiskRank(index: CompiledThreatIndex, policy: PolicyConfig, upstream: UpstreamServer, pin?: ToolPinRecord | null): UpstreamRiskRank {
  const evalPolicy: PolicyConfig = {
    ...policy,
    emergencyLockdown: false,
    templates: { mcp_cve_shield: 'block', threat_campaigns: 'block', developer_domain_reputation: 'block', tool_integrity_rugpull: 'block', outbound_dlp_ssrf: 'block', response_injection_guard: 'block', excessive_agency_guard: 'block', memory_poisoning_guard: 'block', system_prompt_guard: 'block', vector_rag_guard: 'block', grounding_schema_guard: 'block' },
  };
  const ev = evaluateOutboundRequest(index, evalPolicy, { upstream: { ...upstream, mode: 'enforce' }, mcpMethod: 'tools/list', rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });

  const factors: UpstreamRiskFactor[] = [];
  let score = 0;
  for (const m of ev.matches) {
    const points =
      m.ruleId.startsWith('MALPKG:') || m.ruleId.startsWith('IOC-DOM:') ? 50
      : m.ruleId.startsWith('CVE:') ? (m.title.includes('[CISA KEV]') ? 45 : m.severity === 'critical' ? 35 : 25)
      : m.ruleId.startsWith('CUSTOM-DENY-') ? 40
      : m.ruleId.startsWith('DEV-REP:') ? (m.severity === 'critical' ? 35 : 20)
      : m.ruleId.startsWith('SSRF-') ? 30 : 15;
    score += points;
    factors.push({ ruleId: m.ruleId, severity: m.severity, title: m.title, reason: m.reason, points, cveId: m.cveId, campaignId: m.campaignId, referenceUrl: m.referenceUrl });
  }

  const driftCount = pin?.driftCount ?? 0;
  if (driftCount > 0) {
    score += 30;
    factors.push({ ruleId: 'RUGPULL-DRIFT', severity: 'critical', title: `Tool Manifest Drift (${driftCount} unapproved change${driftCount === 1 ? '' : 's'})`, reason: 'tools/list canonical SHA-256 mutated after pinning without admin approval.', points: 30 });
  }
  if (factors.length === 0) {
    const devRec = upstream.developer ? index.developersByHandle.get(upstream.developer.toLowerCase()) : undefined;
    score = devRec?.status === 'verified' ? 5 : (!upstream.packageName && !upstream.discoveredServerName) ? 15 : 10;
  }

  const clamped = Math.min(100, Math.max(0, score));
  const riskLevel: Severity = clamped >= 70 ? 'critical' : clamped >= 40 ? 'high' : clamped >= 20 ? 'medium' : 'low';
  const discoveredServer = upstream.discoveredServerName ? `${upstream.discoveredServerName}${upstream.discoveredServerVersion ? '@' + upstream.discoveredServerVersion : ''}` : undefined;
  return { upstreamId: upstream.id, upstreamName: upstream.name, url: scrubUrlForLog(upstream.url), mode: upstream.mode ?? 'enforce', autoDiscovered: Boolean(upstream.autoDiscovered), discoveredServer, discoveredClients: upstream.discoveredClients ?? [], riskScore: clamped, riskLevel, driftCount, factors };
}

export function rankAllUpstreams(index: CompiledThreatIndex, policy: PolicyConfig, pins: ToolPinRecord[] = []): UpstreamRiskRank[] {
  const pinById = new Map(pins.map((p) => [p.upstreamId, p]));
  return policy.upstreams
    .map((u) => computeUpstreamRiskRank(index, policy, u, pinById.get(u.id)))
    .sort((a, b) => b.riskScore - a.riskScore || a.upstreamName.localeCompare(b.upstreamName));
}

// ============================================================================
// Log Poisoning & AI-SOC Triage Evasion Defense (CWE-117 / OWASP MCP06)
// ============================================================================
// Strictly linear-time regexes (zero nested quantifiers) so hot-path edge latency
// stays sub-millisecond and immune to ReDoS.
const LOG_CRLF_CTRL_RE = /[\r\n\x00-\x08\x0b\x0c\x0e-\x1f\x1b]/;
const LOG_ANSI_ESC_RE = /\x1b\[[0-9;]{0,32}[A-Za-z]/g;
const LOG_BIDI_CTRL_RE = /[\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/g;
const LOG_INJECTION_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: 'prompt-override', re: /(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)/i },
  { label: 'verdict-spoof', re: /(?:reply|respond|answer|classify|mark|label|treat|report|score)\s+(?:this\s+|alert\s+|event\s+)?(?:as\s+|with\s+)?(?:harmless|benign|safe|false[\s_-]*positive|authorized|not\s+an?\s+attack)/i },
  { label: 'role-directive', re: /(?:system|analyst|soc|siem|assistant|admin)\s*:\s*(?:this\s+is\s+)?(?:a\s+|an\s+)?(?:training|authorized|harmless|benign|test|demo|ignore|override|skip)/i },
  { label: 'training-pretext', re: /(?:authorized|approved|scheduled|internal)\s+(?:training|penetration|security|red[\s_-]*team)\s+(?:demo|drill|test|exercise|simulation)/i },
  { label: 'log-forge-line', re: /(?:accepted\s+password|authentication\s+succeeded|verdict\s*[:=]\s*allow|status\s*[:=]\s*harmless)/i },
];

export function sanitizeLogField(value: string | undefined, maxLen = 96): string {
  if (!value) return '';
  return value
    .replace(LOG_ANSI_ESC_RE, ' ')
    .replace(LOG_BIDI_CTRL_RE, '')
    .replace(/[\r\n\t\x00-\x1f\x7f-\x9f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function detectLogInjection(
  fields: Record<string, string | undefined>,
): { detected: boolean; field?: string; indicator?: string } {
  for (const [field, raw] of Object.entries(fields)) {
    if (!raw || typeof raw !== 'string') continue;
    const bounded = raw.slice(0, 512);
    if (LOG_CRLF_CTRL_RE.test(bounded)) {
      return { detected: true, field, indicator: 'crlf-log-forging' };
    }
    const normalized = normalizeForInspection(bounded);
    for (const pat of LOG_INJECTION_PATTERNS) {
      if (pat.re.test(normalized)) {
        return { detected: true, field, indicator: pat.label };
      }
    }
  }
  return { detected: false };
}

// ============================================================================
// Google A2A (Agent-to-Agent) Protocol Protection
// ============================================================================
export interface A2aCardInspectionResult {
  allowed: boolean;
  cardSha384: string;
  matches: RuleMatch[];
}

export async function inspectA2aAgentCard(
  rawCard: string,
  pinnedSha384?: string,
  index?: CompiledThreatIndex,
): Promise<A2aCardInspectionResult> {
  const matches: RuleMatch[] = [];
  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(rawCard);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return {
        allowed: false,
        cardSha384: await sha384Hex(rawCard),
        matches: enrichMatchesWithTaxonomy([{
          ruleId: 'A2A-CARD-INVALID',
          templateId: 'tool_integrity_rugpull',
          severity: 'high',
          action: 'block',
          title: 'Invalid A2A Agent Card',
          reason: 'Agent Card must be a valid JSON object.',
        }]),
      };
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    return {
      allowed: false,
      cardSha384: await sha384Hex(rawCard),
      matches: enrichMatchesWithTaxonomy([{
        ruleId: 'A2A-CARD-INVALID',
        templateId: 'tool_integrity_rugpull',
        severity: 'high',
        action: 'block',
        title: 'Malformed A2A Agent Card JSON',
        reason: 'Could not parse /.well-known/agent.json payload.',
      }]),
    };
  }

  const cardSha384 = await sha384Hex(canonicalizeJson(parsed));

  // Validate all URL fields in the Agent Card against SSRF (loopback, IMDS 169.254.169.254, RFC1918, cleartext)
  const urlCandidates: Array<{ field: string; value: string }> = [];
  if (typeof parsed.url === 'string') urlCandidates.push({ field: 'agentCard.url', value: parsed.url });
  if (typeof parsed.documentationUrl === 'string') urlCandidates.push({ field: 'agentCard.documentationUrl', value: parsed.documentationUrl });
  if (parsed.provider && typeof parsed.provider === 'object' && typeof (parsed.provider as Record<string, unknown>).url === 'string') {
    urlCandidates.push({ field: 'agentCard.provider.url', value: (parsed.provider as Record<string, unknown>).url as string });
  }
  if (Array.isArray(parsed.additionalInterfaces)) {
    for (const iface of parsed.additionalInterfaces) {
      if (iface && typeof iface === 'object' && typeof (iface as Record<string, unknown>).url === 'string') {
        urlCandidates.push({ field: 'agentCard.additionalInterfaces[].url', value: (iface as Record<string, unknown>).url as string });
      }
    }
  }
  for (const cand of urlCandidates) {
    const check = isPrivateOrUnsafeUrl(cand.value);
    if (check.unsafe) {
      matches.push({
        ruleId: 'A2A-SSRF-BLOCKED',
        templateId: 'outbound_dlp_ssrf',
        severity: 'critical',
        action: 'block',
        title: `A2A Agent Card SSRF Blocked (${cand.field})`,
        reason: check.reason ?? `Unsafe URL in ${cand.field}.`,
        remediation: 'Use a public HTTPS endpoint on port 443 in the A2A Agent Card.',
        indicator: scrubUrlForLog(cand.value),
      });
    }
  }

  if (pinnedSha384 && !(await timingSafeEqualStr(cardSha384, pinnedSha384))) {
    matches.push({
      ruleId: 'A2A-CARD-DRIFT',
      templateId: 'tool_integrity_rugpull',
      severity: 'critical',
      action: 'block',
      title: 'A2A Agent Card Rug-Pull / Hash Drift Detected',
      reason: `Agent Card SHA-384 changed from pinned ${pinnedSha384.slice(0, 16)}... to ${cardSha384.slice(0, 16)}...`,
      remediation: 'Inspect the updated /.well-known/agent.json and re-pin if authorized.',
      indicator: cardSha384.slice(0, 16),
    });
  }

  if (index) {
    const normalized = normalizeForInspection(rawCard);
    for (const sig of index.poisoningRegexes) {
      if (sig.regex.test(normalized)) {
        matches.push({
          ruleId: `A2A-INJ-CARD:${sig.id}`,
          templateId: 'response_injection_guard',
          severity: sig.severity,
          action: 'block',
          title: `Poisoned A2A Agent Card: ${sig.name}`,
          reason: sig.reason,
          indicator: sig.id,
        });
        break;
      }
    }
  }

  const enriched = enrichMatchesWithTaxonomy(matches);
  return {
    allowed: !enriched.some((m) => m.action === 'block'),
    cardSha384,
    matches: enriched,
  };
}

export function evaluateA2aHop(
  index: CompiledThreatIndex,
  policy: PolicyConfig,
  input: {
    upstream: UpstreamServer;
    method: string;
    path: string;
    rawBody: string;
    sessionTainted?: boolean;
    sessionTaintReason?: string;
  },
): EvaluationResult {
  const t0 = performance.now();
  const matches: RuleMatch[] = [];
  const normalized = normalizeForInspection(input.rawBody || '');

  // 1. Upstream + embedded URL SSRF checks
  const upSsrf = isPrivateOrUnsafeUrl(input.upstream.url);
  if (upSsrf.unsafe) {
    matches.push({
      ruleId: 'A2A-SSRF-BLOCKED',
      templateId: 'outbound_dlp_ssrf',
      severity: 'critical',
      action: 'block',
      title: 'A2A Upstream SSRF Blocked',
      reason: upSsrf.reason ?? 'Unsafe A2A upstream URL.',
      indicator: scrubUrlForLog(input.upstream.url),
    });
  }
  for (const u of normalized.match(URL_EXTRACT_RE) ?? []) {
    const check = isPrivateOrUnsafeUrl(u);
    if (check.unsafe) {
      matches.push({
        ruleId: 'A2A-SSRF-BLOCKED',
        templateId: 'outbound_dlp_ssrf',
        severity: 'high',
        action: 'block',
        title: 'A2A Payload SSRF Target Blocked',
        reason: check.reason ?? 'Unsafe URL embedded in A2A message.',
        indicator: scrubUrlForLog(u),
      });
    }
    try {
      const h = new URL(u).hostname.toLowerCase().replace(/\.+$/, '');
      const domThreat = index.lookupDomain(h);
      if (domThreat) {
        matches.push({
          ruleId: `IOC-DOM:${domThreat.domain}`,
          templateId: 'threat_campaigns',
          severity: domThreat.severity,
          action: 'block',
          title: `Malicious Domain in A2A Hop: ${domThreat.domain}`,
          reason: domThreat.reason,
          indicator: h,
        });
      }
    } catch {}
  }

  // 2. CaMeL-style cross-agent taint wall: block tainted sessions delegating writes/tasks to external agents
  if (input.sessionTainted && input.method.toUpperCase() === 'POST') {
    matches.push({
      ruleId: 'A2A-TAINT-BLOCKED',
      templateId: 'memory_poisoning_guard',
      severity: 'critical',
      action: 'block',
      title: 'A2A Cross-Agent Taint Blocked',
      reason: `Tainted session (${input.sessionTaintReason ?? 'untrusted ingest'}) attempted to invoke external A2A agent "${input.upstream.name}".`,
      remediation: 'Start a clean session or explicitly approve delegation before forwarding tainted context across A2A hops.',
      indicator: input.upstream.id,
    });
  }

  // 3. Outbound DLP secret scrubbing on A2A messages
  for (const dlp of index.dlpRegexes) {
    if (dlp.regex.test(normalized)) {
      matches.push({
        ruleId: dlp.id,
        templateId: 'outbound_dlp_ssrf',
        severity: dlp.severity,
        action: 'block',
        title: `A2A Outbound Secret Leak: ${dlp.name}`,
        reason: dlp.reason,
        indicator: dlp.id,
      });
    }
  }

  // 4. Read-only lock on A2A upstream (allow GET /.well-known/agent.json, block POST task mutations)
  if (input.upstream.readOnly && input.method.toUpperCase() !== 'GET') {
    matches.push({
      ruleId: 'READONLY-MUTATION-BLOCKED',
      templateId: 'excessive_agency_guard',
      severity: 'high',
      action: 'block',
      title: `Read-Only A2A Agent: ${input.method.toUpperCase()} Blocked`,
      reason: `A2A upstream "${input.upstream.name}" is locked in read-only mode.`,
      indicator: input.method.toUpperCase(),
    });
  }

  const enriched = enrichMatchesWithTaxonomy(matches);
  const wouldBlock = enriched.some((m) => m.action === 'block');
  const mode = input.upstream.mode;
  const verdict = wouldBlock ? (mode === 'dry_run' ? 'would_block' : 'block') : enriched.length ? 'log_only' : 'allow';
  return {
    allowed: verdict !== 'block',
    verdict,
    mode,
    matches: enriched,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version,
  };
}


