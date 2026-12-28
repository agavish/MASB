import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { CveRecord, DomainThreatRecord, Severity, ThreatRulepack } from '../src/types.ts';

interface CuratedInput {
  sources: string[];
  cves: CveRecord[];
  maliciousPackages: ThreatRulepack['maliciousPackages'];
  maliciousDomains: ThreatRulepack['maliciousDomains'];
  riskyDevelopers: ThreatRulepack['riskyDevelopers'];
  campaigns: ThreatRulepack['campaigns'];
  poisoningSignatures: ThreatRulepack['poisoningSignatures'];
  dlpPatterns: ThreatRulepack['dlpPatterns'];
}

/**
 * High-priority MCP, AI agent, and LLM gateway packages monitored continuously via OSV.dev (npm + PyPI).
 */
const WATCHED_OSV_PACKAGES: Array<{ name: string; ecosystem: 'npm' | 'PyPI'; masbEco: 'npm' | 'pypi' }> = [
  { name: '@modelcontextprotocol/sdk', ecosystem: 'npm', masbEco: 'npm' },
  { name: '@modelcontextprotocol/inspector', ecosystem: 'npm', masbEco: 'npm' },
  { name: '@modelcontextprotocol/server-filesystem', ecosystem: 'npm', masbEco: 'npm' },
  { name: '@modelcontextprotocol/server-postgres', ecosystem: 'npm', masbEco: 'npm' },
  { name: 'mcp-remote', ecosystem: 'npm', masbEco: 'npm' },
  { name: 'flowise', ecosystem: 'npm', masbEco: 'npm' },
  { name: 'n8n', ecosystem: 'npm', masbEco: 'npm' },
  { name: 'langchain', ecosystem: 'npm', masbEco: 'npm' },
  { name: '@langchain/core', ecosystem: 'npm', masbEco: 'npm' },
  { name: 'mcp', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'fastmcp', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'litellm', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'langchain', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'langchain-core', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'langchain-community', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'llama-index-core', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'open-webui', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'gradio', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'vllm', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'crewai', ecosystem: 'PyPI', masbEco: 'pypi' },
  { name: 'mcp-server-git', ecosystem: 'PyPI', masbEco: 'pypi' },
];

async function fetchOptionalLiveCisaKevIds(): Promise<Set<string>> {
  const live = process.argv.includes('--live');
  if (!live) return new Set();
  try {
    const res = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(8000) }
    );
    if (!res.ok) return new Set();
    const data = (await res.json()) as { vulnerabilities?: Array<{ cveID?: string }> };
    return new Set(
      (data.vulnerabilities ?? [])
        .map((v) => v.cveID)
        .filter((id): id is string => typeof id === 'string')
    );
  } catch {
    return new Set();
  }
}

interface OsvVuln {
  id?: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  database_specific?: { severity?: string };
  severity?: Array<{ type?: string; score?: string }>;
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
    versions?: string[];
  }>;
  references?: Array<{ url?: string }>;
}

function mapOsvSeverity(v: OsvVuln): Severity {
  const dbSev = (v.database_specific?.severity ?? '').toUpperCase();
  if (dbSev === 'CRITICAL') return 'critical';
  if (dbSev === 'HIGH') return 'high';
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return 'medium';
  if (dbSev === 'LOW') return 'low';
  return 'high';
}

async function fetchOptionalLiveOsvCves(kevIds: Set<string>): Promise<CveRecord[]> {
  const live = process.argv.includes('--live');
  if (!live) return [];
  try {
    const batchRes = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        queries: WATCHED_OSV_PACKAGES.map((p) => ({
          package: { name: p.name, ecosystem: p.ecosystem },
        })),
      }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!batchRes.ok) return [];
    const batchData = (await batchRes.json()) as { results?: Array<{ vulns?: Array<{ id?: string }> }> };
    const vulnToPkg = new Map<string, { name: string; masbEco: 'npm' | 'pypi' }>();
    (batchData.results ?? []).forEach((r, idx) => {
      const pkg = WATCHED_OSV_PACKAGES[idx];
      if (!pkg) return;
      for (const v of (r.vulns ?? []).slice(0, 8)) {
        if (v.id && !vulnToPkg.has(v.id)) {
          vulnToPkg.set(v.id, { name: pkg.name, masbEco: pkg.masbEco });
        }
      }
    });

    // Fetch detailed records (capped to keep edge rulepack lean & sub-millisecond)
    const ids = Array.from(vulnToPkg.keys()).slice(0, 60);
    const out: CveRecord[] = [];
    const details = await Promise.allSettled(
      ids.map(async (id) => {
        const res = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
          signal: AbortSignal.timeout(6000),
        });
        if (!res.ok) return null;
        return (await res.json()) as OsvVuln;
      })
    );

    for (let i = 0; i < details.length; i++) {
      const settled = details[i]!;
      if (settled.status !== 'fulfilled' || !settled.value) continue;
      const v = settled.value;
      const osvId = v.id ?? ids[i]!;
      const pkg = vulnToPkg.get(osvId);
      if (!pkg) continue;

      const cveAlias = (v.aliases ?? []).find((a) => a.startsWith('CVE-'));
      const canonicalId = cveAlias ?? osvId;
      let fixedVersion: string | undefined;
      for (const aff of v.affected ?? []) {
        for (const range of aff.ranges ?? []) {
          for (const ev of range.events ?? []) {
            if (ev.fixed && !fixedVersion) fixedVersion = ev.fixed;
          }
        }
      }
      const refs = [
        ...(cveAlias ? [`https://nvd.nist.gov/vuln/detail/${cveAlias}`] : []),
        `https://osv.dev/vulnerability/${osvId}`,
        ...(v.references ?? []).map((r) => r.url).filter((u): u is string => Boolean(u && u.startsWith('https://'))),
      ];
      out.push({
        id: canonicalId,
        package: pkg.name,
        ecosystem: pkg.masbEco,
        affectedVersions: fixedVersion ? [`<${fixedVersion}`] : ['*'],
        fixedVersion,
        severity: mapOsvSeverity(v),
        cisaKev: kevIds.has(canonicalId),
        summary: (v.summary || v.details || `Vulnerability ${canonicalId} in ${pkg.name}`).slice(0, 220),
        remediation: fixedVersion
          ? `Upgrade ${pkg.name} to >= ${fixedVersion}.`
          : `Review advisory ${canonicalId} and restrict or sandbox ${pkg.name}.`,
        references: Array.from(new Set(refs)).slice(0, 4),
      });
    }
    return out;
  } catch {
    return [];
  }
}

async function fetchOptionalLiveThreatFoxDomains(): Promise<DomainThreatRecord[]> {
  const live = process.argv.includes('--live');
  if (!live) return [];
  try {
    const res = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: 'get_iocs', days: 3 }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const json = (await res.json()) as {
      data?: Array<{
        ioc?: string;
        ioc_type?: string;
        threat_type?: string;
        malware_printable?: string;
        confidence_level?: number;
        first_seen?: string;
        reference?: string;
      }>;
    };
    const out: DomainThreatRecord[] = [];
    const seen = new Set<string>();
    for (const row of json.data ?? []) {
      if (row.ioc_type !== 'domain' || !row.ioc) continue;
      if ((row.confidence_level ?? 0) < 75) continue;
      const dom = row.ioc.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
      if (!dom || !dom.includes('.') || seen.has(dom)) continue;
      seen.add(dom);
      out.push({
        domain: dom,
        category: 'c2',
        severity: 'high',
        reputationScore: 5,
        actor: row.malware_printable || 'ThreatFox IOC',
        reason: `Active C2 / malware domain reported by Abuse.ch ThreatFox (${row.malware_printable || row.threat_type || 'malware'}, confidence ${row.confidence_level}%).`,
        firstSeen: (row.first_seen ?? new Date().toISOString()).slice(0, 10),
        references: row.reference && row.reference.startsWith('https://')
          ? [row.reference, 'https://threatfox.abuse.ch/']
          : ['https://threatfox.abuse.ch/'],
      });
      if (out.length >= 40) break;
    }
    return out;
  } catch {
    return [];
  }
}

async function main() {
  const root = process.cwd();
  const raw = await readFile(resolve(root, 'intel/curated-threats.json'), 'utf8');
  const curated = JSON.parse(raw) as CuratedInput;
  const kevIds = await fetchOptionalLiveCisaKevIds();
  const [liveOsvCves, liveThreatFoxDomains] = await Promise.all([
    fetchOptionalLiveOsvCves(kevIds),
    fetchOptionalLiveThreatFoxDomains(),
  ]);

  // Deduplicate curated + live OSV.dev CVEs (curated takes precedence for rich metadata)
  const seenCveIds = new Set<string>();
  const cves: CveRecord[] = [];
  for (const cve of curated.cves) {
    seenCveIds.add(cve.id.toUpperCase());
    cves.push({
      ...cve,
      cisaKev: cve.cisaKev || kevIds.has(cve.id),
    });
  }
  for (const osvCve of liveOsvCves) {
    if (seenCveIds.has(osvCve.id.toUpperCase())) continue;
    seenCveIds.add(osvCve.id.toUpperCase());
    cves.push(osvCve);
  }

  // Deduplicate curated + live ThreatFox domains
  const seenDomains = new Set(curated.maliciousDomains.map((d) => d.domain.toLowerCase()));
  const maliciousDomains: DomainThreatRecord[] = [...curated.maliciousDomains];
  for (const dom of liveThreatFoxDomains) {
    if (seenDomains.has(dom.domain.toLowerCase())) continue;
    seenDomains.add(dom.domain.toLowerCase());
    maliciousDomains.push(dom);
  }

  const sources = Array.from(
    new Set([
      ...curated.sources,
      ...(liveOsvCves.length > 0 ? ['OSV.dev Live MCP/AI CVE Feed (npm + PyPI)'] : []),
      ...(liveThreatFoxDomains.length > 0 ? ['Abuse.ch ThreatFox Live C2 IOCs'] : []),
    ])
  );

  const now = new Date();
  const version = `${now.toISOString().slice(0, 10).replace(/-/g, '.')}-${String(now.getUTCHours()).padStart(2, '0')}${String(now.getUTCMinutes()).padStart(2, '0')}`;

  const bodyWithoutHash = {
    schemaVersion: '1.0' as const,
    version,
    generatedAt: now.toISOString(),
    sources,
    stats: {
      cves: cves.length,
      maliciousPackages: curated.maliciousPackages.length,
      maliciousDomains: maliciousDomains.length,
      riskyDevelopers: curated.riskyDevelopers.length,
      campaigns: curated.campaigns.length,
      poisoningSignatures: curated.poisoningSignatures.length,
      dlpPatterns: curated.dlpPatterns.length,
    },
    cves,
    maliciousPackages: curated.maliciousPackages,
    maliciousDomains,
    riskyDevelopers: curated.riskyDevelopers,
    campaigns: curated.campaigns,
    poisoningSignatures: curated.poisoningSignatures,
    dlpPatterns: curated.dlpPatterns,
  };

  const sha256 = createHash('sha256').update(JSON.stringify(bodyWithoutHash)).digest('hex');
  const rulepack: ThreatRulepack = { ...bodyWithoutHash, sha256 };

  const distPath = resolve(root, 'dist/rulepack.json');
  const tsPath = resolve(root, 'src/data/rulepack.generated.ts');

  await mkdir(dirname(distPath), { recursive: true });
  await mkdir(dirname(tsPath), { recursive: true });

  await writeFile(distPath, JSON.stringify(rulepack, null, 2) + '\n', 'utf8');
  await writeFile(
    tsPath,
    `// AUTO-GENERATED by scripts/compile-intel.ts — do not edit by hand.\nimport type { ThreatRulepack } from '../types.ts';\n\nexport const BUNDLED_RULEPACK: ThreatRulepack = ${JSON.stringify(rulepack, null, 2)};\n`,
    'utf8'
  );

  const bytes = Buffer.byteLength(JSON.stringify(rulepack), 'utf8');
  console.log(
    `[mcp-shield] Compiled rulepack v${rulepack.version} (${cves.length} CVEs, ${maliciousDomains.length} domains, ${(bytes / 1024).toFixed(1)} KB, sha256=${sha256.slice(0, 12)}…) -> dist/rulepack.json`
  );
}

main().catch((err) => {
  console.error('[mcp-shield] Rulepack compilation failed:', err);
  process.exit(1);
});
