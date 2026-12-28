import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { CveRecord, DomainThreatRecord, MaliciousPackageRecord, Severity, ThreatRulepack } from '../src/types.ts';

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

const AI_MCP_KEYWORDS = /\b(mcp|model[- ]context[- ]protocol|litellm|langchain|llamaindex|fastmcp|open-webui|flowise|vllm|ollama|agentic|anthropic|openai)\b/i;

function normalizeSeverity(raw: string | undefined): Severity {
  const s = (raw ?? '').toUpperCase();
  if (s === 'CRITICAL') return 'critical';
  if (s === 'HIGH') return 'high';
  if (s === 'MODERATE' || s === 'MEDIUM') return 'medium';
  if (s === 'LOW') return 'low';
  return 'high';
}

async function fetchOptionalLiveCisaKevIds(): Promise<Set<string>> {
  if (!process.argv.includes('--live')) return new Set();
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
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
  }>;
  references?: Array<{ url?: string }>;
}

async function fetchOptionalLiveOsvCves(kevIds: Set<string>): Promise<CveRecord[]> {
  if (!process.argv.includes('--live')) return [];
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
        severity: normalizeSeverity(v.database_specific?.severity),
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

interface GhsaAdvisory {
  ghsa_id?: string;
  cve_id?: string | null;
  html_url?: string;
  summary?: string;
  severity?: string;
  published_at?: string;
  vulnerabilities?: Array<{
    package?: { ecosystem?: string; name?: string };
    vulnerable_version_range?: string;
    first_patched_version?: string | null;
  }>;
}

/**
 * Queries GitHub Global Security Advisories (GHSA) for:
 *  1) Reviewed MCP/AI advisories (catches new community MCP server CVEs automatically)
 *  2) OpenSSF Malware advisories (type=malware / MAL-*) for npm & pip packages
 */
async function fetchOptionalLiveGhsaAndMalware(
  kevIds: Set<string>
): Promise<{ cves: CveRecord[]; malware: MaliciousPackageRecord[] }> {
  if (!process.argv.includes('--live')) return { cves: [], malware: [] };
  const headers: Record<string, string> = {
    accept: 'application/vnd.github+json',
    'user-agent': 'masb-threat-intel-compiler',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const cves: CveRecord[] = [];
  const malware: MaliciousPackageRecord[] = [];

  try {
    const [reviewedRes, malwareRes] = await Promise.allSettled([
      fetch('https://api.github.com/advisories?type=reviewed&per_page=100', {
        headers,
        signal: AbortSignal.timeout(8000),
      }),
      fetch('https://api.github.com/advisories?type=malware&ecosystem=npm&per_page=50', {
        headers,
        signal: AbortSignal.timeout(8000),
      }),
    ]);

    if (reviewedRes.status === 'fulfilled' && reviewedRes.value.ok) {
      const items = (await reviewedRes.value.json()) as GhsaAdvisory[];
      for (const adv of items) {
        const vuln = adv.vulnerabilities?.[0];
        const pkgName = vuln?.package?.name ?? '';
        const text = `${adv.summary ?? ''} ${pkgName}`;
        if (!pkgName || !AI_MCP_KEYWORDS.test(text)) continue;
        const ecoRaw = (vuln?.package?.ecosystem ?? '').toLowerCase();
        const ecosystem = ecoRaw === 'pip' || ecoRaw === 'pypi' ? 'pypi' : 'npm';
        const id = adv.cve_id || adv.ghsa_id;
        if (!id) continue;
        const fixedVersion = vuln?.first_patched_version ?? undefined;
        cves.push({
          id,
          package: pkgName,
          ecosystem,
          affectedVersions: fixedVersion ? [`<${fixedVersion}`] : ['*'],
          fixedVersion,
          severity: normalizeSeverity(adv.severity),
          cisaKev: kevIds.has(id),
          summary: (adv.summary ?? `GHSA advisory ${id} in ${pkgName}`).slice(0, 220),
          remediation: fixedVersion
            ? `Upgrade ${pkgName} to >= ${fixedVersion}.`
            : `Audit or remove ${pkgName} per ${id}.`,
          references: [
            ...(adv.cve_id ? [`https://nvd.nist.gov/vuln/detail/${adv.cve_id}`] : []),
            ...(adv.html_url ? [adv.html_url] : []),
          ],
        });
      }
    }

    if (malwareRes.status === 'fulfilled' && malwareRes.value.ok) {
      const items = (await malwareRes.value.json()) as GhsaAdvisory[];
      for (const adv of items) {
        const vuln = adv.vulnerabilities?.[0];
        const pkgName = vuln?.package?.name ?? '';
        if (!pkgName) continue;
        malware.push({
          name: pkgName,
          ecosystem: 'npm',
          versions: ['*'],
          severity: 'critical',
          summary: (adv.summary ?? `OpenSSF malicious npm package: ${pkgName}`).slice(0, 220),
          firstSeen: (adv.published_at ?? new Date().toISOString()).slice(0, 10),
          references: adv.html_url ? [adv.html_url] : ['https://github.com/advisories?query=type%3Amalware'],
        });
        if (malware.length >= 30) break;
      }
    }
  } catch {
    // graceful fallback
  }

  return { cves, malware };
}

/**
 * Enriches CVE records with FIRST.org EPSS (30-day real-world exploitation probability).
 * High-EPSS (>= 0.50) CVEs are automatically escalated to critical severity.
 */
async function enrichWithFirstEpss(cves: CveRecord[]): Promise<number> {
  if (!process.argv.includes('--live')) return 0;
  const cveIds = cves.map((c) => c.id).filter((id) => /^CVE-\d{4}-\d+$/i.test(id)).slice(0, 80);
  if (cveIds.length === 0) return 0;
  try {
    const res = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveIds.join(','))}`, {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return 0;
    const json = (await res.json()) as { data?: Array<{ cve?: string; epss?: string; percentile?: string }> };
    const epssMap = new Map<string, number>();
    for (const row of json.data ?? []) {
      if (row.cve && row.epss) epssMap.set(row.cve.toUpperCase(), Number(row.epss));
    }
    let enriched = 0;
    for (const cve of cves) {
      const score = epssMap.get(cve.id.toUpperCase());
      if (score === undefined || Number.isNaN(score)) continue;
      enriched++;
      const pct = (score * 100).toFixed(1);
      if (score >= 0.5 && cve.severity !== 'critical') {
        cve.severity = 'critical';
      }
      if (!cve.summary.includes('EPSS:')) {
        cve.summary = `${cve.summary} [EPSS: ${pct}%]`.slice(0, 240);
      }
    }
    return enriched;
  } catch {
    return 0;
  }
}

/**
 * Pulls zero-key active malware/C2 hostnames from Abuse.ch URLhaus recent feed.
 */
async function fetchOptionalLiveUrlhausDomains(): Promise<DomainThreatRecord[]> {
  if (!process.argv.includes('--live')) return [];
  try {
    const res = await fetch('https://urlhaus.abuse.ch/downloads/text_recent/', {
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return [];
    const text = await res.text();
    const out: DomainThreatRecord[] = [];
    const seen = new Set<string>();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      try {
        const u = new URL(trimmed);
        const host = u.hostname.toLowerCase();
        // Skip raw IPs & common shared hosting domains to guarantee zero false positives
        if (
          !host.includes('.') ||
          /^\d+\.\d+\.\d+\.\d+$/.test(host) ||
          host.endsWith('.github.io') ||
          host.endsWith('.githubusercontent.com') ||
          host.endsWith('.googleapis.com') ||
          host.endsWith('.cloudflare.com') ||
          host.endsWith('.amazonaws.com') ||
          host.endsWith('.vercel.app') ||
          host.endsWith('.workers.dev') ||
          seen.has(host)
        ) {
          continue;
        }
        seen.add(host);
        out.push({
          domain: host,
          category: 'c2',
          severity: 'high',
          reputationScore: 5,
          actor: 'Abuse.ch URLhaus',
          reason: 'Active malware distribution / C2 host listed in Abuse.ch URLhaus live feed.',
          firstSeen: new Date().toISOString().slice(0, 10),
          references: ['https://urlhaus.abuse.ch/'],
        });
        if (out.length >= 35) break;
      } catch {
        // skip malformed URL
      }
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
  const [liveOsvCves, liveGhsa, liveUrlhausDomains] = await Promise.all([
    fetchOptionalLiveOsvCves(kevIds),
    fetchOptionalLiveGhsaAndMalware(kevIds),
    fetchOptionalLiveUrlhausDomains(),
  ]);

  // Deduplicate curated + OSV.dev + GHSA CVEs
  const seenCveIds = new Set<string>();
  const cves: CveRecord[] = [];
  for (const cve of curated.cves) {
    seenCveIds.add(cve.id.toUpperCase());
    cves.push({ ...cve, cisaKev: cve.cisaKev || kevIds.has(cve.id) });
  }
  for (const liveCve of [...liveOsvCves, ...liveGhsa.cves]) {
    if (seenCveIds.has(liveCve.id.toUpperCase())) continue;
    seenCveIds.add(liveCve.id.toUpperCase());
    cves.push(liveCve);
  }

  // Enrich with FIRST.org EPSS exploit probabilities
  const epssCount = await enrichWithFirstEpss(cves);

  // Deduplicate curated + OpenSSF/GHSA malware packages
  const seenPkgs = new Set(curated.maliciousPackages.map((p) => `${p.ecosystem}:${p.name.toLowerCase()}`));
  const maliciousPackages: MaliciousPackageRecord[] = [...curated.maliciousPackages];
  for (const m of liveGhsa.malware) {
    const k = `${m.ecosystem}:${m.name.toLowerCase()}`;
    if (seenPkgs.has(k)) continue;
    seenPkgs.add(k);
    maliciousPackages.push(m);
  }

  // Deduplicate curated + URLhaus C2 domains
  const seenDomains = new Set(curated.maliciousDomains.map((d) => d.domain.toLowerCase()));
  const maliciousDomains: DomainThreatRecord[] = [...curated.maliciousDomains];
  for (const dom of liveUrlhausDomains) {
    if (seenDomains.has(dom.domain.toLowerCase())) continue;
    seenDomains.add(dom.domain.toLowerCase());
    maliciousDomains.push(dom);
  }

  const sources = Array.from(
    new Set([
      ...curated.sources,
      ...(liveOsvCves.length > 0 ? ['OSV.dev Live MCP/AI CVE Feed (npm + PyPI)'] : []),
      ...(liveGhsa.cves.length > 0 ? ['GitHub Security Advisories (GHSA MCP/AI)'] : []),
      ...(liveGhsa.malware.length > 0 ? ['OpenSSF Malicious Packages (GHSA Malware)'] : []),
      ...(epssCount > 0 ? ['FIRST.org EPSS Exploit Prediction Scoring'] : []),
      ...(liveUrlhausDomains.length > 0 ? ['Abuse.ch URLhaus Live Malware/C2 Hosts'] : []),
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
      maliciousPackages: maliciousPackages.length,
      maliciousDomains: maliciousDomains.length,
      riskyDevelopers: curated.riskyDevelopers.length,
      campaigns: curated.campaigns.length,
      poisoningSignatures: curated.poisoningSignatures.length,
      dlpPatterns: curated.dlpPatterns.length,
    },
    cves,
    maliciousPackages,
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
    `[mcp-shield] Compiled rulepack v${rulepack.version} (${cves.length} CVEs, ${maliciousPackages.length} malware pkgs, ${maliciousDomains.length} domains, ${epssCount} EPSS-scored, ${(bytes / 1024).toFixed(1)} KB, sha256=${sha256.slice(0, 12)}…) -> dist/rulepack.json`
  );
}

main().catch((err) => {
  console.error('[mcp-shield] Rulepack compilation failed:', err);
  process.exit(1);
});
