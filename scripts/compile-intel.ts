import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { CveRecord, DomainThreatRecord, MaliciousPackageRecord, Severity, ThreatRulepack } from '../src/types.ts';

type CuratedInput = Pick<ThreatRulepack, 'sources' | 'cves' | 'maliciousPackages' | 'maliciousDomains' | 'riskyDevelopers' | 'campaigns' | 'poisoningSignatures' | 'dlpPatterns'>;

const WATCHED_OSV: Array<[string, 'npm' | 'PyPI', 'npm' | 'pypi']> = [
  ['@modelcontextprotocol/sdk', 'npm', 'npm'], ['@modelcontextprotocol/inspector', 'npm', 'npm'],
  ['@modelcontextprotocol/server-filesystem', 'npm', 'npm'], ['@modelcontextprotocol/server-postgres', 'npm', 'npm'],
  ['mcp-remote', 'npm', 'npm'], ['flowise', 'npm', 'npm'], ['n8n', 'npm', 'npm'], ['langchain', 'npm', 'npm'], ['@langchain/core', 'npm', 'npm'],
  ['mcp', 'PyPI', 'pypi'], ['fastmcp', 'PyPI', 'pypi'], ['litellm', 'PyPI', 'pypi'], ['langchain', 'PyPI', 'pypi'],
  ['langchain-core', 'PyPI', 'pypi'], ['langchain-community', 'PyPI', 'pypi'], ['llama-index-core', 'PyPI', 'pypi'],
  ['open-webui', 'PyPI', 'pypi'], ['gradio', 'PyPI', 'pypi'], ['vllm', 'PyPI', 'pypi'], ['crewai', 'PyPI', 'pypi'], ['mcp-server-git', 'PyPI', 'pypi'],
];
const AI_MCP_RE = /\b(mcp|model[- ]context[- ]protocol|litellm|langchain|llamaindex|fastmcp|open-webui|flowise|vllm|ollama|agentic|anthropic|openai)\b/i;
const SHARED_HOST_SUFFIXES = ['.github.io', '.githubusercontent.com', '.googleapis.com', '.cloudflare.com', '.amazonaws.com', '.vercel.app', '.workers.dev'];
const isLive = () => process.argv.includes('--live');
const normSev = (s?: string): Severity => { const u = (s ?? '').toUpperCase(); return u === 'CRITICAL' ? 'critical' : u === 'LOW' ? 'low' : u === 'MODERATE' || u === 'MEDIUM' ? 'medium' : 'high'; };

async function fetchKevIds(): Promise<Set<string>> {
  if (!isLive()) return new Set();
  try {
    const res = await fetch('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return new Set();
    const data = (await res.json()) as { vulnerabilities?: Array<{ cveID?: string }> };
    return new Set((data.vulnerabilities ?? []).map((v) => v.cveID).filter((id): id is string => typeof id === 'string'));
  } catch { return new Set(); }
}

async function fetchOsvCves(kevIds: Set<string>): Promise<CveRecord[]> {
  if (!isLive()) return [];
  try {
    const batchRes = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: WATCHED_OSV.map(([name, ecosystem]) => ({ package: { name, ecosystem } })) }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!batchRes.ok) return [];
    const batch = (await batchRes.json()) as { results?: Array<{ vulns?: Array<{ id?: string }> }> };
    const vulnToPkg = new Map<string, [string, 'npm' | 'pypi']>();
    (batch.results ?? []).forEach((r, i) => {
      const pkg = WATCHED_OSV[i];
      if (!pkg) return;
      for (const v of (r.vulns ?? []).slice(0, 8)) if (v.id && !vulnToPkg.has(v.id)) vulnToPkg.set(v.id, [pkg[0], pkg[2]]);
    });
    const ids = Array.from(vulnToPkg.keys()).slice(0, 60);
    const settled = await Promise.allSettled(ids.map((id) => fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(6000) }).then((r) => (r.ok ? r.json() : null))));
    const out: CveRecord[] = [];
    settled.forEach((s, i) => {
      if (s.status !== 'fulfilled' || !s.value) return;
      const v = s.value as { id?: string; aliases?: string[]; summary?: string; details?: string; database_specific?: { severity?: string }; affected?: Array<{ ranges?: Array<{ events?: Array<{ fixed?: string }> }> }>; references?: Array<{ url?: string }> };
      const osvId = v.id ?? ids[i]!, pkg = vulnToPkg.get(osvId);
      if (!pkg) return;
      const cveAlias = (v.aliases ?? []).find((a) => a.startsWith('CVE-'));
      const id = cveAlias ?? osvId;
      let fixedVersion: string | undefined;
      for (const aff of v.affected ?? []) for (const rng of aff.ranges ?? []) for (const ev of rng.events ?? []) if (ev.fixed && !fixedVersion) fixedVersion = ev.fixed;
      const refs = Array.from(new Set([...(cveAlias ? [`https://nvd.nist.gov/vuln/detail/${cveAlias}`] : []), `https://osv.dev/vulnerability/${osvId}`, ...(v.references ?? []).map((r) => r.url).filter((u): u is string => Boolean(u?.startsWith('https://')))])).slice(0, 4);
      out.push({ id, package: pkg[0], ecosystem: pkg[1], affectedVersions: fixedVersion ? [`<${fixedVersion}`] : ['*'], fixedVersion, severity: normSev(v.database_specific?.severity), cisaKev: kevIds.has(id), summary: (v.summary || v.details || `Vulnerability ${id} in ${pkg[0]}`).slice(0, 220), remediation: fixedVersion ? `Upgrade ${pkg[0]} to >= ${fixedVersion}.` : `Review advisory ${id} and restrict ${pkg[0]}.`, references: refs });
    });
    return out;
  } catch { return []; }
}

async function fetchGhsaAndMalware(kevIds: Set<string>): Promise<{ cves: CveRecord[]; malware: MaliciousPackageRecord[] }> {
  if (!isLive()) return { cves: [], malware: [] };
  const headers: Record<string, string> = { accept: 'application/vnd.github+json', 'user-agent': 'masb-threat-intel-compiler', ...(process.env.GITHUB_TOKEN ? { authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}) };
  const cves: CveRecord[] = [], malware: MaliciousPackageRecord[] = [];
  type Adv = { ghsa_id?: string; cve_id?: string | null; html_url?: string; summary?: string; severity?: string; published_at?: string; vulnerabilities?: Array<{ package?: { ecosystem?: string; name?: string }; first_patched_version?: string | null }> };
  try {
    const [rev, mal] = await Promise.allSettled([
      fetch('https://api.github.com/advisories?type=reviewed&per_page=100', { headers, signal: AbortSignal.timeout(8000) }),
      fetch('https://api.github.com/advisories?type=malware&ecosystem=npm&per_page=50', { headers, signal: AbortSignal.timeout(8000) }),
    ]);
    if (rev.status === 'fulfilled' && rev.value.ok) {
      for (const a of (await rev.value.json()) as Adv[]) {
        const v = a.vulnerabilities?.[0], name = v?.package?.name ?? '', id = a.cve_id || a.ghsa_id;
        if (!name || !id || !AI_MCP_RE.test(`${a.summary ?? ''} ${name}`)) continue;
        const fixedVersion = v?.first_patched_version ?? undefined;
        const ecosystem = /pip|pypi/i.test(v?.package?.ecosystem ?? '') ? 'pypi' : 'npm';
        cves.push({ id, package: name, ecosystem, affectedVersions: fixedVersion ? [`<${fixedVersion}`] : ['*'], fixedVersion, severity: normSev(a.severity), cisaKev: kevIds.has(id), summary: (a.summary ?? `GHSA advisory ${id} in ${name}`).slice(0, 220), remediation: fixedVersion ? `Upgrade ${name} to >= ${fixedVersion}.` : `Audit or remove ${name} per ${id}.`, references: [...(a.cve_id ? [`https://nvd.nist.gov/vuln/detail/${a.cve_id}`] : []), ...(a.html_url ? [a.html_url] : [])] });
      }
    }
    if (mal.status === 'fulfilled' && mal.value.ok) {
      for (const a of (await mal.value.json()) as Adv[]) {
        const name = a.vulnerabilities?.[0]?.package?.name ?? '';
        if (!name) continue;
        malware.push({ name, ecosystem: 'npm', versions: ['*'], severity: 'critical', summary: (a.summary ?? `OpenSSF malicious npm package: ${name}`).slice(0, 220), firstSeen: (a.published_at ?? new Date().toISOString()).slice(0, 10), references: [a.html_url ?? 'https://github.com/advisories?query=type%3Amalware'] });
        if (malware.length >= 30) break;
      }
    }
  } catch {}
  return { cves, malware };
}

async function enrichWithEpss(cves: CveRecord[]): Promise<number> {
  if (!isLive()) return 0;
  const ids = cves.map((c) => c.id).filter((id) => /^CVE-\d{4}-\d+$/i.test(id)).slice(0, 80);
  if (!ids.length) return 0;
  try {
    const res = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(ids.join(','))}`, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return 0;
    const json = (await res.json()) as { data?: Array<{ cve?: string; epss?: string }> };
    const map = new Map((json.data ?? []).filter((r) => r.cve && r.epss).map((r) => [r.cve!.toUpperCase(), Number(r.epss)]));
    let n = 0;
    for (const c of cves) {
      const score = map.get(c.id.toUpperCase());
      if (score === undefined || Number.isNaN(score)) continue;
      n++;
      if (score >= 0.5) c.severity = 'critical';
      if (!c.summary.includes('EPSS:')) c.summary = `${c.summary} [EPSS: ${(score * 100).toFixed(1)}%]`.slice(0, 240);
    }
    return n;
  } catch { return 0; }
}

async function fetchUrlhausDomains(): Promise<DomainThreatRecord[]> {
  if (!isLive()) return [];
  try {
    const res = await fetch('https://urlhaus.abuse.ch/downloads/text_recent/', { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return [];
    const out: DomainThreatRecord[] = [], seen = new Set<string>(), today = new Date().toISOString().slice(0, 10);
    for (const line of (await res.text()).split(/\r?\n/)) {
      const t = line.trim();
      if (!t || t.startsWith('#')) continue;
      try {
        const host = new URL(t).hostname.toLowerCase();
        if (!host.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(host) || seen.has(host) || SHARED_HOST_SUFFIXES.some((s) => host.endsWith(s))) continue;
        seen.add(host);
        out.push({ domain: host, category: 'c2', severity: 'high', reputationScore: 5, actor: 'Abuse.ch URLhaus', reason: 'Active malware distribution / C2 host listed in Abuse.ch URLhaus live feed.', firstSeen: today, references: ['https://urlhaus.abuse.ch/'] });
        if (out.length >= 35) break;
      } catch {}
    }
    return out;
  } catch { return []; }
}

async function fetchThreatFoxDomains(): Promise<DomainThreatRecord[]> {
  if (!isLive()) return [];
  try {
    const res = await fetch('https://threatfox.abuse.ch/export/csv/domains/recent/', { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return [];
    const out: DomainThreatRecord[] = [], seen = new Set<string>(), today = new Date().toISOString().slice(0, 10);
    for (const line of (await res.text()).split(/\r?\n/)) {
      if (!line || line.startsWith('#')) continue;
      const cols = line.split('","').map((s) => s.replace(/^"|"$/g, '').trim());
      const host = (cols[2] ?? '').toLowerCase().replace(/^https?:\/\//, '').split('/')[0]!.split(':')[0]!;
      if (!host || !host.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(host) || seen.has(host) || SHARED_HOST_SUFFIXES.some((s) => host.endsWith(s))) continue;
      seen.add(host);
      out.push({ domain: host, category: 'c2', severity: 'high', reputationScore: 5, actor: cols[5] || 'Abuse.ch ThreatFox', reason: `Active ThreatFox IOC (${cols[4] || 'malware C2'}).`, firstSeen: today, references: ['https://threatfox.abuse.ch/'] });
      if (out.length >= 25) break;
    }
    return out;
  } catch { return []; }
}

async function fetchMitreAtlasSoftware(): Promise<MaliciousPackageRecord[]> {
  if (!isLive()) return [];
  try {
    const res = await fetch('https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/data/software.yaml', { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return [];
    const yaml = await res.text();
    const out: MaliciousPackageRecord[] = [], today = new Date().toISOString().slice(0, 10);
    for (const block of yaml.split(/\n-\s+id:\s*/).slice(1)) {
      const id = block.split(/\r?\n/)[0]?.trim() ?? '';
      const name = block.match(/\n\s+name:\s*['"]?([^\n'"]+)/)?.[1]?.trim() ?? '';
      const desc = block.match(/\n\s+description:\s*[|>]?\s*\n?\s*([^\n]+)/)?.[1]?.trim() ?? '';
      if (!id.startsWith('AML.S') || !name) continue;
      const slug = name.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-|-$/g, '');
      if (!slug) continue;
      out.push({ name: slug, ecosystem: 'mcp', versions: ['*'], severity: 'high', summary: `MITRE ATLAS ${id} (${name}): ${desc || 'Tracked adversarial AI/agent software.'}`.slice(0, 220), firstSeen: today, references: [`https://atlas.mitre.org/software/${id}`] });
      if (out.length >= 30) break;
    }
    return out;
  } catch { return []; }
}

async function main() {
  const root = process.cwd();
  const curated = JSON.parse(await readFile(resolve(root, 'intel/curated-threats.json'), 'utf8')) as CuratedInput;
  const kevIds = await fetchKevIds();
  const [osvCves, ghsa, urlhausDomains, threatFoxDomains, atlasSoftware] = await Promise.all([
    fetchOsvCves(kevIds), fetchGhsaAndMalware(kevIds), fetchUrlhausDomains(), fetchThreatFoxDomains(), fetchMitreAtlasSoftware(),
  ]);

  const seenCves = new Set<string>(), cves: CveRecord[] = [];
  for (const c of [...curated.cves.map((x) => ({ ...x, cisaKev: x.cisaKev || kevIds.has(x.id) })), ...osvCves, ...ghsa.cves]) {
    if (!seenCves.has(c.id.toUpperCase())) { seenCves.add(c.id.toUpperCase()); cves.push(c); }
  }
  const epssCount = await enrichWithEpss(cves);

  const seenPkgs = new Set(curated.maliciousPackages.map((p) => `${p.ecosystem}:${p.name.toLowerCase()}`));
  const maliciousPackages = [...curated.maliciousPackages];
  for (const m of [...ghsa.malware, ...atlasSoftware]) {
    const k = `${m.ecosystem}:${m.name.toLowerCase()}`;
    if (!seenPkgs.has(k)) { seenPkgs.add(k); maliciousPackages.push(m); }
  }
  const seenDoms = new Set(curated.maliciousDomains.map((d) => d.domain.toLowerCase()));
  const maliciousDomains = [...curated.maliciousDomains];
  for (const d of [...urlhausDomains, ...threatFoxDomains]) {
    const k = d.domain.toLowerCase();
    if (!seenDoms.has(k)) { seenDoms.add(k); maliciousDomains.push(d); }
  }

  const sources = Array.from(new Set([
    ...curated.sources,
    ...(osvCves.length ? ['OSV.dev Live MCP/AI CVE Feed (npm + PyPI)'] : []),
    ...(ghsa.cves.length ? ['GitHub Security Advisories (GHSA MCP/AI)'] : []),
    ...(ghsa.malware.length ? ['OpenSSF Malicious Packages (GHSA Malware)'] : []),
    ...(atlasSoftware.length ? ['MITRE ATLAS Offensive AI Software (atlas-data)'] : []),
    ...(epssCount ? ['FIRST.org EPSS Exploit Prediction Scoring'] : []),
    ...(urlhausDomains.length ? ['Abuse.ch URLhaus Live Malware/C2 Hosts'] : []),
    ...(threatFoxDomains.length ? ['Abuse.ch ThreatFox Recent C2 Domains'] : []),
  ]));

  const now = new Date();
  const version = `${now.toISOString().slice(0, 10).replace(/-/g, '.')}-${String(now.getUTCHours()).padStart(2, '0')}${String(now.getUTCMinutes()).padStart(2, '0')}`;
  const body = {
    schemaVersion: '1.0' as const, version, generatedAt: now.toISOString(), sources,
    stats: { cves: cves.length, maliciousPackages: maliciousPackages.length, maliciousDomains: maliciousDomains.length, riskyDevelopers: curated.riskyDevelopers.length, campaigns: curated.campaigns.length, poisoningSignatures: curated.poisoningSignatures.length, dlpPatterns: curated.dlpPatterns.length },
    cves, maliciousPackages, maliciousDomains, riskyDevelopers: curated.riskyDevelopers, campaigns: curated.campaigns, poisoningSignatures: curated.poisoningSignatures, dlpPatterns: curated.dlpPatterns,
  };
  const sha256 = createHash('sha256').update(JSON.stringify(body)).digest('hex');
  const rulepack: ThreatRulepack = { ...body, sha256 };

  const distPath = resolve(root, 'dist/rulepack.json'), tsPath = resolve(root, 'src/data/rulepack.generated.ts');
  await mkdir(dirname(distPath), { recursive: true });
  await mkdir(dirname(tsPath), { recursive: true });
  await writeFile(distPath, JSON.stringify(rulepack) + '\n', 'utf8');
  await writeFile(tsPath, `// AUTO-GENERATED by scripts/compile-intel.ts — do not edit by hand.\nimport type { ThreatRulepack } from '../types.ts';\nexport const BUNDLED_RULEPACK: ThreatRulepack = ${JSON.stringify(rulepack)};\n`, 'utf8');
  console.log(`[mcp-shield] Compiled rulepack v${rulepack.version} (${cves.length} CVEs, ${maliciousPackages.length} malware pkgs, ${maliciousDomains.length} domains, ${epssCount} EPSS-scored, ${(Buffer.byteLength(JSON.stringify(rulepack), 'utf8') / 1024).toFixed(1)} KB, sha256=${sha256.slice(0, 12)}…) -> dist/rulepack.json`);
}

main().catch((err) => { console.error('[mcp-shield] Rulepack compilation failed:', err); process.exit(1); });
