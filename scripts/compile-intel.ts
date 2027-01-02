import { createHash } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { CveRecord, DomainThreatRecord, FeedHealthRecord, MaliciousPackageRecord, Severity, ThreatRulepack } from '../src/types.ts';

type CuratedInput = Pick<ThreatRulepack, 'sources' | 'cves' | 'maliciousPackages' | 'maliciousDomains' | 'riskyDevelopers' | 'campaigns' | 'poisoningSignatures' | 'dlpPatterns'>;

const WATCHED_OSV: Array<[string, 'npm' | 'PyPI' | 'Go', 'npm' | 'pypi' | 'http-mcp']> = [
  ['@modelcontextprotocol/sdk', 'npm', 'npm'], ['@modelcontextprotocol/inspector', 'npm', 'npm'],
  ['@modelcontextprotocol/server-filesystem', 'npm', 'npm'], ['@modelcontextprotocol/server-postgres', 'npm', 'npm'],
  ['mcp-remote', 'npm', 'npm'], ['openclaw', 'npm', 'npm'], ['ruflo', 'npm', 'npm'], ['mcp-shell', 'npm', 'npm'],
  ['flowise', 'npm', 'npm'], ['n8n', 'npm', 'npm'], ['langchain', 'npm', 'npm'], ['@langchain/core', 'npm', 'npm'],
  ['mcp', 'PyPI', 'pypi'], ['fastmcp', 'PyPI', 'pypi'], ['litellm', 'PyPI', 'pypi'], ['langflow', 'PyPI', 'pypi'],
  ['mcp-shell', 'PyPI', 'pypi'], ['langchain', 'PyPI', 'pypi'], ['langchain-core', 'PyPI', 'pypi'],
  ['langchain-community', 'PyPI', 'pypi'], ['llama-index-core', 'PyPI', 'pypi'],
  ['open-webui', 'PyPI', 'pypi'], ['gradio', 'PyPI', 'pypi'], ['vllm', 'PyPI', 'pypi'], ['crewai', 'PyPI', 'pypi'], ['mcp-server-git', 'PyPI', 'pypi'],
  ['github.com/modelcontextprotocol/go-sdk', 'Go', 'http-mcp'],
];
const AI_MCP_RE = /\b(mcp|model[- ]context[- ]protocol|litellm|langchain|llamaindex|fastmcp|open-webui|flowise|langflow|n8n|openclaw|clawdbot|ruflo|mcp-shell|quarkus-mcp|vllm|ollama|agentic|anthropic|openai)\b/i;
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
    const vulnToPkg = new Map<string, [string, 'npm' | 'pypi' | 'http-mcp']>();
    // Round-robin newest vulns across every watched package so no single package starves others
    const perPkgLists = (batch.results ?? []).map((r, i) => ({
      pkg: WATCHED_OSV[i],
      vulns: [...(r.vulns ?? [])].reverse().slice(0, 6),
    }));
    for (let slot = 0; slot < 6; slot++) {
      for (const entry of perPkgLists) {
        const v = entry.vulns[slot];
        if (entry.pkg && v?.id && !vulnToPkg.has(v.id)) {
          vulnToPkg.set(v.id, [entry.pkg[0], entry.pkg[2]]);
        }
      }
    }
    const ids = Array.from(vulnToPkg.keys()).slice(0, 120);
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
    const [rev, malNpm, malPypi] = await Promise.allSettled([
      fetch('https://api.github.com/advisories?type=reviewed&per_page=100', { headers, signal: AbortSignal.timeout(8000) }),
      fetch('https://api.github.com/advisories?type=malware&ecosystem=npm&per_page=40', { headers, signal: AbortSignal.timeout(8000) }),
      fetch('https://api.github.com/advisories?type=malware&ecosystem=pip&per_page=30', { headers, signal: AbortSignal.timeout(8000) }),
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
    const ingestMalware = async (res: PromiseSettledResult<Response>, eco: 'npm' | 'pypi', limit: number) => {
      if (res.status !== 'fulfilled' || !res.value.ok) return;
      let added = 0;
      for (const a of (await res.value.json()) as Adv[]) {
        const name = a.vulnerabilities?.[0]?.package?.name ?? '';
        if (!name) continue;
        malware.push({ name, ecosystem: eco, versions: ['*'], severity: 'critical', summary: (a.summary ?? `Google OpenSSF malicious ${eco} package: ${name}`).slice(0, 220), firstSeen: (a.published_at ?? new Date().toISOString()).slice(0, 10), references: [a.html_url ?? 'https://github.com/ossf/malicious-packages'] });
        if (++added >= limit) break;
      }
    };
    await ingestMalware(malNpm, 'npm', 25);
    await ingestMalware(malPypi, 'pypi', 20);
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

async function enrichWithGoogleDepsDev(cves: CveRecord[]): Promise<number> {
  if (!isLive()) return 0;
  const projects: Array<[string, string]> = [
    ['github.com/modelcontextprotocol/typescript-sdk', '@modelcontextprotocol/sdk'],
    ['github.com/modelcontextprotocol/python-sdk', 'mcp'],
    ['github.com/BerriAI/litellm', 'litellm'],
    ['github.com/langchain-ai/langchain', 'langchain'],
  ];
  const settled = await Promise.allSettled(
    projects.map(([p]) => fetch(`https://api.deps.dev/v3/projects/${encodeURIComponent(p)}`, { signal: AbortSignal.timeout(6000) }).then((r) => (r.ok ? r.json() : null)))
  );
  let verified = 0;
  settled.forEach((s, i) => {
    if (s.status !== 'fulfilled' || !s.value) return;
    const data = s.value as { scorecard?: { overallScore?: number } };
    const score = data.scorecard?.overallScore;
    if (typeof score !== 'number') return;
    verified++;
    const pkg = projects[i]![1];
    for (const c of cves) {
      if (c.package === pkg && !c.summary.includes('Scorecard:')) {
        c.summary = `${c.summary} [deps.dev Scorecard: ${score.toFixed(1)}/10]`.slice(0, 240);
      }
    }
  });
  return verified;
}

async function verifyWithCloudflareSecurityDns(domains: DomainThreatRecord[]): Promise<{ checked: number; blocked: number }> {
  if (!isLive() || !domains.length) return { checked: 0, blocked: 0 };
  // Prioritize newly ingested domains (at the end) plus curated domains up to 40 total
  const targets = domains.slice(-40);
  const settled = await Promise.allSettled(targets.map((d) =>
    fetch(`https://security.cloudflare-dns.com/dns-query?name=${encodeURIComponent(d.domain)}&type=A`, { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(4000) })
      .then((r) => (r.ok ? (r.json() as Promise<{ Answer?: Array<{ data?: string }>; Comment?: string[] }>) : null))
  ));
  let checked = 0, blocked = 0;
  settled.forEach((s, i) => {
    if (s.status !== 'fulfilled' || !s.value) return;
    checked++;
    const isSinkholed = (s.value.Answer ?? []).some((a) => a.data === '0.0.0.0') || (s.value.Comment ?? []).some((c) => /blocked|censored/i.test(c));
    if (!isSinkholed) return;
    blocked++;
    const rec = targets[i]!;
    rec.severity = 'critical';
    rec.reputationScore = 1;
    if (!rec.reason.includes('Cloudflare 1.1.1.2')) rec.reason = `${rec.reason} [Cloudflare 1.1.1.2: Blocked]`.slice(0, 240);
    rec.references ??= [];
    if (!rec.references.includes('https://developers.cloudflare.com/1.1.1.1/setup/')) rec.references.push('https://developers.cloudflare.com/1.1.1.1/setup/');
  });
  return { checked, blocked };
}

async function verifyWithGoogleSafeBrowsing(domains: DomainThreatRecord[]): Promise<number> {
  const key = process.env.GOOGLE_SAFE_BROWSING_KEY;
  if (!isLive() || !key || !domains.length) return 0;
  try {
    const targets = domains.slice(-40);
    const res = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'masb-threat-intel', clientVersion: '1.0.0' },
        threatInfo: { threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'], platformTypes: ['ANY_PLATFORM'], threatEntryTypes: ['URL'], threatEntries: targets.map((d) => ({ url: `https://${d.domain}/` })) },
      }),
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return 0;
    const data = (await res.json()) as { matches?: Array<{ threat?: { url?: string } }> };
    const matchedHosts = new Set((data.matches ?? []).map((m) => { try { return new URL(m.threat?.url ?? '').hostname.toLowerCase(); } catch { return ''; } }).filter(Boolean));
    for (const d of targets) {
      if (!matchedHosts.has(d.domain.toLowerCase())) continue;
      d.severity = 'critical';
      d.reputationScore = 1;
      if (!d.reason.includes('Google Safe Browsing')) d.reason = `${d.reason} [Google Safe Browsing: Confirmed]`.slice(0, 240);
      d.references ??= [];
      if (!d.references.includes('https://safebrowsing.google.com/')) d.references.push('https://safebrowsing.google.com/');
    }
    return matchedHosts.size;
  } catch { return 0; }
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
  const [epssCount, depsDevCount] = await Promise.all([enrichWithEpss(cves), enrichWithGoogleDepsDev(cves)]);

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
  const [cfDns, gsbBlockedCount] = await Promise.all([
    verifyWithCloudflareSecurityDns(maliciousDomains),
    verifyWithGoogleSafeBrowsing(maliciousDomains),
  ]);

  const sources = Array.from(new Set([
    ...curated.sources,
    ...(osvCves.length ? ['Google OSV.dev Live MCP/AI CVE Feed (npm + PyPI)'] : []),
    ...(depsDevCount ? ['Google deps.dev OpenSSF Scorecard'] : []),
    ...(gsbBlockedCount ? ['Google Safe Browsing v4 Threat Intelligence'] : []),
    ...(ghsa.cves.length ? ['GitHub Security Advisories (GHSA MCP/AI)'] : []),
    ...(ghsa.malware.length ? ['Google OpenSSF Malicious Packages (npm + PyPI)'] : []),
    ...(atlasSoftware.length ? ['MITRE ATLAS Offensive AI Software (atlas-data)'] : []),
    ...(epssCount ? ['FIRST.org EPSS Exploit Prediction Scoring'] : []),
    ...(urlhausDomains.length ? ['Abuse.ch URLhaus Live Malware/C2 Hosts'] : []),
    ...(threatFoxDomains.length ? ['Abuse.ch ThreatFox Recent C2 Domains'] : []),
    ...(cfDns.checked > 0 ? ['Cloudflare 1.1.1.2 Security DNS Malware/Phishing Oracle'] : []),
  ]));

  const distPath = resolve(root, 'dist/rulepack.json'), tsPath = resolve(root, 'src/data/rulepack.generated.ts');
  let prevPack: ThreatRulepack | null = null;
  try { prevPack = JSON.parse(await readFile(distPath, 'utf8')) as ThreatRulepack; } catch {}

  const now = new Date(), nowIso = now.toISOString();
  const buildFeedHealth = (): Record<string, FeedHealthRecord> => {
    const prev = prevPack?.feedHealth ?? {};
    const record = (key: string, ok: boolean, indicatorCount: number, error?: string): FeedHealthRecord => {
      const prior = prev[key];
      const priorCount = prior?.indicatorCount ?? 0;
      const isAnomalous = ok && priorCount >= 16 && (indicatorCount > priorCount * 8 || indicatorCount < Math.floor(priorCount / 8));
      if (ok && !isAnomalous) return { status: 'ok', lastSuccessAt: nowIso, lastAttemptAt: nowIso, consecutiveFailures: 0, indicatorCount };
      const consecutiveFailures = (prior?.consecutiveFailures ?? 0) + 1;
      const anomalyErr = isAnomalous ? `Feed anomaly rejected (count=${indicatorCount} vs prior=${priorCount}, >8x or <1/8 threshold)` : undefined;
      return {
        status: consecutiveFailures >= 2 ? 'stale' : 'degraded',
        lastSuccessAt: prior?.lastSuccessAt,
        lastAttemptAt: nowIso,
        consecutiveFailures,
        indicatorCount: isAnomalous ? priorCount : 0,
        error: anomalyErr ?? error ?? 'No indicators returned or upstream unreachable',
      };
    };
    if (!isLive()) {
      return {
        ...prev,
        curated_local: { status: 'ok', lastSuccessAt: nowIso, lastAttemptAt: nowIso, consecutiveFailures: 0, indicatorCount: curated.cves.length + curated.maliciousPackages.length + curated.maliciousDomains.length },
      };
    }
    return {
      cisa_kev: record('cisa_kev', kevIds.size > 0, kevIds.size),
      google_osv: record('google_osv', osvCves.length > 0, osvCves.length),
      github_ghsa: record('github_ghsa', ghsa.cves.length > 0 || ghsa.malware.length > 0, ghsa.cves.length),
      openssf_malware: record('openssf_malware', ghsa.malware.length > 0, ghsa.malware.length),
      first_epss: record('first_epss', epssCount > 0, epssCount),
      google_deps_dev: record('google_deps_dev', depsDevCount > 0, depsDevCount),
      abusech_urlhaus: record('abusech_urlhaus', urlhausDomains.length > 0, urlhausDomains.length),
      abusech_threatfox: record('abusech_threatfox', threatFoxDomains.length > 0, threatFoxDomains.length),
      mitre_atlas: record('mitre_atlas', atlasSoftware.length > 0, atlasSoftware.length),
      cloudflare_1112: record('cloudflare_1112', cfDns.checked > 0, cfDns.blocked),
    };
  };
  const feedHealth = buildFeedHealth();

  const contentPayload = { sources, cves, maliciousPackages, maliciousDomains, riskyDevelopers: curated.riskyDevelopers, campaigns: curated.campaigns, poisoningSignatures: curated.poisoningSignatures, dlpPatterns: curated.dlpPatterns };
  const contentHash = createHash('sha256').update(JSON.stringify(contentPayload)).digest('hex');
  if (process.argv.includes('--skip-if-unchanged') && prevPack) {
    const prevHash = createHash('sha256').update(JSON.stringify({ sources: prevPack.sources, cves: prevPack.cves, maliciousPackages: prevPack.maliciousPackages, maliciousDomains: prevPack.maliciousDomains, riskyDevelopers: prevPack.riskyDevelopers, campaigns: prevPack.campaigns, poisoningSignatures: prevPack.poisoningSignatures, dlpPatterns: prevPack.dlpPatterns })).digest('hex');
    const hasDegradedFeed = Object.values(feedHealth).some((f) => f.status !== 'ok');
    if (prevHash === contentHash && !hasDegradedFeed) {
      console.log(`[masb] Rulepack unchanged (contentHash=${contentHash.slice(0, 12)}), skipping rewrite.`);
      return;
    }
  }

  const version = `${nowIso.slice(0, 10).replace(/-/g, '.')}-${String(now.getUTCHours()).padStart(2, '0')}${String(now.getUTCMinutes()).padStart(2, '0')}`;
  const body = {
    schemaVersion: '1.0' as const, version, generatedAt: nowIso, sources,
    stats: { cves: cves.length, maliciousPackages: maliciousPackages.length, maliciousDomains: maliciousDomains.length, riskyDevelopers: curated.riskyDevelopers.length, campaigns: curated.campaigns.length, poisoningSignatures: curated.poisoningSignatures.length, dlpPatterns: curated.dlpPatterns.length },
    cves, maliciousPackages, maliciousDomains, riskyDevelopers: curated.riskyDevelopers, campaigns: curated.campaigns, poisoningSignatures: curated.poisoningSignatures, dlpPatterns: curated.dlpPatterns,
    feedHealth,
  };
  const sha256 = createHash('sha256').update(JSON.stringify(body)).digest('hex');
  let signature: string | undefined;
  if (process.env.RULEPACK_PRIVATE_KEY) {
    const { sign } = await import('node:crypto');
    signature = sign(null, Buffer.from(sha256, 'utf8'), process.env.RULEPACK_PRIVATE_KEY).toString('base64');
  }
  const rulepack: ThreatRulepack = { ...body, sha256, ...(signature ? { signature } : {}) };

  await mkdir(dirname(distPath), { recursive: true });
  await mkdir(dirname(tsPath), { recursive: true });
  await writeFile(distPath, JSON.stringify(rulepack) + '\n', 'utf8');
  await writeFile(tsPath, `// AUTO-GENERATED by scripts/compile-intel.ts - do not edit by hand.\nimport type { ThreatRulepack } from '../types.ts';\nexport const BUNDLED_RULEPACK: ThreatRulepack = ${JSON.stringify(rulepack)};\n`, 'utf8');
  const staleFeeds = Object.entries(feedHealth).filter(([, r]) => r.status === 'stale').map(([k]) => k);
  const degradedFeeds = Object.entries(feedHealth).filter(([, r]) => r.status === 'degraded').map(([k]) => k);
  const watchdogNote = staleFeeds.length ? `, WATCHDOG STALE=[${staleFeeds.join(',')}]` : degradedFeeds.length ? `, WATCHDOG DEGRADED=[${degradedFeeds.join(',')}]` : ', watchdog=healthy';
  console.log(`[masb] Compiled rulepack v${rulepack.version} (${cves.length} CVEs, ${maliciousPackages.length} malware pkgs, ${maliciousDomains.length} domains, ${epssCount} EPSS, ${cfDns.checked} CF-1.1.1.2 checked/${cfDns.blocked} blocked, ${depsDevCount} deps.dev scored${signature ? ', Ed25519 signed' : ''}${watchdogNote}, ${(Buffer.byteLength(JSON.stringify(rulepack), 'utf8') / 1024).toFixed(1)} KB, sha256=${sha256.slice(0, 12)}...) -> dist/rulepack.json`);
}

main().catch((err) => { console.error('[masb] Rulepack compilation failed:', err); process.exit(1); });
