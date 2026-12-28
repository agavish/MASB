#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, computeUpstreamRiskRank, isPrivateOrUnsafeUrl } from '../src/engine/index.ts';
import { createDefaultPolicy } from '../src/presets.ts';
import type { PolicyConfig, UpstreamRiskRank, UpstreamServer } from '../src/types.ts';
import { DEFAULT_MCP_CONFIG_PATHS, extractPackageSpec, safeReadRegularFile, type McpServerEntry } from './scan.ts';

export interface DiscoveredLocalMcp {
  sourceFile: string;
  serverName: string;
  slug: string;
  url?: string;
  packageName?: string;
  packageVersion?: string;
  risk: UpstreamRiskRank;
}

export function discoverAndRankLocalMcps(explicitPaths: string[] = []): DiscoveredLocalMcp[] {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK), policy = createDefaultPolicy('balanced');
  const home = homedir(), cwd = process.cwd();
  const files = (explicitPaths.length ? explicitPaths.map((p) => resolve(cwd, p)) : DEFAULT_MCP_CONFIG_PATHS(home, cwd)).filter((p) => existsSync(p));
  const seen = new Set<string>(), discovered: DiscoveredLocalMcp[] = [];

  for (const file of files) {
    const raw = safeReadRegularFile(file);
    if (!raw) continue;
    let parsed: { mcpServers?: Record<string, McpServerEntry>; servers?: Record<string, McpServerEntry> };
    try { parsed = JSON.parse(raw) as typeof parsed; } catch { continue; }
    for (const [serverName, cfg] of Object.entries(parsed.mcpServers ?? parsed.servers ?? {})) {
      if (!cfg || typeof cfg !== 'object') continue;
      const slug = serverName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-|-$/g, '') || 'mcp-server';
      const dedupeKey = `${slug}:${cfg.url ?? cfg.command ?? ''}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const pkg = extractPackageSpec(cfg);
      const upstream: UpstreamServer = {
        id: slug, name: serverName, url: cfg.url ?? `https://${slug}.local-stdio.invalid/mcp`,
        transport: 'streamable-http', mode: 'dry_run', packageName: pkg.name, packageVersion: pkg.version, enabled: true, autoDiscovered: true,
      };
      discovered.push({ sourceFile: file, serverName, slug, url: cfg.url, packageName: pkg.name, packageVersion: pkg.version, risk: computeUpstreamRiskRank(index, policy, upstream) });
    }
  }
  return discovered.sort((a, b) => b.risk.riskScore - a.risk.riskScore || a.serverName.localeCompare(b.serverName));
}

export async function syncToFirewall(wallUrl: string, adminToken: string, items: DiscoveredLocalMcp[]): Promise<number> {
  const base = wallUrl.replace(/\/+$/, '');
  const headers: Record<string, string> = { 'content-type': 'application/json', 'x-mcp-shield-csrf': '1', authorization: `Bearer ${adminToken}` };
  const getRes = await fetch(`${base}/api/admin/policy`, { headers });
  if (!getRes.ok) throw new Error(`GET /api/admin/policy failed: HTTP ${getRes.status}`);
  const { policy } = (await getRes.json()) as { policy: PolicyConfig };

  const existingByUrl = new Set(policy.upstreams.map((u) => u.url.replace(/\/+$/, '')));
  const existingById = new Set(policy.upstreams.map((u) => u.id));
  const toAdd: UpstreamServer[] = [];

  for (const item of items) {
    if (!item.url || isPrivateOrUnsafeUrl(item.url).unsafe || existingByUrl.has(item.url.replace(/\/+$/, ''))) continue;
    let id = item.slug, n = 2;
    while (existingById.has(id)) id = `${item.slug}-${n++}`;
    existingById.add(id);
    toAdd.push({
      id, name: item.serverName, url: item.url, transport: 'streamable-http', mode: 'dry_run',
      packageName: item.packageName, packageVersion: item.packageVersion, enabled: true, autoDiscovered: true, lastSeenAt: new Date().toISOString(),
    });
  }
  if (!toAdd.length) return 0;
  const putRes = await fetch(`${base}/api/admin/policy`, { method: 'PUT', headers, body: JSON.stringify({ upstreams: [...policy.upstreams, ...toAdd] }) });
  if (!putRes.ok) throw new Error(`PUT /api/admin/policy failed: HTTP ${putRes.status}`);
  return toAdd.length;
}

async function main() {
  const args = process.argv.slice(2), asJson = args.includes('--json'), paths: string[] = [];
  let wallUrl = process.env.WALL_URL ?? '', adminToken = process.env.ADMIN_TOKEN ?? '';
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--url' && args[i + 1]) wallUrl = args[++i]!;
    else if (a === '--token' && args[i + 1]) adminToken = args[++i]!;
    else if (a !== '--json' && !a.startsWith('-')) paths.push(a);
  }
  const items = discoverAndRankLocalMcps(paths);
  const syncedCount = wallUrl && adminToken && items.length ? await syncToFirewall(wallUrl, adminToken, items) : 0;
  if (asJson) { console.log(JSON.stringify({ discovered: items.length, syncedCount, items }, null, 2)); return; }
  console.log(`\nMASB: Auto-Discovery & Risk Ranking (${items.length} MCP server(s))\n`);
  if (!items.length) { console.log('  No local mcp.json / Claude / Cursor configs found in default paths.\n'); return; }
  for (const item of items) {
    console.log(`  [${`${item.risk.riskLevel.toUpperCase()} (${item.risk.riskScore}/100)`.padEnd(18)}] ${item.serverName} (${item.packageName ?? item.url ?? 'local'})`);
    for (const f of item.risk.factors.slice(0, 2)) console.log(`                         -> ${f.ruleId}: ${f.title}`);
  }
  console.log(wallUrl && adminToken ? `\n  Synced ${syncedCount} new remote MCP server(s) to ${wallUrl} in DRY-RUN mode.\n` : `\n  Tip: pass --url https://masb.yourdomain.ai --token <ADMIN_TOKEN> to push into your firewall.\n`);
}

if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith('sync.ts')) {
  main().catch((err) => { console.error(`Error: ${(err as Error).message}`); process.exit(1); });
}
