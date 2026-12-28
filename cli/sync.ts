#!/usr/bin/env node
import { existsSync, lstatSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, computeUpstreamRiskRank, isPrivateOrUnsafeUrl } from '../src/engine/index.ts';
import { createDefaultPolicy } from '../src/presets.ts';
import type { PolicyConfig, UpstreamRiskRank, UpstreamServer } from '../src/types.ts';

const MAX_FILE_BYTES = 2 * 1024 * 1024;

interface McpConfigEntry {
  command?: string;
  args?: string[];
  url?: string;
}

export interface DiscoveredLocalMcp {
  sourceFile: string;
  serverName: string;
  slug: string;
  url?: string;
  packageName?: string;
  packageVersion?: string;
  risk: UpstreamRiskRank;
}

const DEFAULT_CONFIG_FILES = (home: string, cwd: string): string[] => [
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

function safeReadJson(file: string): Record<string, unknown> | null {
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_FILE_BYTES) return null;
    return JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function extractPkg(entry: McpConfigEntry): { name?: string; version?: string } {
  const tokens = [entry.command ?? '', ...(entry.args ?? [])].filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith('-') || ['npx', 'uvx', 'node', 'python', 'python3', 'docker', 'run'].includes(tok)) continue;
    const eqIdx = tok.indexOf('==');
    if (eqIdx > 0) return { name: tok.slice(0, eqIdx), version: tok.slice(eqIdx + 2) };
    const atIdx = tok.lastIndexOf('@');
    if (atIdx > 0) return { name: tok.slice(0, atIdx), version: tok.slice(atIdx + 1) };
    if (!tok.includes('/') || tok.startsWith('@')) return { name: tok };
  }
  return {};
}

export function discoverAndRankLocalMcps(explicitPaths: string[] = []): DiscoveredLocalMcp[] {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const policy = createDefaultPolicy('balanced');
  const home = homedir();
  const cwd = process.cwd();

  const files = explicitPaths.length > 0
    ? explicitPaths.map((p) => resolve(cwd, p)).filter((p) => existsSync(p))
    : DEFAULT_CONFIG_FILES(home, cwd).filter((p) => existsSync(p));

  const seen = new Set<string>();
  const discovered: DiscoveredLocalMcp[] = [];

  for (const file of files) {
    const parsed = safeReadJson(file);
    if (!parsed) continue;
    const servers = (parsed.mcpServers ?? parsed.servers ?? {}) as Record<string, McpConfigEntry>;
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      const slug = serverName.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-|-$/g, '') || 'mcp-server';
      const dedupeKey = `${slug}:${cfg.url ?? cfg.command ?? ''}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);

      const pkg = extractPkg(cfg);
      const upstream: UpstreamServer = {
        id: slug,
        name: serverName,
        url: cfg.url ?? `https://${slug}.local-stdio.invalid/mcp`,
        transport: 'streamable-http',
        mode: 'dry_run',
        packageName: pkg.name,
        packageVersion: pkg.version,
        enabled: true,
        autoDiscovered: true,
      };
      const risk = computeUpstreamRiskRank(index, policy, upstream);
      discovered.push({
        sourceFile: file,
        serverName,
        slug,
        url: cfg.url,
        packageName: pkg.name,
        packageVersion: pkg.version,
        risk,
      });
    }
  }

  return discovered.sort((a, b) => b.risk.riskScore - a.risk.riskScore || a.serverName.localeCompare(b.serverName));
}

export async function syncToFirewall(wallUrl: string, adminToken: string, items: DiscoveredLocalMcp[]): Promise<number> {
  const base = wallUrl.replace(/\/+$/, '');
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'x-mcp-shield-csrf': '1',
    authorization: `Bearer ${adminToken}`,
  };

  const getRes = await fetch(`${base}/api/admin/policy`, { headers });
  if (!getRes.ok) throw new Error(`GET /api/admin/policy failed: HTTP ${getRes.status}`);
  const { policy } = (await getRes.json()) as { policy: PolicyConfig };

  const existingByUrl = new Set(policy.upstreams.map((u) => u.url.replace(/\/+$/, '')));
  const existingById = new Set(policy.upstreams.map((u) => u.id));
  const toAdd: UpstreamServer[] = [];

  for (const item of items) {
    if (!item.url) continue;
    if (isPrivateOrUnsafeUrl(item.url).unsafe) continue;
    if (existingByUrl.has(item.url.replace(/\/+$/, ''))) continue;

    let id = item.slug;
    let n = 2;
    while (existingById.has(id)) id = `${item.slug}-${n++}`;
    existingById.add(id);

    toAdd.push({
      id,
      name: item.serverName,
      url: item.url,
      transport: 'streamable-http',
      mode: 'dry_run',
      packageName: item.packageName,
      packageVersion: item.packageVersion,
      enabled: true,
      autoDiscovered: true,
      lastSeenAt: new Date().toISOString(),
    });
  }

  if (toAdd.length === 0) return 0;

  const putRes = await fetch(`${base}/api/admin/policy`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ upstreams: [...policy.upstreams, ...toAdd] }),
  });
  if (!putRes.ok) throw new Error(`PUT /api/admin/policy failed: HTTP ${putRes.status}`);
  return toAdd.length;
}

async function main() {
  const args = process.argv.slice(2);
  let wallUrl = process.env.WALL_URL ?? '';
  let adminToken = process.env.ADMIN_TOKEN ?? '';
  const asJson = args.includes('--json');
  const paths: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === '--url' && args[i + 1]) wallUrl = args[++i]!;
    else if (a === '--token' && args[i + 1]) adminToken = args[++i]!;
    else if (a === '--json') continue;
    else if (!a.startsWith('-')) paths.push(a);
  }

  const items = discoverAndRankLocalMcps(paths);
  let syncedCount = 0;

  if (wallUrl && adminToken && items.length > 0) {
    syncedCount = await syncToFirewall(wallUrl, adminToken, items);
  }

  if (asJson) {
    console.log(JSON.stringify({ discovered: items.length, syncedCount, items }, null, 2));
    return;
  }

  console.log(`\n🏰  MASB (MCP Access Security Broker) — Auto-Discovery & Risk Ranking`);
  console.log(`    Discovered ${items.length} MCP server(s) across local agent configs\n`);
  if (items.length === 0) {
    console.log('    No local mcp.json / Claude / Cursor configs found in default paths.');
    console.log('    Tip: pass a file path or route agents through https://masb.yourdomain.ai/mcp?target=https://...\n');
    return;
  }

  for (const item of items) {
    const badge = `${item.risk.riskLevel.toUpperCase()} (${item.risk.riskScore}/100)`.padEnd(18);
    console.log(`    [${badge}] ${item.serverName} (${item.packageName ?? item.url ?? 'local'})`);
    for (const f of item.risk.factors.slice(0, 2)) {
      console.log(`                         ↳ ${f.ruleId}: ${f.title}`);
    }
  }
  console.log('');
  if (wallUrl && adminToken) {
    console.log(`    ✓ Synced ${syncedCount} new remote MCP server(s) to ${wallUrl} in safe DRY-RUN mode.\n`);
  } else {
    console.log(`    Tip: pass --url https://masb.yourdomain.ai --token <ADMIN_TOKEN> to push into your firewall.\n`);
  }
}

if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith('sync.ts')) {
  main().catch((err) => {
    console.error(`Error: ${(err as Error).message}`);
    process.exit(1);
  });
}
