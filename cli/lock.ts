import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { canonicalizeJson } from '../src/engine/index.ts';
import { discoverAndRankLocalMcps } from './sync.ts';
import { c, swissBadge, swissBanner, swissKv } from './ui.ts';

export interface MasbLockEntry {
  id: string;
  name: string;
  transport: 'http' | 'stdio';
  target: string;
  packageName?: string;
  packageVersion?: string;
  sha256: string;
  sha384: string;
}

export interface MasbLockfile {
  schemaVersion: '1.0';
  hashSuite: 'NSA-CNSA-2.0 (SHA-384) + SHA-256';
  generatedAt: string;
  entries: Record<string, MasbLockEntry>;
  manifestSha384: string;
}

function digestHex(alg: 'sha256' | 'sha384', input: string): string {
  return createHash(alg).update(input, 'utf8').digest('hex');
}

function collectEntriesFromFile(configPath: string): MasbLockEntry[] {
  const raw = JSON.parse(readFileSync(configPath, 'utf8')) as {
    mcpServers?: Record<string, Record<string, unknown>>;
    servers?: Record<string, Record<string, unknown>>;
  };
  const servers = raw.mcpServers ?? raw.servers ?? {};
  const entries: MasbLockEntry[] = [];
  for (const [name, cfg] of Object.entries(servers)) {
    if (!cfg || typeof cfg !== 'object') continue;
    const url = typeof cfg.url === 'string' ? cfg.url : typeof cfg.serverUrl === 'string' ? cfg.serverUrl : undefined;
    const cmd = typeof cfg.command === 'string' ? cfg.command : undefined;
    const args = Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === 'string') : [];
    const target = url ?? [cmd ?? '', ...args].filter(Boolean).join(' ');
    const canonical = canonicalizeJson({ name, transport: url ? 'http' : 'stdio', target });
    entries.push({
      id: name.toLowerCase().replace(/[^a-z0-9-_]+/g, '-').replace(/^-|-$/g, '') || 'mcp',
      name,
      transport: url ? 'http' : 'stdio',
      target,
      sha256: digestHex('sha256', canonical),
      sha384: digestHex('sha384', canonical),
    });
  }
  return entries;
}

export function buildLockfile(configPath?: string): MasbLockfile {
  const list: MasbLockEntry[] = configPath
    ? collectEntriesFromFile(resolve(configPath))
    : discoverAndRankLocalMcps().map((d) => {
        const target = d.url ?? d.packageName ?? d.serverName;
        const canonical = canonicalizeJson({ name: d.serverName, transport: d.url ? 'http' : 'stdio', target, packageName: d.packageName, packageVersion: d.packageVersion });
        return {
          id: d.slug,
          name: d.serverName,
          transport: d.url ? 'http' : 'stdio',
          target,
          ...(d.packageName ? { packageName: d.packageName } : {}),
          ...(d.packageVersion ? { packageVersion: d.packageVersion } : {}),
          sha256: digestHex('sha256', canonical),
          sha384: digestHex('sha384', canonical),
        };
      });

  const entries: Record<string, MasbLockEntry> = {};
  for (const e of list.sort((a, b) => a.id.localeCompare(b.id))) {
    entries[e.id] = e;
  }
  const manifestSha384 = digestHex('sha384', canonicalizeJson(entries));
  return {
    schemaVersion: '1.0',
    hashSuite: 'NSA-CNSA-2.0 (SHA-384) + SHA-256',
    generatedAt: new Date().toISOString(),
    entries,
    manifestSha384,
  };
}

export function diffLockfiles(pinned: MasbLockfile, current: MasbLockfile): {
  ok: boolean;
  added: string[];
  removed: string[];
  changed: Array<{ id: string; expectedSha384: string; actualSha384: string }>;
} {
  const added: string[] = [];
  const removed: string[] = [];
  const changed: Array<{ id: string; expectedSha384: string; actualSha384: string }> = [];

  for (const id of Object.keys(current.entries)) {
    if (!pinned.entries[id]) added.push(id);
    else if (pinned.entries[id]!.sha384 !== current.entries[id]!.sha384) {
      changed.push({ id, expectedSha384: pinned.entries[id]!.sha384, actualSha384: current.entries[id]!.sha384 });
    }
  }
  for (const id of Object.keys(pinned.entries)) {
    if (!current.entries[id]) removed.push(id);
  }
  return { ok: added.length === 0 && removed.length === 0 && changed.length === 0, added, removed, changed };
}

export function runLockCommand(opts: { configPath?: string; outPath?: string; check?: boolean; json?: boolean }): number {
  const outPath = resolve(opts.outPath ?? 'masb.lock');
  const current = buildLockfile(opts.configPath);

  if (opts.check) {
    if (!existsSync(outPath)) {
      if (opts.json) console.log(JSON.stringify({ ok: false, error: `Lockfile not found: ${outPath}` }, null, 2));
      else console.error(`  ${swissBadge('block', 'MISSING')} Lockfile not found: ${outPath}. Run "masb lock" to generate one.`);
      return 1;
    }
    const pinned = JSON.parse(readFileSync(outPath, 'utf8')) as MasbLockfile;
    const diff = diffLockfiles(pinned, current);
    if (opts.json) {
      console.log(JSON.stringify({ ...diff, lockfile: outPath, manifestSha384: current.manifestSha384 }, null, 2));
      return diff.ok ? 0 : 1;
    }
    console.log(swissBanner('MCP LOCKFILE VERIFY', diff.ok ? 'VERIFIED' : 'DRIFT'));
    console.log(swissKv('Lockfile', c.bone(outPath)));
    console.log(swissKv('Hash Suite', c.muted(current.hashSuite)));
    console.log(swissKv('Status', diff.ok ? `${swissBadge('ok', 'CLEAN')} 0 unreviewed MCP changes` : `${swissBadge('block', 'DRIFT')} ${diff.added.length} added, ${diff.changed.length} modified, ${diff.removed.length} removed`));
    if (diff.added.length) console.log(swissKv('Added', c.orange(diff.added.join(', '))));
    if (diff.changed.length) console.log(swissKv('Modified', c.orange(diff.changed.map((x) => x.id).join(', '))));
    if (diff.removed.length) console.log(swissKv('Removed', c.orange(diff.removed.join(', '))));
    console.log('');
    return diff.ok ? 0 : 1;
  }

  writeFileSync(outPath, JSON.stringify(current, null, 2) + '\n', 'utf8');
  if (opts.json) {
    console.log(JSON.stringify({ ok: true, outPath, count: Object.keys(current.entries).length, manifestSha384: current.manifestSha384 }, null, 2));
    return 0;
  }
  console.log(swissBanner('MCP LOCKFILE PINNED', `${Object.keys(current.entries).length} SERVERS`));
  console.log(swissKv('Lockfile', c.bone(outPath)));
  console.log(swissKv('Hash Suite', c.muted(current.hashSuite)));
  console.log(swissKv('Manifest SHA-384', c.mint(current.manifestSha384.slice(0, 32) + '...')));
  console.log(swissKv('CI Gate', c.muted(`npx masb-cli lock --check --out ${opts.outPath ?? 'masb.lock'}`)));
  console.log('');
  return 0;
}
