import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, verifyRulepackIntegrity } from '../src/engine/index.ts';
import type { ThreatRulepack } from '../src/types.ts';

export const DEFAULT_LIVE_RULEPACK_URL = 'https://raw.githubusercontent.com/agavish/MASB/main/dist/rulepack.json';
const CACHE_TTL_MS = 30 * 60 * 1000; // Matches 30-minute live threat-intel sync cadence

export interface LoadedThreatIntel {
  index: CompiledThreatIndex;
  source: 'live' | 'cache' | 'bundled';
  rulepackVersion: string;
}

function getCachePath(): string {
  return join(homedir(), '.masb', 'rulepack-cache.json');
}

function readCachedRulepack(): { pack: ThreatRulepack; fetchedAt: number } | null {
  try {
    const p = getCachePath();
    if (!existsSync(p)) return null;
    const raw = JSON.parse(readFileSync(p, 'utf8')) as { fetchedAt?: number; pack?: ThreatRulepack };
    if (!raw?.pack || typeof raw.fetchedAt !== 'number') return null;
    return { pack: raw.pack, fetchedAt: raw.fetchedAt };
  } catch {
    return null;
  }
}

function writeCachedRulepack(pack: ThreatRulepack): void {
  try {
    const dir = join(homedir(), '.masb');
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(getCachePath(), JSON.stringify({ fetchedAt: Date.now(), pack }), { encoding: 'utf8', mode: 0o600 });
  } catch {
    // Non-fatal in read-only or sandboxed environments
  }
}

/**
 * Loads the latest ongoing MASB threat-intel rulepack (live 30-min GitHub feed -> 30-min local cache -> bundled fallback).
 * Verifies SHA-256 integrity and ReDoS safety before trusting any remote rulepack.
 */
export async function loadLatestThreatIndex(opts: { offline?: boolean; feedUrl?: string } = {}): Promise<LoadedThreatIntel> {
  if (opts.offline) {
    return { index: new CompiledThreatIndex(BUNDLED_RULEPACK), source: 'bundled', rulepackVersion: BUNDLED_RULEPACK.version };
  }

  const cached = readCachedRulepack();
  if (cached && Date.now() - cached.fetchedAt < CACHE_TTL_MS) {
    const check = await verifyRulepackIntegrity(cached.pack);
    if (check.ok) {
      return { index: new CompiledThreatIndex(cached.pack), source: 'cache', rulepackVersion: cached.pack.version };
    }
  }

  const url = opts.feedUrl ?? process.env.MASB_THREAT_FEED_URL ?? DEFAULT_LIVE_RULEPACK_URL;
  try {
    const res = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(4000) });
    if (res.ok) {
      const candidate = (await res.json()) as ThreatRulepack;
      const check = await verifyRulepackIntegrity(candidate, BUNDLED_RULEPACK.generatedAt);
      if (check.ok) {
        writeCachedRulepack(candidate);
        return { index: new CompiledThreatIndex(candidate), source: 'live', rulepackVersion: candidate.version };
      }
    }
  } catch {
    // Fall through to stale cache or bundled rulepack
  }

  if (cached) {
    const check = await verifyRulepackIntegrity(cached.pack);
    if (check.ok) {
      return { index: new CompiledThreatIndex(cached.pack), source: 'cache', rulepackVersion: cached.pack.version };
    }
  }

  return { index: new CompiledThreatIndex(BUNDLED_RULEPACK), source: 'bundled', rulepackVersion: BUNDLED_RULEPACK.version };
}
