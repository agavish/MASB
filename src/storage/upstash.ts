import { createDefaultPolicy } from '../presets.ts';
import type { AuditEvent, PolicyConfig, PolicyPreset, ScimDirectory, ShieldStore, ThreatRulepack, ToolPinRecord } from '../types.ts';
import { MemoryShieldStore } from './store.ts';

const MAX_AUDIT_EVENTS = 500;

/** Zero-dependency Upstash Redis / Vercel KV REST adapter (atomic LPUSH + LTRIM). */
export class UpstashRestShieldStore implements ShieldStore {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly fetcher: typeof fetch;
  private readonly fallback: MemoryShieldStore;

  constructor(restUrl: string, restToken: string, bundledRulepack: ThreatRulepack, preset: PolicyPreset = 'balanced', fetcher: typeof fetch = fetch) {
    if (!restUrl.startsWith('https://')) throw new Error('Upstash REST URL must use https://');
    this.baseUrl = restUrl.replace(/\/+$/, '');
    this.token = restToken;
    this.fetcher = fetcher;
    this.fallback = new MemoryShieldStore(bundledRulepack, preset);
  }

  private async cmd<T>(args: Array<string | number>): Promise<T | null> {
    const res = await this.fetcher(this.baseUrl, { method: 'POST', headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' }, body: JSON.stringify(args), signal: AbortSignal.timeout(4000) });
    if (!res.ok) throw new Error(`Upstash REST HTTP ${res.status}`);
    const data = (await res.json()) as { result?: T; error?: string };
    if (data.error) throw new Error(`Upstash error: ${data.error}`);
    return data.result ?? null;
  }

  private async pipeline(commands: Array<Array<string | number>>): Promise<void> {
    const res = await this.fetcher(`${this.baseUrl}/pipeline`, { method: 'POST', headers: { authorization: `Bearer ${this.token}`, 'content-type': 'application/json' }, body: JSON.stringify(commands), signal: AbortSignal.timeout(4000) });
    if (!res.ok) throw new Error(`Upstash pipeline HTTP ${res.status}`);
    const results = (await res.json()) as Array<{ error?: string }>;
    const failed = Array.isArray(results) ? results.find((r) => r && typeof r.error === 'string') : undefined;
    if (failed?.error) throw new Error(`Upstash pipeline command error: ${failed.error}`);
  }

  async getRulepack() { const raw = await this.cmd<string>(['GET', 'shield:rulepack']); return raw ? (JSON.parse(raw) as ThreatRulepack) : this.fallback.getRulepack(); }
  async setRulepack(pack: ThreatRulepack) { await this.cmd(['SET', 'shield:rulepack', JSON.stringify(pack)]); await this.fallback.setRulepack(pack); }
  async getPolicy() { const raw = await this.cmd<string>(['GET', 'shield:policy']); return raw ? (JSON.parse(raw) as PolicyConfig) : this.fallback.getPolicy(); }
  async setPolicy(policy: PolicyConfig) { const u = { ...policy, updatedAt: new Date().toISOString() }; await this.cmd(['SET', 'shield:policy', JSON.stringify(u)]); await this.fallback.setPolicy(u); }
  async getToolPin(id: string) { const raw = await this.cmd<string>(['HGET', 'shield:pins', id]); return raw ? (JSON.parse(raw) as ToolPinRecord) : null; }
  async setToolPin(pin: ToolPinRecord) { await this.cmd(['HSET', 'shield:pins', pin.upstreamId, JSON.stringify(pin)]); }
  async deleteToolPin(id: string) { await this.cmd(['HDEL', 'shield:pins', id]); }
  async listToolPins() { const vals = await this.cmd<string[]>(['HVALS', 'shield:pins']); return Array.isArray(vals) ? vals.map((v) => JSON.parse(v) as ToolPinRecord) : []; }
  async appendAuditEvent(event: AuditEvent) { await this.pipeline([['LPUSH', 'shield:audit', JSON.stringify(event)], ['LTRIM', 'shield:audit', 0, MAX_AUDIT_EVENTS - 1]]); }
  async listAuditEvents(limit = 100) { const items = await this.cmd<string[]>(['LRANGE', 'shield:audit', 0, Math.min(Math.max(1, limit), MAX_AUDIT_EVENTS) - 1]); return Array.isArray(items) ? items.map((s) => JSON.parse(s) as AuditEvent) : []; }
  async getScimDirectory() { const raw = await this.cmd<string>(['GET', 'shield:scim:directory']); return raw ? (JSON.parse(raw) as ScimDirectory) : this.fallback.getScimDirectory(); }
  async setScimDirectory(dir: ScimDirectory) { const u = { ...dir, updatedAt: new Date().toISOString() }; await this.cmd(['SET', 'shield:scim:directory', JSON.stringify(u)]); await this.fallback.setScimDirectory(u); }
  async getState<T>(key: string): Promise<T | null> {
    const bucket = key.split(':')[0] || 'default';
    const raw = await this.cmd<string>(['HGET', `shield:state:${bucket}`, key]);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { v: T; exp?: number };
    if (parsed.exp && parsed.exp <= Date.now()) { await this.cmd(['HDEL', `shield:state:${bucket}`, key]); return null; }
    return parsed.v;
  }
  async setState<T>(key: string, value: T, ttlSeconds?: number): Promise<void> {
    const bucket = key.split(':')[0] || 'default';
    const payload = JSON.stringify({ v: value, exp: ttlSeconds ? Date.now() + ttlSeconds * 1000 : undefined });
    await this.cmd(['HSET', `shield:state:${bucket}`, key, payload]);
  }
  async deleteState(key: string): Promise<void> {
    const bucket = key.split(':')[0] || 'default';
    await this.cmd(['HDEL', `shield:state:${bucket}`, key]);
  }
  async listState<T>(prefix: string): Promise<T[]> {
    const bucket = prefix.split(':')[0] || 'default';
    const vals = await this.cmd<string[]>(['HVALS', `shield:state:${bucket}`]);
    if (!Array.isArray(vals)) return [];
    const now = Date.now(), out: T[] = [];
    for (const s of vals) {
      const p = JSON.parse(s) as { v: T; exp?: number };
      if (!p.exp || p.exp > now) out.push(p.v);
    }
    return out;
  }
}

export const createUpstashPolicyFallback = (preset: PolicyPreset = 'balanced'): PolicyConfig => createDefaultPolicy(preset);
