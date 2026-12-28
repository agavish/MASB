import { createDefaultPolicy } from '../presets.ts';
import type {
  AuditEvent,
  PolicyConfig,
  PolicyPreset,
  ShieldStore,
  ThreatRulepack,
  ToolPinRecord,
} from '../types.ts';
import { MemoryShieldStore } from './store.ts';

const MAX_AUDIT_EVENTS = 500;

/**
 * Zero-dependency Upstash Redis / Vercel KV REST adapter (pure Web Standard fetch).
 * Gives Vercel Edge deployments full multi-region persistence across cold starts,
 * using atomic LPUSH + LTRIM for audit logs (zero read-modify-write races!).
 */
export class UpstashRestShieldStore implements ShieldStore {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly fetcher: typeof fetch;
  private readonly fallback: MemoryShieldStore;

  constructor(
    restUrl: string,
    restToken: string,
    bundledRulepack: ThreatRulepack,
    preset: PolicyPreset = 'balanced',
    fetcher: typeof fetch = fetch
  ) {
    if (!restUrl.startsWith('https://')) {
      throw new Error('Upstash REST URL must use https://');
    }
    this.baseUrl = restUrl.replace(/\/+$/, '');
    this.token = restToken;
    this.fetcher = fetcher;
    this.fallback = new MemoryShieldStore(bundledRulepack, preset);
  }

  private async cmd<T>(args: Array<string | number>): Promise<T | null> {
    const res = await this.fetcher(this.baseUrl, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(args),
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) throw new Error(`Upstash REST HTTP ${res.status}`);
    const data = (await res.json()) as { result?: T; error?: string };
    if (data.error) throw new Error(`Upstash error: ${data.error}`);
    return data.result ?? null;
  }

  private async pipeline(commands: Array<Array<string | number>>): Promise<void> {
    const res = await this.fetcher(`${this.baseUrl}/pipeline`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${this.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(commands),
      signal: AbortSignal.timeout(4000),
    });
    if (!res.ok) throw new Error(`Upstash pipeline HTTP ${res.status}`);
    const results = (await res.json()) as Array<{ error?: string }>;
    if (Array.isArray(results)) {
      const failed = results.find((r) => r && typeof r.error === 'string');
      if (failed?.error) throw new Error(`Upstash pipeline command error: ${failed.error}`);
    }
  }

  async getRulepack(): Promise<ThreatRulepack | null> {
    const raw = await this.cmd<string>(['GET', 'shield:rulepack']);
    if (raw) return JSON.parse(raw) as ThreatRulepack;
    return this.fallback.getRulepack();
  }

  async setRulepack(pack: ThreatRulepack): Promise<void> {
    await this.cmd(['SET', 'shield:rulepack', JSON.stringify(pack)]);
    await this.fallback.setRulepack(pack);
  }

  async getPolicy(): Promise<PolicyConfig | null> {
    const raw = await this.cmd<string>(['GET', 'shield:policy']);
    if (raw) return JSON.parse(raw) as PolicyConfig;
    return this.fallback.getPolicy();
  }

  async setPolicy(policy: PolicyConfig): Promise<void> {
    const updated = { ...policy, updatedAt: new Date().toISOString() };
    await this.cmd(['SET', 'shield:policy', JSON.stringify(updated)]);
    await this.fallback.setPolicy(updated);
  }

  async getToolPin(upstreamId: string): Promise<ToolPinRecord | null> {
    const raw = await this.cmd<string>(['HGET', 'shield:pins', upstreamId]);
    return raw ? (JSON.parse(raw) as ToolPinRecord) : null;
  }

  async setToolPin(pin: ToolPinRecord): Promise<void> {
    await this.cmd(['HSET', 'shield:pins', pin.upstreamId, JSON.stringify(pin)]);
  }

  async deleteToolPin(upstreamId: string): Promise<void> {
    await this.cmd(['HDEL', 'shield:pins', upstreamId]);
  }

  async listToolPins(): Promise<ToolPinRecord[]> {
    const values = await this.cmd<string[]>(['HVALS', 'shield:pins']);
    if (!Array.isArray(values)) return [];
    return values.map((v) => JSON.parse(v) as ToolPinRecord);
  }

  async appendAuditEvent(event: AuditEvent): Promise<void> {
    // Single atomic pipeline round-trip for LPUSH + LTRIM
    await this.pipeline([
      ['LPUSH', 'shield:audit', JSON.stringify(event)],
      ['LTRIM', 'shield:audit', 0, MAX_AUDIT_EVENTS - 1],
    ]);
  }

  async listAuditEvents(limit = 100): Promise<AuditEvent[]> {
    const count = Math.min(Math.max(1, limit), MAX_AUDIT_EVENTS);
    const items = await this.cmd<string[]>(['LRANGE', 'shield:audit', 0, count - 1]);
    if (!Array.isArray(items)) return [];
    return items.map((s) => JSON.parse(s) as AuditEvent);
  }

  async getScimDirectory(): Promise<import('../types.ts').ScimDirectory> {
    const raw = await this.cmd<string>(['GET', 'shield:scim:directory']);
    if (raw) return JSON.parse(raw) as import('../types.ts').ScimDirectory;
    return this.fallback.getScimDirectory();
  }

  async setScimDirectory(dir: import('../types.ts').ScimDirectory): Promise<void> {
    const updated = { ...dir, updatedAt: new Date().toISOString() };
    await this.cmd(['SET', 'shield:scim:directory', JSON.stringify(updated)]);
    await this.fallback.setScimDirectory(updated);
  }
}

export function createUpstashPolicyFallback(preset: PolicyPreset = 'balanced'): PolicyConfig {
  return createDefaultPolicy(preset);
}
