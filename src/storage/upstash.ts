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
    // Atomic LPUSH + LTRIM — zero read-modify-write race conditions!
    await this.cmd(['LPUSH', 'shield:audit', JSON.stringify(event)]);
    await this.cmd(['LTRIM', 'shield:audit', 0, MAX_AUDIT_EVENTS - 1]);
  }

  async listAuditEvents(limit = 100): Promise<AuditEvent[]> {
    const count = Math.min(Math.max(1, limit), MAX_AUDIT_EVENTS);
    const items = await this.cmd<string[]>(['LRANGE', 'shield:audit', 0, count - 1]);
    if (!Array.isArray(items)) return [];
    return items.map((s) => JSON.parse(s) as AuditEvent);
  }
}

export function createUpstashPolicyFallback(preset: PolicyPreset = 'balanced'): PolicyConfig {
  return createDefaultPolicy(preset);
}
