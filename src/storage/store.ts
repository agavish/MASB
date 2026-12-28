import { createDefaultPolicy } from '../presets.ts';
import type {
  AuditEvent,
  PolicyConfig,
  PolicyPreset,
  ScimDirectory,
  ShieldStore,
  ThreatRulepack,
  ToolPinRecord,
} from '../types.ts';

const MAX_AUDIT_EVENTS = 500;

export class MemoryShieldStore implements ShieldStore {
  private rulepack: ThreatRulepack | null;
  private policy: PolicyConfig;
  private pins = new Map<string, ToolPinRecord>();
  private audit: AuditEvent[] = [];
  private scim: ScimDirectory = { users: [], groups: [], updatedAt: new Date(0).toISOString() };

  constructor(initialRulepack?: ThreatRulepack, preset: PolicyPreset = 'balanced') {
    this.rulepack = initialRulepack ?? null;
    this.policy = createDefaultPolicy(preset);
  }

  async getRulepack(): Promise<ThreatRulepack | null> {
    return this.rulepack;
  }

  async setRulepack(pack: ThreatRulepack): Promise<void> {
    this.rulepack = pack;
  }

  async getPolicy(): Promise<PolicyConfig | null> {
    return this.policy;
  }

  async setPolicy(policy: PolicyConfig): Promise<void> {
    this.policy = { ...policy, updatedAt: new Date().toISOString() };
  }

  async getToolPin(upstreamId: string): Promise<ToolPinRecord | null> {
    return this.pins.get(upstreamId) ?? null;
  }

  async setToolPin(pin: ToolPinRecord): Promise<void> {
    this.pins.set(pin.upstreamId, pin);
  }

  async deleteToolPin(upstreamId: string): Promise<void> {
    this.pins.delete(upstreamId);
  }

  async listToolPins(): Promise<ToolPinRecord[]> {
    return Array.from(this.pins.values());
  }

  async appendAuditEvent(event: AuditEvent): Promise<void> {
    this.audit.unshift(event);
    if (this.audit.length > MAX_AUDIT_EVENTS) {
      this.audit.length = MAX_AUDIT_EVENTS;
    }
  }

  async listAuditEvents(limit = 100): Promise<AuditEvent[]> {
    return this.audit.slice(0, Math.min(limit, MAX_AUDIT_EVENTS));
  }

  async getScimDirectory(): Promise<ScimDirectory> {
    return this.scim;
  }

  async setScimDirectory(dir: ScimDirectory): Promise<void> {
    this.scim = { ...dir, updatedAt: new Date().toISOString() };
  }
}

export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
}

/**
 * Cloudflare Workers KV backed store (also compatible with Upstash Redis / Vercel KV wrappers).
 */
export class CloudflareKVShieldStore implements ShieldStore {
  private readonly kv: KVLike;
  private readonly fallback: MemoryShieldStore;

  constructor(kv: KVLike, bundledRulepack: ThreatRulepack, preset: PolicyPreset = 'balanced') {
    this.kv = kv;
    this.fallback = new MemoryShieldStore(bundledRulepack, preset);
  }

  async getRulepack(): Promise<ThreatRulepack | null> {
    const raw = await this.kv.get('shield:rulepack');
    if (raw) return JSON.parse(raw) as ThreatRulepack;
    return this.fallback.getRulepack();
  }

  async setRulepack(pack: ThreatRulepack): Promise<void> {
    await this.kv.put('shield:rulepack', JSON.stringify(pack));
    await this.fallback.setRulepack(pack);
  }

  async getPolicy(): Promise<PolicyConfig | null> {
    const raw = await this.kv.get('shield:policy');
    if (raw) return JSON.parse(raw) as PolicyConfig;
    return this.fallback.getPolicy();
  }

  async setPolicy(policy: PolicyConfig): Promise<void> {
    const updated = { ...policy, updatedAt: new Date().toISOString() };
    await this.kv.put('shield:policy', JSON.stringify(updated));
    await this.fallback.setPolicy(updated);
  }

  async getToolPin(upstreamId: string): Promise<ToolPinRecord | null> {
    const raw = await this.kv.get(`shield:pin:${upstreamId}`);
    return raw ? (JSON.parse(raw) as ToolPinRecord) : null;
  }

  async setToolPin(pin: ToolPinRecord): Promise<void> {
    await this.kv.put(`shield:pin:${pin.upstreamId}`, JSON.stringify(pin));
  }

  async deleteToolPin(upstreamId: string): Promise<void> {
    await this.kv.delete(`shield:pin:${upstreamId}`);
  }

  async listToolPins(): Promise<ToolPinRecord[]> {
    const listed = await this.kv.list({ prefix: 'shield:pin:' });
    const results = await Promise.all(listed.keys.map((key) => this.kv.get(key.name)));
    return results
      .filter((raw): raw is string => raw !== null)
      .map((raw) => JSON.parse(raw) as ToolPinRecord);
  }

  async appendAuditEvent(event: AuditEvent): Promise<void> {
    const existing = await this.listAuditEvents(MAX_AUDIT_EVENTS - 1);
    const next = [event, ...existing].slice(0, MAX_AUDIT_EVENTS);
    await this.kv.put('shield:audit:recent', JSON.stringify(next));
  }

  async listAuditEvents(limit = 100): Promise<AuditEvent[]> {
    const raw = await this.kv.get('shield:audit:recent');
    if (!raw) return [];
    const parsed = JSON.parse(raw) as AuditEvent[];
    return parsed.slice(0, Math.min(limit, MAX_AUDIT_EVENTS));
  }

  async getScimDirectory(): Promise<ScimDirectory> {
    const raw = await this.kv.get('shield:scim:directory');
    if (raw) return JSON.parse(raw) as ScimDirectory;
    return this.fallback.getScimDirectory();
  }

  async setScimDirectory(dir: ScimDirectory): Promise<void> {
    const updated = { ...dir, updatedAt: new Date().toISOString() };
    await this.kv.put('shield:scim:directory', JSON.stringify(updated));
    await this.fallback.setScimDirectory(updated);
  }
}
