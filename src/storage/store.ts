import { createDefaultPolicy } from '../presets.ts';
import type { AuditEvent, PolicyConfig, PolicyPreset, ScimDirectory, ShieldStore, ThreatRulepack, ToolPinRecord } from '../types.ts';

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
  async getRulepack() { return this.rulepack; }
  async setRulepack(pack: ThreatRulepack) { this.rulepack = pack; }
  async getPolicy() { return this.policy; }
  async setPolicy(policy: PolicyConfig) { this.policy = { ...policy, updatedAt: new Date().toISOString() }; }
  async getToolPin(id: string) { return this.pins.get(id) ?? null; }
  async setToolPin(pin: ToolPinRecord) { this.pins.set(pin.upstreamId, pin); }
  async deleteToolPin(id: string) { this.pins.delete(id); }
  async listToolPins() { return Array.from(this.pins.values()); }
  async appendAuditEvent(event: AuditEvent) { this.audit.unshift(event); if (this.audit.length > MAX_AUDIT_EVENTS) this.audit.length = MAX_AUDIT_EVENTS; }
  async listAuditEvents(limit = 100) { return this.audit.slice(0, Math.min(limit, MAX_AUDIT_EVENTS)); }
  async getScimDirectory() { return this.scim; }
  async setScimDirectory(dir: ScimDirectory) { this.scim = { ...dir, updatedAt: new Date().toISOString() }; }
}

export interface KVLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
  list(options?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
}

/** Cloudflare Workers KV backed store. */
export class CloudflareKVShieldStore implements ShieldStore {
  private readonly kv: KVLike;
  private readonly fallback: MemoryShieldStore;

  constructor(kv: KVLike, bundledRulepack: ThreatRulepack, preset: PolicyPreset = 'balanced') {
    this.kv = kv;
    this.fallback = new MemoryShieldStore(bundledRulepack, preset);
  }
  async getRulepack() { const raw = await this.kv.get('shield:rulepack'); return raw ? (JSON.parse(raw) as ThreatRulepack) : this.fallback.getRulepack(); }
  async setRulepack(pack: ThreatRulepack) { await this.kv.put('shield:rulepack', JSON.stringify(pack)); await this.fallback.setRulepack(pack); }
  async getPolicy() { const raw = await this.kv.get('shield:policy'); return raw ? (JSON.parse(raw) as PolicyConfig) : this.fallback.getPolicy(); }
  async setPolicy(policy: PolicyConfig) { const u = { ...policy, updatedAt: new Date().toISOString() }; await this.kv.put('shield:policy', JSON.stringify(u)); await this.fallback.setPolicy(u); }
  async getToolPin(id: string) { const raw = await this.kv.get(`shield:pin:${id}`); return raw ? (JSON.parse(raw) as ToolPinRecord) : null; }
  async setToolPin(pin: ToolPinRecord) { await this.kv.put(`shield:pin:${pin.upstreamId}`, JSON.stringify(pin)); }
  async deleteToolPin(id: string) { await this.kv.delete(`shield:pin:${id}`); }
  async listToolPins() {
    const listed = await this.kv.list({ prefix: 'shield:pin:' });
    const vals = await Promise.all(listed.keys.map((k) => this.kv.get(k.name)));
    return vals.filter((r): r is string => r !== null).map((r) => JSON.parse(r) as ToolPinRecord);
  }
  async appendAuditEvent(event: AuditEvent) {
    const existing = await this.listAuditEvents(MAX_AUDIT_EVENTS - 1);
    await this.kv.put('shield:audit:recent', JSON.stringify([event, ...existing].slice(0, MAX_AUDIT_EVENTS)));
  }
  async listAuditEvents(limit = 100) {
    const raw = await this.kv.get('shield:audit:recent');
    return raw ? (JSON.parse(raw) as AuditEvent[]).slice(0, Math.min(limit, MAX_AUDIT_EVENTS)) : [];
  }
  async getScimDirectory() { const raw = await this.kv.get('shield:scim:directory'); return raw ? (JSON.parse(raw) as ScimDirectory) : this.fallback.getScimDirectory(); }
  async setScimDirectory(dir: ScimDirectory) { const u = { ...dir, updatedAt: new Date().toISOString() }; await this.kv.put('shield:scim:directory', JSON.stringify(u)); await this.fallback.setScimDirectory(u); }
}
