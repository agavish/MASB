export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type RuleAction = 'block' | 'log' | 'off';
export type PolicyPreset = 'strict' | 'balanced' | 'monitor';
export type UpstreamMode = 'enforce' | 'dry_run';
export type TemplateId =
  | 'mcp_cve_shield' | 'threat_campaigns' | 'developer_domain_reputation'
  | 'tool_integrity_rugpull' | 'outbound_dlp_ssrf' | 'response_injection_guard'
  | 'excessive_agency_guard' | 'memory_poisoning_guard' | 'system_prompt_guard'
  | 'vector_rag_guard' | 'grounding_schema_guard';

export interface CveRecord {
  id: string; package: string; ecosystem: 'npm' | 'pypi' | 'docker' | 'http-mcp' | 'api';
  affectedVersions: string[]; fixedVersion?: string; severity: Severity; cisaKev: boolean;
  summary: string; remediation: string; hostPatterns?: string[]; serverInfoPatterns?: string[]; references?: string[];
}
export interface MaliciousPackageRecord {
  name: string; ecosystem: 'npm' | 'pypi' | 'skill' | 'mcp'; versions: string[]; severity: Severity;
  campaignId?: string; summary: string; firstSeen: string; references?: string[];
}
export interface DomainThreatRecord {
  domain: string; category: 'c2' | 'exfil' | 'phishing' | 'typosquat' | 'newly_registered_suspicious' | 'malicious_mcp';
  severity: Severity; reputationScore: number; campaignId?: string; actor?: string; reason: string; firstSeen: string; references?: string[];
}
export interface DeveloperReputationRecord {
  handle: string; platform: 'github' | 'npm' | 'pypi' | 'domain'; reputationScore: number;
  status: 'compromised' | 'malicious' | 'suspicious' | 'unverified' | 'verified'; flags: string[]; campaignId?: string; reason: string; updatedAt: string;
}
export interface CampaignRecord {
  id: string; name: string; actor: string; severity: Severity; active: boolean; targets: string[]; summary: string; firstSeen: string; lastSeen: string; references: string[];
}
export interface SignatureRule { id: string; name: string; pattern: string; flags?: string; severity: Severity; reason: string }

export interface FeedHealthRecord {
  status: 'ok' | 'degraded' | 'stale';
  lastSuccessAt?: string;
  lastAttemptAt: string;
  consecutiveFailures: number;
  indicatorCount: number;
  error?: string;
}

export interface ThreatRulepack {
  schemaVersion: '1.0'; version: string; generatedAt: string; sha256: string; sources: string[];
  stats: { cves: number; maliciousPackages: number; maliciousDomains: number; riskyDevelopers: number; campaigns: number; poisoningSignatures: number; dlpPatterns: number };
  cves: CveRecord[]; maliciousPackages: MaliciousPackageRecord[]; maliciousDomains: DomainThreatRecord[];
  riskyDevelopers: DeveloperReputationRecord[]; campaigns: CampaignRecord[]; poisoningSignatures: SignatureRule[]; dlpPatterns: SignatureRule[];
  feedHealth?: Record<string, FeedHealthRecord>;
}

export interface UpstreamServer {
  id: string; name: string; url: string; transport: 'streamable-http' | 'rest-api'; mode: UpstreamMode;
  packageName?: string; packageVersion?: string; developer?: string; enabled: boolean; readOnly?: boolean; a2aCardSha384?: string; tags?: string[];
  headers?: Record<string, string>; autoDiscovered?: boolean; allowPrivateNetwork?: boolean; untrustedRead?: boolean; discoveredServerName?: string; discoveredServerVersion?: string; discoveredClients?: string[]; lastSeenAt?: string;
}
export interface UpstreamRiskFactor {
  ruleId: string; severity: Severity; title: string; reason: string; points: number; cveId?: string; campaignId?: string; referenceUrl?: string;
}
export interface UpstreamRiskRank {
  upstreamId: string; upstreamName: string; url: string; mode: UpstreamMode; autoDiscovered: boolean;
  discoveredServer?: string; discoveredClients: string[]; riskScore: number; riskLevel: Severity; driftCount: number; factors: UpstreamRiskFactor[];
}
export interface ScopedExclusion { id: string; upstreamId: string; ruleId: string; toolName?: string; reason: string; createdAt: string; expiresAt?: string }

export interface ScopedAgentKey {
  id: string;
  name: string;
  prefix: string;
  sha384: string;
  allowedUpstreams?: string[];
  expiresAt?: string;
  createdAt: string;
  revokedAt?: string;
}

export interface PolicyConfig {
  preset: PolicyPreset | 'custom'; emergencyLockdown: boolean; masbOnlyMode?: boolean; reputationThreshold: number;
  templates: Record<TemplateId, RuleAction>;
  rateLimit?: { maxCallsPerMinute: number; loopThreshold?: number; maxTokensPerMinute?: number };
  promptGuard?: { canaryTokens?: string[]; promptShingles?: string[]; minShingleMatches?: number };
  ragPolicy?: { enforceTenantScope?: boolean; agentTenants?: Record<string, string>; maxTopK?: number };
  hitlApprovals?: { enabled: boolean; ttlSeconds?: number; webhookUrl?: string };
  antiSwarm?: { terseErrors?: boolean; honeypotTools?: string[]; maxErrorsPerMinute?: number; maxUniqueReadsPerMinute?: number };
  scopedAgentKeys?: ScopedAgentKey[];
  llmAllowedTargets?: string[];
  allowlist: { domains: string[]; packages: string[]; developers: string[]; tools: string[] };
  denylist: { domains: string[]; packages: string[]; developers: string[]; tools: string[] };
  exclusions: ScopedExclusion[]; upstreams: UpstreamServer[]; updatedAt: string;
}
export interface McpTaxonomyTag {
  owaspMcpId: 'MCP01' | 'MCP02' | 'MCP03' | 'MCP04' | 'MCP05' | 'MCP06' | 'MCP07' | 'MCP08' | 'MCP09' | 'MCP10';
  weaknessTag: string;
  cweId?: string;
  mitreAttackId?: string;
  mitreAtlasId?: string;
}
export interface RuleMatch {
  ruleId: string; templateId: TemplateId; severity: Severity; action: RuleAction; title: string; reason: string;
  remediation?: string; cveId?: string; campaignId?: string; actor?: string; indicator?: string; referenceUrl?: string;
  taxonomy?: McpTaxonomyTag;
}
export interface EvaluationResult {
  allowed: boolean; verdict: 'allow' | 'block' | 'would_block' | 'log_only'; mode: UpstreamMode;
  matches: RuleMatch[]; latencyMs: number; rulepackVersion: string; redactedPayloadPreview?: string;
}
export interface AuditEvent {
  id: string; ts: string; requestId: string; clientId: string; upstreamId: string; upstreamUrl: string; mcpMethod: string; toolName?: string;
  verdict: 'allow' | 'block' | 'would_block' | 'log_only' | 'admin_change'; mode?: UpstreamMode; synthetic?: boolean; latencyMs: number;
  rulepackVersion: string; matches: RuleMatch[]; redactedPreview?: string; driftDetected?: boolean; pinnedHash?: string;
  adminAction?: string; seq?: number; prevHash?: string; eventHash?: string; eventHashSha384?: string;
  logInjectionDetected?: boolean;
  untrustedMetadata?: { userAgent?: string; clientName?: string; agentHeader?: string; sanitized: boolean };
  deterministicVerdict?: { authoritative: true; verdict: string; ruleIds: string[]; owaspMcp: string[]; logInjectionDetected: boolean };
}
export interface PinnedToolSummary { name: string; description: string; inputSchema?: { required?: string[]; properties?: Record<string, unknown>; additionalProperties?: boolean } }
export interface ToolPinRecord {
  upstreamId: string; sha256: string; toolNames: string[]; pinnedTools?: PinnedToolSummary[];
  pinnedAt: string; lastSeenAt: string; driftCount: number; lastDriftTools?: string[]; lastDriftToolsDetail?: PinnedToolSummary[];
}
export interface PendingApproval {
  id: string; argsHash: string; clientId: string; upstreamId: string; toolName: string;
  argsPreview: string; reason: string; ruleIds: string[]; status: 'pending' | 'approved' | 'denied' | 'consumed' | 'expired';
  createdAt: string; expiresAt: string; decidedBy?: string; decidedAt?: string;
}
export interface SessionTaintHop { ts: string; stage: 'ingest' | 'propagate' | 'blocked'; upstreamId: string; toolName?: string; verdict: string; ruleIds: string[] }
export interface SessionTaintTrace { sessionId: string; clientId: string; tainted: boolean; taintReason?: string; updatedAt: string; hops: SessionTaintHop[] }
export interface UpstreamImpact {
  upstreamId: string; upstreamName: string;
  findings: Array<{ ruleId: string; severity: Severity; title: string; reason: string; remediation?: string }>;
}
export interface UpstreamReadiness {
  upstreamId: string; upstreamName: string; mode: UpstreamMode; totalCalls: number; wouldBlockCount: number;
  confirmedRiskCount: number; likelyFalsePositiveCount: number; readyToEnforce: boolean; summary: string;
}
export interface ScimUser { id: string; externalId?: string; userName: string; email: string; displayName?: string; active: boolean; roles: string[]; createdAt: string; updatedAt: string }
export interface ScimGroup { id: string; externalId?: string; displayName: string; memberIds: string[]; createdAt: string; updatedAt: string }
export interface ScimDirectory { users: ScimUser[]; groups: ScimGroup[]; updatedAt: string }

export interface ShieldStore {
  getRulepack(): Promise<ThreatRulepack | null>;
  setRulepack(pack: ThreatRulepack): Promise<void>;
  getPolicy(): Promise<PolicyConfig | null>;
  setPolicy(policy: PolicyConfig): Promise<void>;
  getToolPin(upstreamId: string): Promise<ToolPinRecord | null>;
  setToolPin(pin: ToolPinRecord): Promise<void>;
  deleteToolPin(upstreamId: string): Promise<void>;
  listToolPins(): Promise<ToolPinRecord[]>;
  appendAuditEvent(event: AuditEvent): Promise<void>;
  listAuditEvents(limit?: number): Promise<AuditEvent[]>;
  getScimDirectory?(): Promise<ScimDirectory>;
  setScimDirectory?(dir: ScimDirectory): Promise<void>;
  getState?<T>(key: string): Promise<T | null>;
  setState?<T>(key: string, value: T, ttlSeconds?: number): Promise<void>;
  deleteState?(key: string): Promise<void>;
  listState?<T>(prefix: string): Promise<T[]>;
}
