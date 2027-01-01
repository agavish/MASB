import type { FeedHealthRecord, McpTaxonomyTag, RuleMatch, ThreatRulepack } from '../types.ts';

/**
 * Maps any MASB RuleMatch to the official OWASP MCP Security Taxonomy
 * (https://github.com/OWASP/MCP-Taxonomy): MCP01-MCP10 + root-cause weakness tag + CWE.
 * Strictly O(1) prefix/template matching with zero RegExp allocations on hot edge traffic.
 */
export function classifyMcpTaxonomy(
  match: Pick<RuleMatch, 'ruleId' | 'templateId' | 'reason' | 'title'>
): McpTaxonomyTag {
  const id = match.ruleId.toUpperCase();

  // MCP01: Token Mismanagement & Secret Exposure
  if (id.startsWith('DLP-') || id.startsWith('LLM07-')) {
    return { owaspMcpId: 'MCP01', weaknessTag: 'TOKEN-LEAK', cweId: 'CWE-798', mitreAttackId: 'T1552', mitreAtlasId: 'AML.T0057' };
  }

  // SSRF (Web-classic on MCP HTTP & Google A2A Agent Cards)
  if (id.startsWith('SSRF') || id.startsWith('LLM05-') || id.startsWith('A2A-SSRF')) {
    return { owaspMcpId: 'MCP05', weaknessTag: 'SSRF', cweId: 'CWE-918', mitreAttackId: 'T1090', mitreAtlasId: 'AML.T0051' };
  }

  // MCP05: Command / SQL Injection & Execution
  if (id.startsWith('LLM06-DESTRUCTIVE-ARG')) {
    const isSql = /\bsql\b|\bdrop\b|\btruncate\b|\bdelete\b/i.test(`${match.title} ${match.reason}`);
    return isSql
      ? { owaspMcpId: 'MCP05', weaknessTag: 'INJ-SQL', cweId: 'CWE-89', mitreAttackId: 'T1190', mitreAtlasId: 'AML.T0051' }
      : { owaspMcpId: 'MCP05', weaknessTag: 'INJ-CMD', cweId: 'CWE-78', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0051' };
  }

  // MCP02: Privilege Escalation via Scope Creep / HITL / Destructive Tools / Read-Only Enforcement
  if (id.startsWith('LLM06-') || id.startsWith('HITL-') || id.startsWith('DENY-TOOL') || id.startsWith('READONLY-')) {
    return { owaspMcpId: 'MCP02', weaknessTag: 'AUTHZ-MISS', cweId: 'CWE-285', mitreAttackId: 'T1078', mitreAtlasId: 'AML.T0048' };
  }

  // MCP03: Tool Poisoning, Silent Rug-Pulls & A2A Agent Card Drift
  if (id.startsWith('POISON-') || id.startsWith('RUGPULL-') || id.startsWith('A2A-CARD-DRIFT')) {
    return { owaspMcpId: 'MCP03', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1195.002', mitreAtlasId: 'AML.T0051.001' };
  }
  if (id.startsWith('A2A-TAINT') || id.startsWith('A2A-INJ')) {
    return { owaspMcpId: 'MCP06', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0051.001' };
  }
  if (id.startsWith('LLM09-')) {
    return { owaspMcpId: 'MCP03', weaknessTag: 'PARSER-DIFF', cweId: 'CWE-20', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0048' };
  }

  // MCP04: Software Supply Chain Attacks & Dependency Tampering
  if (
    id.startsWith('CVE-') ||
    id.startsWith('GHSA-') ||
    id.startsWith('MALPKG:') ||
    id.startsWith('IOC-DOM:') ||
    id.startsWith('DEV-') ||
    id.startsWith('CAMPAIGN-') ||
    id.startsWith('DENY-PKG') ||
    id.startsWith('DENY-DOM') ||
    id.startsWith('DENY-DEV')
  ) {
    return { owaspMcpId: 'MCP04', weaknessTag: 'SUPPLY-CHAIN', cweId: 'CWE-1395', mitreAttackId: 'T1195.001', mitreAtlasId: 'AML.T0010' };
  }

  // MCP06: Intent Flow Subversion / Indirect Prompt Injection & Memory Poisoning
  if (id.startsWith('LLM04-')) {
    return { owaspMcpId: 'MCP06', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1565', mitreAtlasId: 'AML.T0020' };
  }
  if (id.startsWith('RESP-INJ') || id.startsWith('LLM01-')) {
    return { owaspMcpId: 'MCP06', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0051.001' };
  }

  // MCP10: Context Injection & Cross-Tenant Over-Sharing (RAG / Vector)
  if (id.startsWith('LLM08-')) {
    return { owaspMcpId: 'MCP10', weaknessTag: 'X-TENANT', cweId: 'CWE-200', mitreAttackId: 'T1530', mitreAtlasId: 'AML.T0024' };
  }

  // MCP09: Shadow MCP Servers / MASB-Only Mode Enforcement
  if (id.startsWith('MASB-ONLY-UNREGISTERED')) {
    return { owaspMcpId: 'MCP09', weaknessTag: 'SHADOW-MCP', cweId: 'CWE-1059', mitreAttackId: 'T1090', mitreAtlasId: 'AML.T0040' };
  }
  if (id.startsWith('MASB-ONLY-CLIENT-CRED')) {
    return { owaspMcpId: 'MCP01', weaknessTag: 'TOKEN-LEAK', cweId: 'CWE-522', mitreAttackId: 'T1528', mitreAtlasId: 'AML.T0057' };
  }

  // Anti-Swarm Defense Pack & Log Poisoning / AI-SOC Evasion (CWE-117)
  if (id.startsWith('LOG-INJECTION')) {
    return { owaspMcpId: 'MCP06', weaknessTag: 'LOG-POISON', cweId: 'CWE-117', mitreAttackId: 'T1070', mitreAtlasId: 'AML.T0051.001' };
  }
  if (id.startsWith('SWARM-PROBE-')) {
    return { owaspMcpId: 'MCP06', weaknessTag: 'RECON-PROBE', cweId: 'CWE-200', mitreAttackId: 'T1595', mitreAtlasId: 'AML.T0000' };
  }
  if (id.startsWith('SWARM-ENUM-')) {
    return { owaspMcpId: 'MCP08', weaknessTag: 'DOS-EX', cweId: 'CWE-770', mitreAttackId: 'T1499', mitreAtlasId: 'AML.T0029' };
  }
  if (id.startsWith('HONEYPOT-')) {
    return { owaspMcpId: 'MCP07', weaknessTag: 'AUTH-BYPASS', cweId: 'CWE-284', mitreAttackId: 'T1087', mitreAtlasId: 'AML.T0007' };
  }

  // MCP07: Authentication / Brute-Force / Lockdown
  if (id.startsWith('AUTH-') || id.startsWith('LOCKDOWN')) {
    return { owaspMcpId: 'MCP07', weaknessTag: 'AUTH-BYPASS', cweId: 'CWE-287', mitreAttackId: 'T1110', mitreAtlasId: 'AML.T0040' };
  }

  // MCP08: Availability / Unbounded Consumption / Feed Freshness Telemetry
  if (id.startsWith('LLM10-')) {
    return { owaspMcpId: 'MCP08', weaknessTag: 'DOS-EX', cweId: 'CWE-400', mitreAttackId: 'T1499', mitreAtlasId: 'AML.T0029' };
  }
  if (id.startsWith('INTEL-FEED-')) {
    return { owaspMcpId: 'MCP08', weaknessTag: 'TELEMETRY-STALE', cweId: 'CWE-778', mitreAttackId: 'T1562' };
  }

  // Fallback by templateId
  switch (match.templateId) {
    case 'outbound_dlp_ssrf': return { owaspMcpId: 'MCP01', weaknessTag: 'TOKEN-LEAK', cweId: 'CWE-798', mitreAttackId: 'T1552', mitreAtlasId: 'AML.T0057' };
    case 'excessive_agency_guard': return { owaspMcpId: 'MCP02', weaknessTag: 'AUTHZ-MISS', cweId: 'CWE-285', mitreAttackId: 'T1078', mitreAtlasId: 'AML.T0048' };
    case 'tool_integrity_rugpull': return { owaspMcpId: 'MCP03', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1195.002', mitreAtlasId: 'AML.T0051.001' };
    case 'mcp_cve_shield':
    case 'threat_campaigns':
    case 'developer_domain_reputation': return { owaspMcpId: 'MCP04', weaknessTag: 'SUPPLY-CHAIN', cweId: 'CWE-1395', mitreAttackId: 'T1195.001', mitreAtlasId: 'AML.T0010' };
    case 'response_injection_guard':
    case 'memory_poisoning_guard': return { owaspMcpId: 'MCP06', weaknessTag: 'DATA-EXFIL', cweId: 'CWE-74', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0051.001' };
    case 'system_prompt_guard': return { owaspMcpId: 'MCP01', weaknessTag: 'TOKEN-LEAK', cweId: 'CWE-200', mitreAttackId: 'T1552', mitreAtlasId: 'AML.T0057' };
    case 'vector_rag_guard': return { owaspMcpId: 'MCP10', weaknessTag: 'X-TENANT', cweId: 'CWE-200', mitreAttackId: 'T1530', mitreAtlasId: 'AML.T0024' };
    case 'grounding_schema_guard': return { owaspMcpId: 'MCP03', weaknessTag: 'PARSER-DIFF', cweId: 'CWE-20', mitreAttackId: 'T1059', mitreAtlasId: 'AML.T0048' };
    default: return { owaspMcpId: 'MCP08', weaknessTag: 'POLICY-VIOLATION', mitreAttackId: 'T1059' };
  }
}

export function enrichMatchesWithTaxonomy(matches: RuleMatch[]): RuleMatch[] {
  return matches.map((m) => (m.taxonomy ? m : { ...m, taxonomy: classifyMcpTaxonomy(m) }));
}

export interface FeedWatchdogReport {
  status: 'healthy' | 'degraded' | 'stale';
  rulepackAgeMinutes: number;
  maxRulepackAgeMinutes: number;
  staleFeeds: string[];
  degradedFeeds: string[];
  healthyFeeds: string[];
  totalFeeds: number;
  feeds: Record<string, FeedHealthRecord>;
}

/**
 * Evaluates Threat-Intel feed freshness and consecutive failures to eliminate silent blind spots.
 * Marks overall status 'stale' if any feed has >=2 consecutive failures or rulepack exceeds maxRulepackAgeMinutes.
 */
export function evaluateFeedWatchdog(
  pack: ThreatRulepack,
  nowMs = Date.now(),
  maxRulepackAgeMinutes = 180
): FeedWatchdogReport {
  const generatedMs = Date.parse(pack.generatedAt);
  const rulepackAgeMinutes = Number.isFinite(generatedMs)
    ? Math.max(0, Math.round((nowMs - generatedMs) / 60_000))
    : 0;
  const feeds = pack.feedHealth ?? {};
  const staleFeeds: string[] = [];
  const degradedFeeds: string[] = [];
  const healthyFeeds: string[] = [];

  for (const [name, rec] of Object.entries(feeds)) {
    if (rec.status === 'stale' || rec.consecutiveFailures >= 2) staleFeeds.push(name);
    else if (rec.status === 'degraded' || rec.consecutiveFailures === 1) degradedFeeds.push(name);
    else healthyFeeds.push(name);
  }

  const status: FeedWatchdogReport['status'] =
    staleFeeds.length > 0 || rulepackAgeMinutes > maxRulepackAgeMinutes
      ? 'stale'
      : degradedFeeds.length > 0
        ? 'degraded'
        : 'healthy';

  return {
    status,
    rulepackAgeMinutes,
    maxRulepackAgeMinutes,
    staleFeeds,
    degradedFeeds,
    healthyFeeds,
    totalFeeds: Object.keys(feeds).length,
    feeds,
  };
}
