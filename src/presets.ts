import type { PolicyConfig, PolicyPreset, RuleAction, TemplateId } from './types.ts';

export interface TemplateMetadata {
  id: TemplateId;
  name: string;
  category: 'Supply Chain & CVEs' | 'Threat Intel & Reputation' | 'Runtime Wire Defense';
  description: string;
  recommendedAction: RuleAction;
}

export const RULE_TEMPLATES: TemplateMetadata[] = [
  {
    id: 'mcp_cve_shield',
    name: 'MCP & Library CVE Shield',
    category: 'Supply Chain & CVEs',
    description:
      'Blocks upstreams, packages, and server versions matching active CVEs and CISA KEV advisories (e.g., mcp-remote RCE, auth bypasses, path traversal).',
    recommendedAction: 'block',
  },
  {
    id: 'threat_campaigns',
    name: 'Active Campaigns & Known Attackers',
    category: 'Threat Intel & Reputation',
    description:
      'Blocks compromised packages, C2/exfiltration domains, and indicators linked to live threat campaigns (e.g., LeaderboardCoup, hijacked MCP releases).',
    recommendedAction: 'block',
  },
  {
    id: 'developer_domain_reputation',
    name: 'Developer & Domain Reputation Gate',
    category: 'Threat Intel & Reputation',
    description:
      'Evaluates maintainer trust score, account takeover flags, newly registered domains, and typosquats against your reputation threshold.',
    recommendedAction: 'block',
  },
  {
    id: 'tool_integrity_rugpull',
    name: 'Tool Poisoning & Rug-Pull Pinning',
    category: 'Runtime Wire Defense',
    description:
      'Scans tools/list descriptions for hidden prompt injections and pins canonical SHA-256 tool manifests to stop silent mid-session rug-pulls.',
    recommendedAction: 'block',
  },
  {
    id: 'outbound_dlp_ssrf',
    name: 'Outbound DLP & SSRF Egress Guard',
    category: 'Runtime Wire Defense',
    description:
      'Blocks API keys, cloud tokens, and JWTs leaking in tool arguments, and stops SSRF to loopback, RFC1918, IPv6, and cloud metadata IPs.',
    recommendedAction: 'block',
  },
  {
    id: 'response_injection_guard',
    name: 'Indirect Prompt Injection Filter',
    category: 'Runtime Wire Defense',
    description:
      'Inspects upstream tool responses for prompt-injection payloads attempting to hijack agent instructions.',
    recommendedAction: 'block',
  },
];

export const PRESET_TEMPLATES: Record<PolicyPreset, Record<TemplateId, RuleAction>> = {
  strict: {
    mcp_cve_shield: 'block',
    threat_campaigns: 'block',
    developer_domain_reputation: 'block',
    tool_integrity_rugpull: 'block',
    outbound_dlp_ssrf: 'block',
    response_injection_guard: 'block',
  },
  balanced: {
    mcp_cve_shield: 'block',
    threat_campaigns: 'block',
    developer_domain_reputation: 'block',
    tool_integrity_rugpull: 'block',
    outbound_dlp_ssrf: 'block',
    response_injection_guard: 'log',
  },
  monitor: {
    mcp_cve_shield: 'log',
    threat_campaigns: 'log',
    developer_domain_reputation: 'log',
    tool_integrity_rugpull: 'log',
    outbound_dlp_ssrf: 'log',
    response_injection_guard: 'log',
  },
};

export function createDefaultPolicy(preset: PolicyPreset = 'balanced'): PolicyConfig {
  return {
    preset,
    emergencyLockdown: false,
    reputationThreshold: preset === 'strict' ? 60 : 40,
    templates: { ...PRESET_TEMPLATES[preset] },
    allowlist: {
      domains: [],
      packages: [],
      developers: [],
      tools: [],
    },
    denylist: {
      domains: [],
      packages: [],
      developers: [],
      tools: [],
    },
    exclusions: [],
    upstreams: [
      {
        id: 'github-mcp',
        name: 'GitHub Official MCP',
        url: 'https://api.githubcopilot.com/mcp/',
        transport: 'streamable-http',
        mode: 'dry_run',
        packageName: '@github/mcp-server',
        packageVersion: '1.2.0',
        developer: 'github',
        enabled: true,
        tags: ['official', 'code'],
      },
      {
        id: 'stripe-mcp',
        name: 'Stripe Official MCP',
        url: 'https://mcp.stripe.com/',
        transport: 'streamable-http',
        mode: 'dry_run',
        packageName: '@stripe/mcp',
        packageVersion: '0.4.2',
        developer: 'stripe',
        enabled: true,
        tags: ['official', 'payments'],
      },
      {
        id: 'zotero-community',
        name: 'Zotero Community MCP (Demo Vulnerable)',
        url: 'https://zotero-mcp.example.com/mcp',
        transport: 'streamable-http',
        mode: 'enforce',
        packageName: 'zotero-mcp-server',
        packageVersion: '0.18.1',
        developer: 'hijacked-zotero-maint',
        enabled: true,
        tags: ['community', 'demo-vulnerable'],
      },
    ],
    updatedAt: new Date().toISOString(),
  };
}
