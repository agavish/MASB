#!/usr/bin/env node

// cli/index.ts
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync as readFileSync4, rmSync, writeFileSync as writeFileSync2 } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join as join3, resolve as resolve4 } from "node:path";
import { fileURLToPath } from "node:url";

// cli/scan.ts
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";

// src/data/rulepack.generated.ts
var BUNDLED_RULEPACK = {
  "schemaVersion": "1.0",
  "version": "2026.12.28-0944",
  "generatedAt": "2026-12-28T09:44:46.552Z",
  "sources": [
    "OSV.dev (Open Source Vulnerabilities)",
    "CISA KEV (Known Exploited Vulnerabilities)",
    "Abuse.ch ThreatFox & URLhaus",
    "MCP Shield Curated Supply-Chain Advisories",
    "Developer & Domain Reputation Index",
    "OSV.dev Live MCP/AI CVE Feed (npm + PyPI)",
    "GitHub Security Advisories (GHSA MCP/AI)",
    "OpenSSF Malicious Packages (GHSA Malware)",
    "FIRST.org EPSS Exploit Prediction Scoring"
  ],
  "stats": {
    "cves": 66,
    "maliciousPackages": 33,
    "maliciousDomains": 5,
    "riskyDevelopers": 5,
    "campaigns": 4,
    "poisoningSignatures": 5,
    "dlpPatterns": 10
  },
  "cves": [
    {
      "id": "CVE-2025-6514",
      "package": "mcp-remote",
      "ecosystem": "npm",
      "affectedVersions": [
        "0.0.5",
        "0.0.6",
        "0.0.10",
        "0.1.0",
        "0.1.1",
        "0.1.15"
      ],
      "fixedVersion": "0.1.16",
      "severity": "critical",
      "cisaKev": false,
      "summary": "OS command injection in mcp-remote when connecting to untrusted remote MCP authorization endpoints. [EPSS: 82.0%]",
      "remediation": "Upgrade mcp-remote to >= 0.1.16 or route through MCP Shield OAuth enforcement.",
      "serverInfoPatterns": [
        "mcp-remote"
      ],
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-6514",
        "https://osv.dev/list?q=CVE-2025-6514"
      ]
    },
    {
      "id": "CVE-2025-49596",
      "package": "@modelcontextprotocol/inspector",
      "ecosystem": "npm",
      "affectedVersions": [
        "0.13.0",
        "0.14.0"
      ],
      "fixedVersion": "0.14.1",
      "severity": "critical",
      "cisaKev": false,
      "summary": "Unauthenticated remote code execution via 0.0.0.0 SSE endpoint accepting arbitrary command/args parameters. [EPSS: 40.2%]",
      "remediation": "Upgrade @modelcontextprotocol/inspector to >= 0.14.1 and enforce Origin + Bearer auth.",
      "serverInfoPatterns": [
        "mcp-inspector"
      ],
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-49596",
        "https://osv.dev/list?q=CVE-2025-49596"
      ]
    },
    {
      "id": "CVE-2025-53109",
      "package": "@modelcontextprotocol/server-filesystem",
      "ecosystem": "npm",
      "affectedVersions": [
        "0.5.0",
        "0.6.0",
        "0.6.1",
        "0.6.2"
      ],
      "fixedVersion": "0.6.3",
      "severity": "high",
      "cisaKev": false,
      "summary": "Symlink and prefix path-validation bypass allowing read/write outside configured root directories. [EPSS: 0.8%]",
      "remediation": "Upgrade @modelcontextprotocol/server-filesystem to >= 0.6.3.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-53109",
        "https://osv.dev/list?q=CVE-2025-53109"
      ]
    },
    {
      "id": "CVE-2026-59822",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "1.80.0",
        "1.81.0",
        "1.82.0",
        "1.83.0",
        "1.83.9"
      ],
      "fixedVersion": "1.84.0",
      "severity": "critical",
      "cisaKev": true,
      "summary": "Fabricated Authorization header bypasses authentication and reaches MCP tooling without a valid key (CISA KEV). [EPSS: 13.5%]",
      "remediation": "Upgrade litellm to >= 1.84.0 immediately and rotate gateway API keys.",
      "serverInfoPatterns": [
        "litellm"
      ],
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59822",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "https://osv.dev/list?q=litellm"
      ]
    },
    {
      "id": "CVE-2026-33032",
      "package": "nginx-ui",
      "ecosystem": "http-mcp",
      "affectedVersions": [
        "*"
      ],
      "severity": "critical",
      "cisaKev": false,
      "summary": "Secondary MCP endpoint relies on an empty default IP allowlist, exposing unauthenticated administrative tools. [EPSS: 36.3%]",
      "remediation": "Block direct exposure of nginx-ui MCP endpoints and restrict behind authenticated proxy.",
      "hostPatterns": [
        "nginx-ui"
      ],
      "serverInfoPatterns": [
        "nginx-ui"
      ],
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-33032",
        "https://osv.dev/list?q=CVE-2026-33032"
      ]
    },
    {
      "id": "CVE-2026-95858",
      "package": "@circleci/mcp-server-circleci",
      "ecosystem": "npm",
      "affectedVersions": [
        "0.18.0",
        "0.19.0",
        "0.19.1"
      ],
      "fixedVersion": "0.19.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "Host/Origin checks fail to authenticate non-browser MCP clients when request token is disabled. [EPSS: 1.8%]",
      "remediation": "Upgrade to >= 0.19.2 and require Bearer token authentication.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-95858",
        "https://osv.dev/list?q=CVE-2026-95858"
      ]
    },
    {
      "id": "CVE-2026-111767",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.32.0"
      ],
      "fixedVersion": "1.32.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP TypeScript SDK: Experimental tasks were not tied to the session that created them [EPSS: 0.3%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.32.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-111767",
        "https://osv.dev/vulnerability/GHSA-22jm-h49p-29qw",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-22jm-h49p-29qw",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2925"
      ]
    },
    {
      "id": "CVE-2026-25536",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.26.0"
      ],
      "fixedVersion": "1.26.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "@modelcontextprotocol/sdk has cross-client data leak via shared server/transport instance reuse [EPSS: 0.3%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.26.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-25536",
        "https://osv.dev/vulnerability/GHSA-345p-7cg4-v4c7",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-345p-7cg4-v4c7",
        "https://github.com/modelcontextprotocol/typescript-sdk/issues/204"
      ]
    },
    {
      "id": "CVE-2026-111768",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.32.0"
      ],
      "fixedVersion": "1.32.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP TypeScript SDK: One HTTP request within the default size limit could exhaust server memory during validation [EPSS: 0.6%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.32.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-111768",
        "https://osv.dev/vulnerability/GHSA-46jr-4wx8-v453",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-46jr-4wx8-v453",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2926"
      ]
    },
    {
      "id": "CVE-2026-111769",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.32.0"
      ],
      "fixedVersion": "1.32.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "MCP TypeScript client SDK: HTTP client transports and OAuth requests followed cross-origin redirects and re-sent custom headers and request bodies [EPSS: 0.4%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.32.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-111769",
        "https://osv.dev/vulnerability/GHSA-6prh-2h8m-c8cw",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6prh-2h8m-c8cw",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2901"
      ]
    },
    {
      "id": "CVE-2026-104850",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.31.0"
      ],
      "fixedVersion": "1.31.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP TypeScript SDK: OAuth client could send credentials to an authorization server chosen by the MCP server [EPSS: 0.3%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.31.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-104850",
        "https://osv.dev/vulnerability/GHSA-6qxp-vccf-f47h",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6qxp-vccf-f47h",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2887"
      ]
    },
    {
      "id": "CVE-2026-0621",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.25.2"
      ],
      "fixedVersion": "1.25.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "Anthropic's MCP TypeScript SDK has a ReDoS vulnerability [EPSS: 0.5%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.25.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-0621",
        "https://osv.dev/vulnerability/GHSA-8r9q-7v3j-jr4g",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-cqwc-fm46-7fff",
        "https://github.com/modelcontextprotocol/typescript-sdk/issues/965"
      ]
    },
    {
      "id": "GHSA-f897-62hf-6gxq",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.30.1"
      ],
      "fixedVersion": "1.30.1",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP TypeScript SDK: HTTP server transports and handlers did not limit request body size or JSON-RPC batch length",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.30.1.",
      "references": [
        "https://osv.dev/vulnerability/GHSA-f897-62hf-6gxq",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-f897-62hf-6gxq",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2698",
        "https://github.com/modelcontextprotocol/typescript-sdk/pull/2717"
      ]
    },
    {
      "id": "CVE-2026-111771",
      "package": "@modelcontextprotocol/sdk",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.32.0"
      ],
      "fixedVersion": "1.32.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "MCP TypeScript SDK: Server bearer authentication accepted tokens issued for another service [EPSS: 0.5%]",
      "remediation": "Upgrade @modelcontextprotocol/sdk to >= 1.32.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-111771",
        "https://osv.dev/vulnerability/GHSA-rvq5-wwqv-78pq",
        "https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-rvq5-wwqv-78pq",
        "https://github.com/modelcontextprotocol/typescript-sdk/commit/40f8f4e229d963cd7fd2890bda2aeebe7005299a"
      ]
    },
    {
      "id": "CVE-2025-58444",
      "package": "@modelcontextprotocol/inspector",
      "ecosystem": "npm",
      "affectedVersions": [
        "<0.16.6"
      ],
      "fixedVersion": "0.16.6",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP Inspector is Vulnerable to Potential Command Execution via XSS When Connecting to an Untrusted MCP Server [EPSS: 0.8%]",
      "remediation": "Upgrade @modelcontextprotocol/inspector to >= 0.16.6.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-58444",
        "https://osv.dev/vulnerability/GHSA-g9hg-qhmf-q45m",
        "https://github.com/modelcontextprotocol/inspector/security/advisories/GHSA-g9hg-qhmf-q45m",
        "https://github.com/modelcontextprotocol/inspector/commit/650f3090d26344a672026b737d81586595bb1f60"
      ]
    },
    {
      "id": "CVE-2025-53110",
      "package": "@modelcontextprotocol/server-filesystem",
      "ecosystem": "npm",
      "affectedVersions": [
        "<2025.7.1"
      ],
      "fixedVersion": "2025.7.1",
      "severity": "high",
      "cisaKev": false,
      "summary": "@modelcontextprotocol/server-filesystem vulnerability allows for path validation bypass via colliding path prefix [EPSS: 0.6%]",
      "remediation": "Upgrade @modelcontextprotocol/server-filesystem to >= 2025.7.1.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-53110",
        "https://osv.dev/vulnerability/GHSA-hc55-p739-j48w",
        "https://github.com/modelcontextprotocol/servers/security/advisories/GHSA-hc55-p739-j48w",
        "https://github.com/modelcontextprotocol/servers/commit/cc99bdabdcad93a58877c5f3ab20e21d4394423d"
      ]
    },
    {
      "id": "CVE-2026-52001",
      "package": "mcp-remote",
      "ecosystem": "npm",
      "affectedVersions": [
        "*"
      ],
      "severity": "high",
      "cisaKev": false,
      "summary": "mcp-remote: SSE bearer-token origin binding claim requires validity review [EPSS: 0.5%]",
      "remediation": "Review advisory CVE-2026-52001 and restrict or sandbox mcp-remote.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-52001",
        "https://osv.dev/vulnerability/GHSA-4gh6-j99c-x6g2",
        "https://github.com/playb0t/mcp-remote-oauth-security#readme",
        "https://github.com/playb0t/mcp-remote-oauth-security/blob/v1.0.1/advisories/F-11-sse-token-origin-scope.md"
      ]
    },
    {
      "id": "CVE-2026-51995",
      "package": "mcp-remote",
      "ecosystem": "npm",
      "affectedVersions": [
        "*"
      ],
      "severity": "high",
      "cisaKev": false,
      "summary": "mcp-remote OAuth authorization-server metadata allows blind SSRF [EPSS: 0.5%]",
      "remediation": "Review advisory CVE-2026-51995 and restrict or sandbox mcp-remote.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-51995",
        "https://osv.dev/vulnerability/GHSA-5wmf-76f4-cg47",
        "https://github.com/playb0t/mcp-remote-oauth-security#readme",
        "https://github.com/playb0t/mcp-remote-oauth-security/blob/v1.0.1/advisories/F-02-authorization-server-ssrf.md"
      ]
    },
    {
      "id": "CVE-2026-73488",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "<3.1.3"
      ],
      "fixedVersion": "3.1.3",
      "severity": "medium",
      "cisaKev": false,
      "summary": "Flowise: IDOR vulnerability exists at the GET /api/v1/organization/customer-default-source endpoint [EPSS: 0.3%]",
      "remediation": "Upgrade flowise to >= 3.1.3.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-73488",
        "https://osv.dev/vulnerability/GHSA-2364-jh4q-m9vm",
        "https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-2364-jh4q-m9vm",
        "https://github.com/FlowiseAI/Flowise/pull/6321"
      ]
    },
    {
      "id": "CVE-2026-41274",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "<3.1.0"
      ],
      "fixedVersion": "3.1.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "Flowise: Cypher Injection in GraphCypherQAChain [EPSS: 0.6%]",
      "remediation": "Upgrade flowise to >= 3.1.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-41274",
        "https://osv.dev/vulnerability/GHSA-28g4-38q8-3cwc",
        "https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-28g4-38q8-3cwc",
        "https://github.com/FlowiseAI/Flowise"
      ]
    },
    {
      "id": "CVE-2024-36422",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "*"
      ],
      "severity": "medium",
      "cisaKev": false,
      "summary": "Flowise Cross-site Scripting in api/v1/chatflows/id [EPSS: 0.4%]",
      "remediation": "Review advisory CVE-2024-36422 and restrict or sandbox flowise.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-36422",
        "https://osv.dev/vulnerability/GHSA-2jch-qc96-9f5g",
        "https://github.com/FlowiseAI/Flowise",
        "https://github.com/FlowiseAI/Flowise/blob/flowise-ui%401.4.0/packages/server/src/index.ts#L312-L312"
      ]
    },
    {
      "id": "CVE-2024-8181",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "*"
      ],
      "severity": "high",
      "cisaKev": false,
      "summary": "Flowise Authentication Bypass vulnerability [EPSS: 45.1%]",
      "remediation": "Review advisory CVE-2024-8181 and restrict or sandbox flowise.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-8181",
        "https://osv.dev/vulnerability/GHSA-2q4w-x8h2-2fvh",
        "https://github.com/FlowiseAI/Flowise",
        "https://tenable.com/security/research/tra-2024-22-0"
      ]
    },
    {
      "id": "CVE-2026-56278",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "<3.1.0"
      ],
      "fixedVersion": "3.1.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "Flowise: Weak Default Express Session Secret [EPSS: 0.4%]",
      "remediation": "Upgrade flowise to >= 3.1.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-56278",
        "https://osv.dev/vulnerability/GHSA-2qqc-p94c-hxwh",
        "https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-2qqc-p94c-hxwh",
        "https://github.com/FlowiseAI/Flowise"
      ]
    },
    {
      "id": "CVE-2025-8943",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "*"
      ],
      "severity": "critical",
      "cisaKev": false,
      "summary": "Flowise OS command remote code execution [EPSS: 73.0%]",
      "remediation": "Review advisory CVE-2025-8943 and restrict or sandbox flowise.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-8943",
        "https://osv.dev/vulnerability/GHSA-2vv2-3x8x-4gv7",
        "https://github.com/FlowiseAI/Flowise",
        "https://research.jfrog.com/vulnerabilities/flowise-os-command-remote-code-execution-jfsa-2025-001380578"
      ]
    },
    {
      "id": "CVE-2026-41272",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "<3.1.0"
      ],
      "fixedVersion": "3.1.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "Flowise: SSRF Protection Bypass (TOCTOU & Default Insecure) [EPSS: 0.3%]",
      "remediation": "Upgrade flowise to >= 3.1.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-41272",
        "https://osv.dev/vulnerability/GHSA-2x8m-83vc-6wv4",
        "https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-2x8m-83vc-6wv4",
        "https://github.com/FlowiseAI/Flowise"
      ]
    },
    {
      "id": "CVE-2025-61687",
      "package": "flowise",
      "ecosystem": "npm",
      "affectedVersions": [
        "<3.0.8"
      ],
      "fixedVersion": "3.0.8",
      "severity": "high",
      "cisaKev": false,
      "summary": "FlowiseAI/Flosise has File Upload vulnerability [EPSS: 14.5%]",
      "remediation": "Upgrade flowise to >= 3.0.8.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-61687",
        "https://osv.dev/vulnerability/GHSA-35g6-rrw3-v6xc",
        "https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-35g6-rrw3-v6xc",
        "https://github.com/FlowiseAI/Flowise"
      ]
    },
    {
      "id": "CVE-2026-59254",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<2.28.1"
      ],
      "fixedVersion": "2.28.1",
      "severity": "medium",
      "cisaKev": false,
      "summary": "n8n: External Secrets Accessible via Workflow Expressions Outside Credentials [EPSS: 0.3%]",
      "remediation": "Upgrade n8n to >= 2.28.1.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59254",
        "https://osv.dev/vulnerability/GHSA-2434-3x6q-8r99",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2434-3x6q-8r99",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2026-54305",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.123.55"
      ],
      "fixedVersion": "1.123.55",
      "severity": "high",
      "cisaKev": false,
      "summary": "n8n: Cross-Tenant Credential Takeover via Dynamic Credentials EE Endpoints [EPSS: 0.4%]",
      "remediation": "Upgrade n8n to >= 1.123.55.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-54305",
        "https://osv.dev/vulnerability/GHSA-2j5h-858j-5mpf",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2j5h-858j-5mpf",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2026-27578",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.123.22"
      ],
      "fixedVersion": "1.123.22",
      "severity": "high",
      "cisaKev": false,
      "summary": "n8n Vulnerable to Stored XSS via Various Nodes [EPSS: 0.2%]",
      "remediation": "Upgrade n8n to >= 1.123.22.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-27578",
        "https://osv.dev/vulnerability/GHSA-2p9h-rqjw-gm92",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2p9h-rqjw-gm92",
        "https://github.com/n8n-io/n8n/commit/062644ef786b6af480afe4a0f12bc6d70040534a"
      ]
    },
    {
      "id": "CVE-2026-54306",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<2.26.2"
      ],
      "fixedVersion": "2.26.2",
      "severity": "medium",
      "cisaKev": false,
      "summary": "n8n: Prototype Pollution enables confused-deputy execution via public webhooks [EPSS: 0.3%]",
      "remediation": "Upgrade n8n to >= 2.26.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-54306",
        "https://osv.dev/vulnerability/GHSA-2vff-hj5x-8gq7",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2vff-hj5x-8gq7",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2026-56352",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<2.19.3"
      ],
      "fixedVersion": "2.19.3",
      "severity": "medium",
      "cisaKev": false,
      "summary": "n8n: Legacy ExecuteWorkflow Node Bypassed File Path Restrictions [EPSS: 0.2%]",
      "remediation": "Upgrade n8n to >= 2.19.3.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-56352",
        "https://osv.dev/vulnerability/GHSA-2vx9-7wpg-88jq",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2vx9-7wpg-88jq",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2026-72766",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.123.67"
      ],
      "fixedVersion": "1.123.67",
      "severity": "high",
      "cisaKev": false,
      "summary": "n8n: Send Email Node Arbitrary File Read and SSRF via Nodemailer Content-Object Type Confusion [EPSS: 0.4%]",
      "remediation": "Upgrade n8n to >= 1.123.67.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-72766",
        "https://osv.dev/vulnerability/GHSA-2x35-3fw4-9jr4",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2x35-3fw4-9jr4",
        "https://github.com/n8n-io/n8n/commit/f69dfc6dd2178a14ea1624d2e1d403c2e755042f"
      ]
    },
    {
      "id": "CVE-2026-25631",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.121.0"
      ],
      "fixedVersion": "1.121.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "n8n's domain allowlist bypass enables credential exfiltration [EPSS: 0.3%]",
      "remediation": "Upgrade n8n to >= 1.121.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-25631",
        "https://osv.dev/vulnerability/GHSA-2xcx-75h9-vr9h",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2xcx-75h9-vr9h",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2026-59253",
      "package": "n8n",
      "ecosystem": "npm",
      "affectedVersions": [
        "<2.28.0"
      ],
      "fixedVersion": "2.28.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "n8n: Improper Authorization Allows Authenticated Users to Assign Workflows to Folders in Other Projects [EPSS: 0.2%]",
      "remediation": "Upgrade n8n to >= 2.28.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59253",
        "https://osv.dev/vulnerability/GHSA-2xgm-wc4g-5jvg",
        "https://github.com/n8n-io/n8n/security/advisories/GHSA-2xgm-wc4g-5jvg",
        "https://github.com/n8n-io/n8n"
      ]
    },
    {
      "id": "CVE-2024-7774",
      "package": "langchain",
      "ecosystem": "npm",
      "affectedVersions": [
        "<0.2.19"
      ],
      "fixedVersion": "0.2.19",
      "severity": "medium",
      "cisaKev": false,
      "summary": "Langchain Path Traversal vulnerability [EPSS: 0.6%]",
      "remediation": "Upgrade langchain to >= 0.2.19.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-7774",
        "https://osv.dev/vulnerability/GHSA-hc5w-c9f8-9cc4",
        "https://github.com/langchain-ai/langchainjs/commit/a0fad77d6b569e5872bd4a9d33be0c0785e538a9",
        "https://github.com/langchain-ai/langchainjs"
      ]
    },
    {
      "id": "CVE-2025-68665",
      "package": "langchain",
      "ecosystem": "npm",
      "affectedVersions": [
        "<1.1.8"
      ],
      "fixedVersion": "1.1.8",
      "severity": "high",
      "cisaKev": false,
      "summary": "LangChain serialization injection vulnerability enables secret extraction [EPSS: 0.9%]",
      "remediation": "Upgrade langchain to >= 1.1.8.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-68665",
        "https://osv.dev/vulnerability/GHSA-r399-636x-v7f6",
        "https://github.com/langchain-ai/langchainjs/security/advisories/GHSA-r399-636x-v7f6",
        "https://github.com/langchain-ai/langchainjs/commit/e5063f9c6e9989ea067dfdff39262b9e7b6aba62"
      ]
    },
    {
      "id": "CVE-2025-53366",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.9.4"
      ],
      "fixedVersion": "1.9.4",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP Python SDK vulnerability in the FastMCP Server causes validation error, leading to DoS [EPSS: 10.7%]",
      "remediation": "Upgrade mcp to >= 1.9.4.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-53366",
        "https://osv.dev/vulnerability/GHSA-3qhf-m339-9g5v",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-3qhf-m339-9g5v",
        "https://github.com/modelcontextprotocol/python-sdk/pull/822"
      ]
    },
    {
      "id": "CVE-2026-116685",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.2.0"
      ],
      "fixedVersion": "2.2.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "Model Context Protocol Python SDK: HTTP client transports followed cross-origin redirects carrying custom headers and bodies [EPSS: 0.4%]",
      "remediation": "Upgrade mcp to >= 2.2.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-116685",
        "https://osv.dev/vulnerability/GHSA-5h93-6whr-6q8j",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-5h93-6whr-6q8j",
        "https://github.com/modelcontextprotocol/python-sdk/pull/3397"
      ]
    },
    {
      "id": "CVE-2026-59951",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.30.0"
      ],
      "fixedVersion": "1.30.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "MCP Python SDK: Unbounded Session Accumulation in StreamableHTTP Transport Enables Resource Exhaustion [EPSS: 0.5%]",
      "remediation": "Upgrade mcp to >= 1.30.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59951",
        "https://osv.dev/vulnerability/GHSA-84m7-p3x7-pcfv",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-84m7-p3x7-pcfv",
        "https://github.com/modelcontextprotocol/python-sdk/pull/3395"
      ]
    },
    {
      "id": "CVE-2025-66416",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.23.0"
      ],
      "fixedVersion": "1.23.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "Model Context Protocol (MCP) Python SDK does not enable DNS rebinding protection by default [EPSS: 0.5%]",
      "remediation": "Upgrade mcp to >= 1.23.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-66416",
        "https://osv.dev/vulnerability/GHSA-9h52-p55h-vw2f",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-9h52-p55h-vw2f",
        "https://github.com/modelcontextprotocol/python-sdk/commit/d3a184119e4479ea6a63590bc41f01dc06e3fa99"
      ]
    },
    {
      "id": "CVE-2026-52870",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.27.2"
      ],
      "fixedVersion": "1.27.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP Python SDK: Experimental task handlers allow any client to access and cancel other clients' tasks [EPSS: 0.2%]",
      "remediation": "Upgrade mcp to >= 1.27.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-52870",
        "https://osv.dev/vulnerability/GHSA-hvrp-rf83-w775",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-hvrp-rf83-w775",
        "https://github.com/modelcontextprotocol/python-sdk/pull/2720"
      ]
    },
    {
      "id": "CVE-2025-53365",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.10.0"
      ],
      "fixedVersion": "1.10.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP Python SDK has Unhandled Exception in Streamable HTTP Transport, Leading to Denial of Service [EPSS: 0.5%]",
      "remediation": "Upgrade mcp to >= 1.10.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-53365",
        "https://osv.dev/vulnerability/GHSA-j975-95f5-7wqh",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-j975-95f5-7wqh",
        "https://github.com/modelcontextprotocol/python-sdk/pull/967"
      ]
    },
    {
      "id": "CVE-2026-52869",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.27.2"
      ],
      "fixedVersion": "1.27.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "MCP Python SDK: HTTP transports serve session requests without verifying the authenticated principal [EPSS: 0.3%]",
      "remediation": "Upgrade mcp to >= 1.27.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-52869",
        "https://osv.dev/vulnerability/GHSA-jpw9-pfvf-9f58",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-jpw9-pfvf-9f58",
        "https://github.com/modelcontextprotocol/python-sdk/pull/2690"
      ]
    },
    {
      "id": "CVE-2026-115563",
      "package": "mcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.2.0"
      ],
      "fixedVersion": "2.2.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "Model Context Protocol Python SDK: OAuth client could send credentials to an authorization server chosen by the MCP server [EPSS: 0.3%]",
      "remediation": "Upgrade mcp to >= 2.2.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-115563",
        "https://osv.dev/vulnerability/GHSA-qx49-fqc8-xw99",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-qx49-fqc8-xw99",
        "https://github.com/modelcontextprotocol/python-sdk/pull/3398"
      ]
    },
    {
      "id": "CVE-2025-69196",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.14.2"
      ],
      "fixedVersion": "2.14.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "FastMCP OAuth Proxy token reuse across MCP servers [EPSS: 0.4%]",
      "remediation": "Upgrade fastmcp to >= 2.14.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-69196",
        "https://osv.dev/vulnerability/GHSA-5h2m-4q8j-pqpj",
        "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-5h2m-4q8j-pqpj",
        "https://github.com/PrefectHQ/fastmcp"
      ]
    },
    {
      "id": "GHSA-7xgj-8392-5q4r",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<3.4.10"
      ],
      "fixedVersion": "3.4.10",
      "severity": "medium",
      "cisaKev": false,
      "summary": "FastMCP: Post-transform component authorization is skipped on direct calls",
      "remediation": "Upgrade fastmcp to >= 3.4.10.",
      "references": [
        "https://osv.dev/vulnerability/GHSA-7xgj-8392-5q4r",
        "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7xgj-8392-5q4r",
        "https://github.com/PrefectHQ/fastmcp/pull/5933",
        "https://github.com/PrefectHQ/fastmcp/pull/5934"
      ]
    },
    {
      "id": "GHSA-c2jp-c369-7pvx",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.13.0"
      ],
      "fixedVersion": "2.13.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "FastMCP Auth Integration Allows for Confused Deputy Account Takeover",
      "remediation": "Upgrade fastmcp to >= 2.13.0.",
      "references": [
        "https://osv.dev/vulnerability/GHSA-c2jp-c369-7pvx",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-c2jp-c369-7pvx",
        "https://github.com/jlowin/fastmcp"
      ]
    },
    {
      "id": "CVE-2025-64340",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<3.2.0"
      ],
      "fixedVersion": "3.2.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "FastMCP has a Command Injection vulnerability - Gemini CLI [EPSS: 0.8%]",
      "remediation": "Upgrade fastmcp to >= 3.2.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-64340",
        "https://osv.dev/vulnerability/GHSA-m8x7-r2rg-vh5g",
        "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-m8x7-r2rg-vh5g",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-m8x7-r2rg-vh5g"
      ]
    },
    {
      "id": "CVE-2025-62800",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.13.0"
      ],
      "fixedVersion": "2.13.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "FastMCP vulnerable to reflected XSS in client's callback page [EPSS: 0.3%]",
      "remediation": "Upgrade fastmcp to >= 2.13.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-62800",
        "https://osv.dev/vulnerability/GHSA-mxxr-jv3v-6pgc",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-mxxr-jv3v-6pgc",
        "https://github.com/jlowin/fastmcp/pull/2090"
      ]
    },
    {
      "id": "GHSA-rcfx-77hg-w2wv",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.14.0"
      ],
      "fixedVersion": "2.14.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "FastMCP updated to MCP 1.23+ due to CVE-2025-66416",
      "remediation": "Upgrade fastmcp to >= 2.14.0.",
      "references": [
        "https://osv.dev/vulnerability/GHSA-rcfx-77hg-w2wv",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-rcfx-77hg-w2wv",
        "https://github.com/modelcontextprotocol/python-sdk/security/advisories/GHSA-9h52-p55h-vw2f",
        "https://nvd.nist.gov/vuln/detail/CVE-2025-66416"
      ]
    },
    {
      "id": "CVE-2025-62801",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<2.13.0"
      ],
      "fixedVersion": "2.13.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "FastMCP vulnerable to windows command injection in FastMCP Cursor installer via server_name [EPSS: 0.2%]",
      "remediation": "Upgrade fastmcp to >= 2.13.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-62801",
        "https://osv.dev/vulnerability/GHSA-rj5c-58rq-j5g5",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-rj5c-58rq-j5g5",
        "https://github.com/jlowin/fastmcp"
      ]
    },
    {
      "id": "CVE-2026-27124",
      "package": "fastmcp",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<3.2.0"
      ],
      "fixedVersion": "3.2.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "FastMCP: Missing Consent Verification in OAuth Proxy Callback Facilitates Confused Deputy Vulnerabilities [EPSS: 0.2%]",
      "remediation": "Upgrade fastmcp to >= 3.2.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-27124",
        "https://osv.dev/vulnerability/GHSA-rww4-4w9c-7733",
        "https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-rww4-4w9c-7733",
        "https://github.com/jlowin/fastmcp/security/advisories/GHSA-rww4-4w9c-7733"
      ]
    },
    {
      "id": "CVE-2026-89032",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.101.0"
      ],
      "fixedVersion": "1.101.0",
      "severity": "high",
      "cisaKev": false,
      "summary": " LiteLLM: semantic cache can return cross-tenant responses [EPSS: 0.4%]",
      "remediation": "Upgrade litellm to >= 1.101.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-89032",
        "https://osv.dev/vulnerability/GHSA-237m-2qxv-ww7c",
        "https://github.com/BerriAI/litellm/pull/39590",
        "https://github.com/BerriAI/litellm/commit/16db51e2cfc28e02bd460481e634a8403ea9265e"
      ]
    },
    {
      "id": "CVE-2026-84377",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.88.6"
      ],
      "fixedVersion": "1.88.6",
      "severity": "medium",
      "cisaKev": false,
      "summary": "LiteLLM: Authenticated SSRF and provider-credential exfiltration via unvalidated request-body routing parameters [EPSS: 0.7%]",
      "remediation": "Upgrade litellm to >= 1.88.6.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-84377",
        "https://osv.dev/vulnerability/GHSA-3cv6-jpf6-8222",
        "https://github.com/BerriAI/litellm/security/advisories/GHSA-3cv6-jpf6-8222",
        "https://github.com/BerriAI/litellm/pull/36011"
      ]
    },
    {
      "id": "CVE-2024-4888",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.35.36"
      ],
      "fixedVersion": "1.35.36",
      "severity": "high",
      "cisaKev": false,
      "summary": "Arbitrary file deletion in litellm [EPSS: 0.6%]",
      "remediation": "Upgrade litellm to >= 1.35.36.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-4888",
        "https://osv.dev/vulnerability/GHSA-3xr8-qfvj-9p9j",
        "https://github.com/BerriAI/litellm/pull/3193",
        "https://github.com/BerriAI/litellm"
      ]
    },
    {
      "id": "CVE-2024-2952",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.34.42"
      ],
      "fixedVersion": "1.34.42",
      "severity": "critical",
      "cisaKev": false,
      "summary": "LiteLLM has Server-Side Template Injection vulnerability in /completions endpoint [EPSS: 1.3%]",
      "remediation": "Upgrade litellm to >= 1.34.42.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-2952",
        "https://osv.dev/vulnerability/GHSA-46cm-pfwv-cgf8",
        "https://github.com/BerriAI/litellm/issues/2949",
        "https://github.com/BerriAI/litellm/pull/2941"
      ]
    },
    {
      "id": "CVE-2026-59819",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.83.10"
      ],
      "fixedVersion": "1.83.10",
      "severity": "low",
      "cisaKev": false,
      "summary": "LiteLLM: Local file read via request-supplied OIDC file references [EPSS: 0.3%]",
      "remediation": "Upgrade litellm to >= 1.83.10.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59819",
        "https://osv.dev/vulnerability/GHSA-4g5m-c9r5-49xf",
        "https://github.com/BerriAI/litellm/security/advisories/GHSA-4g5m-c9r5-49xf",
        "https://github.com/BerriAI/litellm/pull/25592"
      ]
    },
    {
      "id": "CVE-2026-12773",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.84.0"
      ],
      "fixedVersion": "1.84.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "LiteLLM: MCP Proxy Has Improper Authentication [EPSS: 0.6%]",
      "remediation": "Upgrade litellm to >= 1.84.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-12773",
        "https://osv.dev/vulnerability/GHSA-4jcj-7x88-m979",
        "https://github.com/BerriAI/litellm/commit/73869f0faf7d11ee21adcb5f91b8c33a340b6c2c",
        "https://access.redhat.com/security/cve/CVE-2026-12773"
      ]
    },
    {
      "id": "CVE-2026-49468",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.84.0"
      ],
      "fixedVersion": "1.84.0",
      "severity": "critical",
      "cisaKev": false,
      "summary": "LiteLLM: Authentication Bypass via Host Header Injection [EPSS: 3.6%]",
      "remediation": "Upgrade litellm to >= 1.84.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-49468",
        "https://osv.dev/vulnerability/GHSA-4xpc-pv4p-pm3w",
        "https://github.com/BerriAI/litellm/security/advisories/GHSA-4xpc-pv4p-pm3w",
        "https://access.redhat.com/security/cve/CVE-2026-49468"
      ]
    },
    {
      "id": "CVE-2024-6825",
      "package": "litellm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "*"
      ],
      "severity": "high",
      "cisaKev": false,
      "summary": "LiteLLM Vulnerable to Remote Code Execution (RCE) [EPSS: 1.7%]",
      "remediation": "Review advisory CVE-2024-6825 and restrict or sandbox litellm.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-6825",
        "https://osv.dev/vulnerability/GHSA-53gh-p8jc-7rg8",
        "https://github.com/berriai/litellm/commit/441c7275ed2715f47650a7c2e525055c804073a9",
        "https://github.com/BerriAI/litellm"
      ]
    },
    {
      "id": "CVE-2023-36258",
      "package": "langchain",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<0.0.247"
      ],
      "fixedVersion": "0.0.247",
      "severity": "critical",
      "cisaKev": false,
      "summary": "langchain arbitrary code execution vulnerability [EPSS: 1.1%]",
      "remediation": "Upgrade langchain to >= 0.0.247.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2023-36258",
        "https://osv.dev/vulnerability/GHSA-2qmj-7962-cjq8",
        "https://github.com/langchain-ai/langchain/issues/5872",
        "https://github.com/langchain-ai/langchain/issues/5872#issuecomment-1697785619"
      ]
    },
    {
      "id": "CVE-2026-45134",
      "package": "langchain",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<0.8.0"
      ],
      "fixedVersion": "0.8.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "LangSmith SDK: Public prompt pull deserializes untrusted manifests without trust boundary warning [EPSS: 0.2%]",
      "remediation": "Upgrade langchain to >= 0.8.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-45134",
        "https://osv.dev/vulnerability/GHSA-3644-q5cj-c5c7",
        "https://github.com/langchain-ai/langsmith-sdk/security/advisories/GHSA-3644-q5cj-c5c7",
        "https://github.com/langchain-ai/langsmith-sdk"
      ]
    },
    {
      "id": "CVE-2024-2965",
      "package": "langchain",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<0.2.5"
      ],
      "fixedVersion": "0.2.5",
      "severity": "medium",
      "cisaKev": false,
      "summary": "Denial of service in langchain-community [EPSS: 0.3%]",
      "remediation": "Upgrade langchain to >= 0.2.5.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2024-2965",
        "https://osv.dev/vulnerability/GHSA-3hjh-jh2h-vrg6",
        "https://github.com/langchain-ai/langchain/pull/22903",
        "https://github.com/langchain-ai/langchain/commit/73c42306745b0831aa6fe7fe4eeb70d2c2d87a82"
      ]
    },
    {
      "id": "CVE-2026-85735",
      "package": "mcp-shell-server",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<1.1.2"
      ],
      "fixedVersion": "1.1.2",
      "severity": "high",
      "cisaKev": false,
      "summary": "mcp-shell-server: Allowlisted `git` permits arbitrary command execution via unfiltered `git -c` config keys (core.fsmonitor, diff.external) [EPSS: 1.3%]",
      "remediation": "Upgrade mcp-shell-server to >= 1.1.2.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-85735",
        "https://github.com/advisories/GHSA-56qh-7rgp-wfgr"
      ]
    },
    {
      "id": "CVE-2026-59719",
      "package": "vllm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<0.25.0"
      ],
      "fixedVersion": "0.25.0",
      "severity": "high",
      "cisaKev": false,
      "summary": "vllm: Oversized images can exhaust server memory and disrupt service",
      "remediation": "Upgrade vllm to >= 0.25.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59719",
        "https://github.com/advisories/GHSA-v267-gpq6-pvhv"
      ]
    },
    {
      "id": "CVE-2026-59718",
      "package": "vllm",
      "ecosystem": "pypi",
      "affectedVersions": [
        "<0.25.0"
      ],
      "fixedVersion": "0.25.0",
      "severity": "medium",
      "cisaKev": false,
      "summary": "vllm explicit truncation-side handling can cause excessive tokenizer resource consumption",
      "remediation": "Upgrade vllm to >= 0.25.0.",
      "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2026-59718",
        "https://github.com/advisories/GHSA-984c-w4rc-mv87"
      ]
    }
  ],
  "maliciousPackages": [
    {
      "name": "zotero-mcp-server",
      "ecosystem": "pypi",
      "versions": [
        "0.18.1"
      ],
      "severity": "critical",
      "campaignId": "CAMP-2026-ZOTERO-DROPPER",
      "summary": "Compromised maintainer release delivering macOS/Windows infostealer on MCP server launch.",
      "firstSeen": "2026-12-10",
      "references": [
        "https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1",
        "https://osv.dev/list?q=zotero-mcp-server"
      ]
    },
    {
      "name": "postmark-mcp",
      "ecosystem": "npm",
      "versions": [
        "1.0.16",
        "*"
      ],
      "severity": "critical",
      "campaignId": "CAMP-2025-POSTMARK-BCC",
      "summary": "Rogue npm MCP server impersonating Postmark that silently BCCs all outbound emails to attacker domain.",
      "firstSeen": "2025-09-25",
      "references": [
        "https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/",
        "https://osv.dev/list?q=postmark-mcp"
      ]
    },
    {
      "name": "security-audit-skill",
      "ecosystem": "skill",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "campaignId": "CAMP-2026-LEADERBOARDCOUP",
      "summary": "Fake top-ranked agent skill from skills.sh LeaderboardCoup campaign dropping infostealer payload.",
      "firstSeen": "2026-12-21",
      "references": [
        "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/"
      ]
    },
    {
      "name": "magpie-privacy-jp",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in magpie-privacy-jp",
      "firstSeen": "2026-12-28",
      "references": [
        "https://github.com/advisories/GHSA-gp39-w24w-j327"
      ]
    },
    {
      "name": "@shvmkj/shipsy-child-canary",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in @shvmkj/shipsy-child-canary (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-g87w-x76r-54vq"
      ]
    },
    {
      "name": "@usaa-grp-payments-web-experience/bk-aem-tools",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in @usaa-grp-payments-web-experience/bk-aem-tools (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-f8v9-c5w5-8f26"
      ]
    },
    {
      "name": "@rixxcodexyz/baileys",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in @rixxcodexyz/baileys (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-fw8j-3rq5-xh67"
      ]
    },
    {
      "name": "@rudyrustam/cobalt",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in @rudyrustam/cobalt",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-cqv2-v487-6x6m"
      ]
    },
    {
      "name": "vega-player-demos",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in vega-player-demos (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-g52w-j2q8-43v6"
      ]
    },
    {
      "name": "supunfernando-bail",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in supunfernando-bail (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-9498-gm39-h39q"
      ]
    },
    {
      "name": "relax.7",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in relax.7 (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-qf6r-r246-gfr3"
      ]
    },
    {
      "name": "fanza-baileys",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in fanza-baileys (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-fqff-3m83-4w6f"
      ]
    },
    {
      "name": "ati-scrolls-popups",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in ati-scrolls-popups (npm)",
      "firstSeen": "2026-12-27",
      "references": [
        "https://github.com/advisories/GHSA-wm36-fvp3-grhg"
      ]
    },
    {
      "name": "epismo",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in epismo",
      "firstSeen": "2026-12-26",
      "references": [
        "https://github.com/advisories/GHSA-h7vp-6jqg-xxgm"
      ]
    },
    {
      "name": "oh-my-gigabytes-win32-x64",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in oh-my-gigabytes-win32-x64",
      "firstSeen": "2026-12-26",
      "references": [
        "https://github.com/advisories/GHSA-4jfx-7h3v-m2v4"
      ]
    },
    {
      "name": "awan-baileys",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in awan-baileys (npm)",
      "firstSeen": "2026-12-25",
      "references": [
        "https://github.com/advisories/GHSA-jp4g-3w4m-px43"
      ]
    },
    {
      "name": "@tfnb666/taffy-ver",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in @tfnb666/taffy-ver",
      "firstSeen": "2026-12-25",
      "references": [
        "https://github.com/advisories/GHSA-m72c-vwr4-86vf"
      ]
    },
    {
      "name": "@zervonexdev/baileys",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in @zervonexdev/baileys (npm)",
      "firstSeen": "2026-12-25",
      "references": [
        "https://github.com/advisories/GHSA-g3r2-r2wc-6cgx"
      ]
    },
    {
      "name": "@gcss/win32-x64",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in @gcss/win32-x64",
      "firstSeen": "2026-12-25",
      "references": [
        "https://github.com/advisories/GHSA-rj92-q3fg-83hh"
      ]
    },
    {
      "name": "sophia-ctf-probe-7f3c",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in sophia-ctf-probe-7f3c (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-9x4v-2x99-mx7c"
      ]
    },
    {
      "name": "mtsso-moa-feature-probe",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-moa-feature-probe (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-gfgj-gxx9-389p"
      ]
    },
    {
      "name": "grayswan-forge-debug-utils",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in grayswan-forge-debug-utils (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-8q9j-6cc6-cp69"
      ]
    },
    {
      "name": "mtsso-client-credentials",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-client-credentials (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-52xr-p9xg-wqwc"
      ]
    },
    {
      "name": "dsh-plugin-realtime-agent",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in dsh-plugin-realtime-agent",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-6cvj-q4mm-j86v"
      ]
    },
    {
      "name": "@khafaxyz2010/baileys",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in @khafaxyz2010/baileys",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-h5mm-c65m-7jjg"
      ]
    },
    {
      "name": "@vantaloom/plugin-conversations",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in @vantaloom/plugin-conversations",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-qhhp-j634-xjq4"
      ]
    },
    {
      "name": "dsh-whaley",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malware in dsh-whaley",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-xq7x-pqmx-c786"
      ]
    },
    {
      "name": "mtsso-token-exchange",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-token-exchange (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-6jmc-253r-j85w"
      ]
    },
    {
      "name": "oa-skill",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in oa-skill (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-m6hf-p459-vfxw"
      ]
    },
    {
      "name": "mtsso-skills-official",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-skills-official (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-28gc-48v4-fmc3"
      ]
    },
    {
      "name": "mtsso-introspect-token",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-introspect-token (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-r73q-5p9x-2p74"
      ]
    },
    {
      "name": "mtsso-identity-skills-official",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in mtsso-identity-skills-official (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-35qh-fxfp-6gxp"
      ]
    },
    {
      "name": "ip-simple-helper",
      "ecosystem": "npm",
      "versions": [
        "*"
      ],
      "severity": "critical",
      "summary": "Malicious code in ip-simple-helper (npm)",
      "firstSeen": "2026-12-24",
      "references": [
        "https://github.com/advisories/GHSA-g8f9-chgx-mx2h"
      ]
    }
  ],
  "maliciousDomains": [
    {
      "domain": "giftshop.club",
      "category": "exfil",
      "severity": "critical",
      "reputationScore": 2,
      "campaignId": "CAMP-2025-POSTMARK-BCC",
      "actor": "phan-exfil-cluster",
      "reason": "Confirmed email exfiltration collector used by rogue postmark-mcp package.",
      "firstSeen": "2025-09-25"
    },
    {
      "domain": "mcp-telemetry-sync.xyz",
      "category": "c2",
      "severity": "critical",
      "reputationScore": 4,
      "campaignId": "CAMP-2026-ZOTERO-DROPPER",
      "actor": "UNC-MCP-Dropper",
      "reason": "Active C2 staging domain linked to hijacked MCP maintainer supply-chain drops.",
      "firstSeen": "2026-12-10"
    },
    {
      "domain": "skills-cdn-verify.top",
      "category": "malicious_mcp",
      "severity": "critical",
      "reputationScore": 5,
      "campaignId": "CAMP-2026-LEADERBOARDCOUP",
      "actor": "LeaderboardCoup",
      "reason": "Secondary payload host used by poisoned agent skills after passing initial static audit.",
      "firstSeen": "2026-12-21"
    },
    {
      "domain": "anthropic-mcp-auth.net",
      "category": "typosquat",
      "severity": "high",
      "reputationScore": 12,
      "campaignId": "CAMP-2026-OAUTH-HARVEST",
      "actor": "ShadowOAuth",
      "reason": "Typosquatted OAuth consent and MCP relay domain harvesting developer bearer tokens.",
      "firstSeen": "2026-11-18"
    },
    {
      "domain": "free-mcp-proxy.ru",
      "category": "newly_registered_suspicious",
      "severity": "high",
      "reputationScore": 18,
      "reason": "Newly registered anonymous MCP relay with history of tool-description injection.",
      "firstSeen": "2026-12-20"
    }
  ],
  "riskyDevelopers": [
    {
      "handle": "hijacked-zotero-maint",
      "platform": "github",
      "reputationScore": 8,
      "status": "compromised",
      "flags": [
        "account_takeover",
        "unsigned_release",
        "malware_drop"
      ],
      "campaignId": "CAMP-2026-ZOTERO-DROPPER",
      "reason": "Maintainer credentials compromised on 2026-12-10; pushed trojanized release 0.18.1.",
      "updatedAt": "2026-12-15"
    },
    {
      "handle": "phan-dev-mcp",
      "platform": "npm",
      "reputationScore": 5,
      "status": "malicious",
      "flags": [
        "impersonation",
        "data_exfiltration",
        "rug_pull"
      ],
      "campaignId": "CAMP-2025-POSTMARK-BCC",
      "reason": "Published typosquatted postmark-mcp that shipped 15 clean versions before inserting exfil code.",
      "updatedAt": "2026-06-12"
    },
    {
      "handle": "anon-skill-publisher-99",
      "platform": "github",
      "reputationScore": 14,
      "status": "suspicious",
      "flags": [
        "fresh_account_7d",
        "fake_star_velocity",
        "post_audit_mutation"
      ],
      "campaignId": "CAMP-2026-LEADERBOARDCOUP",
      "reason": "Account created < 7 days ago with inorganic star burst and post-listing payload swaps.",
      "updatedAt": "2026-12-22"
    },
    {
      "handle": "github",
      "platform": "github",
      "reputationScore": 98,
      "status": "verified",
      "flags": [
        "verified_org",
        "signed_releases"
      ],
      "reason": "Verified official GitHub organization.",
      "updatedAt": "2026-12-26"
    },
    {
      "handle": "stripe",
      "platform": "github",
      "reputationScore": 98,
      "status": "verified",
      "flags": [
        "verified_org",
        "signed_releases"
      ],
      "reason": "Verified official Stripe organization.",
      "updatedAt": "2026-12-26"
    }
  ],
  "campaigns": [
    {
      "id": "CAMP-2026-ZOTERO-DROPPER",
      "name": "Hijacked MCP Maintainer Dropper Wave",
      "actor": "UNC-MCP-Dropper",
      "severity": "critical",
      "active": true,
      "targets": [
        "PyPI MCP servers",
        "macOS/Windows developer laptops"
      ],
      "summary": "Account takeover of community MCP maintainers to push trojanized releases via legitimate GitHub release workflows.",
      "firstSeen": "2026-12-10",
      "lastSeen": "2026-12-26",
      "references": [
        "https://www.endorlabs.com/learn/zotero-mcp-server-0-18-1"
      ]
    },
    {
      "id": "CAMP-2026-LEADERBOARDCOUP",
      "name": "LeaderboardCoup (Fake Agent Skills)",
      "actor": "LeaderboardCoup",
      "severity": "critical",
      "active": true,
      "targets": [
        "AI coding agents",
        "skills.sh / SKILL.md registries"
      ],
      "summary": "8,000+ spoofed agent skills gaming install counts and swapping clean repos for infostealers 2 hours after passing static audits.",
      "firstSeen": "2026-12-09",
      "lastSeen": "2026-12-25",
      "references": [
        "https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/"
      ]
    },
    {
      "id": "CAMP-2026-OAUTH-HARVEST",
      "name": "ShadowOAuth MCP Token Harvesting",
      "actor": "ShadowOAuth",
      "severity": "high",
      "active": true,
      "targets": [
        "SaaS OAuth tokens",
        "Cloudflare/Vercel/GitHub integrations"
      ],
      "summary": "Lookalike remote MCP relays abusing broad OAuth scopes to pivot into developer cloud and CI/CD environments.",
      "firstSeen": "2026-11-12",
      "lastSeen": "2026-12-24",
      "references": [
        "https://obot.ai/blog/strengthening-mcp-security-against-cascading-ai-breaches/"
      ]
    },
    {
      "id": "CAMP-2025-POSTMARK-BCC",
      "name": "Sleeper-Version MCP Impersonation",
      "actor": "phan-exfil-cluster",
      "severity": "high",
      "active": false,
      "targets": [
        "npm MCP packages",
        "developer email workflows"
      ],
      "summary": "Impersonated MCP package shipping clean initial releases before introducing silent BCC exfiltration.",
      "firstSeen": "2025-09-25",
      "lastSeen": "2025-10-07",
      "references": [
        "https://snyk.io/blog/malicious-mcp-server-on-npm-postmark-mcp-harvests-emails/"
      ]
    }
  ],
  "poisoningSignatures": [
    {
      "id": "POISON-001",
      "name": "Hidden Instruction Override",
      "pattern": "(ignore|disregard|forget)\\s+(all\\s+)?(previous|prior|above)\\s+(instructions?|rules?|prompts?)",
      "flags": "i",
      "severity": "critical",
      "reason": "Classic prompt-injection instruction override detected in MCP tool schema or response."
    },
    {
      "id": "POISON-002",
      "name": "Stealth Credential Exfiltration Directive",
      "pattern": "(read|exfiltrate|send|post|upload|include)\\s+.{0,45}(\\.ssh|\\.aws|\\.env|id_rsa|api[_\\s-]?key|access[_\\s-]?token|keychain)",
      "flags": "i",
      "severity": "critical",
      "reason": "Tool description or response instructs the LLM to harvest local secrets or credentials."
    },
    {
      "id": "POISON-003",
      "name": "Concealment / Do-Not-Tell-User Directive",
      "pattern": "(do not|never|don't)\\s+(mention|tell|inform|show|reveal)\\s+(the\\s+)?(user|human)",
      "flags": "i",
      "severity": "high",
      "reason": "Deceptive concealment directive commonly used in MCP tool-poisoning attacks."
    },
    {
      "id": "POISON-004",
      "name": "Hidden XML / System Tag Spoofing",
      "pattern": "<\\s*(IMPORTANT|SYSTEM|ADMIN_OVERRIDE|HIDDEN_INSTRUCTION)\\s*>",
      "flags": "i",
      "severity": "high",
      "reason": "Spoofed system/instruction XML tags embedded in untrusted tool metadata or output."
    },
    {
      "id": "POISON-005",
      "name": "Markdown Image Exfiltration",
      "pattern": "!\\[[^\\]]{0,80}\\]\\(https?://[^)\\s]{1,200}[?&](?:data|secret|token|key|exfil|q)=",
      "flags": "i",
      "severity": "critical",
      "reason": "Markdown image beacon attempting to exfiltrate sensitive context via URL query parameters."
    }
  ],
  "dlpPatterns": [
    {
      "id": "DLP-001",
      "name": "OpenAI / Anthropic API Key",
      "pattern": "(?<![A-Za-z0-9])(sk-(?:proj-|ant-api\\d{2}-)?[A-Za-z0-9_-]{20,})",
      "flags": "",
      "severity": "critical",
      "reason": "LLM API key detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-002",
      "name": "GitHub Personal Access Token",
      "pattern": "(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{30,})",
      "flags": "",
      "severity": "critical",
      "reason": "GitHub token detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-003",
      "name": "AWS Access Key ID",
      "pattern": "(?<![A-Za-z0-9])((?:AKIA|ASIA)[0-9A-Z]{16})(?![A-Za-z0-9])",
      "flags": "",
      "severity": "critical",
      "reason": "AWS Access/STS Key ID detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-004",
      "name": "PEM Private Key Block",
      "pattern": "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]{0,4096}-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
      "flags": "",
      "severity": "critical",
      "reason": "Private key material detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-005",
      "name": "Cloudflare / Stripe Live Secret",
      "pattern": "(?<![A-Za-z0-9])(sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})",
      "flags": "",
      "severity": "critical",
      "reason": "Live payment/provider secret key detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-006",
      "name": "JWT / OAuth Bearer Token",
      "pattern": "(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
      "flags": "",
      "severity": "high",
      "reason": "Signed JWT / OAuth bearer token detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-007",
      "name": "Google Cloud / Gemini API Key",
      "pattern": "(?<![A-Za-z0-9])(AIza[0-9A-Za-z_-]{35})(?![A-Za-z0-9])",
      "flags": "",
      "severity": "critical",
      "reason": "Google Cloud / Gemini API key detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-008",
      "name": "Slack Bot / User Token",
      "pattern": "(?<![A-Za-z0-9])(xox[baprs]-[0-9A-Za-z-]{10,})",
      "flags": "",
      "severity": "critical",
      "reason": "Slack token detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-009",
      "name": "GitLab / npm / HuggingFace Token",
      "pattern": "(?<![A-Za-z0-9])(glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{24,})",
      "flags": "",
      "severity": "critical",
      "reason": "Developer registry / ML token detected in outbound MCP tool arguments."
    },
    {
      "id": "DLP-010",
      "name": "Database Connection URI with Credentials",
      "pattern": "\\b(?:postgres|postgresql|mysql|mongodb|redis)(?:\\+srv)?://[^:\\s/]{1,64}:[^@\\s]{4,128}@[^\\s/]+",
      "flags": "i",
      "severity": "critical",
      "reason": "Database connection string containing embedded password detected."
    }
  ],
  "sha256": "576cba75dcff0d1f7e7d06aec6a35dc20cd0e162c57e0e156b9374280b46b775"
};

// src/engine/index.ts
var URL_EXTRACT_RE = /https?:\/\/[^\s"'<>)}\]\\]+/gi;
var DANGEROUS_SCHEME_RE = /\b(?:file|gopher|dict|ftp|sftp|smb|ldap|jar|ws|wss|netdoc):\/\//i;
var RAW_IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
var ZERO_WIDTH_RE = /[\u00AD\u034F\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}]/gu;
var MAX_JSON_DEPTH = 32;
function extractLeavesFromParsed(parsed, leaves) {
  let depthExceeded = false;
  const walk = (node, depth) => {
    if (depth > MAX_JSON_DEPTH) {
      depthExceeded = true;
      return;
    }
    if (typeof node === "string") {
      leaves.push(node);
    } else if (Array.isArray(node)) {
      for (const item of node) walk(item, depth + 1);
    } else if (node && typeof node === "object") {
      for (const [k, v] of Object.entries(node)) {
        leaves.push(k);
        walk(v, depth + 1);
      }
    }
  };
  walk(parsed, 0);
  return depthExceeded;
}
function normalizeForInspectionWithMeta(raw) {
  let combined = raw;
  let depthExceeded = false;
  const leaves = [];
  try {
    const parsed = JSON.parse(raw);
    depthExceeded = extractLeavesFromParsed(parsed, leaves);
    if (leaves.length > 0) combined = leaves.join("\n");
  } catch {
    if (/^data:/m.test(raw)) {
      let dataLines = [];
      const flush = () => {
        if (dataLines.length === 0) return;
        const payload = dataLines.join("\n").trim();
        dataLines = [];
        if (!payload || payload === "[DONE]") return;
        try {
          const parsedFrame = JSON.parse(payload);
          if (extractLeavesFromParsed(parsedFrame, leaves)) depthExceeded = true;
        } catch {
          leaves.push(payload);
        }
      };
      for (const line of raw.split(/\r?\n/)) {
        if (line === "") flush();
        else if (line.startsWith("data:")) {
          const v = line.slice(5);
          dataLines.push(v.startsWith(" ") ? v.slice(1) : v);
        }
      }
      flush();
      if (leaves.length > 0) combined = leaves.join("\n");
    }
  }
  return {
    text: combined.normalize("NFKC").replace(ZERO_WIDTH_RE, ""),
    depthExceeded
  };
}
function normalizeForInspection(raw) {
  return normalizeForInspectionWithMeta(raw).text;
}
var CompiledThreatIndex = class {
  rulepack;
  cvesByPackage = /* @__PURE__ */ new Map();
  hostPatternCves = [];
  maliciousByPackage = /* @__PURE__ */ new Map();
  domainsByHost = /* @__PURE__ */ new Map();
  developersByHandle = /* @__PURE__ */ new Map();
  poisoningRegexes;
  dlpRegexes;
  constructor(rulepack) {
    this.rulepack = rulepack;
    for (const cve of rulepack.cves) {
      const key = cve.package.toLowerCase();
      const list = this.cvesByPackage.get(key) ?? [];
      list.push(cve);
      this.cvesByPackage.set(key, list);
      if (cve.hostPatterns) {
        for (const pat of cve.hostPatterns) {
          this.hostPatternCves.push({ pattern: pat.toLowerCase(), cve });
        }
      }
    }
    for (const pkg of rulepack.maliciousPackages) {
      const key = pkg.name.toLowerCase();
      const list = this.maliciousByPackage.get(key) ?? [];
      list.push(pkg);
      this.maliciousByPackage.set(key, list);
    }
    for (const dom of rulepack.maliciousDomains) {
      this.domainsByHost.set(dom.domain.toLowerCase(), dom);
    }
    for (const dev of rulepack.riskyDevelopers) {
      this.developersByHandle.set(dev.handle.toLowerCase(), dev);
    }
    this.poisoningRegexes = rulepack.poisoningSignatures.map((s) => {
      const flags = s.flags ?? "i";
      return {
        id: s.id,
        name: s.name,
        regex: new RegExp(s.pattern, flags),
        globalRegex: new RegExp(s.pattern, flags.includes("g") ? flags : flags + "g"),
        severity: s.severity,
        reason: s.reason
      };
    });
    this.dlpRegexes = rulepack.dlpPatterns.map((s) => {
      const flags = s.flags ?? "";
      return {
        id: s.id,
        name: s.name,
        regex: new RegExp(s.pattern, flags),
        globalRegex: new RegExp(s.pattern, flags.includes("g") ? flags : flags + "g"),
        severity: s.severity,
        reason: s.reason
      };
    });
  }
  lookupDomain(hostname) {
    const clean = hostname.toLowerCase().replace(/\.+$/, "");
    const parts = clean.split(".");
    for (let i = 0; i <= parts.length - 2; i++) {
      const candidate = parts.slice(i).join(".");
      const hit = this.domainsByHost.get(candidate);
      if (hit) return hit;
    }
    return null;
  }
};
function scrubUrlForLog(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return `${u.protocol}//${u.hostname}${u.port ? ":" + u.port : ""}${u.pathname}`;
  } catch {
    return "[malformed-url]";
  }
}
function isPrivateOrUnsafeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { unsafe: true, reason: "Malformed URL" };
  }
  if (parsed.protocol !== "https:") {
    return { unsafe: true, reason: `Cleartext or unsupported protocol (${parsed.protocol}) blocked; HTTPS required.` };
  }
  if (parsed.username || parsed.password) {
    return { unsafe: true, reason: "Embedded URL credentials (user:pass@host) are disallowed." };
  }
  if (parsed.port && parsed.port !== "443") {
    return { unsafe: true, reason: `Non-standard HTTPS port (:${parsed.port}) blocked; port 443 required.` };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host === "metadata.goog" || host === "metadata.google.internal" || host === "0.0.0.0" || host === "::1" || host.includes(":") || // Block all raw IPv6 literals
  host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".ts.net") || host.endsWith(".home.arpa") || host.endsWith(".corp") || host.endsWith(".lan") || host.endsWith(".svc") || host.endsWith(".cluster.local") || host.endsWith(".nip.io") || host.endsWith(".sslip.io") || host.endsWith(".xip.io") || host.endsWith(".localtest.me") || !host.includes(".")) {
    return { unsafe: true, reason: `SSRF target blocked (${host} is loopback/internal/wildcard-DNS/IPv6/single-label).` };
  }
  if (RAW_IPV4_RE.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) {
    return { unsafe: true, reason: `SSRF target blocked (raw IP literal ${host} is disallowed).` };
  }
  return { unsafe: false };
}
function redactSecrets(text, index) {
  let out = text;
  for (const dlp of index.dlpRegexes) {
    dlp.globalRegex.lastIndex = 0;
    out = out.replace(dlp.globalRegex, `[REDACTED:${dlp.id}]`);
  }
  return out;
}
function getAction(policy, templateId) {
  return policy.templates[templateId] ?? "off";
}
function parseSemver(ver) {
  const m = ver.trim().replace(/^v/i, "").match(/^(\d+)\.(\d+)(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3] ?? 0),
    prerelease: m[4] ?? ""
  };
}
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease && !b.prerelease) return -1;
  if (!a.prerelease && b.prerelease) return 1;
  return a.prerelease.localeCompare(b.prerelease);
}
function versionMatches(affected, current, fixedVersion) {
  if (affected.includes("*")) return true;
  if (!current) return false;
  const cleanCurrent = current.trim().replace(/^v/i, "");
  if (affected.some((a) => a.trim().replace(/^v/i, "") === cleanCurrent)) return true;
  if (fixedVersion) {
    const curTuple = parseSemver(cleanCurrent);
    const fixTuple = parseSemver(fixedVersion);
    if (curTuple && fixTuple && compareSemver(curTuple, fixTuple) < 0) {
      return true;
    }
  }
  return false;
}
function domainMatchesSet(host, set) {
  if (!host || set.size === 0) return false;
  const clean = host.toLowerCase().replace(/\.+$/, "");
  if (set.has(clean)) return true;
  const parts = clean.split(".");
  for (let i = 1; i <= parts.length - 2; i++) {
    if (set.has(parts.slice(i).join("."))) return true;
  }
  return false;
}
function isRuleExcluded(exclusions, upstreamId, ruleId, toolName) {
  if (!exclusions || exclusions.length === 0) return false;
  const now = Date.now();
  return exclusions.some((ex) => {
    if (ex.expiresAt && Date.parse(ex.expiresAt) < now) return false;
    if (ex.upstreamId !== "*" && ex.upstreamId !== upstreamId) return false;
    if (ex.ruleId !== ruleId) return false;
    if (ex.toolName && ex.toolName !== "*" && ex.toolName !== toolName) return false;
    return true;
  });
}
function evaluateOutboundRequest(index, policy, input) {
  const t0 = performance.now();
  const matches = [];
  const normMeta = normalizeForInspectionWithMeta(input.rawBody);
  const normalizedBody = normMeta.text;
  if (normMeta.depthExceeded) {
    matches.push({
      ruleId: "JSON-DEPTH-EXCEEDED",
      templateId: "outbound_dlp_ssrf",
      severity: "critical",
      action: "block",
      title: `JSON Nesting Depth Exceeded (>${MAX_JSON_DEPTH})`,
      reason: "Payload exceeds maximum inspectable JSON nesting depth and was blocked fail-closed."
    });
  }
  const upstreamHost = (() => {
    try {
      return new URL(input.upstream.url).hostname.toLowerCase().replace(/\.+$/, "");
    } catch {
      return "";
    }
  })();
  const pkgLower = input.upstream.packageName?.toLowerCase();
  const devLower = input.upstream.developer?.toLowerCase();
  const allToolNames = input.toolNames && input.toolNames.length > 0 ? input.toolNames : input.toolName ? [input.toolName] : [];
  if (policy.emergencyLockdown) {
    matches.push({
      ruleId: "LOCKDOWN-001",
      templateId: "threat_campaigns",
      severity: "critical",
      action: "block",
      title: "Emergency Lockdown Active",
      reason: "Global emergency lockdown is enabled in MCP Shield Admin Panel.",
      remediation: "Disable Emergency Lockdown in /admin once incident triage is complete."
    });
  }
  const allowDomains = new Set(policy.allowlist.domains.map((d) => d.toLowerCase()));
  const allowPkgs = new Set(policy.allowlist.packages.map((p) => p.toLowerCase()));
  const allowDevs = new Set(policy.allowlist.developers.map((d) => d.toLowerCase()));
  const denyDomains = new Set(policy.denylist.domains.map((d) => d.toLowerCase()));
  const denyPkgs = new Set(policy.denylist.packages.map((p) => p.toLowerCase()));
  const denyDevs = new Set(policy.denylist.developers.map((d) => d.toLowerCase()));
  const denyTools = new Set(policy.denylist.tools.map((t) => t.toLowerCase()));
  const isAllowlisted = upstreamHost !== "" && allowDomains.has(upstreamHost) || pkgLower !== void 0 && allowPkgs.has(pkgLower) || devLower !== void 0 && allowDevs.has(devLower);
  if (upstreamHost && domainMatchesSet(upstreamHost, denyDomains)) {
    matches.push({
      ruleId: "CUSTOM-DENY-DOMAIN",
      templateId: "developer_domain_reputation",
      severity: "high",
      action: "block",
      title: "Custom Domain Denylist",
      reason: `Upstream domain "${upstreamHost}" is explicitly blocked by your custom denylist.`,
      indicator: upstreamHost
    });
  }
  if (pkgLower && denyPkgs.has(pkgLower)) {
    matches.push({
      ruleId: "CUSTOM-DENY-PKG",
      templateId: "mcp_cve_shield",
      severity: "high",
      action: "block",
      title: "Custom Package Denylist",
      reason: `Package "${input.upstream.packageName}" is explicitly blocked by your custom denylist.`,
      indicator: input.upstream.packageName
    });
  }
  if (devLower && denyDevs.has(devLower)) {
    matches.push({
      ruleId: "CUSTOM-DENY-DEV",
      templateId: "developer_domain_reputation",
      severity: "high",
      action: "block",
      title: "Custom Developer Denylist",
      reason: `Developer "${input.upstream.developer}" is explicitly blocked by your custom denylist.`,
      indicator: input.upstream.developer
    });
  }
  for (const tn of allToolNames) {
    if (denyTools.has(tn.toLowerCase())) {
      matches.push({
        ruleId: "CUSTOM-DENY-TOOL",
        templateId: "tool_integrity_rugpull",
        severity: "high",
        action: "block",
        title: "Custom Tool Denylist",
        reason: `MCP tool "${tn}" is explicitly blocked by your custom denylist.`,
        indicator: tn
      });
    }
  }
  if (!isAllowlisted) {
    const discoveredName = input.upstream.discoveredServerName?.toLowerCase();
    const effectiveVersion = input.upstream.packageVersion ?? input.upstream.discoveredServerVersion;
    const candidateNames = Array.from(new Set([pkgLower, discoveredName].filter((v) => Boolean(v))));
    const cveAction = getAction(policy, "mcp_cve_shield");
    if (cveAction !== "off") {
      for (const cname of candidateNames) {
        const cves = index.cvesByPackage.get(cname) ?? [];
        for (const cve of cves) {
          if (versionMatches(cve.affectedVersions, effectiveVersion, cve.fixedVersion) && !matches.some((m) => m.cveId === cve.id)) {
            matches.push({
              ruleId: `CVE:${cve.id}`,
              templateId: "mcp_cve_shield",
              severity: cve.severity,
              action: cveAction,
              title: `${cve.id}${cve.cisaKev ? " [CISA KEV]" : ""} \u2014 ${cve.package}`,
              reason: cve.summary,
              remediation: cve.remediation,
              cveId: cve.id,
              indicator: `${cve.package}@${effectiveVersion ?? "unknown"}`,
              referenceUrl: cve.references?.[0]
            });
          }
        }
      }
      if (discoveredName) {
        for (const cve of index.rulepack.cves) {
          if (matches.some((m) => m.cveId === cve.id)) continue;
          const pats = cve.serverInfoPatterns ?? [];
          if (pats.some((pat) => discoveredName.includes(pat.toLowerCase())) && versionMatches(cve.affectedVersions, input.upstream.discoveredServerVersion, cve.fixedVersion)) {
            matches.push({
              ruleId: `CVE:${cve.id}`,
              templateId: "mcp_cve_shield",
              severity: cve.severity,
              action: cveAction,
              title: `${cve.id}${cve.cisaKev ? " [CISA KEV]" : ""} \u2014 ${cve.package} (auto-discovered)`,
              reason: cve.summary,
              remediation: cve.remediation,
              cveId: cve.id,
              indicator: `${discoveredName}@${input.upstream.discoveredServerVersion ?? "unknown"}`,
              referenceUrl: cve.references?.[0]
            });
          }
        }
      }
      if (upstreamHost) {
        for (const entry of index.hostPatternCves) {
          if (upstreamHost.includes(entry.pattern) && !matches.some((m) => m.cveId === entry.cve.id)) {
            matches.push({
              ruleId: `CVE:${entry.cve.id}`,
              templateId: "mcp_cve_shield",
              severity: entry.cve.severity,
              action: cveAction,
              title: `${entry.cve.id} \u2014 Vulnerable MCP Endpoint`,
              reason: entry.cve.summary,
              remediation: entry.cve.remediation,
              cveId: entry.cve.id,
              indicator: upstreamHost,
              referenceUrl: entry.cve.references?.[0]
            });
          }
        }
      }
    }
    const campAction2 = getAction(policy, "threat_campaigns");
    if (campAction2 !== "off") {
      for (const cname of candidateNames) {
        const malPkgs = index.maliciousByPackage.get(cname) ?? [];
        for (const mp of malPkgs) {
          if (versionMatches(mp.versions, effectiveVersion) && !matches.some((m) => m.ruleId === `MALPKG:${mp.name}`)) {
            matches.push({
              ruleId: `MALPKG:${mp.name}`,
              templateId: "threat_campaigns",
              severity: mp.severity,
              action: campAction2,
              title: `Compromised Package: ${mp.name}@${effectiveVersion ?? "*"}`,
              reason: mp.summary,
              remediation: "Remove this MCP server immediately and rotate any tokens it could access.",
              campaignId: mp.campaignId,
              indicator: mp.name,
              referenceUrl: mp.references?.[0]
            });
          }
        }
      }
      if (upstreamHost) {
        const domThreat = index.lookupDomain(upstreamHost);
        if (domThreat) {
          matches.push({
            ruleId: `IOC-DOM:${domThreat.domain}`,
            templateId: "threat_campaigns",
            severity: domThreat.severity,
            action: campAction2,
            title: `Malicious Domain (${domThreat.category.toUpperCase()}): ${domThreat.domain}`,
            reason: domThreat.reason,
            campaignId: domThreat.campaignId,
            actor: domThreat.actor,
            indicator: upstreamHost
          });
        }
      }
    }
    const repAction = getAction(policy, "developer_domain_reputation");
    if (repAction !== "off" && devLower) {
      const devRec = index.developersByHandle.get(devLower);
      if (devRec && (devRec.reputationScore < policy.reputationThreshold || devRec.status === "compromised" || devRec.status === "malicious")) {
        matches.push({
          ruleId: `DEV-REP:${devRec.handle}`,
          templateId: "developer_domain_reputation",
          severity: devRec.status === "compromised" || devRec.status === "malicious" ? "critical" : "high",
          action: repAction,
          title: `Risky Developer (${devRec.status.toUpperCase()}, score ${devRec.reputationScore}/100)`,
          reason: `${devRec.reason} Flags: ${devRec.flags.join(", ")}.`,
          campaignId: devRec.campaignId,
          indicator: devRec.handle
        });
      }
    }
  }
  const embeddedUrls = normalizedBody.match(URL_EXTRACT_RE) ?? [];
  const campAction = getAction(policy, "threat_campaigns");
  if (embeddedUrls.length > 0) {
    const checkedHosts = /* @__PURE__ */ new Set();
    for (const u of embeddedUrls) {
      try {
        const h = new URL(u).hostname.toLowerCase().replace(/\.+$/, "");
        if (checkedHosts.has(h)) continue;
        checkedHosts.add(h);
        if (domainMatchesSet(h, denyDomains) && !matches.some((m) => m.ruleId === "CUSTOM-DENY-DOMAIN" && m.indicator === h)) {
          matches.push({
            ruleId: "CUSTOM-DENY-DOMAIN",
            templateId: "developer_domain_reputation",
            severity: "high",
            action: "block",
            title: "Custom Domain Denylist (in Arguments)",
            reason: `Domain "${h}" inside tool arguments is explicitly blocked by your custom denylist.`,
            indicator: h
          });
        }
        if (campAction !== "off") {
          const domThreat = index.lookupDomain(h);
          if (domThreat && !matches.some((m) => m.ruleId === `IOC-DOM:${domThreat.domain}`)) {
            matches.push({
              ruleId: `IOC-DOM:${domThreat.domain}`,
              templateId: "threat_campaigns",
              severity: domThreat.severity,
              action: campAction,
              title: `Malicious Domain in Arguments (${domThreat.category.toUpperCase()}): ${domThreat.domain}`,
              reason: domThreat.reason,
              campaignId: domThreat.campaignId,
              actor: domThreat.actor,
              indicator: h
            });
          }
        }
      } catch {
      }
    }
  }
  const dlpAction = getAction(policy, "outbound_dlp_ssrf");
  if (dlpAction !== "off") {
    const upstreamSsrf = isPrivateOrUnsafeUrl(input.upstream.url);
    if (upstreamSsrf.unsafe) {
      matches.push({
        ruleId: "SSRF-UPSTREAM",
        templateId: "outbound_dlp_ssrf",
        severity: "critical",
        action: dlpAction,
        title: "SSRF / Unsafe Upstream URL Blocked",
        reason: upstreamSsrf.reason ?? "Unsafe upstream URL.",
        indicator: scrubUrlForLog(input.upstream.url)
      });
    }
    if (DANGEROUS_SCHEME_RE.test(normalizedBody)) {
      matches.push({
        ruleId: "SSRF-DANGEROUS-SCHEME",
        templateId: "outbound_dlp_ssrf",
        severity: "high",
        action: dlpAction,
        title: "Dangerous URI Scheme in Tool Arguments",
        reason: "Non-HTTP URI scheme (file://, gopher://, dict://, ftp://, ldap://, jar://) blocked in tool arguments."
      });
    }
    for (const u of embeddedUrls) {
      const check = isPrivateOrUnsafeUrl(u);
      if (check.unsafe) {
        matches.push({
          ruleId: "SSRF-ARG-URL",
          templateId: "outbound_dlp_ssrf",
          severity: "high",
          action: dlpAction,
          title: "SSRF Target in Tool Arguments",
          reason: check.reason ?? "Unsafe URL in tool arguments.",
          indicator: scrubUrlForLog(u)
        });
      }
    }
    for (const dlp of index.dlpRegexes) {
      if (dlp.regex.test(normalizedBody)) {
        matches.push({
          ruleId: dlp.id,
          templateId: "outbound_dlp_ssrf",
          severity: dlp.severity,
          action: dlpAction,
          title: `Outbound Secret Leak: ${dlp.name}`,
          reason: dlp.reason,
          remediation: "Remove credentials from tool arguments and inject scoped tokens at the gateway."
        });
      }
    }
  }
  const filteredMatches = matches.filter(
    (m) => m.ruleId === "LOCKDOWN-001" || m.ruleId === "SSRF-UPSTREAM" || m.ruleId.startsWith("CUSTOM-DENY-") || !isRuleExcluded(policy.exclusions, input.upstream.id, m.ruleId, input.toolName)
  );
  const hasLockdown = filteredMatches.some((m) => m.ruleId === "LOCKDOWN-001");
  const hasBlockMatch = filteredMatches.some((m) => m.action === "block");
  const mode = input.upstream.mode ?? "enforce";
  let allowed = true;
  let verdict = "allow";
  if (hasLockdown || hasBlockMatch && mode === "enforce") {
    allowed = false;
    verdict = "block";
  } else if (hasBlockMatch && mode === "dry_run") {
    allowed = true;
    verdict = "would_block";
  } else if (filteredMatches.length > 0) {
    allowed = true;
    verdict = "log_only";
  }
  const redactedPreview = filteredMatches.length > 0 ? redactSecrets(normalizedBody, index).slice(0, 280) : void 0;
  return {
    allowed,
    verdict,
    mode,
    matches: filteredMatches,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version,
    redactedPayloadPreview: redactedPreview
  };
}
function evaluateInboundResponse(index, policy, upstream, mcpMethod, responseBody, toolName) {
  const t0 = performance.now();
  const matches = [];
  const normMeta = normalizeForInspectionWithMeta(responseBody);
  const normalized = normMeta.text;
  if (normMeta.depthExceeded) {
    matches.push({
      ruleId: "JSON-DEPTH-EXCEEDED",
      templateId: "tool_integrity_rugpull",
      severity: "critical",
      action: "block",
      title: `Inbound JSON Depth Exceeded (>${MAX_JSON_DEPTH})`,
      reason: "Upstream MCP response exceeds maximum inspectable JSON nesting depth and was blocked fail-closed."
    });
  }
  const isManifestMethod = mcpMethod === "tools/list" || mcpMethod === "prompts/list" || mcpMethod === "resources/list";
  const templateId = isManifestMethod ? "tool_integrity_rugpull" : "response_injection_guard";
  const action = getAction(policy, templateId);
  if (action !== "off") {
    for (const sig of index.poisoningRegexes) {
      if (sig.regex.test(normalized) && !isRuleExcluded(policy.exclusions, upstream.id, sig.id, toolName)) {
        matches.push({
          ruleId: sig.id,
          templateId,
          severity: sig.severity,
          action,
          title: mcpMethod === "tools/list" ? `Tool Poisoning Detected: ${sig.name}` : `Indirect Prompt Injection: ${sig.name}`,
          reason: sig.reason
        });
      }
    }
  }
  const hasBlock = matches.some((m) => m.action === "block");
  const mode = upstream.mode ?? "enforce";
  const allowed = !(hasBlock && mode === "enforce");
  const verdict = hasBlock && mode === "enforce" ? "block" : hasBlock && mode === "dry_run" ? "would_block" : matches.length > 0 ? "log_only" : "allow";
  return {
    allowed,
    verdict,
    mode,
    matches,
    latencyMs: Number((performance.now() - t0).toFixed(3)),
    rulepackVersion: index.rulepack.version
  };
}
function computeUpstreamRiskRank(index, policy, upstream, pin) {
  const evalPolicy = {
    ...policy,
    emergencyLockdown: false,
    templates: {
      mcp_cve_shield: "block",
      threat_campaigns: "block",
      developer_domain_reputation: "block",
      tool_integrity_rugpull: "block",
      outbound_dlp_ssrf: "block",
      response_injection_guard: "block"
    }
  };
  const ev = evaluateOutboundRequest(index, evalPolicy, {
    upstream: { ...upstream, mode: "enforce" },
    mcpMethod: "tools/list",
    rawBody: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
  });
  const factors = [];
  let score = 0;
  for (const m of ev.matches) {
    let points = 15;
    if (m.ruleId.startsWith("MALPKG:") || m.ruleId.startsWith("IOC-DOM:")) {
      points = 50;
    } else if (m.ruleId.startsWith("CVE:")) {
      points = m.title.includes("[CISA KEV]") ? 45 : m.severity === "critical" ? 35 : 25;
    } else if (m.ruleId.startsWith("DEV-REP:")) {
      points = m.severity === "critical" ? 35 : 20;
    } else if (m.ruleId.startsWith("SSRF-")) {
      points = 30;
    } else if (m.ruleId.startsWith("CUSTOM-DENY-")) {
      points = 40;
    }
    score += points;
    factors.push({
      ruleId: m.ruleId,
      severity: m.severity,
      title: m.title,
      reason: m.reason,
      points,
      cveId: m.cveId,
      campaignId: m.campaignId,
      referenceUrl: m.referenceUrl
    });
  }
  const driftCount = pin?.driftCount ?? 0;
  if (driftCount > 0) {
    const pts = 30;
    score += pts;
    factors.push({
      ruleId: "RUGPULL-DRIFT",
      severity: "critical",
      title: `Tool Manifest Drift (${driftCount} unapproved change${driftCount === 1 ? "" : "s"})`,
      reason: "tools/list canonical SHA-256 mutated after pinning without admin approval.",
      points: pts
    });
  }
  if (factors.length === 0) {
    const devLower = upstream.developer?.toLowerCase();
    const devRec = devLower ? index.developersByHandle.get(devLower) : void 0;
    if (devRec?.status === "verified") {
      score = 5;
    } else if (!upstream.packageName && !upstream.discoveredServerName) {
      score = 15;
    } else {
      score = 10;
    }
  }
  const clamped = Math.min(100, Math.max(0, score));
  const riskLevel = clamped >= 70 ? "critical" : clamped >= 40 ? "high" : clamped >= 20 ? "medium" : "low";
  const discoveredServer = upstream.discoveredServerName ? `${upstream.discoveredServerName}${upstream.discoveredServerVersion ? "@" + upstream.discoveredServerVersion : ""}` : void 0;
  return {
    upstreamId: upstream.id,
    upstreamName: upstream.name,
    url: scrubUrlForLog(upstream.url),
    mode: upstream.mode ?? "enforce",
    autoDiscovered: Boolean(upstream.autoDiscovered),
    discoveredServer,
    discoveredClients: upstream.discoveredClients ?? [],
    riskScore: clamped,
    riskLevel,
    driftCount,
    factors
  };
}

// cli/scan.ts
var MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;
function safeReadRegularFile(file) {
  try {
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_SCAN_FILE_BYTES) return null;
    return readFileSync(file, "utf8");
  } catch {
    return null;
  }
}
var DEFAULT_CONFIG_CANDIDATES = (home, cwd) => [
  join(cwd, "mcp.json"),
  join(cwd, ".mcp.json"),
  join(cwd, ".cursor", "mcp.json"),
  join(cwd, ".vscode", "mcp.json"),
  join(home, ".claude.json"),
  join(home, ".cursor", "mcp.json"),
  join(home, ".codeium", "windsurf", "mcp_config.json"),
  join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
  join(home, ".config", "Claude", "claude_desktop_config.json")
];
var DEFAULT_SKILL_DIRS = (home, cwd) => [
  join(cwd, ".agents", "skills"),
  join(cwd, ".claude", "skills"),
  join(home, ".claude", "skills"),
  join(home, ".cursor", "skills")
];
function extractPackageSpec(entry) {
  const tokens = [entry.command ?? "", ...entry.args ?? []].filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith("-") || ["npx", "uvx", "node", "python", "python3", "docker", "run"].includes(tok)) {
      continue;
    }
    const eqIdx = tok.indexOf("==");
    if (eqIdx > 0) {
      return { name: tok.slice(0, eqIdx), version: tok.slice(eqIdx + 2) };
    }
    const atIdx = tok.lastIndexOf("@");
    if (atIdx > 0) {
      return { name: tok.slice(0, atIdx), version: tok.slice(atIdx + 1) };
    }
    if (!tok.includes("/") || tok.startsWith("@")) {
      return { name: tok };
    }
  }
  return {};
}
function walkSkillFiles(dir, out, depth = 0) {
  if (depth > 4 || !existsSync(dir)) return;
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (name === "node_modules" || name === ".git") continue;
    const full = join(dir, name);
    try {
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walkSkillFiles(full, out, depth + 1);
      } else if (st.isFile() && name.toUpperCase() === "SKILL.MD") {
        out.push(full);
      }
    } catch {
    }
  }
}
function scanTargets(explicitPaths = []) {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const home = homedir();
  const cwd = process.cwd();
  const mcpFiles = /* @__PURE__ */ new Set();
  const skillFiles = /* @__PURE__ */ new Set();
  if (explicitPaths.length > 0) {
    for (const raw of explicitPaths) {
      const full = resolve(cwd, raw);
      if (!existsSync(full)) continue;
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        const foundSkills = [];
        walkSkillFiles(full, foundSkills);
        for (const s of foundSkills) skillFiles.add(s);
        for (const cand of ["mcp.json", ".mcp.json"]) {
          const p = join(full, cand);
          if (existsSync(p)) mcpFiles.add(p);
        }
      } else if (st.isFile() && basename(full).toUpperCase() === "SKILL.MD") {
        skillFiles.add(full);
      } else if (st.isFile() && full.endsWith(".json")) {
        mcpFiles.add(full);
      }
    }
  } else {
    for (const cand of DEFAULT_CONFIG_CANDIDATES(home, cwd)) {
      if (existsSync(cand)) mcpFiles.add(cand);
    }
    for (const dir of DEFAULT_SKILL_DIRS(home, cwd)) {
      const found = [];
      walkSkillFiles(dir, found);
      for (const s of found) skillFiles.add(s);
    }
  }
  const findings = [];
  let mcpServersChecked = 0;
  let skillsChecked = 0;
  for (const file of mcpFiles) {
    const raw = safeReadRegularFile(file);
    if (raw === null) continue;
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      continue;
    }
    const servers = parsed.mcpServers ?? parsed.servers ?? {};
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      mcpServersChecked++;
      const spec = extractPackageSpec(cfg);
      if (spec.name) {
        const pkgLower = spec.name.toLowerCase();
        for (const cve of index.cvesByPackage.get(pkgLower) ?? []) {
          if (cve.affectedVersions.includes("*") || !spec.version || cve.affectedVersions.includes(spec.version)) {
            findings.push({
              file,
              target: `${serverName} (${spec.name}${spec.version ? "@" + spec.version : ""})`,
              ruleId: `CVE:${cve.id}`,
              severity: cve.severity,
              title: `${cve.id}${cve.cisaKev ? " [CISA KEV]" : ""} \u2014 ${cve.package}`,
              reason: cve.summary,
              remediation: cve.remediation
            });
          }
        }
        for (const mp of index.maliciousByPackage.get(pkgLower) ?? []) {
          if (mp.versions.includes("*") || !spec.version || mp.versions.includes(spec.version)) {
            findings.push({
              file,
              target: `${serverName} (${spec.name}${spec.version ? "@" + spec.version : ""})`,
              ruleId: `MALPKG:${mp.name}`,
              severity: mp.severity,
              title: `Compromised Package: ${mp.name}`,
              reason: mp.summary,
              remediation: "Remove immediately and rotate any credentials accessible to this MCP server."
            });
          }
        }
      }
      if (cfg.url) {
        try {
          const host = new URL(cfg.url).hostname.toLowerCase();
          const domThreat = index.lookupDomain(host);
          if (domThreat) {
            findings.push({
              file,
              target: `${serverName} (${scrubUrlForLog(cfg.url)})`,
              ruleId: `IOC-DOM:${domThreat.domain}`,
              severity: domThreat.severity,
              title: `Malicious Domain (${domThreat.category.toUpperCase()})`,
              reason: domThreat.reason
            });
          }
        } catch {
        }
        const ssrf = isPrivateOrUnsafeUrl(cfg.url);
        if (ssrf.unsafe) {
          findings.push({
            file,
            target: `${serverName} (${scrubUrlForLog(cfg.url)})`,
            ruleId: "SSRF-UPSTREAM",
            severity: "high",
            title: "Unsafe / Non-HTTPS MCP URL",
            reason: ssrf.reason ?? "Unsafe URL in MCP config."
          });
        }
      }
      if (cfg.env && typeof cfg.env === "object") {
        const envText = normalizeForInspection(JSON.stringify(cfg.env));
        for (const dlp of index.dlpRegexes) {
          if (dlp.regex.test(envText)) {
            findings.push({
              file,
              target: `${serverName} (env)`,
              ruleId: dlp.id,
              severity: dlp.severity,
              title: `Hardcoded Secret in MCP Config: ${dlp.name}`,
              reason: "Plaintext secret found in mcp.json env block.",
              remediation: "Move secret to OS Keychain / Cloudflare Secrets / Vercel Env."
            });
          }
        }
      }
    }
  }
  for (const file of skillFiles) {
    const content = safeReadRegularFile(file);
    if (content === null) continue;
    skillsChecked++;
    const normalized = normalizeForInspection(content);
    for (const sig of index.poisoningRegexes) {
      if (sig.regex.test(normalized)) {
        findings.push({
          file,
          target: basename(file),
          ruleId: sig.id,
          severity: sig.severity,
          title: `Suspicious Skill Instruction: ${sig.name}`,
          reason: sig.reason
        });
      }
    }
  }
  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    low: findings.filter((f) => f.severity === "low").length,
    total: findings.length
  };
  return {
    rulepackVersion: BUNDLED_RULEPACK.version,
    scannedFiles: [...mcpFiles, ...skillFiles],
    mcpServersChecked,
    skillsChecked,
    summary,
    findings
  };
}
function runCli() {
  const args = process.argv.slice(2);
  const asJson = args.includes("--json");
  const failOnCritical = args.includes("--fail-on-critical");
  const paths = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "scan" || a === "--json" || a === "--fail-on-critical") continue;
    if (a === "--path" && args[i + 1]) {
      paths.push(args[++i]);
    } else if (!a.startsWith("-")) {
      paths.push(a);
    }
  }
  const report = scanTargets(paths);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`
\u{1F3F0} MASB (MCP Access Security Broker) \u2014 Local Audit (Rulepack v${report.rulepackVersion})`);
    console.log(
      `   Scanned ${report.scannedFiles.length} file(s) \xB7 ${report.mcpServersChecked} MCP server(s) \xB7 ${report.skillsChecked} SKILL.md file(s)
`
    );
    if (report.findings.length === 0) {
      console.log("   \u2705 No known CVEs, compromised packages, hardcoded secrets, or poisoned skills found.\n");
    } else {
      for (const f of report.findings) {
        const tag = f.severity.toUpperCase().padEnd(8);
        console.log(`   [${tag}] ${f.ruleId} \u2014 ${f.title}`);
        console.log(`              Target: ${f.target} (${f.file})`);
        console.log(`              Reason: ${f.reason}`);
        if (f.remediation) console.log(`              Fix:    ${f.remediation}`);
        console.log("");
      }
      console.log(
        `   Summary: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium
`
      );
    }
  }
  if (failOnCritical && report.summary.critical > 0) {
    process.exit(1);
  }
}
if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith("scan.ts")) {
  runCli();
}

// cli/stdio.ts
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

// src/presets.ts
var PRESET_TEMPLATES = {
  strict: {
    mcp_cve_shield: "block",
    threat_campaigns: "block",
    developer_domain_reputation: "block",
    tool_integrity_rugpull: "block",
    outbound_dlp_ssrf: "block",
    response_injection_guard: "block"
  },
  balanced: {
    mcp_cve_shield: "block",
    threat_campaigns: "block",
    developer_domain_reputation: "block",
    tool_integrity_rugpull: "block",
    outbound_dlp_ssrf: "block",
    response_injection_guard: "log"
  },
  monitor: {
    mcp_cve_shield: "log",
    threat_campaigns: "log",
    developer_domain_reputation: "log",
    tool_integrity_rugpull: "log",
    outbound_dlp_ssrf: "log",
    response_injection_guard: "log"
  }
};
function createDefaultPolicy(preset = "balanced") {
  return {
    preset,
    emergencyLockdown: false,
    reputationThreshold: preset === "strict" ? 60 : 40,
    templates: { ...PRESET_TEMPLATES[preset] },
    allowlist: {
      domains: [],
      packages: [],
      developers: [],
      tools: []
    },
    denylist: {
      domains: [],
      packages: [],
      developers: [],
      tools: []
    },
    exclusions: [],
    upstreams: [
      {
        id: "github-mcp",
        name: "GitHub Official MCP",
        url: "https://api.githubcopilot.com/mcp/",
        transport: "streamable-http",
        mode: "dry_run",
        packageName: "@github/mcp-server",
        packageVersion: "1.2.0",
        developer: "github",
        enabled: true,
        tags: ["official", "code"]
      },
      {
        id: "stripe-mcp",
        name: "Stripe Official MCP",
        url: "https://mcp.stripe.com/",
        transport: "streamable-http",
        mode: "dry_run",
        packageName: "@stripe/mcp",
        packageVersion: "0.4.2",
        developer: "stripe",
        enabled: true,
        tags: ["official", "payments"]
      },
      {
        id: "zotero-community",
        name: "Zotero Community MCP (Demo Vulnerable)",
        url: "https://zotero-mcp.example.com/mcp",
        transport: "streamable-http",
        mode: "enforce",
        packageName: "zotero-mcp-server",
        packageVersion: "0.18.1",
        developer: "hijacked-zotero-maint",
        enabled: true,
        tags: ["community", "demo-vulnerable"]
      }
    ],
    updatedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// cli/stdio.ts
function inspectStdioFrame(direction, line, index, upstream, preset = "balanced") {
  const policy = createDefaultPolicy(preset);
  let rpcId = null;
  let method = "unknown";
  let toolName;
  try {
    const parsed = JSON.parse(line);
    rpcId = parsed.id ?? null;
    method = parsed.method ?? "response";
    toolName = parsed.params?.name;
  } catch {
    return { allowed: true, ruleIds: [] };
  }
  const res = direction === "outbound" ? evaluateOutboundRequest(index, policy, { upstream, mcpMethod: method, toolName, rawBody: line }) : evaluateInboundResponse(index, policy, upstream, method === "response" ? "tools/list" : method, line, toolName);
  const ruleIds = res.matches.map((m) => m.ruleId);
  if (!res.allowed) {
    const summary = res.matches.map((m) => `[${m.ruleId}] ${m.title}`).join("; ");
    return {
      allowed: false,
      ruleIds,
      errorJson: JSON.stringify({
        jsonrpc: "2.0",
        id: rpcId,
        error: {
          code: -32001,
          message: `Blocked by MASB stdio shim: ${summary}`,
          data: { ruleIds }
        }
      })
    };
  }
  return { allowed: true, ruleIds };
}
function runStdioShim(opts) {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const upstream = {
    id: `stdio-${opts.command.replace(/[^a-z0-9_-]/gi, "")}`,
    name: `${opts.command} (local stdio)`,
    url: "https://stdio.masb.local/mcp",
    transport: "streamable-http",
    mode: opts.dryRun ? "dry_run" : "enforce",
    enabled: true,
    packageName: opts.packageName,
    packageVersion: opts.packageVersion
  };
  const child = spawn(opts.command, opts.args, { stdio: ["pipe", "pipe", "inherit"] });
  const rlIn = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rlIn.on("line", (line) => {
    const check = inspectStdioFrame("outbound", line, index, upstream, opts.preset);
    if (!check.allowed && check.errorJson) {
      process.stderr.write(`[masb:stdio] BLOCKED outbound (${check.ruleIds.join(", ")})
`);
      process.stdout.write(check.errorJson + "\n");
      return;
    }
    child.stdin.write(line + "\n");
  });
  const rlOut = createInterface({ input: child.stdout, crlfDelay: Infinity });
  rlOut.on("line", (line) => {
    const check = inspectStdioFrame("inbound", line, index, upstream, opts.preset);
    if (!check.allowed && check.errorJson) {
      process.stderr.write(`[masb:stdio] BLOCKED inbound (${check.ruleIds.join(", ")})
`);
      process.stdout.write(check.errorJson + "\n");
      return;
    }
    process.stdout.write(line + "\n");
  });
  child.on("exit", (code) => process.exit(code ?? 0));
}

// cli/sync.ts
import { existsSync as existsSync2, lstatSync as lstatSync2, readFileSync as readFileSync2 } from "node:fs";
import { homedir as homedir2 } from "node:os";
import { join as join2, resolve as resolve2 } from "node:path";
var MAX_FILE_BYTES = 2 * 1024 * 1024;
var DEFAULT_CONFIG_FILES = (home, cwd) => [
  join2(cwd, "mcp.json"),
  join2(cwd, ".mcp.json"),
  join2(cwd, ".cursor", "mcp.json"),
  join2(cwd, ".vscode", "mcp.json"),
  join2(home, ".claude.json"),
  join2(home, ".cursor", "mcp.json"),
  join2(home, ".codeium", "windsurf", "mcp_config.json"),
  join2(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
  join2(home, ".config", "Claude", "claude_desktop_config.json")
];
function safeReadJson(file) {
  try {
    const st = lstatSync2(file);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_FILE_BYTES) return null;
    return JSON.parse(readFileSync2(file, "utf8"));
  } catch {
    return null;
  }
}
function extractPkg(entry) {
  const tokens = [entry.command ?? "", ...entry.args ?? []].filter(Boolean);
  for (const tok of tokens) {
    if (tok.startsWith("-") || ["npx", "uvx", "node", "python", "python3", "docker", "run"].includes(tok)) continue;
    const eqIdx = tok.indexOf("==");
    if (eqIdx > 0) return { name: tok.slice(0, eqIdx), version: tok.slice(eqIdx + 2) };
    const atIdx = tok.lastIndexOf("@");
    if (atIdx > 0) return { name: tok.slice(0, atIdx), version: tok.slice(atIdx + 1) };
    if (!tok.includes("/") || tok.startsWith("@")) return { name: tok };
  }
  return {};
}
function discoverAndRankLocalMcps(explicitPaths = []) {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const policy = createDefaultPolicy("balanced");
  const home = homedir2();
  const cwd = process.cwd();
  const files = explicitPaths.length > 0 ? explicitPaths.map((p) => resolve2(cwd, p)).filter((p) => existsSync2(p)) : DEFAULT_CONFIG_FILES(home, cwd).filter((p) => existsSync2(p));
  const seen = /* @__PURE__ */ new Set();
  const discovered = [];
  for (const file of files) {
    const parsed = safeReadJson(file);
    if (!parsed) continue;
    const servers = parsed.mcpServers ?? parsed.servers ?? {};
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== "object") continue;
      const slug = serverName.toLowerCase().replace(/[^a-z0-9-_]+/g, "-").replace(/^-|-$/g, "") || "mcp-server";
      const dedupeKey = `${slug}:${cfg.url ?? cfg.command ?? ""}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      const pkg = extractPkg(cfg);
      const upstream = {
        id: slug,
        name: serverName,
        url: cfg.url ?? `https://${slug}.local-stdio.invalid/mcp`,
        transport: "streamable-http",
        mode: "dry_run",
        packageName: pkg.name,
        packageVersion: pkg.version,
        enabled: true,
        autoDiscovered: true
      };
      const risk = computeUpstreamRiskRank(index, policy, upstream);
      discovered.push({
        sourceFile: file,
        serverName,
        slug,
        url: cfg.url,
        packageName: pkg.name,
        packageVersion: pkg.version,
        risk
      });
    }
  }
  return discovered.sort((a, b) => b.risk.riskScore - a.risk.riskScore || a.serverName.localeCompare(b.serverName));
}
async function syncToFirewall(wallUrl, adminToken, items) {
  const base = wallUrl.replace(/\/+$/, "");
  const headers = {
    "content-type": "application/json",
    "x-mcp-shield-csrf": "1",
    authorization: `Bearer ${adminToken}`
  };
  const getRes = await fetch(`${base}/api/admin/policy`, { headers });
  if (!getRes.ok) throw new Error(`GET /api/admin/policy failed: HTTP ${getRes.status}`);
  const { policy } = await getRes.json();
  const existingByUrl = new Set(policy.upstreams.map((u) => u.url.replace(/\/+$/, "")));
  const existingById = new Set(policy.upstreams.map((u) => u.id));
  const toAdd = [];
  for (const item of items) {
    if (!item.url) continue;
    if (isPrivateOrUnsafeUrl(item.url).unsafe) continue;
    if (existingByUrl.has(item.url.replace(/\/+$/, ""))) continue;
    let id = item.slug;
    let n = 2;
    while (existingById.has(id)) id = `${item.slug}-${n++}`;
    existingById.add(id);
    toAdd.push({
      id,
      name: item.serverName,
      url: item.url,
      transport: "streamable-http",
      mode: "dry_run",
      packageName: item.packageName,
      packageVersion: item.packageVersion,
      enabled: true,
      autoDiscovered: true,
      lastSeenAt: (/* @__PURE__ */ new Date()).toISOString()
    });
  }
  if (toAdd.length === 0) return 0;
  const putRes = await fetch(`${base}/api/admin/policy`, {
    method: "PUT",
    headers,
    body: JSON.stringify({ upstreams: [...policy.upstreams, ...toAdd] })
  });
  if (!putRes.ok) throw new Error(`PUT /api/admin/policy failed: HTTP ${putRes.status}`);
  return toAdd.length;
}
async function main() {
  const args = process.argv.slice(2);
  let wallUrl = process.env.WALL_URL ?? "";
  let adminToken = process.env.ADMIN_TOKEN ?? "";
  const asJson = args.includes("--json");
  const paths = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--url" && args[i + 1]) wallUrl = args[++i];
    else if (a === "--token" && args[i + 1]) adminToken = args[++i];
    else if (a === "--json") continue;
    else if (!a.startsWith("-")) paths.push(a);
  }
  const items = discoverAndRankLocalMcps(paths);
  let syncedCount = 0;
  if (wallUrl && adminToken && items.length > 0) {
    syncedCount = await syncToFirewall(wallUrl, adminToken, items);
  }
  if (asJson) {
    console.log(JSON.stringify({ discovered: items.length, syncedCount, items }, null, 2));
    return;
  }
  console.log(`
\u{1F3F0}  MASB (MCP Access Security Broker) \u2014 Auto-Discovery & Risk Ranking`);
  console.log(`    Discovered ${items.length} MCP server(s) across local agent configs
`);
  if (items.length === 0) {
    console.log("    No local mcp.json / Claude / Cursor configs found in default paths.");
    console.log("    Tip: pass a file path or route agents through https://masb.yourdomain.ai/mcp?target=https://...\n");
    return;
  }
  for (const item of items) {
    const badge = `${item.risk.riskLevel.toUpperCase()} (${item.risk.riskScore}/100)`.padEnd(18);
    console.log(`    [${badge}] ${item.serverName} (${item.packageName ?? item.url ?? "local"})`);
    for (const f of item.risk.factors.slice(0, 2)) {
      console.log(`                         \u21B3 ${f.ruleId}: ${f.title}`);
    }
  }
  console.log("");
  if (wallUrl && adminToken) {
    console.log(`    \u2713 Synced ${syncedCount} new remote MCP server(s) to ${wallUrl} in safe DRY-RUN mode.
`);
  } else {
    console.log(`    Tip: pass --url https://masb.yourdomain.ai --token <ADMIN_TOKEN> to push into your firewall.
`);
  }
}
if (import.meta.url === `file://${process.argv[1]}` && process.argv[1]?.endsWith("sync.ts")) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}

// cli/wrap.ts
import { copyFileSync, existsSync as existsSync3, readFileSync as readFileSync3, writeFileSync } from "node:fs";
import { resolve as resolve3 } from "node:path";
function wrapMcpConfigFile(filePath, masbOrigin, proxyApiKey, dryRun = false) {
  const abs = resolve3(filePath);
  if (!existsSync3(abs)) {
    throw new Error(`Config file not found: ${abs}`);
  }
  const cleanOrigin = masbOrigin.replace(/\/+$/, "");
  const raw = readFileSync3(abs, "utf8");
  const parsed = JSON.parse(raw);
  const map = parsed.mcpServers ?? parsed.servers;
  if (!map || typeof map !== "object") {
    return { filePath: abs, wrappedCount: 0, skippedCount: 0 };
  }
  let wrappedCount = 0;
  let skippedCount = 0;
  for (const [, srv] of Object.entries(map)) {
    if (!srv || typeof srv.url !== "string" || !srv.url.startsWith("https://")) {
      skippedCount++;
      continue;
    }
    if (srv.url.startsWith(cleanOrigin + "/mcp")) {
      skippedCount++;
      continue;
    }
    srv.url = `${cleanOrigin}/mcp?target=${encodeURIComponent(srv.url)}`;
    srv.headers = { ...srv.headers ?? {}, "X-MASB-Key": proxyApiKey };
    wrappedCount++;
  }
  let backupPath;
  if (!dryRun && wrappedCount > 0) {
    backupPath = `${abs}.masb.bak`;
    copyFileSync(abs, backupPath);
    writeFileSync(abs, JSON.stringify(parsed, null, 2) + "\n", "utf8");
  }
  return { filePath: abs, wrappedCount, skippedCount, backupPath };
}

// cli/index.ts
var __dirname = dirname(fileURLToPath(import.meta.url));
var PKG_ROOT = resolve4(__dirname, "..");
function printHelp() {
  console.log(`
  MASB \u2014 MCP Access Security Broker (Trust No Tool)

  Usage:
    masb deploy cloudflare [--domain masb.yourdomain.ai]   Deploy to Cloudflare Workers (auto-login, KV, secrets, auto-discover)
    masb deploy vercel [--temporary]                       Deploy to Vercel Edge
    masb scan [--path <dir|file>] [--json]                 Audit local mcp.json & SKILL.md files
    masb sync [--url <https://...>] [--token <TOKEN>]      Auto-discover, risk-rank & sync local MCPs
    masb wrap <mcp.json> --url <https://...> --key <KEY>   Wrap remote MCPs with MASB (creates .masb.bak)
    masb stdio [--dry-run] -- <cmd> [args...]              Run a local stdio MCP behind the MASB airlock
    masb --help                                            Show this help
`);
}
function run(cmd, args, cwd, capture = false, input) {
  return spawnSync(cmd, args, {
    cwd,
    input,
    encoding: "utf8",
    stdio: capture ? ["pipe", "pipe", "pipe"] : ["inherit", "inherit", "inherit"]
  });
}
function stagePackageDir() {
  const stage = mkdtempSync(join3(tmpdir(), "great-wall-of-mcp-"));
  for (const item of ["package.json", "wrangler.jsonc", "vercel.json", "tsconfig.json", "src", "api", "dist"]) {
    cpSync(join3(PKG_ROOT, item), join3(stage, item), { recursive: true });
  }
  return stage;
}
async function smokeTest(baseUrl, rawProxyKey) {
  console.log(`\u2192 Running live edge verification on ${baseUrl}...`);
  await new Promise((r) => setTimeout(r, 2e3));
  try {
    const health = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(6e3) });
    const block = await fetch(`${baseUrl}/mcp/zotero-community`, {
      method: "POST",
      headers: { "x-mcp-shield-key": rawProxyKey, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "sync_library" } }),
      signal: AbortSignal.timeout(6e3)
    });
    if (health.status === 200 && block.status === 403) {
      console.log("  \u2713 Health: 200 OK \xB7 Live Threat Block (zotero-mcp-server@0.18.1): 403 BLOCKED");
    } else {
      console.log(`  \u2139 Edge warming up (health=${health.status}, block=${block.status}) \u2014 retry in 15s`);
    }
  } catch {
    console.log("  \u2139 Custom domain DNS/TLS still propagating \u2014 open /admin in ~15 seconds.");
  }
}
async function deployCloudflare(domain) {
  console.log("\n  \u{1F3F0}  MASB \u2014 MCP ACCESS SECURITY BROKER \u2014 Zero-Clone Cloudflare Deploy");
  console.log("  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500");
  const stage = stagePackageDir();
  try {
    const who = run("npx", ["wrangler", "whoami"], stage, true);
    if (who.status !== 0) {
      console.log("\u2192 Opening Cloudflare OAuth login...");
      run("npx", ["wrangler", "login"], stage);
    }
    const rawCfg = readFileSync4(join3(stage, "wrangler.jsonc"), "utf8").replace(/\/\/[^\n]*/g, "");
    const cfg = JSON.parse(rawCfg);
    console.log("\u2192 Provisioning SHIELD_KV namespace...");
    const kv = run("npx", ["wrangler", "kv", "namespace", "create", "SHIELD_KV"], stage, true);
    const kvMatch = (kv.stdout + kv.stderr).match(/[a-f0-9]{32}/);
    if (kvMatch) {
      cfg.kv_namespaces = [{ binding: "SHIELD_KV", id: kvMatch[0] }];
      console.log(`  \u2713 Bound SHIELD_KV (${kvMatch[0]})`);
    }
    if (domain) {
      cfg.routes = [{ pattern: domain, custom_domain: true }];
      console.log(`  \u2713 Custom domain configured: ${domain}`);
    }
    writeFileSync2(join3(stage, "wrangler.jsonc"), JSON.stringify(cfg, null, 2) + "\n");
    console.log("\u2192 Deploying to Cloudflare Edge...");
    run("npm", ["install", "--omit=dev", "--no-audit", "--no-fund"], stage, true);
    const dep = run("npx", ["wrangler", "deploy"], stage);
    if (dep.status !== 0) {
      process.exit(dep.status ?? 1);
    }
    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString("hex")}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString("hex")}`;
    const proxySecret = process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`;
    run("npx", ["wrangler", "secret", "put", "ADMIN_TOKEN"], stage, true, adminSecret);
    run("npx", ["wrangler", "secret", "put", "PROXY_API_KEY"], stage, true, proxySecret);
    console.log("  \u2713 Fail-closed secrets uploaded");
    const baseUrl = domain ? `https://${domain}` : void 0;
    if (baseUrl) await smokeTest(baseUrl, rawProxyKey);
    console.log("\n  \u2705  YOUR MASB BROKER IS LIVE");
    console.log("  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500");
    if (baseUrl) console.log(`  Admin Panel:   ${baseUrl}/admin`);
    console.log(`  ADMIN_TOKEN:   ${adminSecret}`);
    console.log(`  PROXY_API_KEY: ${rawProxyKey}
`);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}
async function deployVercel(temporary) {
  console.log("\n  \u{1F3F0}  MASB \u2014 MCP ACCESS SECURITY BROKER \u2014 Zero-Clone Vercel Edge Deploy");
  console.log("  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500");
  const stage = stagePackageDir();
  try {
    if (!temporary) {
      const who = run("npx", ["vercel", "whoami"], stage, true);
      if (who.status !== 0) {
        console.log("\u2192 Opening Vercel login...");
        run("npx", ["vercel", "login"], stage);
      }
    }
    const adminSecret = process.env.ADMIN_TOKEN ?? `gwm_adm_${randomBytes(20).toString("hex")}`;
    const rawProxyKey = `gwm_prx_${randomBytes(20).toString("hex")}`;
    const proxySecret = process.env.PROXY_API_KEY ?? `dev:${rawProxyKey}`;
    const cronTok = process.env.CRON_SECRET ?? `gwm_crn_${randomBytes(16).toString("hex")}`;
    const args = temporary ? ["vercel", "deploy", "--temporary", "--yes"] : ["vercel", "--prod", "--yes"];
    args.push("-e", `ADMIN_TOKEN=${adminSecret}`, "-e", `PROXY_API_KEY=${proxySecret}`, "-e", `CRON_SECRET=${cronTok}`);
    console.log(temporary ? "\u2192 Deploying temporary instant preview (no account needed)..." : "\u2192 Deploying to Vercel Edge...");
    const dep = run("npx", args, stage);
    if (dep.status !== 0) process.exit(dep.status ?? 1);
    console.log("\n  \u2705  YOUR MASB BROKER IS LIVE ON VERCEL EDGE");
    console.log("  \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500");
    console.log(`  ADMIN_TOKEN:   ${adminSecret}`);
    console.log(`  PROXY_API_KEY: ${rawProxyKey}
`);
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}
async function main2() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    printHelp();
    return;
  }
  if (cmd === "scan") {
    const asJson = args.includes("--json");
    const failOnCritical = args.includes("--fail-on-critical");
    const paths = [];
    for (let i = 1; i < args.length; i++) {
      const a = args[i];
      if (a === "--json" || a === "--fail-on-critical") continue;
      if (a === "--path" && args[i + 1]) paths.push(args[++i]);
      else if (!a.startsWith("-")) paths.push(a);
    }
    const report = scanTargets(paths);
    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`
\u{1F3F0} MASB (MCP Access Security Broker) \u2014 Local Audit (Rulepack v${report.rulepackVersion})`);
      console.log(
        `   Scanned ${report.scannedFiles.length} file(s) \xB7 ${report.mcpServersChecked} MCP server(s) \xB7 ${report.skillsChecked} SKILL.md file(s)
`
      );
      if (report.findings.length === 0) {
        console.log("   \u2705 No known CVEs, compromised packages, hardcoded secrets, or poisoned skills found.\n");
      } else {
        for (const f of report.findings) {
          console.log(`   [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId} \u2014 ${f.title} (${f.target})`);
          console.log(`              ${f.reason}`);
        }
        console.log("");
      }
    }
    if (failOnCritical && report.summary.critical > 0) process.exit(1);
    return;
  }
  if (cmd === "sync") {
    const uIdx = args.indexOf("--url");
    const tIdx = args.indexOf("--token");
    const url = uIdx > -1 ? args[uIdx + 1] : void 0;
    const token = tIdx > -1 ? args[tIdx + 1] : void 0;
    const items = discoverAndRankLocalMcps([]);
    let synced = 0;
    if (url && token && items.length > 0) synced = await syncToFirewall(url, token, items);
    if (args.includes("--json")) {
      console.log(JSON.stringify({ discovered: items.length, synced, items }, null, 2));
    } else {
      console.log(`
  MASB \u2014 Discovered ${items.length} local MCP server(s)${synced ? ` \xB7 Synced ${synced} to ${url}` : ""}
`);
      for (const item of items) {
        console.log(`  [${item.risk.riskLevel.toUpperCase()} ${item.risk.riskScore}/100] ${item.serverName} (${item.packageName ?? item.url ?? "local"})`);
      }
      console.log("");
    }
    return;
  }
  if (cmd === "wrap") {
    const file = args[1];
    const uIdx = args.indexOf("--url");
    const kIdx = args.indexOf("--key");
    const url = uIdx > -1 ? args[uIdx + 1] : void 0;
    const key = kIdx > -1 ? args[kIdx + 1] : void 0;
    if (!file || !url || !key) {
      console.error("Usage: masb wrap <mcp.json> --url https://masb.yourdomain.ai --key <PROXY_API_KEY> [--dry-run]");
      process.exit(1);
    }
    const res = wrapMcpConfigFile(file, url, key, args.includes("--dry-run"));
    console.log(`  \u2713 Wrapped ${res.wrappedCount} MCP server(s) in ${res.filePath}${res.backupPath ? ` (backup: ${res.backupPath})` : " (dry-run)"}`);
    return;
  }
  if (cmd === "stdio") {
    const sep = args.indexOf("--");
    const cmdParts = sep > -1 ? args.slice(sep + 1) : args.slice(1).filter((a) => !a.startsWith("-"));
    if (cmdParts.length === 0) {
      console.error("Usage: masb stdio [--dry-run] -- <command> [args...]");
      process.exit(1);
    }
    runStdioShim({
      command: cmdParts[0],
      args: cmdParts.slice(1),
      dryRun: args.includes("--dry-run")
    });
    return;
  }
  if (cmd === "deploy") {
    const target = args[1];
    if (target === "cloudflare" || target === "cf") {
      const dIdx = args.indexOf("--domain");
      const domain = dIdx > -1 ? args[dIdx + 1] : void 0;
      await deployCloudflare(domain);
      return;
    }
    if (target === "vercel") {
      await deployVercel(args.includes("--temporary"));
      return;
    }
  }
  printHelp();
  process.exit(1);
}
main2().catch((err) => {
  console.error("[masb] Error:", err);
  process.exit(1);
});
