---
name: masb-inspector
description: Read-only diagnostic workflow for MASB (MCP Access Security Broker). Explains why an MCP server, domain, package, or tool call was blocked, checks live edge health and feed freshness watchdogs, and audits local mcp.json and SKILL.md files without mutating policies or secrets.
---
# MASB Read-Only Security Inspector Skill

Use this skill when a developer or operator asks why an MCP tool call was blocked, whether their local MCP traffic is really flowing through MASB, or whether threat-intel feeds are fresh.

## Strictly Read-Only Invariants
- Never modify `mcp.json`, never call `PUT /api/admin/policy`, and never print raw `ADMIN_TOKEN`, `PROXY_API_KEY`, or upstream `Authorization` secrets.
- Always pass `--json` when parsing command output programmatically.

## Diagnostic Commands

1. **Explain why a package, domain, CVE, or rule ID was blocked:**
   ```bash
   npx masb-cli why "<ruleId|cve|package|domain>" --json
   ```
   Report the matching OWASP MCP Security Taxonomy (`owaspMcpId`, `weaknessTag`, `cweId`), severity, reason, primary advisory link, and remediation.

2. **Check local routing posture & detect direct MCP bypasses:**
   ```bash
   npx masb-cli doctor --url "https://masb.yourdomain.ai" --json
   ```
   Flag any remote MCP servers in `unwrapped[]` that bypass MASB directly and recommend `npx masb-cli wrap --proxy https://masb.yourdomain.ai`.

3. **Check live edge health & Feed Freshness Watchdog:**
   ```bash
   npx masb-cli status --url "https://masb.yourdomain.ai" --json
   ```
   Report `rulepackVersion`, `rulepackAgeMinutes`, and whether `intelWatchdog.status` is `healthy`, `degraded`, or `stale`.

4. **Audit local `mcp.json` and `SKILL.md` files for CVEs, secrets, and poisoning:**
   ```bash
   npx masb-cli scan --json
   ```
