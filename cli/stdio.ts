import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, evaluateInboundResponse, evaluateOutboundRequest } from '../src/engine/index.ts';
import { createDefaultPolicy } from '../src/presets.ts';
import type { PolicyPreset, UpstreamServer } from '../src/types.ts';

export interface StdioShimOptions {
  command: string;
  args: string[];
  preset?: PolicyPreset;
  packageName?: string;
  packageVersion?: string;
  dryRun?: boolean;
}

/**
 * Inspects a single JSON-RPC line for a local stdio MCP server using the compiled MASB engine.
 */
export function inspectStdioFrame(
  direction: 'outbound' | 'inbound',
  line: string,
  index: CompiledThreatIndex,
  upstream: UpstreamServer,
  preset: PolicyPreset = 'balanced'
): { allowed: boolean; errorJson?: string; ruleIds: string[] } {
  const policy = createDefaultPolicy(preset);
  let rpcId: string | number | null = null;
  let method = 'unknown';
  let toolName: string | undefined;

  try {
    const parsed = JSON.parse(line) as { id?: string | number | null; method?: string; params?: { name?: string } };
    rpcId = parsed.id ?? null;
    method = parsed.method ?? 'response';
    toolName = parsed.params?.name;
  } catch {
    // Non-JSON line (pass through without crashing stdio)
    return { allowed: true, ruleIds: [] };
  }

  const res =
    direction === 'outbound'
      ? evaluateOutboundRequest(index, policy, { upstream, mcpMethod: method, toolName, rawBody: line })
      : evaluateInboundResponse(index, policy, upstream, method === 'response' ? 'tools/list' : method, line, toolName);

  const ruleIds = res.matches.map((m) => m.ruleId);
  if (!res.allowed) {
    const summary = res.matches.map((m) => `[${m.ruleId}] ${m.title}`).join('; ');
    return {
      allowed: false,
      ruleIds,
      errorJson: JSON.stringify({
        jsonrpc: '2.0',
        id: rpcId,
        error: {
          code: -32001,
          message: `Blocked by MASB stdio shim: ${summary}`,
          data: { ruleIds },
        },
      }),
    };
  }
  return { allowed: true, ruleIds };
}

/**
 * Runs a local stdio MCP server behind the MASB sub-millisecond security airlock.
 * Usage: masb stdio -- npx -y @modelcontextprotocol/server-filesystem /tmp
 */
export function runStdioShim(opts: StdioShimOptions): void {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const upstream: UpstreamServer = {
    id: `stdio-${opts.command.replace(/[^a-z0-9_-]/gi, '')}`,
    name: `${opts.command} (local stdio)`,
    url: 'https://stdio.masb.local/mcp',
    transport: 'streamable-http',
    mode: opts.dryRun ? 'dry_run' : 'enforce',
    enabled: true,
    packageName: opts.packageName,
    packageVersion: opts.packageVersion,
  };

  const child = spawn(opts.command, opts.args, { stdio: ['pipe', 'pipe', 'inherit'] });

  const rlIn = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rlIn.on('line', (line) => {
    const check = inspectStdioFrame('outbound', line, index, upstream, opts.preset);
    if (!check.allowed && check.errorJson) {
      process.stderr.write(`[masb:stdio] BLOCKED outbound (${check.ruleIds.join(', ')})\n`);
      process.stdout.write(check.errorJson + '\n');
      return;
    }
    child.stdin.write(line + '\n');
  });

  const rlOut = createInterface({ input: child.stdout, crlfDelay: Infinity });
  rlOut.on('line', (line) => {
    const check = inspectStdioFrame('inbound', line, index, upstream, opts.preset);
    if (!check.allowed && check.errorJson) {
      process.stderr.write(`[masb:stdio] BLOCKED inbound (${check.ruleIds.join(', ')})\n`);
      process.stdout.write(check.errorJson + '\n');
      return;
    }
    process.stdout.write(line + '\n');
  });

  child.on('exit', (code) => process.exit(code ?? 0));
}
