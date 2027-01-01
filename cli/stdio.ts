import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, evaluateInboundResponse, evaluateOutboundRequest } from '../src/engine/index.ts';
import { createDefaultPolicy } from '../src/presets.ts';
import type { PolicyPreset, UpstreamServer } from '../src/types.ts';
import { c, swissBadge } from './ui.ts';

export interface StdioShimOptions { command: string; args: string[]; preset?: PolicyPreset; packageName?: string; packageVersion?: string; dryRun?: boolean; readOnly?: boolean }

export function inspectStdioFrame(direction: 'outbound' | 'inbound', line: string, index: CompiledThreatIndex, upstream: UpstreamServer, preset: PolicyPreset = 'balanced'): { allowed: boolean; errorJson?: string; ruleIds: string[] } {
  const policy = createDefaultPolicy(preset);
  let rpcId: string | number | null = null, method = 'unknown', toolName: string | undefined;
  try {
    const parsed = JSON.parse(line) as { id?: string | number | null; method?: string; params?: { name?: string } };
    rpcId = parsed.id ?? null; method = parsed.method ?? 'response'; toolName = parsed.params?.name;
  } catch { return { allowed: true, ruleIds: [] }; }

  const res = direction === 'outbound'
    ? evaluateOutboundRequest(index, policy, { upstream, mcpMethod: method, toolName, rawBody: line })
    : evaluateInboundResponse(index, policy, upstream, method === 'response' ? 'tools/list' : method, line, toolName);
  const ruleIds = res.matches.map((m) => m.ruleId);
  if (!res.allowed) {
    const summary = res.matches.map((m) => `[${m.ruleId}] ${m.title}`).join('; ');
    return { allowed: false, ruleIds, errorJson: JSON.stringify({ jsonrpc: '2.0', id: rpcId, error: { code: -32001, message: `Blocked by MASB stdio shim: ${summary}`, data: { ruleIds } } }) };
  }
  return { allowed: true, ruleIds };
}

export function runStdioShim(opts: StdioShimOptions): void {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const upstream: UpstreamServer = {
    id: `stdio-${opts.command.replace(/[^a-z0-9_-]/gi, '')}`, name: `${opts.command} (local stdio)`,
    url: 'https://stdio.masb.local/mcp', transport: 'streamable-http', mode: opts.dryRun ? 'dry_run' : 'enforce',
    enabled: true, readOnly: Boolean(opts.readOnly), packageName: opts.packageName, packageVersion: opts.packageVersion,
  };
  const roBadge = opts.readOnly ? ` ${swissBadge('info', 'READ-ONLY')}` : '';
  process.stderr.write(`  ${c.orange('◆')} ${c.orangeBold('MASB')} ${c.dim('//')} ${c.boneBold('STDIO AIRLOCK')} ${swissBadge(opts.dryRun ? 'warn' : 'ok', opts.dryRun ? 'DRY-RUN' : 'ENFORCE')}${roBadge} ${c.muted(`-> ${opts.command} ${opts.args.join(' ')}`)}\n`);
  const child = spawn(opts.command, opts.args, { stdio: ['pipe', 'pipe', 'inherit'] });
  const wire = (dir: 'outbound' | 'inbound', input: NodeJS.ReadableStream, forward: (line: string) => void) => {
    createInterface({ input, crlfDelay: Infinity }).on('line', (line) => {
      const check = inspectStdioFrame(dir, line, index, upstream, opts.preset);
      if (!check.allowed && check.errorJson) {
        process.stderr.write(`  ${swissBadge('block', 'BLOCKED')} ${c.orange(dir.toUpperCase())} ${c.boneBold(check.ruleIds.join(' · '))}\n`);
        process.stdout.write(check.errorJson + '\n');
        return;
      }
      forward(line + '\n');
    });
  };
  wire('outbound', process.stdin, (l) => child.stdin.write(l));
  wire('inbound', child.stdout, (l) => process.stdout.write(l));
  child.on('exit', (code) => process.exit(code ?? 0));
}
