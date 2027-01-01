import { copyFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

export interface WrapResult {
  filePath: string;
  wrappedCount: number;
  skippedCount: number;
  backupPath?: string;
}

/**
 * Safely wraps remote HTTPS MCP servers in an mcp.json file with MASB zero-config auto-discovery
 * (/mcp?target=https://... + X-MASB-Key) while writing a timestamped .bak backup first.
 */
export function wrapMcpConfigFile(
  filePath: string,
  masbOrigin: string,
  proxyApiKey: string,
  dryRun = false
): WrapResult {
  const abs = resolve(filePath);
  if (!existsSync(abs)) {
    throw new Error(`Config file not found: ${abs}`);
  }
  const cleanOrigin = masbOrigin.replace(/\/+$/, '');
  if (abs.toLowerCase().endsWith('.toml')) {
    return { filePath: abs, wrappedCount: 0, skippedCount: 0 };
  }
  const raw = readFileSync(abs, 'utf8');
  const parsed = JSON.parse(raw) as {
    mcpServers?: Record<string, { url?: string; headers?: Record<string, string>; [k: string]: unknown }>;
    servers?: Record<string, { url?: string; headers?: Record<string, string>; [k: string]: unknown }>;
    mcp?: { servers?: Record<string, { url?: string; headers?: Record<string, string>; [k: string]: unknown }> };
  };
  const map = parsed.mcpServers ?? parsed.servers ?? parsed.mcp?.servers;
  if (!map || typeof map !== 'object') {
    return { filePath: abs, wrappedCount: 0, skippedCount: 0 };
  }

  let wrappedCount = 0;
  let skippedCount = 0;
  for (const [, srv] of Object.entries(map)) {
    if (!srv || typeof srv.url !== 'string' || !srv.url.startsWith('https://')) {
      skippedCount++;
      continue;
    }
    if (srv.url.startsWith(cleanOrigin + '/mcp')) {
      skippedCount++;
      continue;
    }
    srv.url = `${cleanOrigin}/mcp?target=${encodeURIComponent(srv.url)}`;
    srv.headers = { ...(srv.headers ?? {}), 'X-MASB-Key': proxyApiKey };
    wrappedCount++;
  }

  let backupPath: string | undefined;
  if (!dryRun && wrappedCount > 0) {
    backupPath = `${abs}.masb.bak`;
    copyFileSync(abs, backupPath);
    writeFileSync(abs, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
  }

  return { filePath: abs, wrappedCount, skippedCount, backupPath };
}
