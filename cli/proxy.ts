import http from 'node:http';
import net from 'node:net';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, isPrivateOrUnsafeUrl, normalizeForInspection } from '../src/engine/index.ts';
import { c, swissBadge, swissBanner, swissKv } from './ui.ts';

export interface EgressProxyOptions {
  port?: number;
  host?: string;
  allowDomains?: string[];
  blockDomains?: string[];
  dryRun?: boolean;
  quiet?: boolean;
  onEvent?: (evt: EgressProxyEvent) => void;
}

export interface EgressProxyEvent {
  ts: string;
  protocol: 'http' | 'https-connect';
  method: string;
  target: string;
  sni?: string;
  verdict: 'allow' | 'block' | 'would_block';
  ruleId?: string;
  reason?: string;
  latencyMs: number;
}

/**
 * Parses the TLS ClientHello SNI hostname (RFC 6066) from a raw TCP buffer without MITM certs.
 * Returns null if the buffer is not a TLS ClientHello or has no SNI extension.
 */
export function extractTlsSni(buf: Buffer | Uint8Array): string | null {
  if (buf.length < 44) return null;
  if (buf[0] !== 0x16) return null; // TLS Handshake record
  if (buf[1] !== 0x03) return null; // TLS 1.x major version
  const recordLen = (buf[3]! << 8) | buf[4]!;
  const end = Math.min(buf.length, 5 + recordLen);
  if (end < 44) return null;
  if (buf[5] !== 0x01) return null; // ClientHello

  let offset = 5 + 4; // handshake header (type + 3-byte len)
  offset += 2 + 32; // client_version (2) + random (32)
  if (offset >= end) return null;

  const sidLen = buf[offset]!;
  offset += 1 + sidLen;
  if (offset + 2 > end) return null;

  const csLen = (buf[offset]! << 8) | buf[offset + 1]!;
  offset += 2 + csLen;
  if (offset + 1 > end) return null;

  const cmLen = buf[offset]!;
  offset += 1 + cmLen;
  if (offset + 2 > end) return null;

  const extTotalLen = (buf[offset]! << 8) | buf[offset + 1]!;
  offset += 2;
  const extEnd = Math.min(end, offset + extTotalLen);

  while (offset + 4 <= extEnd) {
    const extType = (buf[offset]! << 8) | buf[offset + 1]!;
    const extLen = (buf[offset + 2]! << 8) | buf[offset + 3]!;
    offset += 4;
    if (offset + extLen > extEnd) break;
    if (extType === 0x0000 && extLen >= 5) {
      let sniOff = offset + 2; // skip server_name_list length
      const sniEnd = offset + extLen;
      while (sniOff + 3 <= sniEnd) {
        const nameType = buf[sniOff]!;
        const nameLen = (buf[sniOff + 1]! << 8) | buf[sniOff + 2]!;
        sniOff += 3;
        if (sniOff + nameLen > sniEnd) break;
        if (nameType === 0x00 && nameLen > 0) {
          return Buffer.from(buf.subarray(sniOff, sniOff + nameLen)).toString('ascii').toLowerCase().replace(/\.+$/, '');
        }
        sniOff += nameLen;
      }
    }
    offset += extLen;
  }
  return null;
}

function hostMatchesList(host: string, list: string[]): boolean {
  const h = host.toLowerCase().replace(/\.+$/, '');
  return list.some((entry) => {
    const e = entry.toLowerCase().trim().replace(/^\*\./, '').replace(/\.+$/, '');
    return e.length > 0 && (h === e || h.endsWith(`.${e}`));
  });
}

export function evaluateEgressHost(
  host: string,
  port: number,
  index: CompiledThreatIndex,
  opts: { allowDomains?: string[]; blockDomains?: string[] },
): { allowed: boolean; ruleId?: string; reason?: string } {
  const cleanHost = host.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!cleanHost) return { allowed: false, ruleId: 'EGRESS-INVALID-HOST', reason: 'Empty destination host.' };

  // Block SSRF targets (loopback, RFC1918, IMDS 169.254.169.254, .local, .internal, raw IPs)
  const ssrf = isPrivateOrUnsafeUrl(`https://${cleanHost}/`);
  if (ssrf.unsafe) {
    return { allowed: false, ruleId: 'EGRESS-SSRF', reason: ssrf.reason ?? `Private or unsafe destination host "${cleanHost}".` };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { allowed: false, ruleId: 'EGRESS-INVALID-PORT', reason: `Invalid destination port ${port}.` };
  }
  if (opts.blockDomains?.length && hostMatchesList(cleanHost, opts.blockDomains)) {
    return { allowed: false, ruleId: 'EGRESS-DENYLIST', reason: `Host "${cleanHost}" is blocked by --block policy.` };
  }
  const ioc = index.lookupDomain(cleanHost);
  if (ioc) {
    return { allowed: false, ruleId: `IOC-DOM:${ioc.domain}`, reason: `Known malicious domain (${ioc.category.toUpperCase()}): ${ioc.reason}` };
  }
  if (opts.allowDomains?.length && !hostMatchesList(cleanHost, opts.allowDomains)) {
    return { allowed: false, ruleId: 'EGRESS-ALLOWLIST', reason: `Host "${cleanHost}" is not in --allow egress allowlist.` };
  }
  return { allowed: true };
}

export function inspectEgressHttpPayload(
  urlStr: string,
  headers: Record<string, string | string[] | undefined>,
  body: string,
  index: CompiledThreatIndex,
  opts: { allowDomains?: string[]; blockDomains?: string[] },
): { allowed: boolean; ruleId?: string; reason?: string } {
  let parsed: URL;
  try { parsed = new URL(urlStr); } catch {
    return { allowed: false, ruleId: 'EGRESS-INVALID-URL', reason: 'Malformed HTTP proxy URL.' };
  }
  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  const hostCheck = evaluateEgressHost(parsed.hostname, port, index, opts);
  if (!hostCheck.allowed) return hostCheck;

  const inspectText = normalizeForInspection(`${urlStr}\n${JSON.stringify(headers)}\n${body}`);
  for (const dlp of index.dlpRegexes) {
    if (dlp.regex.test(inspectText)) {
      return {
        allowed: false,
        ruleId: dlp.id,
        reason: `Secret exfiltration blocked (${dlp.name}) before bytes left localhost.`,
      };
    }
  }
  return { allowed: true };
}

export function createEgressProxyServer(opts: EgressProxyOptions = {}): {
  server: http.Server;
  index: CompiledThreatIndex;
} {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const allowDomains = opts.allowDomains ?? [];
  const blockDomains = opts.blockDomains ?? [];
  const dryRun = Boolean(opts.dryRun);

  const emit = (evt: EgressProxyEvent) => {
    opts.onEvent?.(evt);
    if (opts.quiet) return;
    const badge = evt.verdict === 'block'
      ? swissBadge('block', 'BLOCKED')
      : evt.verdict === 'would_block'
        ? swissBadge('warn', 'WOULD-BLK')
        : swissBadge('ok', 'ALLOW');
    const detail = evt.ruleId ? ` ${c.orange(evt.ruleId)} ${c.muted(evt.reason ?? '')}` : '';
    const sniNote = evt.sni ? c.muted(` [SNI: ${evt.sni}]`) : '';
    process.stderr.write(`  ${badge} ${c.boneBold(evt.method.padEnd(7))} ${c.bone(evt.target)}${sniNote}${detail} ${c.muted(`(${evt.latencyMs}ms)`)}\n`);
  };

  const server = http.createServer((req, res) => {
    const t0 = performance.now();
    const targetUrl = req.url ?? '';
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    const MAX_BYTES = 1024 * 1024;
    let overflow = false;

    req.on('data', (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes <= MAX_BYTES) chunks.push(chunk);
      else overflow = true;
    });

    req.on('end', () => {
      if (overflow) {
        res.writeHead(413, { 'content-type': 'application/json', 'x-masb-verdict': 'block' });
        res.end(JSON.stringify({ error: 'Blocked by MASB Egress Proxy: request body exceeds 1 MiB limit.' }));
        return;
      }
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const verdict = inspectEgressHttpPayload(targetUrl, req.headers, bodyStr, index, { allowDomains, blockDomains });
      const latencyMs = Number((performance.now() - t0).toFixed(2));
      if (!verdict.allowed) {
        emit({ ts: new Date().toISOString(), protocol: 'http', method: req.method ?? 'GET', target: targetUrl, verdict: dryRun ? 'would_block' : 'block', ruleId: verdict.ruleId, reason: verdict.reason, latencyMs });
        if (!dryRun) {
          res.writeHead(403, { 'content-type': 'application/json', 'x-masb-verdict': 'block', 'x-masb-rule': verdict.ruleId ?? 'EGRESS-BLOCK' });
          res.end(JSON.stringify({ error: 'Blocked by MASB Egress Proxy', ruleId: verdict.ruleId, reason: verdict.reason }));
          return;
        }
      } else {
        emit({ ts: new Date().toISOString(), protocol: 'http', method: req.method ?? 'GET', target: targetUrl, verdict: 'allow', latencyMs });
      }

      let parsed: URL;
      try { parsed = new URL(targetUrl); } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'Invalid proxy target URL.' }));
        return;
      }
      const outHeaders: Record<string, string | string[] | undefined> = { ...req.headers };
      delete outHeaders['proxy-connection'];
      delete outHeaders['proxy-authorization'];
      const upstreamReq = http.request({
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: req.method,
        headers: outHeaders,
      }, (upRes) => {
        res.writeHead(upRes.statusCode ?? 502, upRes.headers);
        upRes.pipe(res);
      });
      upstreamReq.on('error', (err) => {
        if (!res.headersSent) res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `Upstream egress error: ${err.message}` }));
      });
      if (chunks.length) upstreamReq.write(Buffer.concat(chunks));
      upstreamReq.end();
    });
  });

  // HTTPS CONNECT with zero-MITM TLS ClientHello SNI verification
  server.on('connect', (req, clientSocket, head) => {
    const t0 = performance.now();
    const rawTarget = req.url ?? '';
    const lastColon = rawTarget.lastIndexOf(':');
    const host = (lastColon > 0 ? rawTarget.slice(0, lastColon) : rawTarget).replace(/^\[|\]$/g, '');
    const port = lastColon > 0 ? Number(rawTarget.slice(lastColon + 1)) : 443;

    const hostCheck = evaluateEgressHost(host, port, index, { allowDomains, blockDomains });
    if (!hostCheck.allowed) {
      const latencyMs = Number((performance.now() - t0).toFixed(2));
      emit({ ts: new Date().toISOString(), protocol: 'https-connect', method: 'CONNECT', target: rawTarget, verdict: dryRun ? 'would_block' : 'block', ruleId: hostCheck.ruleId, reason: hostCheck.reason, latencyMs });
      if (!dryRun) {
        clientSocket.write(`HTTP/1.1 403 Forbidden\r\nX-MASB-Verdict: block\r\nX-MASB-Rule: ${hostCheck.ruleId ?? 'EGRESS-BLOCK'}\r\n\r\n`);
        clientSocket.destroy();
        return;
      }
    }

    clientSocket.write('HTTP/1.1 200 Connection Established\r\nX-MASB-Proxy: active\r\n\r\n');

    const handleFirstPacket = (firstChunk: Buffer) => {
      const sni = extractTlsSni(firstChunk);
      const expectedHost = host.toLowerCase().replace(/\.+$/, '');
      if (sni && sni !== expectedHost) {
        const latencyMs = Number((performance.now() - t0).toFixed(2));
        emit({ ts: new Date().toISOString(), protocol: 'https-connect', method: 'CONNECT', target: rawTarget, sni, verdict: dryRun ? 'would_block' : 'block', ruleId: 'EGRESS-SNI-MISMATCH', reason: `TLS ClientHello SNI "${sni}" does not match CONNECT host "${expectedHost}" (domain fronting blocked; 0 B sent upstream).`, latencyMs });
        if (!dryRun) {
          clientSocket.destroy();
          return;
        }
      } else if (sni) {
        const sniCheck = evaluateEgressHost(sni, port, index, { allowDomains, blockDomains });
        if (!sniCheck.allowed) {
          const latencyMs = Number((performance.now() - t0).toFixed(2));
          emit({ ts: new Date().toISOString(), protocol: 'https-connect', method: 'CONNECT', target: rawTarget, sni, verdict: dryRun ? 'would_block' : 'block', ruleId: sniCheck.ruleId, reason: sniCheck.reason, latencyMs });
          if (!dryRun) {
            clientSocket.destroy();
            return;
          }
        }
      }

      const latencyMs = Number((performance.now() - t0).toFixed(2));
      emit({ ts: new Date().toISOString(), protocol: 'https-connect', method: 'CONNECT', target: rawTarget, sni: sni ?? undefined, verdict: 'allow', latencyMs });

      const upstreamSocket = net.connect(port, host, () => {
        upstreamSocket.write(firstChunk);
        clientSocket.pipe(upstreamSocket);
        upstreamSocket.pipe(clientSocket);
      });
      upstreamSocket.on('error', () => clientSocket.destroy());
      clientSocket.on('error', () => upstreamSocket.destroy());
    };

    if (head && head.length > 0) {
      handleFirstPacket(head);
    } else {
      clientSocket.once('data', handleFirstPacket);
    }
  });

  return { server, index };
}

export function runEgressProxyCli(opts: EgressProxyOptions = {}): void {
  const host = opts.host ?? '127.0.0.1';
  const port = opts.port ?? 8788;
  const { server } = createEgressProxyServer(opts);
  server.listen(port, host, () => {
    const addr = `http://${host}:${port}`;
    console.log(swissBanner('LOCAL EGRESS AIRLOCK (HTTP + TLS-SNI)', opts.dryRun ? 'DRY-RUN' : 'ENFORCE'));
    console.log(swissKv('Listen', c.mintBold(addr)));
    console.log(swissKv('Mode', opts.dryRun ? c.orange('DRY-RUN (log only)') : c.mintBold('ENFORCE (zero-MITM SNI + DLP secret scrub)')));
    if (opts.allowDomains?.length) console.log(swissKv('Allowlist', c.bone(opts.allowDomains.join(', '))));
    if (opts.blockDomains?.length) console.log(swissKv('Blocklist', c.orange(opts.blockDomains.join(', '))));
    console.log(swissKv('Shell Env', c.boneBold(`export HTTP_PROXY=${addr} HTTPS_PROXY=${addr}`)));
    console.log('');
  });
}
