import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gate } from '../test-helpers/gate.js';
import { spawnServer, waitForStatus } from '../test-helpers/spawn-server.js';
import { oauthRouteFetch, requireAccountRoute } from '../src/account-egress.js';
import { publishManagedAccount, commitManagedCredentials, snapshotManagedTarget } from '../src/managed-account-config.js';
import { resetUpstreamProxy, setUpstreamProxy, resolveUpstreamProxy } from '../src/upstream-proxy.js';
import { generateCertChain } from '../src/x509.js';

async function localServer(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  return server.address().port;
}

test('direct control-plane calls bypass fleet and environment, never follow redirects, and pinned failures stay pinned', async t => {
  let originRequests = 0;
  let proxyRequests = 0;
  const port = await localServer(t, http.createServer((req, res) => {
    originRequests++;
    if (req.url === '/redirect') {
      res.writeHead(307, { location: '/target' });
      res.end();
    } else res.end('origin');
  }));
  const rejectingProxy = http.createServer();
  rejectingProxy.on('connect', (_req, socket) => {
    proxyRequests++;
    socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
  });
  const proxyPort = await localServer(t, rejectingProxy);
  const proxyUrl = `http://127.0.0.1:${proxyPort}`;
  t.after(resetUpstreamProxy);

  for (const resolved of [
    resolveUpstreamProxy({ upstreamProxy: proxyUrl }, {}),
    resolveUpstreamProxy({}, { HTTPS_PROXY: proxyUrl }),
  ]) {
    setUpstreamProxy(resolved);
    const route = requireAccountRoute(null, { policy: 'inference-only' });
    const direct = await oauthRouteFetch(`http://127.0.0.1:${port}/target`, {}, route);
    assert.equal(await direct.text(), 'origin');
    await assert.rejects(oauthRouteFetch(`http://127.0.0.1:${port}/redirect`, {}, route), /redirect/);
  }
  assert.equal(originRequests, 4);
  assert.equal(proxyRequests, 0);
  await assert.rejects(oauthRouteFetch(`http://127.0.0.1:${port}/target`, {}, requireAccountRoute(proxyUrl)));
  assert.equal(proxyRequests, 1);
  assert.equal(originRequests, 4);
  await assert.rejects(oauthRouteFetch(`http://127.0.0.1:${port}/target`, {}, requireAccountRoute(null)));
  assert.equal(proxyRequests, 2, 'inherit still selects the fleet proxy');
});

test('a pending-only daemon serves status and 503, reload admits the signed-in row and rejects a mode switch atomically', { timeout: 25_000 }, async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-managed-ramp-'));
  let server;
  t.after(async () => { await server?.stop(); await rm(dir, { recursive: true, force: true }); });
  const ca = generateCertChain(['api.anthropic.com']);
  const caFile = join(dir, 'ca.pem');
  await writeFile(caFile, ca.caCertPem);
  const calls = [];
  const usageCalls = [];
  const showQuota = gate(t.signal);
  const upstreamPort = await localServer(t, https.createServer({ cert: ca.leafCertPem, key: ca.leafKeyPem }, async (req, res) => {
    if (req.url === '/api/oauth/usage?cedar_ember=1') {
      usageCalls.push(req.headers.authorization);
      await showQuota.opened;
      const window = { utilization: 0, resets_at: new Date(Date.now() + 300_000).toISOString() };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ five_hour: window, seven_day: window, limits: [] }));
      return;
    }
    if (req.url !== '/v1/messages') {
      res.writeHead(404);
      res.end();
      return;
    }
    calls.push(req.headers.authorization);
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  }));
  const tunnel = http.createServer();
  tunnel.on('connect', (req, socket, head) => {
    if (req.url !== 'api.anthropic.com:443') return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    const target = net.connect(upstreamPort, '127.0.0.1');
    socket.once('error', () => target.destroy());
    socket.once('close', () => target.destroy());
    target.once('error', () => socket.destroy());
    target.once('close', () => socket.destroy());
    target.once('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) target.write(head);
      socket.pipe(target).pipe(socket);
    });
  });
  const routing = `http://127.0.0.1:${await localServer(t, tunnel)}`;
  server = await spawnServer({
    dir,
    signal: t.signal,
    args: ['--initialize-ramp-in'],
    env: { NODE_EXTRA_CA_CERTS: caFile },
    config: port => {
      const cfg = {
        proxy: { port, egressPolicy: 'inference-only', mcp: 'full', apiKey: 'mock-control' },
        upstream: 'https://api.anthropic.com',
        upstreamProxy: false,
        switchThreshold: 0.9,
        accounts: [],
      };
      const row = publishManagedAccount(cfg, {
        externalAccountId: 'published', routing, rampIn: { level: 0 },
        identity: {
          cliVersion: '2.1.335', ua: 'claude-cli/2.1.335 (external, cli)',
          anthropicVersion: '2023-06-01', anthropicBetas: ['oauth-2025-04-20'],
          xApp: 'cli', platform: { os: 'Linux', arch: 'x64' },
        },
      });
      row.rampInBounds = {
        modelWindows: { 'claude-sonnet-4-6': [] },
        upperBounds: { '/v1/messages': { fiveHour: 0.01, sevenDay: 0.01 } },
        externalUpper: { fiveHour: 0, sevenDay: 0 },
        roundingUpper: { fiveHour: 0, sevenDay: 0 },
        concurrentLimit: 2,
        accountingLagMs: 2000,
      };
      return cfg;
    },
  });
  const local = (path, options) => fetch(`http://127.0.0.1:${server.port}${path}`, options);
  const status = async () => (await local('/teamclaude/status')).json();
  const reload = () => local('/teamclaude/reload', { method: 'POST' });
  const infer = () => local('/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'claude-sonnet-4-6', max_tokens: 16, messages: [{ role: 'user', content: 'hello' }] }),
  });

  const pending = await status();
  assert.equal(pending.pendingAccounts[0].status, 'pending_login');
  assert.deepEqual(pending.accounts, []);
  assert.deepEqual(pending.probe.accounts, []);
  const refusal = await infer();
  assert.equal(refusal.status, 503);
  await refusal.arrayBuffer();
  assert.deepEqual(calls, []);
  assert.deepEqual(usageCalls, []);

  const cfg = JSON.parse(await readFile(server.configPath, 'utf8'));
  const row = cfg.accounts[0];
  commitManagedCredentials(cfg, snapshotManagedTarget(cfg, row), { accountUuid: 'mock-account', orgUuid: 'mock-org' }, {
    accessToken: 'mock-access', expiresAt: 4_000_000_000_000,
  });
  await writeFile(server.configPath, JSON.stringify(cfg));
  const ok = await reload();
  assert.deepEqual(await ok.json(), { ok: true, added: 1, removed: 0 });
  assert.equal((await status()).accounts[0].id, row.id);
  const awaitingQuota = await infer();
  assert.equal(awaitingQuota.status, 503);
  await awaitingQuota.arrayBuffer();
  assert.deepEqual(calls, []);

  showQuota.open();
  const admitted = await waitForStatus(server.port, s => s.accounts[0]?.rampIn?.quota.fresh === true, {
    stopWhen: () => t.signal.aborted || server.child.exitCode !== null || server.child.signalCode !== null,
  });
  assert.ok(admitted, server.output());
  assert.equal(usageCalls[0], 'Bearer mock-access');
  const response = await infer();
  assert.equal(response.status, 200);
  await response.arrayBuffer();
  assert.deepEqual(calls, ['Bearer mock-access']);

  cfg.proxy.egressPolicy = undefined;
  cfg.switchThreshold = 0.4;
  row.name = 'rejected-rename';
  await writeFile(server.configPath, JSON.stringify(cfg));
  const rejected = await reload();
  assert.equal(rejected.status, 409);
  assert.equal((await rejected.json()).code, 'restart_required');
  const current = await status();
  assert.equal(current.switchThreshold, 0.9);
  assert.equal(current.accounts[0].name, 'published');

  cfg.proxy.egressPolicy = 'inference-only';
  row.routing = `http://127.0.0.1:${server.port}`;
  await writeFile(server.configPath, JSON.stringify(cfg));
  const invalid = await reload();
  assert.equal(invalid.status, 500);
  await invalid.arrayBuffer();
  assert.equal((await status()).accounts[0].name, 'published');
  assert.equal((await status()).switchThreshold, 0.9);
});
