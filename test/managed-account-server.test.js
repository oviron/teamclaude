import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { once } from 'node:events';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { gate } from '../test-helpers/gate.js';
import { childEnvWithoutProxy } from '../test-helpers/env.js';
import { spawnServer, waitForStatus } from '../test-helpers/spawn-server.js';
import { oauthRouteFetch, requireAccountRoute } from '../src/account-egress.js';
import { publishManagedAccount } from '../src/managed-account-config.js';
import { withConfigLock, writeJsonAtomic } from '../src/config.js';
import { resetUpstreamProxy, setUpstreamProxy, resolveUpstreamProxy } from '../src/upstream-proxy.js';
import { generateCertChain } from '../src/x509.js';

async function localServer(t, server) {
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    server.close();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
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

test('publish, OAuth login, inference, rename and republish keep one account and switch its egress on reload', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-managed-ramp-'));
  let server;
  t.after(async () => { await server?.stop(); await rm(dir, { recursive: true, force: true }); });
  const ca = generateCertChain(['api.anthropic.com', 'platform.claude.com']);
  const caFile = join(dir, 'ca.pem');
  await writeFile(caFile, ca.caCertPem);
  const preload = join(dir, 'mock-egress.mjs');
  // The fake provider names resolve only inside the mock tunnels. A route
  // regression must never dial the real provider from a test process.
  await writeFile(preload, `
    import dns from 'node:dns';
    const lookup = dns.lookup.bind(dns);
    dns.lookup = (host, ...args) => {
      if (host === 'api.anthropic.com' || host === 'platform.claude.com') {
        console.error('mock-egress: unexpected direct provider lookup');
        throw new Error('Use the mock CONNECT proxy');
      }
      return lookup(host, ...args);
    };
  `);
  const mockedNetwork = { NODE_EXTRA_CA_CERTS: caFile, NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` };
  const calls = [];
  const callbackCalls = [];
  const callbackPort = await localServer(t, http.createServer((req, res) => {
    callbackCalls.push(req.url);
    res.writeHead(500).end();
  }));
  await writeFile(join(dir, 'config.callback.json'), JSON.stringify({ access_token: 'store-test', client_id: 'mock' }), { mode: 0o600 });
  const binding = { accountUuid: 'mock-account', orgUuid: 'mock-org' };
  const proof = { account: { uuid: binding.accountUuid }, organization: { uuid: binding.orgUuid } };
  const ordinaryProof = { account: { uuid: 'ordinary-account' }, organization: { uuid: 'ordinary-org' } };
  const usagePath = '/api/oauth/usage?cedar_ember=1';
  const showQuota = gate(t.signal);
  const connectAttempts = [];
  async function route(label, { refuse = false } = {}) {
    const tls = https.createServer({ cert: ca.leafCertPem, key: ca.leafKeyPem }, async (req, res) => {
      try {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null;
        const auth = req.headers.authorization;
        calls.push({ label, path: req.url, auth, grant: body?.grant_type });
        res.setHeader('content-type', 'application/json');
        if (req.url === '/v1/oauth/token' && body.grant_type === 'authorization_code' && body.code === 'mock-code') {
          res.end(JSON.stringify({ ...proof, access_token: 'mock-stale', refresh_token: 'mock-refresh', expires_in: 3600 }));
        } else if (req.url === '/v1/oauth/token' && body.grant_type === 'authorization_code' && body.code === 'ordinary-code') {
          res.end(JSON.stringify({ ...ordinaryProof, access_token: 'ordinary-new', expires_in: 3600 }));
        } else if (req.url === '/v1/oauth/token' && body.grant_type === 'refresh_token' && body.refresh_token === 'mock-refresh') {
          res.end(JSON.stringify({ ...proof, access_token: 'mock-access', refresh_token: 'mock-rotated', expires_in: 3600 }));
        } else if (req.url === '/api/oauth/profile' && auth === 'Bearer mock-stale') {
          res.writeHead(401);
          res.end('{}');
        } else if (req.url === '/api/oauth/profile' && auth === 'Bearer mock-access') {
          res.end(JSON.stringify(proof));
        } else if (req.url === '/api/oauth/profile' && auth === 'Bearer ordinary-new') {
          res.end(JSON.stringify(ordinaryProof));
        } else if (req.url === usagePath && auth === 'Bearer mock-access') {
          await showQuota.opened;
          const window = { utilization: 0, resets_at: new Date(Date.now() + 300_000).toISOString() };
          res.end(JSON.stringify({ five_hour: window, seven_day: window, limits: [] }));
        } else if (req.url === '/v1/messages' && auth === 'Bearer mock-access') {
          res.end('{}');
        } else {
          res.writeHead(404);
          res.end('{}');
        }
      } catch (error) {
        res.destroy(error);
      }
    });
    const upstreamPort = refuse ? null : await localServer(t, tls);
    const tunnel = http.createServer();
    tunnel.on('connect', (req, socket, head) => {
      connectAttempts.push(label);
      if (upstreamPort === null || !['api.anthropic.com:443', 'platform.claude.com:443'].includes(req.url)) {
        return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      }
      const target = net.connect(upstreamPort, '127.0.0.1');
      socket.on('error', () => target.destroy());
      socket.once('close', () => target.destroy());
      target.on('error', () => socket.destroy());
      target.once('close', () => socket.destroy());
      target.once('connect', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) target.write(head);
        socket.pipe(target).pipe(socket);
      });
    });
    return `http://127.0.0.1:${await localServer(t, tunnel)}`;
  }
  const routing = await route('first');
  const nextRouting = await route('second');
  const fleetProxy = await route('fleet', { refuse: true });
  server = await spawnServer({
    dir,
    signal: t.signal,
    args: ['--initialize-ramp-in'],
    env: { ...mockedNetwork, TEAMCLAUDE_CALLBACK_API_BASE: `http://127.0.0.1:${callbackPort}` },
    config: port => {
      const cfg = {
        proxy: { port, egressPolicy: 'inference-only', mcp: 'full', apiKey: 'mock-control' },
        upstream: 'https://api.anthropic.com',
        upstreamProxy: fleetProxy,
        quotaProbeSeconds: 0,
        switchThreshold: 0.9,
        accounts: [],
      };
      const row = publishManagedAccount(cfg, {
        externalAccountId: 'published', routing, rampIn: { level: 1 },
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
  const local = (path, options) => fetch(`http://127.0.0.1:${server.port}${path}`, { signal: t.signal, ...options });
  const status = async () => (await local('/teamclaude/status')).json();
  const reload = () => local('/teamclaude/reload', { method: 'POST' });
  const panel = (action, body) => local(`/teamclaude/login/${action}`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': 'mock-control' }, body: JSON.stringify(body),
  });
  const infer = () => local('/v1/messages', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer mock-client' },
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
  assert.deepEqual(connectAttempts, []);

  const cli = fileURLToPath(new URL('../src/index.js', import.meta.url));
  const env = childEnvWithoutProxy({
    ...mockedNetwork, TEAMCLAUDE_CONFIG: server.configPath, TEAMCLAUDE_DISABLE_AUTOUPDATE: '1',
  });
  const run = promisify(execFile);
  const login = run(process.execPath, [cli, 'login', '--token', '--name', 'published'], { env, signal: t.signal });
  login.child.stdin.end('mock-code\n');
  assert.doesNotMatch((await login).stderr, /unexpected direct provider lookup/);

  const read = async () => JSON.parse(await readFile(server.configPath, 'utf8'));
  const signedIn = (await read()).accounts[0];
  assert.equal(signedIn.id, pending.pendingAccounts[0].id);
  assert.deepEqual(signedIn.providerBinding, binding);
  assert.equal(signedIn.credentialsVersion, 1);
  assert.equal(signedIn.accessToken, 'mock-access');
  assert.equal(signedIn.refreshToken, 'mock-rotated');
  assert.deepEqual(calls.slice(0, 4), [
    { label: 'first', path: '/v1/oauth/token', auth: undefined, grant: 'authorization_code' },
    { label: 'first', path: '/api/oauth/profile', auth: 'Bearer mock-stale', grant: undefined },
    { label: 'first', path: '/v1/oauth/token', auth: undefined, grant: 'refresh_token' },
    { label: 'first', path: '/api/oauth/profile', auth: 'Bearer mock-access', grant: undefined },
  ]);
  const ok = await reload();
  assert.equal((await ok.json()).ok, true);
  assert.equal((await status()).accounts[0].id, signedIn.id);
  const awaitingQuota = await infer();
  assert.equal(awaitingQuota.status, 503);
  await awaitingQuota.arrayBuffer();
  const inferenceCalls = () => calls.filter(call => call.path === '/v1/messages');
  assert.deepEqual(inferenceCalls(), []);

  showQuota.open();
  const waitForAdmission = async () => {
    const admitted = await waitForStatus(server.port, s => s.accounts[0]?.rampIn?.quota.fresh === true, {
      stopWhen: () => t.signal.aborted || server.child.exitCode !== null || server.child.signalCode !== null,
    });
    assert.ok(admitted, server.output());
    assert.equal(admitted.accounts[0].rampIn.level, 1);
  };
  await waitForAdmission();
  const assertInference = async label => {
    const response = await infer();
    assert.equal(response.status, 200, await response.text());
    assert.deepEqual(inferenceCalls().at(-1), { label, path: '/v1/messages', auth: 'Bearer mock-access', grant: undefined });
    assert.ok(calls.some(call => call.label === label && call.path === usagePath && call.auth === 'Bearer mock-access'));
    assert.ok(!connectAttempts.includes('fleet'));
  };
  await assertInference('first');

  await run(process.execPath, [cli, 'rename', 'published', 'renamed'], { env, signal: t.signal });
  await withConfigLock(server.configPath, async path => {
    const disk = await read();
    assert.equal(disk.accounts[0].name, 'renamed');
    publishManagedAccount(disk, {
      externalAccountId: 'published', name: 'publisher-name', routing: nextRouting,
      identity: signedIn.identity, rampIn: { level: 0 },
    });
    await writeJsonAtomic(path, disk);
  });
  const cfg = await read();
  const row = cfg.accounts[0];
  assert.deepEqual(cfg.accounts, [{
    ...signedIn, name: 'renamed', routing: nextRouting, routeVersion: (signedIn.routeVersion ?? 0) + 1,
  }]);
  // The new route is on disk. A request still uses the first route until reload.
  await assertInference('first');
  const switched = await reload();
  assert.deepEqual(await switched.json(), { ok: true, added: 0, removed: 0 });
  await waitForAdmission();
  assert.equal((await status()).accounts[0].name, 'renamed');
  await assertInference('second');
  assert.deepEqual(inferenceCalls().map(call => call.label), ['first', 'first', 'second']);

  const inProgress = await (await panel('start', {})).json();
  assert.equal(inProgress.ok, true);
  cfg.proxy.egressPolicy = undefined;
  cfg.switchThreshold = 0.4;
  row.name = 'rejected-rename';
  delete row.routing;
  await writeFile(server.configPath, JSON.stringify(cfg));
  const rejected = await reload();
  assert.equal(rejected.status, 409);
  assert.equal((await rejected.json()).code, 'restart_required');
  const current = await status();
  assert.equal(current.switchThreshold, 0.9);
  assert.equal(current.accounts[0].name, 'renamed');
  const grantCount = calls.filter(call => call.grant).length;
  const interrupted = await (await panel('finish', { id: inProgress.id, code: 'ordinary-code' })).json();
  assert.equal(interrupted.ok, false);
  assert.match(interrupted.error, /requires a restart/);
  const managedLogin = await (await panel('start', { account: 'renamed', targetId: row.id })).json();
  assert.equal(managedLogin.ok, false);
  assert.match(managedLogin.error, /requires a restart/);
  assert.deepEqual(callbackCalls, []);
  assert.equal(calls.filter(call => call.grant).length, grantCount);
  assert.ok(!connectAttempts.includes('fleet'));

  cfg.proxy.egressPolicy = 'inference-only';
  row.routing = `http://127.0.0.1:${server.port}`;
  await writeFile(server.configPath, JSON.stringify(cfg));
  const invalid = await reload();
  assert.equal(invalid.status, 500);
  await invalid.arrayBuffer();
  assert.equal((await status()).accounts[0].name, 'renamed');
  assert.equal((await status()).switchThreshold, 0.9);
  row.name = 'renamed';
  row.routing = nextRouting;
  cfg.accounts.push({ id: 'ordinary', name: 'ordinary', type: 'oauth', accountUuid: 'ordinary-account',
    orgUuid: 'ordinary-org', accessToken: 'ordinary-old', routing });
  await writeFile(server.configPath, JSON.stringify(cfg));
  assert.equal((await reload()).status, 200);
  const ordinaryStart = await (await panel('start', { account: 'ordinary' })).json();
  assert.equal(ordinaryStart.ok, true, ordinaryStart.error);
  const ordinaryFinish = await (await panel('finish', { id: ordinaryStart.id, code: 'ordinary-code' })).json();
  assert.deepEqual(ordinaryFinish, { ok: true, account: 'ordinary', action: 'updated' });
  assert.deepEqual(calls.filter(call => call.grant).at(-1),
    { label: 'first', path: '/v1/oauth/token', auth: undefined, grant: 'authorization_code' });
  assert.ok(calls.some(call => call.label === 'first' && call.path === '/api/oauth/profile' && call.auth === 'Bearer ordinary-new'));
  assert.deepEqual(callbackCalls, []);
  assert.doesNotMatch(server.output(), /unexpected direct provider lookup/);
});
