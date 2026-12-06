import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { once } from 'node:events';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { AccountManager } from '../src/account-manager.js';
import { createProxyServer } from '../src/server.js';
import { createConnectHandler } from '../src/mitm.js';
import { generateCertChain } from '../src/x509.js';
import { resetUpstreamProxy, setUpstreamProxy, resolveUpstreamProxy } from '../src/upstream-proxy.js';
import { spawnServer } from '../test-helpers/spawn-server.js';
import { childEnvWithoutProxy } from '../test-helpers/env.js';
import { gate } from '../test-helpers/gate.js';

const policy = 'inference-only';
const cli = fileURLToPath(new URL('../src/index.js', import.meta.url));
const run = promisify(execFile);
const profile = {
  ua: 'claude-cli/2.1.335 (external, cli)', cliVersion: '2.1.335',
  anthropicVersion: '2023-06-01', anthropicBetas: ['oauth-2025-04-20'], xApp: 'cli',
  platform: { os: 'Linux', arch: 'x64' },
  session: { mode: 'derived', secret: 'mock deterministic session secret' },
};
const makeAccount = (name, extra = {}) => ({
  id: name, name, type: 'oauth', accessToken: `pool-token-${name}`, identity: profile, ...extra,
});
const payload = {
  model: 'claude-sonnet-4-6', max_tokens: 32,
  system: [{ type: 'text', text: 'x-anthropic-billing-header: client-marker' }, { type: 'text', text: 'retain system' }],
  messages: [{ role: 'user', content: 'retain prompt', metadata: { id: 'client-marker' } }],
  metadata: { user_id: 'client-marker' },
  session_id: 'client-marker',
};
const clientHeaders = {
  'content-type': 'application/json', 'user-agent': 'client-marker', 'x-stainless-extra': 'client-marker',
  'x-claude-code-session-id': 'client-marker', 'x-api-key': 'client-marker', authorization: 'Bearer client-marker',
  'anthropic-beta': 'client-marker', 'x-app': 'client-marker', cookie: 'client-marker', accept: 'application/json',
};

async function listen(t, server) {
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

async function origin(t, reply) {
  const calls = [];
  const tunnels = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    calls.push({ url: req.url, rawHeaders: req.rawHeaders, headers: req.headers, bytes: Buffer.concat(chunks) });
    res.setHeader('content-type', 'application/json');
    if (reply) reply(req, res);
    else res.end('{}');
  });
  for (const event of ['connect', 'upgrade']) {
    server.on(event, (req, socket) => {
      tunnels.push([event, req.url]);
      socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    });
  }
  const port = await listen(t, server);
  return { calls, tunnels, port, url: `http://127.0.0.1:${port}` };
}

function post(port, path = '/v1/messages', body = JSON.stringify(payload), headers = clientHeaders) {
  return fetch(`http://127.0.0.1:${port}${path}`, { method: 'POST', headers, body });
}

async function requestLine(t, port, line, host, headerBlock = '') {
  const socket = net.connect(port, '127.0.0.1');
  t.after(() => socket.destroy());
  await once(socket, 'connect');
  socket.write(`${line} HTTP/1.1\r\nHost: ${host}\r\n${headerBlock}${headerBlock.includes('Connection:') ? '' : 'Connection: close\r\n'}\r\n`);
  let result = '';
  for await (const bytes of socket) result += bytes.toString();
  return result;
}

test('strict daemon closes relays and callback sync, reloads field rules and preserves the restart boundary', async t => {
  const up = await origin(t);
  const relay = await origin(t);
  const dir = await mkdtemp(join(tmpdir(), 'tc-strict-'));
  let strict;
  t.after(async () => {
    await strict?.stop();
    await rm(dir, { recursive: true, force: true });
  });
  await writeFile(join(dir, 'config.callback.json'), JSON.stringify({ access_token: 'store-test', client_id: 'mock' }), { mode: 0o600 });
  strict = await spawnServer({
    dir, signal: t.signal, env: { TEAMCLAUDE_CALLBACK_API_BASE: relay.url, SX_API_BASE: relay.url },
    config: port => ({
      proxy: {
        port, egressPolicy: policy, controlPlane: 'pool', clientKeys: [
          { name: 'client-a', key: 'client-marker-a', scope: 'inference' },
          { name: 'client-b', key: 'client-marker-b', scope: 'inference' },
        ],
      }, upstream: up.url, upstreamProxy: relay.url,
      eventLogging: 'show', warmupSeconds: 30, sx: { apiKey: 'mock', mode: 'always' },
      accounts: ['a', 'b'].map(name => makeAccount(name, {
        externalAccountId: `published-${name}`,
        providerBinding: { accountUuid: `pool-account-${name}`, orgUuid: 'mock-org' },
        identity: { ...profile, deviceId: `device-${name}`, policy: { body: { metadata: 'profile' } } },
      })),
    }),
  });
  const host = `127.0.0.1:${strict.port}`;
  assert.match(await requestLine(t, strict.port, `GET ${relay.url}/absolute`, host), /HTTP\/1\.1 400/);
  assert.match(await requestLine(t, strict.port, 'GET /v1/code/bridge', host, 'Upgrade: websocket\r\nConnection: Upgrade\r\n'), /HTTP\/1\.1 403/);
  assert.match(await requestLine(t, strict.port, `CONNECT 127.0.0.1:${relay.port}`, host), /HTTP\/1\.1 403/);
  for (const path of ['/v1/oauth/token', '/tc-acct/a/v1/oauth/token', '/v1/oauth/%74oken', '/api/oauth/profile', '/v1/code/bridge',
    '/api/oauth/files/123', '/v1/mcp_servers', '/api/claude_cli/settings', '/backend-api/codex/responses',
    '/v1/%6dessages', '/v1/messages?origin=client-marker']) {
    const res = await post(strict.port, path);
    assert.ok(res.status >= 400, path);
    await res.arrayBuffer();
  }
  // Neither scope-error branch can reach its client-bearer retry. The GET
  // that would enter the pool in legacy control-plane mode is refused first.
  for (const path of ['/v1/privacy-consents/checkup', '/api/claude_cli/settings']) {
    assert.match(await requestLine(t, strict.port, `GET ${path}`, host, 'Authorization: Bearer client-marker\r\n'), /HTTP\/1\.1 403/);
  }
  assert.match(await requestLine(t, strict.port, 'POST /v1/../v1/messages', host), /HTTP\/1\.1 400/);
  assert.match(await requestLine(t, strict.port, 'GET /backend-api/settings', 'chatgpt.com'), /HTTP\/1\.1 4\d\d/);
  for (const [body, headers] of [['{', clientHeaders], [JSON.stringify(payload), { ...clientHeaders, 'content-encoding': 'gzip' }]]) {
    const res = await post(strict.port, '/v1/messages', body, headers);
    assert.equal(res.status, 400);
    await res.arrayBuffer();
  }
  const telemetry = await post(strict.port, '/api/event_logging/batch');
  assert.equal(telemetry.status, 200);
  assert.deepEqual(await telemetry.json(), {});
  assert.equal(up.calls.length, 0);
  assert.equal(relay.calls.length, 0);
  assert.deepEqual(up.tunnels, []);
  assert.deepEqual(relay.tunnels, []);

  const first = await post(strict.port, '/tc-acct/a/v1/messages?beta=true', JSON.stringify(payload),
    { ...clientHeaders, 'x-api-key': 'client-marker-a' });
  assert.equal(first.status, 200);
  await first.arrayBuffer();
  const second = await post(strict.port, '/tc-acct/b/v1/messages/count_tokens?beta=true', JSON.stringify(payload),
    { ...clientHeaders, 'x-api-key': 'client-marker-b' });
  assert.equal(second.status, 200);
  await second.arrayBuffer();
  assert.equal(up.calls.length, 2);
  assert.deepEqual(up.calls.map(call => call.url), ['/v1/messages?beta=true', '/v1/messages/count_tokens?beta=true']);
  assert.notEqual(up.calls[0].headers['x-claude-code-session-id'], up.calls[1].headers['x-claude-code-session-id']);
  for (const [i, request] of up.calls.entries()) {
    assert.equal(request.headers.authorization, `Bearer pool-token-${i === 0 ? 'a' : 'b'}`);
    assert.equal(request.headers['user-agent'], profile.ua);
    assert.equal(request.headers['content-length'], String(request.bytes.length));
    const metadata = JSON.parse(JSON.parse(request.bytes).metadata.user_id);
    assert.equal(metadata.account_uuid, `pool-account-${i === 0 ? 'a' : 'b'}`);
    assert.equal(metadata.session_id, request.headers['x-claude-code-session-id']);
    assert.doesNotMatch(JSON.stringify(request.rawHeaders) + request.url + request.bytes, /client-marker/);
  }

  const cfg = globalThis.structuredClone(strict.config);
  cfg.accounts[0].identity.policy = { headers: { accept: 'drop', 'user-agent': 'drop' }, body: { metadata: 'drop' } };
  const reload = async () => {
    await writeFile(strict.configPath, JSON.stringify(cfg));
    return fetch(`http://${host}/teamclaude/reload`, { method: 'POST' });
  };
  assert.equal((await (await reload()).json()).ok, true);
  assert.equal((await post(strict.port, '/tc-acct/a/v1/messages')).status, 200);
  assert.equal(up.calls.at(-1).headers.accept, undefined);
  assert.equal(up.calls.at(-1).headers['user-agent'], undefined);
  assert.equal(JSON.parse(up.calls.at(-1).bytes).metadata, undefined);
  delete cfg.proxy.egressPolicy;
  const rejected = await reload();
  assert.equal(rejected.status, 409);
  assert.equal((await rejected.json()).code, 'restart_required');
  cfg.proxy.egressPolicy = policy;
  await writeFile(strict.configPath, JSON.stringify(cfg));
  const env = childEnvWithoutProxy({ TEAMCLAUDE_CONFIG: strict.configPath, TEAMCLAUDE_CALLBACK_API_BASE: relay.url });
  await assert.rejects(run(process.execPath, [cli, 'callback', 'status'], { env }), /disabled by inference-only policy/);
  await assert.rejects(run(process.execPath, [cli, 'callback', 'logout'], { env }), /disabled by inference-only policy/);
  await assert.rejects(run(process.execPath, [cli, 'api', relay.url, '--account', 'a'], { env }), /Unsupported strict API operation/);
  const scopeDenied = await post(strict.port, '/v1/privacy-consents/checkup');
  assert.equal(scopeDenied.status, 403);
  await scopeDenied.arrayBuffer();
  assert.equal(up.calls.length, 3);
  assert.equal(relay.calls.length, 0);
  assert.deepEqual(up.tunnels, []);
  assert.deepEqual(relay.tunnels, []);
});

test('direct ignores fleet and sx, proxy refusal has no direct fallback, and legacy keeps fleet routing and original identity', async t => {
  const up = await origin(t);
  const proxyCalls = [];
  let accepts = false;
  const connectProxy = async (calls, accept) => {
    const proxy = http.createServer();
    proxy.on('connect', (req, socket, head) => {
      calls.push(req.url);
      if (!accept()) return socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
      socket.on('error', () => socket.destroy());
      const onward = net.connect(up.port, '127.0.0.1');
      socket.once('close', () => onward.destroy());
      onward.on('error', () => socket.destroy());
      onward.once('connect', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) onward.write(head);
        socket.pipe(onward).pipe(socket);
      });
    });
    return `http://127.0.0.1:${await listen(t, proxy)}`;
  };
  const proxyUrl = await connectProxy(proxyCalls, () => accepts);
  t.after(resetUpstreamProxy);
  const sx = { useByDefault() { assert.fail('strict request consulted sx'); }, isProvisioned() { assert.fail('unexpected sx dial'); } };
  const accounts = [makeAccount('direct'), makeAccount('proxy', { routing: proxyUrl })];
  const am = new AccountManager(accounts, 0.98, { egressPolicy: policy });
  const outcomes = [];
  const finished = gate(t.signal);
  const port = await listen(t, createProxyServer(am, { proxy: { egressPolicy: policy }, upstream: up.url }, {
    finishInferenceAttempt: (_attempt, result) => {
      if (result.outcome === 'unsent') { outcomes.push(result); finished.open(); }
    },
  }, sx));
  for (const fleet of [resolveUpstreamProxy({ upstreamProxy: proxyUrl }, {}), resolveUpstreamProxy({}, { HTTPS_PROXY: proxyUrl })]) {
    setUpstreamProxy(fleet);
    const res = await post(port, '/tc-acct/direct/v1/messages');
    assert.equal(res.status, 200);
    await res.arrayBuffer();
  }
  assert.equal(up.calls.length, 2);
  assert.deepEqual(proxyCalls, []);
  const rejected = await post(port, '/tc-acct/proxy/v1/messages');
  assert.ok(rejected.status >= 500);
  await rejected.arrayBuffer();
  assert.equal(proxyCalls.length, 1);
  assert.equal(up.calls.length, 2);
  await finished.opened;
  assert.deepEqual(outcomes.map(({ outcome, failure }) => ({ outcome, failure })), [{ outcome: 'unsent', failure: 'route' }]);
  accepts = true;
  setUpstreamProxy(resolveUpstreamProxy({ upstreamProxy: proxyUrl }, {}));
  let legacySxChecks = 0;
  const accountProxyCalls = [];
  const accountProxy = await connectProxy(accountProxyCalls, () => true);
  const legacyFields = { identity: { invalid: true }, rampIn: { level: 0 } };
  const legacy = new AccountManager([
    makeAccount('old', { ...legacyFields, routing: null }),
    makeAccount('pinned-proxy', { ...legacyFields, routing: accountProxy }),
  ]);
  const legacyPort = await listen(t, createProxyServer(legacy, { upstream: up.url, proxy: {} }, {}, {
    useByDefault() { legacySxChecks++; return false; },
  }));
  const res = await post(legacyPort, '/tc-acct/old/v1/messages');
  assert.equal(res.status, 200);
  await res.arrayBuffer();
  assert.equal(legacySxChecks, 1);
  assert.equal(proxyCalls.length, 2);
  assert.equal(up.calls.at(-1).headers['user-agent'], 'client-marker');
  assert.equal(JSON.parse(up.calls.at(-1).bytes).session_id, 'client-marker');
  const pinned = await post(legacyPort, '/tc-acct/pinned-proxy/v1/messages');
  assert.equal(pinned.status, 200);
  await pinned.arrayBuffer();
  assert.equal(proxyCalls.length, 2, 'an explicit legacy account proxy takes precedence over the fleet proxy');
  assert.deepEqual(accountProxyCalls, [`127.0.0.1:${up.port}`]);
  assert.equal(up.calls.length, 4);
  assert.equal(up.calls.at(-1).headers.authorization, 'Bearer pool-token-pinned-proxy');
});

test('transport refuses stale routes even after the socket is ready', async t => {
  const prepared = gate(t.signal);
  const allow = gate(t.signal);
  const finished = gate(t.signal);
  const up = await origin(t);
  const accounts = [makeAccount('a', { modelMap: { 'claude-sonnet-4-6': 'claude-sonnet-4-7' } })];
  const am = new AccountManager(accounts, 0.98, { egressPolicy: policy });
  const results = [];
  const hooks = {
    async prepareInferenceAttempt(attempt) {
      assert.equal(attempt.model, 'claude-sonnet-4-7');
      assert.equal(JSON.parse(attempt.bytes).model, attempt.model);
      prepared.open();
      await allow.opened;
    },
    finishInferenceAttempt(attempt, result) {
      results.push({ attempt, result });
      finished.open();
    },
  };
  const port = await listen(t, createProxyServer(am, { proxy: { egressPolicy: policy }, upstream: up.url }, hooks));
  const pending = post(port, '/tc-acct/a/v1/messages');
  await prepared.opened;
  assert.equal(up.calls.length, 0);
  am.setRouting(0, null, 2);
  allow.open();
  const response = await pending;
  assert.equal(response.status, 503);
  await response.arrayBuffer();
  await finished.opened;
  assert.equal(up.calls.length, 0);
  assert.equal(results[0].result.outcome, 'unsent');
});

for (const status of [401, 429]) {
  test(`each ${status} failover has fresh normalized bytes and awaits completion of the previous attempt`, async t => {
    const finishedFirst = gate(t.signal);
    const continueRetry = gate(t.signal);
    const up = await origin(t, (req, res) => {
      if (req.headers.authorization === 'Bearer pool-token-a') {
        res.statusCode = status;
        if (status === 429) res.setHeader('anthropic-ratelimit-unified-5h-status', 'rejected');
        res.end(JSON.stringify({ error: { type: status === 401 ? 'authentication_error' : 'rate_limit_error', message: 'test refusal' } }));
      } else res.end('{}');
    });
    const am = new AccountManager([makeAccount('a'), makeAccount('b')], 0.98, { egressPolicy: policy });
    const attempts = [];
    const hooks = {
      prepareInferenceAttempt(attempt) { attempts.push(attempt); },
      async finishInferenceAttempt(_attempt, result) {
        if (result.status === status) {
          if (status === 401) assert.equal(result.outcome, 'finished');
          else assert.ok(['finished', 'maybe_sent'].includes(result.outcome));
          finishedFirst.open();
          await continueRetry.opened;
        }
      },
    };
    const port = await listen(t, createProxyServer(am, { proxy: { egressPolicy: policy }, upstream: up.url }, hooks));
    const pending = post(port);
    await finishedFirst.opened;
    assert.equal(up.calls.length, 1);
    continueRetry.open();
    const response = await pending;
    assert.equal(response.status, 200);
    await response.arrayBuffer();
    assert.equal(up.calls.length, 2);
    assert.notEqual(attempts[0].id, attempts[1].id);
    assert.notEqual(up.calls[0].headers['x-claude-code-session-id'], up.calls[1].headers['x-claude-code-session-id']);
    for (let i = 0; i < attempts.length; i++) assert.deepEqual(attempts[i].bytes, up.calls[i].bytes);
  });

}

async function tlsTunnel(t, port, authority, cert, protocols) {
  const raw = net.connect(port, '127.0.0.1');
  t.after(() => raw.destroy());
  await once(raw, 'connect');
  raw.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
  const [head] = await once(raw, 'data');
  assert.match(head.toString(), /^HTTP\/1\.1 200/);
  const secure = tls.connect({ socket: raw, servername: 'localhost', ca: cert, ALPNProtocols: protocols });
  t.after(() => secure.destroy());
  await once(secure, 'secureConnect');
  return secure;
}

test('TLS-terminated inference shares the schema and rejects inner authority, upgrade, and CONNECT', async t => {
  const up = await origin(t);
  const config = { upstream: `http://localhost:${up.port}`, proxy: { egressPolicy: policy } };
  const am = new AccountManager([makeAccount('a')], 0.98, { egressPolicy: policy });
  const chain = generateCertChain('localhost');
  const portFor = async ensureLeaf => {
    const server = http.createServer();
    server.on('connect', createConnectHandler({ config, accountManager: am, ensureLeaf }));
    return listen(t, server);
  };
  const port = await portFor(async () => ({ cert: chain.leafCertPem, key: chain.leafKeyPem }));
  const authority = `localhost:${up.port}`;
  const tunnel = await tlsTunnel(t, port, authority, chain.caCertPem, ['h2']);
  const session = http2.connect(`https://${authority}`, { createConnection: () => tunnel });
  t.after(() => session.destroy());
  const request = async (headers, data) => {
    const stream = session.request(headers);
    const result = once(stream, 'response');
    stream.resume();
    stream.end(data);
    return (await result)[0][':status'];
  };
  assert.equal(await request({
    ':method': 'POST', ':path': '/v1/messages', ':authority': 'unexpected.example', 'content-type': 'application/json',
  }, JSON.stringify(payload)), 400);
  for (const protocol of [undefined, 'websocket']) {
    const headers = { ':method': 'CONNECT', ':authority': authority };
    if (protocol) Object.assign(headers, { ':protocol': protocol, ':scheme': 'https', ':path': '/v1/code/bridge' });
    const connect = session.request(headers);
    await once(connect, 'response').then(([response]) => {
      assert.equal(response[':status'], 403);
    }, error => {
      // Node may refuse extended CONNECT at the protocol layer because the
      // server never advertises SETTINGS_ENABLE_CONNECT_PROTOCOL.
      assert.equal(protocol, 'websocket');
      assert.equal(error.code, 'ERR_HTTP2_STREAM_ERROR');
      assert.equal(connect.rstCode, http2.constants.NGHTTP2_PROTOCOL_ERROR);
    });
    connect.close();
  }
  assert.equal(up.calls.length, 0);
  assert.equal(await request({ ':method': 'POST', ':path': '/v1/messages', ':authority': authority, ...clientHeaders }, JSON.stringify(payload)), 200);
  assert.equal(up.calls.length, 1);
  assert.doesNotMatch(JSON.stringify(up.calls[0].rawHeaders) + up.calls[0].bytes, /client-marker/);
  const h1 = await tlsTunnel(t, port, authority, chain.caCertPem, ['http/1.1']);
  h1.write(`GET /v1/code/bridge HTTP/1.1\r\nHost: ${authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n`);
  assert.match((await once(h1, 'data'))[0].toString(), /HTTP\/1\.1 403/);
  const wrong = generateCertChain('unrelated.example');
  const wrongPort = await portFor(async () => ({ cert: wrong.leafCertPem, key: wrong.leafKeyPem }));
  const failedPort = await portFor(async () => { throw new Error('test certificate error'); });
  for (const proxyPort of [wrongPort, failedPort]) {
    assert.match(await requestLine(t, proxyPort, `CONNECT ${authority}`, authority), /HTTP\/1\.1 502/);
  }
  assert.equal(up.calls.length, 1);
});

test('egress guard uses the account route without credentials and denies an unknown exit', async t => {
  const up = await origin(t);
  const exits = [];
  let exit = '192.0.2.9';
  const checkPort = await listen(t, http.createServer((req, res) => {
    exits.push(req.headers);
    res.end(exit);
  }));
  const am = new AccountManager([makeAccount('a')], 0.98, { egressPolicy: policy });
  const config = {
    upstream: up.url, proxy: { egressPolicy: policy },
    egress: { pin: '192.0.2.9', checkUrl: `http://127.0.0.1:${checkPort}` },
  };
  const port = await listen(t, createProxyServer(am, config));
  const ok = await post(port, '/tc-acct/a/v1/messages');
  assert.equal(ok.status, 200);
  await ok.arrayBuffer();
  assert.equal(exits.length, 1);
  assert.equal(exits[0].authorization, undefined);
  assert.equal(exits[0]['x-api-key'], undefined);
  am.setRouting(0, null, 2);
  exit = 'not-an-ip';
  const refused = await post(port, '/tc-acct/a/v1/messages');
  assert.equal(refused.status, 503);
  await refused.arrayBuffer();
  assert.equal(exits.length, 2);
  assert.equal(up.calls.length, 1);
});

for (const terminal of [false, true]) {
  test(`SSE EOF ${terminal ? 'with' : 'without'} message_stop finalizes the outcome`, async t => {
    const up = await origin(t, (_req, res) => {
      res.setHeader('content-type', 'text/event-stream');
      res.write('event: message_start\ndata: {"type":"message_start","message":{"id":"msg_test"}}\n\n');
      if (terminal) res.write('event: message_stop\ndata: {"type":"message_stop"}\n\n');
      res.end();
    });
    const am = new AccountManager([makeAccount('a')], 0.98, { egressPolicy: policy });
    const finished = gate(t.signal);
    let result;
    const port = await listen(t, createProxyServer(am, { proxy: { egressPolicy: policy }, upstream: up.url }, {
      finishInferenceAttempt(_attempt, value) { result = value; finished.open(); },
    }));
    const response = await post(port, '/v1/messages', JSON.stringify({ ...payload, stream: true }));
    assert.equal(response.status, 200);
    await response.arrayBuffer();
    await finished.opened;
    assert.equal(result.outcome, terminal ? 'finished' : 'maybe_sent');
    assert.equal(result.successful, terminal);
  });
}

test('two account tunnels carry the registered control operations and never follow a redirect', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-control-wire-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const ca = generateCertChain(['api.anthropic.com', 'platform.claude.com']);
  const caFile = join(dir, 'ca.pem');
  await writeFile(caFile, ca.caCertPem);
  const seen = [];
  const targets = [];
  let redirect = false;
  const tlsPort = await listen(t, https.createServer({ cert: ca.leafCertPem, key: ca.leafKeyPem }, async (req, res) => {
    const bytes = [];
    for await (const chunk of req) bytes.push(chunk);
    seen.push([req.url, req.headers.authorization, req.headers['x-api-key'], Buffer.concat(bytes).toString()]);
    res.setHeader('content-type', 'application/json');
    if (req.url === '/v1/oauth/token') {
      res.end(JSON.stringify({ access_token: 'oauth-mock', refresh_token: 'oauth-refresh', expires_in: 3600 }));
    } else if (req.url === '/api/oauth/claude_cli/roles' && redirect) {
      res.writeHead(307, { location: 'https://api.anthropic.com/escaped' });
      res.end('{}');
    } else if (req.url.startsWith('/v1/organizations/cost_report?')) {
      res.end('{"data":[],"has_more":false}');
    } else if (req.url.endsWith('/reset_rate_limits')) {
      res.end('{"result":"reset","resets_left":0}');
    } else {
      res.end('{}');
    }
  }));
  const connectProxy = async label => {
    const server = http.createServer();
    server.on('connect', (req, socket, head) => {
      targets.push([label, req.url]);
      if (!['api.anthropic.com:443', 'platform.claude.com:443'].includes(req.url)) {
        return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
      }
      socket.on('error', () => socket.destroy());
      const target = net.connect(tlsPort, '127.0.0.1');
      socket.once('close', () => target.destroy());
      target.on('error', () => socket.destroy());
      target.once('connect', () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) target.write(head);
        socket.pipe(target).pipe(socket);
      });
    });
    return `http://127.0.0.1:${await listen(t, server)}`;
  };
  const proxyA = await connectProxy('a');
  const proxyB = await connectProxy('b');
  const script = `
    import assert from 'node:assert/strict';
    import { requireAccountRoute } from './src/account-egress.js';
    import { startOAuthLogin, refreshAccessToken, fetchProfile, fetchUsage } from './src/oauth.js';
    import { fetchClaudeResetStatus, claimClaudeReset } from './src/claude-resets.js';
    import { fetchOrgSpend } from './src/anthropic-cost-report.js';
    const [proxyA, proxyB] = process.argv.slice(1).map(url => requireAccountRoute(url, { policy: 'inference-only' }));
    const login = await startOAuthLogin({ loopback: false, routing: proxyA });
    assert.equal(login.submit('mock-code'), true);
    assert.equal((await login.tokens).accessToken, 'oauth-mock');
    assert.equal((await refreshAccessToken('oauth-refresh', undefined, proxyB)).accessToken, 'oauth-mock');
    assert.equal((await fetchProfile('mock-profile', proxyA)).error, undefined);
    assert.equal((await fetchUsage('mock-usage', proxyB)).error, undefined);
    const account = { orgUuid: 'org-sample', credential: 'mock-reset', accountRoute: proxyB, strictEgress: true };
    assert.equal((await fetchClaudeResetStatus(account)).error, undefined);
    assert.equal((await claimClaudeReset(account, { grantId: 'sample', requestId: 'claim' })).result, 'reset');
    assert.equal((await fetchOrgSpend({ adminKey: 'mock-admin', startMs: Date.UTC(2026, 0, 1), routing: proxyA })).ok, true);
  `;
  const env = childEnvWithoutProxy({ NODE_EXTRA_CA_CERTS: caFile, TEAMCLAUDE_CONFIG: join(dir, 'config.json') });
  await run(process.execPath, ['--input-type=module', '-e', script, proxyA, proxyB], { env, signal: t.signal });
  await writeFile(env.TEAMCLAUDE_CONFIG, JSON.stringify({
    proxy: { port: 31235, egressPolicy: policy }, upstreamProxy: proxyA, accounts: [makeAccount('a', { routing: proxyB })],
  }));
  await run(process.execPath, [cli, 'api', '/api/oauth/claude_cli/roles'], { env, signal: t.signal });
  await assert.rejects(run(process.execPath, [cli, 'api', '/api/oauth/claude_cli/roles', '--data', '{}'], { env, signal: t.signal }), /bodyless GET/);
  redirect = true;
  await assert.rejects(run(process.execPath, [cli, 'api', '/api/oauth/claude_cli/roles'], { env, signal: t.signal }), /redirect/);
  assert.deepEqual(targets, [
    ['a', 'platform.claude.com:443'], ['b', 'platform.claude.com:443'],
    ['a', 'api.anthropic.com:443'], ['b', 'api.anthropic.com:443'],
    ['b', 'api.anthropic.com:443'], ['b', 'api.anthropic.com:443'],
    ['a', 'api.anthropic.com:443'], ['b', 'api.anthropic.com:443'], ['b', 'api.anthropic.com:443'],
  ]);
  assert.match(seen[0][3], /authorization_code/);
  assert.match(seen[1][3], /refresh_token/);
  assert.equal(seen[2][1], 'Bearer mock-profile');
  assert.equal(seen[3][1], 'Bearer mock-usage');
  assert.equal(seen[6][2], 'mock-admin');
  assert.equal(seen.some(([url]) => url === '/escaped'), false);
});

test('strict API accepts a signed-in bodyless GET and refuses --data without sockets', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-api-read-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const configPath = join(dir, 'config.json');
  await writeFile(configPath, JSON.stringify({
    proxy: { port: 31235, egressPolicy: policy }, upstreamProxy: false, accounts: [makeAccount('a')],
  }));
  const preload = `
    import assert from 'node:assert/strict';
    import https from 'node:https';
    import { PassThrough, Readable } from 'node:stream';
    https.request = (url, options, callback) => {
      assert.equal(url.href, 'https://api.anthropic.com/api/oauth/claude_cli/roles');
      assert.equal(options.method, 'GET');
      assert.equal(options.headers.authorization, 'Bearer pool-token-a');
      const request = new PassThrough();
      request.on('data', () => assert.fail('strict GET sent a body'));
      request.once('finish', () => {
        const response = Readable.from(['{"mock":true}']);
        response.statusCode = 200;
        response.headers = { 'content-type': 'application/json' };
        callback(response);
      });
      return request;
    };
  `;
  const command = ['--import', `data:text/javascript,${encodeURIComponent(preload)}`, cli, 'api', '/api/oauth/claude_cli/roles'];
  const options = { env: childEnvWithoutProxy({ TEAMCLAUDE_CONFIG: configPath }), signal: t.signal };
  assert.deepEqual(JSON.parse((await run(process.execPath, command, options)).stdout), { mock: true });
  for (const flags of [['--data', '{}'], ['--data'], ['--data={}']]) {
    await assert.rejects(run(process.execPath, [...command, ...flags], options), /bodyless GET/);
  }
});
