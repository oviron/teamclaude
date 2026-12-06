import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { EventEmitter, once } from 'node:events';
import { mkdtemp, readFile, realpath, rm, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { generateCertChain } from '../src/x509.js';
import { gate } from '../test-helpers/gate.js';
import { spawnServer, waitForStatus } from '../test-helpers/spawn-server.js';

const endpoint = '/v1/messages';
const usagePath = '/api/oauth/usage?cedar_ember=1';
const realModel = 'claude-sonnet-4-6';
const advisor = 'claude-opus-4-6';
const identity = {
  ua: 'claude-cli/2.1.335 (external, cli)', cliVersion: '2.1.335',
  anthropicVersion: '2023-06-01', anthropicBetas: ['oauth-2025-04-20'], xApp: 'cli',
  platform: { os: 'Linux', arch: 'x64' }, session: { mode: 'omit' },
};
const payload = { model: 'client-alias', max_tokens: 32, messages: [{ role: 'user', content: 'hello' }] };

async function listen(t, server) {
  const sockets = new Set();
  server.on('connection', socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  const ready = once(server, 'listening');
  t.after(() => {
    for (const socket of sockets) socket.destroy();
    if (server.listening) server.close();
  });
  server.listen(0, '127.0.0.1');
  await ready;
  return server.address().port;
}

async function fixture(t) {
  // The journal uses the canonical config directory. The preload below
  // matches its filesystem calls by path, including the directory fsync.
  const dir = await realpath(await mkdtemp(join(tmpdir(), 'tc-ramp-server-')));
  let daemon;
  t.after(async () => {
    await daemon?.stop();
    await rm(dir, { recursive: true, force: true });
  });
  const ca = generateCertChain(['api.anthropic.com']);
  const caFile = join(dir, 'ca.pem');
  await writeFile(caFile, ca.caCertPem);
  const reset = Date.now() + 300_000;
  const bucket = utilization => ({ utilization, resets_at: new Date(reset).toISOString() });
  const state = {
    quota: { five_hour: bucket(0), seven_day: bucket(0), limits: [] },
    async read(call) { call.json(200, state.quota); },
    async infer(call) { call.json(200, {}); },
  };
  const calls = [];
  const usageCalls = [];
  const events = new EventEmitter();
  function record(list, call) {
    list.push(call);
    events.emit('call');
  }
  async function next(list, index) {
    while (!list[index]) await once(events, 'call', { signal: t.signal });
    return list[index];
  }
  const tlsPort = await listen(t, https.createServer({ cert: ca.leafCertPem, key: ca.leafKeyPem }, async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const call = {
        res, closed: once(res, 'close'), path: req.url, auth: req.headers.authorization,
        body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : null,
        json(code, data, headers = {}) {
          res.writeHead(code, { 'content-type': 'application/json', ...headers });
          res.end(JSON.stringify(data));
        },
      };
      if (req.url === usagePath) {
        record(usageCalls, call);
        await state.read(call);
      } else {
        record(calls, call);
        await state.infer(call);
      }
    } catch (error) {
      res.destroy(error);
    }
  }));
  const connectProxy = http.createServer();
  connectProxy.on('connect', (req, socket, head) => {
    if (req.url !== 'api.anthropic.com:443') return socket.end('HTTP/1.1 403 Forbidden\r\n\r\n');
    const remote = net.connect(tlsPort, '127.0.0.1');
    socket.on('error', () => remote.destroy());
    socket.once('close', () => remote.destroy());
    remote.on('error', () => socket.destroy());
    remote.once('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      remote.write(head);
      socket.pipe(remote).pipe(socket);
    });
  });
  const routing = `http://127.0.0.1:${await listen(t, connectProxy)}`;
  const account = name => ({
    id: name, name, externalAccountId: `pub-${name}`, type: 'oauth',
    accessToken: `mock-${name}`, providerBinding: { accountUuid: name, orgUuid: 'org' },
    routing, identity, modelMap: { 'client-alias': realModel },
  });
  const rampAccount = {
    ...account('ramp'), priority: -10, rampIn: {},
    rampInBounds: {
      modelWindows: { [realModel]: [], [advisor]: ['unified7dOpus'] },
      scopedWeekly: { unified7dOpus: 'opus' }, concurrentLimit: 4, accountingLagMs: 2000,
      roundingUpper: { fiveHour: 0, sevenDay: 0, unified7dOpus: 0 },
      externalUpper: { fiveHour: 0, sevenDay: 0, unified7dOpus: 0 },
      upperBounds: {
        [endpoint]: { fiveHour: 0.04, sevenDay: 0.04, unified7dOpus: 0.04 },
        [endpoint + '/count_tokens']: { fiveHour: 0, sevenDay: 0, unified7dOpus: 0 },
      },
    },
  };
  const config = {
    proxy: { egressPolicy: 'inference-only' }, quotaProbeSeconds: 0,
    upstream: 'https://api.anthropic.com', upstreamProxy: false, accounts: [rampAccount],
  };
  async function start({ initialize = false, ...env } = {}) {
    daemon = await spawnServer({
      dir, signal: t.signal, config: () => globalThis.structuredClone(config),
      args: initialize ? ['--initialize-ramp-in'] : [], env: { NODE_EXTRA_CA_CERTS: caFile, ...env },
    });
    return daemon;
  }
  async function reload() {
    await writeFile(daemon.configPath, JSON.stringify({ ...config, proxy: { ...config.proxy, port: daemon.port } }));
    const response = await fetch(`http://127.0.0.1:${daemon.port}/teamclaude/reload`, { method: 'POST' });
    assert.equal(response.status, 200, await response.text());
  }
  function status(predicate = () => true) {
    return waitForStatus(daemon.port, predicate, { stopWhen: () => t.signal.aborted || daemon.child.exitCode !== null })
      .then(result => { assert.ok(result, daemon.output()); return result; });
  }
  function rampStatus(predicate) {
    return status(s => {
      const ramp = s.accounts.find(a => a.name === 'ramp')?.rampIn;
      return ramp && predicate(ramp);
    }).then(s => s.accounts.find(a => a.name === 'ramp').rampIn);
  }
  function post({ pin = 'ramp', path = endpoint, signal, ...body } = {}) {
    const prefix = pin ? `/tc-acct/${pin}` : '';
    return fetch(`http://127.0.0.1:${daemon.port}${prefix}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...payload, ...body }), signal: signal ?? t.signal,
    });
  }
  return {
    dir, config, account, rampAccount, calls, state, reset, bucket, start, reload, status, rampStatus, post,
    nextCall: index => next(calls, index), nextUsage: index => next(usageCalls, index),
    journal: join(dir, 'config.state.json.ramp-in.json'),
  };
}

async function answer(request, status) {
  const res = await request;
  assert.equal(res.status, status, await res.text());
}

test('daemon uses final model and advisor, reserves capacity through SSE completion, checks pin and fallback', { timeout: 25_000 }, async t => {
  const f = await fixture(t);
  f.rampAccount.rampIn = { stages: [{ concurrent: 2, fiveHour: 0.2, sevenDay: 0.15 }] };
  f.rampAccount.rampInBounds.concurrentLimit = 2;
  f.rampAccount.maxUsage = { unified5h: 0.07, unified7d: 0.07, unified7dOpus: 0.05 };
  const other = f.account('other');
  f.config.accounts.push(other);
  const reflectSpend = gate(t.signal);
  let firstReading = true;
  f.state.read = async call => {
    if (!firstReading) await reflectSpend.opened;
    firstReading = false;
    call.json(200, f.state.quota);
  };
  f.state.quota = {
    five_hour: f.bucket(0), seven_day: f.bucket(0),
    limits: [{ group: 'weekly', scope: { model: { display_name: 'Opus' } }, percent: 2,
      resets_at: new Date(f.reset).toISOString() }],
  };
  await f.start({ initialize: true });
  await f.nextUsage(0);
  await f.rampStatus(s => s.quota.fresh);
  const tools = [{ type: 'advisor_20260301', name: 'advisor', model: advisor }];
  await answer(f.post({ tools }), 503);
  assert.equal((await f.rampStatus(s => s.lastRefusal)).lastRefusal.window, 'unified7dOpus');
  assert.equal(f.calls.length, 0);

  f.state.infer = call => {
    if (call.auth === 'Bearer mock-other' || call.path.endsWith('/count_tokens')) return call.json(200, {});
    call.res.writeHead(200, { 'content-type': 'text/event-stream' });
    call.res.write('data: {"type":"message_start"}\n\n');
  };
  const streaming = f.post({ stream: true });
  const first = await f.nextCall(0);
  assert.equal(first.body.model, realModel);
  const response = await streaming;
  assert.equal(response.status, 200);
  await f.rampStatus(s => s.openSlots === 1);
  await answer(f.post({ path: endpoint + '/count_tokens' }), 503);
  assert.equal((await f.rampStatus(s => s.lastRefusal)).lastRefusal.reason, 'concurrency_limit');
  await answer(f.post({ pin: null, tools }), 200);
  assert.equal((await f.nextCall(1)).auth, 'Bearer mock-other');
  first.res.end('data: {"type":"message_stop"}\n\n');
  await response.text();
  await f.rampStatus(s => s.openSlots === 0 && s.pendingQuota === 1);
  await answer(f.post(), 503);
  assert.equal((await f.rampStatus(s => s.lastRefusal?.reason === 'window_limit')).lastRefusal.window, 'fiveHour');
  await answer(f.post({ path: endpoint + '/count_tokens' }), 200);
  assert.equal((await f.nextCall(2)).path, endpoint + '/count_tokens');

  // Retrying FROM the ordinary account must also check rampIn before the
  // fallback account sees any bytes.
  other.priority = -20;
  await f.reload();
  f.state.infer = call => call.json(503, { type: 'error' });
  await answer(f.post({ pin: null, tools }), 503);
  assert.equal(f.calls.length, 4);
  assert.equal(f.calls[3].auth, 'Bearer mock-other');

  f.state.quota = { ...f.state.quota, five_hour: f.bucket(4), seven_day: f.bucket(4) };
  reflectSpend.open();
  await f.rampStatus(s => s.pendingQuota === 0);
});

test('daemon discards local SSE EOF and cancellation as terminal evidence, and preserves slots over removal', { timeout: 25_000 }, async t => {
  const f = await fixture(t);
  f.rampAccount.rampIn.level = 1;
  f.state.infer = call => {
    call.res.writeHead(200, { 'content-type': 'text/event-stream' });
    call.res.write('data: {"type":"message_start"}\n\n');
  };
  f.config.accounts.push(f.account('other'));
  await f.start({ initialize: true });
  await f.rampStatus(s => s.quota.fresh);
  const eof = f.post({ stream: true });
  const first = await f.nextCall(0);
  const eofResponse = await eof;
  first.res.end();
  await eofResponse.text().catch(() => {});
  await f.rampStatus(s => s.uncertainSlots === 1);

  const abort = new AbortController();
  const canceled = f.post({ stream: true, signal: abort.signal });
  const second = await f.nextCall(1);
  const canceledResponse = await canceled;
  assert.equal(canceledResponse.status, 200);
  f.config.accounts.shift();
  await f.reload();
  await f.status(s => !s.accounts.some(a => a.name === 'ramp'));
  f.config.accounts.unshift(f.rampAccount);
  await f.reload();
  await f.rampStatus(s => s.quota.fresh && s.openSlots === 2);
  await answer(f.post(), 503);
  abort.abort();
  await second.closed;
  await f.rampStatus(s => s.uncertainSlots === 2 && s.pendingQuota === 2);
});

test('daemon restores a promoted stage after restart and demotes once for a common-window 429 on retry', async t => {
  const f = await fixture(t);
  f.rampAccount.rampIn = { level: 1, autoPromote: { minHours: 0, minSuccesses: 1 }, cooldownSeconds: 0 };
  f.config.accounts.push(f.account('other'));
  const initial = await f.start({ initialize: true });
  await f.rampStatus(s => s.quota.fresh);
  await answer(f.post(), 200);
  await f.rampStatus(s => s.level === 2 && s.openSlots === 0);
  await initial.stop();
  await f.start();
  const restored = await f.rampStatus(s => s.quota.fresh);
  assert.equal(restored.level, 2, 'restore uses the journal level rather than the configured starting level');
  f.state.infer = call => call.json(429, { type: 'error' }, { 'x-should-retry': 'false' });
  await answer(f.post(), 429);
  assert.equal((await f.rampStatus(s => s.level === 2 && s.openSlots === 0)).level, 2);

  f.state.infer = call => {
    if (call.auth === 'Bearer mock-other') call.json(200, {});
  };
  const offset = f.calls.length;
  const left = f.post({ pin: null });
  const first = await f.nextCall(offset);
  assert.equal(first.auth, 'Bearer mock-ramp');
  const right = f.post({ pin: null });
  const second = await f.nextCall(offset + 1);
  assert.equal(second.auth, 'Bearer mock-ramp');
  const reject = call => call.json(429, { error: { type: 'rate_limit_error' } }, {
    'anthropic-ratelimit-unified-5h-status': 'rejected',
    'anthropic-ratelimit-unified-5h-reset': String(Math.ceil(f.reset / 1000)), 'retry-after': '1',
  });
  reject(first);
  await answer(left, 200);
  await f.rampStatus(s => s.level === 1);
  reject(second);
  await answer(right, 200);
  assert.equal((await f.rampStatus(s => s.openSlots === 0)).level, 1);
  assert.deepEqual(f.calls.slice(offset + 2).map(call => call.auth), ['Bearer mock-other', 'Bearer mock-other']);
});

for (const phase of ['before-write', 'after-write', 'after-send']) {
  test(`restarts a real daemon ${phase} and restores the correct reservation`, { timeout: 25_000 }, async t => {
    const f = await fixture(t);
    const preload = join(f.dir, 'pause-journal.mjs');
    // Keep the production path intact. Pause before atomic replacement or
    // after the directory fsync, so SIGKILL strikes an exact durable boundary.
    await writeFile(preload, `
      import fs from 'node:fs';
      import { syncBuiltinESMExports } from 'node:module';
      import { dirname } from 'node:path';
      const [path, phase] = [process.env.RAMP_TEST_JOURNAL, process.env.RAMP_TEST_PHASE];
      const rename = fs.promises.rename;
      const open = fs.promises.open;
      let restored = false;
      let syncing = false;
      async function pause() {
        console.log('ramp-test: durable boundary');
        await new Promise(() => {});
      }
      fs.promises.rename = async function (src, dest) {
        if (dest !== path) return rename(src, dest);
        // Restore rewrites the journal once. The empty initial quota reading
        // makes no further writes until the first request reserves.
        if (!restored) {
          await rename(src, dest);
          restored = true;
          return;
        }
        if (phase === 'before-write') await pause();
        await rename(src, dest);
        syncing = true;
      };
      fs.promises.open = async function (file, ...args) {
        const handle = await open(file, ...args);
        if (syncing && file === dirname(path) && phase === 'after-write') {
          const sync = handle.sync.bind(handle);
          handle.sync = async () => { await sync(); await pause(); };
        }
        return handle;
      };
      syncBuiltinESMExports();
    `);
    const initialized = await f.start({ initialize: true });
    await initialized.stop();
    const lockPath = `${f.journal}.lock`;
    await assert.rejects(readFile(lockPath, 'utf8'), { code: 'ENOENT' });
    const env = phase === 'after-send' ? {} : {
      NODE_OPTIONS: `--import=${pathToFileURL(preload).href}`, RAMP_TEST_JOURNAL: f.journal, RAMP_TEST_PHASE: phase,
    };
    const proxy = await f.start(env);
    await f.rampStatus(s => s.quota.fresh);
    f.state.infer = () => {};
    const request = f.post().then(res => res.arrayBuffer(), error => error).catch(error => error);
    if (phase === 'after-send') await f.nextCall(0);
    else {
      while (!proxy.output().includes('ramp-test: durable boundary')) await delay(25, null, { signal: t.signal });
      assert.equal(f.calls.length, 0);
    }
    const exited = once(proxy.child, 'exit');
    proxy.child.kill('SIGKILL');
    assert.deepEqual(await exited, [null, 'SIGKILL']);
    assert.equal(JSON.parse(await readFile(lockPath, 'utf8')).pid, proxy.child.pid);
    await request;
    f.state.infer = call => call.json(200, {});
    const restarted = await f.start();
    const restored = await f.rampStatus(s => s.quota.fresh);
    assert.equal(JSON.parse(await readFile(lockPath, 'utf8')).pid, restarted.child.pid);
    const pending = phase === 'before-write' ? 0 : 1;
    assert.equal(restored.openSlots, pending);
    assert.equal(restored.uncertainSlots, pending);
    assert.equal(restored.pendingQuota, pending);
    await answer(f.post(), pending ? 503 : 200);
  });
}

test('missing initialized journal closes only the ramp scope across restart', { timeout: 20_000 }, async t => {
  const f = await fixture(t);
  f.config.accounts.push(f.account('other'));
  const daemon = await f.start({ initialize: true });
  await daemon.stop();
  await unlink(f.journal);
  await f.start({ initialize: true });
  await f.rampStatus(s => s.reasons.includes('journal_unavailable'));
  await answer(f.post(), 503);
  await answer(f.post({ pin: 'other' }), 200);
  assert.deepEqual(f.calls.map(call => call.auth), ['Bearer mock-other']);
});

test('daemon keeps a delayed partial reading incomplete and discards a late probe of the old binding', { timeout: 25_000 }, async t => {
  const f = await fixture(t);
  const old = gate(t.signal);
  const fresh = gate(t.signal);
  let reads = 0;
  f.state.read = async call => {
    reads++;
    if (reads === 1) return call.json(200, { five_hour: f.bucket(0) });
    if (call.auth === 'Bearer mock-ramp') {
      await old.opened;
      return call.json(200, f.state.quota);
    }
    await fresh.opened;
    call.json(200, { five_hour: f.bucket(0), seven_day: null, limits: [] });
  };
  await f.start({ initialize: true });
  await f.rampStatus(s => s.reasons.includes('quota_incomplete'));
  await answer(f.post(), 503);
  assert.equal((await f.nextUsage(1)).auth, 'Bearer mock-ramp');
  f.rampAccount.providerBinding = { accountUuid: 'new-account', orgUuid: 'org' };
  f.rampAccount.credentialsVersion = 1;
  f.rampAccount.accessToken = 'mock-new';
  await f.reload();
  old.open();
  assert.equal((await f.nextUsage(2)).auth, 'Bearer mock-new');
  await f.rampStatus(s => !s.quota.complete);
  await answer(f.post(), 503);
  assert.equal(f.calls.length, 0);
  fresh.open();
  await f.rampStatus(s => s.quota.fresh);
  await answer(f.post(), 200);
  assert.equal((await f.nextCall(0)).auth, 'Bearer mock-new');
});

test('legacy daemon keeps the normal inference path with a shorthand rampIn row', { timeout: 15_000 }, async t => {
  const f = await fixture(t);
  delete f.config.proxy.egressPolicy;
  const daemon = await f.start();
  const status = await f.status(s => s.accounts.length === 1);
  assert.equal(Object.hasOwn(status.accounts[0], 'rampIn'), false);
  await answer(f.post(), 200);
  assert.equal((await f.nextCall(0)).auth, 'Bearer mock-ramp');
  assert.doesNotMatch(daemon.output(), /rampIn journal/);
});
