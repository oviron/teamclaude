import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { AccountManager } from '../src/account-manager.js';
import { mergeAccountsForSave } from '../src/account-pairing.js';
import { accountRouteVersion, oauthRouteFetch, requireAccountRoute, validateAccountRoute } from '../src/account-egress.js';
import {
  commitManagedCredentials, confirmManagedBinding, decodeManagedAccount, encodeManagedAccount,
  isPendingLogin, publishManagedAccount, snapshotManagedTarget, validateManagedConfig,
} from '../src/managed-account-config.js';
import { resolveAccounts } from '../src/resolve-accounts.js';
import { syncAccountsFromDisk } from '../src/sync-accounts.js';
import { atomicConfigUpdate, withConfigLock } from '../src/config.js';
import { createDashboardLogin } from '../src/dashboard-login.js';
import { resetUpstreamProxy, setUpstreamProxy } from '../src/upstream-proxy.js';
import { persistManagedRefresh, strictPanelLoginRoute } from '../src/managed-oauth.js';
import { refreshAccessToken, startOAuthLogin } from '../src/oauth.js';
import { gate } from '../test-helpers/gate.js';

const pair = { accountUuid: 'provider-account', orgUuid: 'provider-org' };
const credentials = { accessToken: 'access-1', refreshToken: 'refresh-1', expiresAt: 4_000_000_000_000 };
const proxy = { port: 3456, egressPolicy: 'inference-only' };

function pending() {
  const config = { proxy, accounts: [] };
  publishManagedAccount(config, { externalAccountId: 'stand-1', identity: { cliVersion: '1' }, routing: null, rampIn: { level: 1 } });
  return config;
}

test('publication, explicit login, reload, rename and republish keep one stable row', async () => {
  const config = pending();
  const original = config.accounts[0];
  const target = snapshotManagedTarget(config, original);
  assert.equal(target.route.kind, 'direct');
  assert.equal(isPendingLogin(original), true);
  assert.deepEqual(await resolveAccounts(config), []);
  const manager = new AccountManager([], 0.98, { egressPolicy: proxy.egressPolicy });
  const disk = globalThis.structuredClone(config);
  const updated = commitManagedCredentials(disk, target, pair, credentials);
  assert.equal(updated.credentialsVersion, 1);
  assert.equal(updated.accountUuid, 'stand-1');
  const runtime = decodeManagedAccount(updated);
  assert.equal(runtime.accountUuid, pair.accountUuid);
  assert.deepEqual(encodeManagedAccount(runtime, updated), updated);
  await syncAccountsFromDisk(disk, config, manager);
  assert.equal(manager.accounts[0].accountUuid, pair.accountUuid);
  assert.equal(manager.accounts[0].credential, credentials.accessToken);
  updated.name = 'renamed';
  updated.priority = 3;
  const republished = publishManagedAccount(disk, { externalAccountId: 'stand-1', rampIn: { level: 0, stages: [{ concurrent: 2 }] } });
  assert.equal(republished.id, original.id);
  assert.equal(republished.name, 'renamed');
  assert.equal(republished.priority, 3);
  assert.deepEqual(republished.rampIn, { level: 1, stages: [{ concurrent: 2 }] });
  assert.deepEqual(republished.providerBinding, pair);
  assert.equal(republished.accessToken, credentials.accessToken);
  assert.equal(republished.routeVersion, 1);
  assert.equal(Object.hasOwn(republished, 'identity'), false);
  await syncAccountsFromDisk(disk, config, manager);
  assert.equal(manager.accounts[0].name, 'renamed');
  assert.equal(manager.accounts[0].identity, undefined);
  assert.equal(Object.hasOwn(config.accounts[0], 'routing'), false);
  assert.equal(config.accounts[0].accountUuid, 'stand-1');
});

test('wrong account or org, incomplete proof, and a pair already held by another row are rejected', () => {
  const config = pending();
  const first = snapshotManagedTarget(config, config.accounts[0]);
  commitManagedCredentials(config, first, pair, credentials);
  const other = publishManagedAccount(config, { externalAccountId: 'stand-2' });
  const next = snapshotManagedTarget(config, config.accounts[0]);
  const before = globalThis.structuredClone(config);
  assert.throws(() => confirmManagedBinding({ accountUuid: pair.accountUuid }, {}), /could not confirm/i);
  assert.throws(() => confirmManagedBinding(pair, { orgUuid: 'other-org' }), /disagree/);
  assert.throws(() => confirmManagedBinding(pair, { accountUuid: 'other-account' }), /disagree/);
  assert.throws(() => commitManagedCredentials(config, next, { ...pair, orgUuid: 'other-org' }, credentials), /does not match/);
  assert.throws(() => commitManagedCredentials(config, next, { ...pair, accountUuid: 'other-account' }, credentials), /does not match/);
  assert.throws(() => commitManagedCredentials(config, snapshotManagedTarget(config, other), pair, credentials), /already assigned/);
  assert.deepEqual(config, before);
  config.accounts.push({ ...other, id: 'foreign-id' });
  assert.throws(() => validateManagedConfig(config), /Duplicate externalAccountId/);
});

test('a rename preserves the selected target, while route edits and re-login expire it', () => {
  const config = pending();
  const target = snapshotManagedTarget(config, config.accounts[0]);
  config.accounts[0].name = 'renamed';
  const signedIn = commitManagedCredentials(config, target, pair, credentials);
  assert.equal(signedIn.name, 'renamed');
  assert.throws(() => commitManagedCredentials(config, target, pair, credentials), /target changed/);
  const next = snapshotManagedTarget(config, signedIn);
  signedIn.routing = 'socks5h://localhost:1080';
  assert.throws(() => commitManagedCredentials(config, next, pair, credentials), /target changed/);
});

test('a save merges disk credentials and stand deletions across a stale TUI or MCP snapshot', () => {
  const config = pending();
  const row = config.accounts[0];
  row.importFrom = '/old-file';
  const old = globalThis.structuredClone(row);
  const mgr = [];
  commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, { ...credentials, refreshTokenExpiresAt: 4_000_000_000_001 });
  commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, { accessToken: 'new-access', expiresAt: 4_000_000_000_000 });
  delete row.identity;
  delete row.rampIn;
  delete row.routing;
  const [saved] = mergeAccountsForSave([{ ...old, priority: 2 }], mgr, config.accounts);
  assert.deepEqual(saved, { ...row, priority: 2 });
  for (const field of ['importFrom', 'refreshToken', 'refreshTokenExpiresAt', 'routing', 'identity', 'rampIn']) {
    assert.equal(Object.hasOwn(saved, field), false, field);
  }
  assert.deepEqual(mergeAccountsForSave([old], mgr, []), []);
});

test('managed importFrom is pending and never read by resolve or reload', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-managed-file-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = pending();
  const file = join(dir, 'input.json');
  const row = config.accounts[0];
  row.importFrom = file;
  await writeFile(file, JSON.stringify(credentials));
  const manager = new AccountManager(await resolveAccounts(config));
  assert.equal(manager.accounts.length, 0);
  await syncAccountsFromDisk(config, { accounts: [] }, manager);
  assert.equal(manager.accounts.length, 0);
  const target = snapshotManagedTarget(config, row);
  commitManagedCredentials(config, target, pair, JSON.parse(await readFile(file, 'utf8')));
  await writeFile(file, JSON.stringify({ ...credentials, accessToken: 'replacement' }));
  assert.equal((await resolveAccounts(config))[0].accessToken, credentials.accessToken);
  assert.equal(Object.hasOwn(row, 'importFrom'), false);
});

test('managed refresh installs credentials in memory only after successful versioned commit', async () => {
  const disk = pending();
  const row = disk.accounts[0];
  commitManagedCredentials(disk, snapshotManagedTarget(disk, row), pair, { ...credentials, expiresAt: 1 });
  let release;
  let entered;
  const ready = new Promise(resolve => { entered = resolve; });
  const gate = new Promise(resolve => { release = resolve; });
  const manager = new AccountManager(await resolveAccounts(disk), 0.98, {
    egressPolicy: proxy.egressPolicy,
    refreshFn: async (_sent, _endpoint, route) => {
      assert.equal(route.kind, 'direct');
      return { ...credentials, accessToken: 'refreshed' };
    },
    persistManagedRefresh: async (target, sent, refresh) => {
      assert.equal(sent, row.refreshToken);
      const refreshed = await refresh();
      entered();
      await gate;
      commitManagedCredentials(disk, target, pair, refreshed);
      return refreshed;
    },
  });
  const refreshing = manager.ensureTokenFresh(0);
  await ready;
  assert.equal(manager.accounts[0].credential, credentials.accessToken);
  assert.equal(manager.accounts[0].credentialsVersion, 1);
  release();
  await refreshing;
  assert.equal(row.credentialsVersion, 2);
  assert.equal(manager.accounts[0].credentialsVersion, 2);
  assert.equal(manager.accounts[0].credential, 'refreshed');
});

test('dashboard resolves the selected target before opening OAuth and uses its snapshot to finish', async () => {
  const config = pending();
  const target = snapshotManagedTarget(config, config.accounts[0]);
  const login = createDashboardLogin({
    chooseTarget: async name => {
      assert.equal(name, config.accounts[0].name);
      return target;
    },
    startLogin: async options => {
      assert.equal(options.routing, target.route);
      return { url: 'https://example.test/authorize', tokens: Promise.resolve(credentials), submit: () => true, settled: new Promise(() => {}) };
    },
    upsert: async (tokens, options) => {
      assert.equal(options.target, target);
      return { action: 'updated', name: commitManagedCredentials(config, options.target, pair, tokens).name };
    },
    reload: () => {},
  });
  const start = await login.start({ account: config.accounts[0].name });
  config.accounts[0].name = 'renamed';
  assert.deepEqual(await login.finish(start.id, 'mock-code'), { ok: true, action: 'updated', account: 'renamed' });
});

test('ordinary dashboard renewal uses the same account route for exchange and completion', async () => {
  const route = requireAccountRoute('http://localhost:6789', { policy: proxy.egressPolicy });
  let selected = route;
  const login = createDashboardLogin({
    chooseTarget: async () => null,
    chooseRoute: name => {
      assert.equal(name, 'ordinary');
      return selected;
    },
    startLogin: async options => {
      assert.equal(options.routing, route);
      return { url: 'https://example.test/authorize', tokens: Promise.resolve(credentials), submit: () => true, settled: new Promise(() => {}) };
    },
    upsert: async (_tokens, { routing, account }) => {
      assert.equal(routing, route);
      return { action: 'updated', name: account };
    },
    reload: () => {},
  });
  const start = await login.start({ account: 'ordinary' });
  selected = requireAccountRoute(null, { policy: proxy.egressPolicy });
  assert.deepEqual(await login.finish(start.id, 'mock-code'), { ok: true, action: 'updated', account: 'ordinary' });
});

test('route validation distinguishes inherit, direct, proxy and errors at startup, add, reload and setRouting', async () => {
  const listener = { host: '127.0.0.1', port: proxy.port };
  const strict = { policy: proxy.egressPolicy, listener };
  assert.equal(requireAccountRoute(null).kind, 'inherit');
  assert.equal(requireAccountRoute('  ', strict).kind, 'direct');
  assert.notEqual(accountRouteVersion(requireAccountRoute(null)), accountRouteVersion(requireAccountRoute(null, strict)));
  const input = pending();
  const entry = input.accounts[0];
  const am = new AccountManager([{ name: 'active', type: 'apikey', apiKey: 'key' }], 0.98, { listener, egressPolicy: proxy.egressPolicy });
  for (const routing of ['https://proxy.invalid', `http://localhost:${proxy.port}`, 17]) {
    const malformed = { ...entry, routing };
    const result = validateAccountRoute(routing, strict);
    assert.ok(result.error);
    assert.equal(result.route, null);
    assert.throws(() => new AccountManager([malformed], 0.98, { listener, egressPolicy: proxy.egressPolicy }));
    assert.throws(() => am.addAccount(malformed));
    assert.throws(() => am.setRouting(0, routing));
    await assert.rejects(syncAccountsFromDisk({ proxy, accounts: [malformed] }, input, am));
    assert.equal(am.accounts[0].accountRoute.kind, 'direct');
  }
  assert.equal(am.addAccount(entry), -1);
  am.setRouting(0, 'socks5h://localhost:1080');
  assert.equal(am.accounts[0].accountRoute.kind, 'proxy');
  assert.notEqual(am.accounts[0].routeVersion, accountRouteVersion(requireAccountRoute(null, strict)));
  assert.throws(() => validateManagedConfig({ proxy: { egressPolicy: 'other' } }), /Invalid proxy.egressPolicy/);
});

test('reload snapshots a manual route edit even without a configured route revision', async () => {
  const config = pending();
  const row = config.accounts[0];
  commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, credentials);
  const manager = new AccountManager(await resolveAccounts(config), 0.98, { egressPolicy: proxy.egressPolicy });
  const disk = globalThis.structuredClone(config);
  disk.accounts[0].routing = 'http://localhost:6789';
  await syncAccountsFromDisk(disk, config, manager);
  assert.equal(manager.accounts[0].routeVersion, snapshotManagedTarget(disk, disk.accounts[0]).routeVersion);
  assert.equal(manager.accounts[0].accountRoute.kind, 'proxy');
});

test('duplicate managed grants are rejected at startup, reload, add and config write after file resolution', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-grant-'));
  const path = join(dir, 'config.json');
  const source = join(dir, 'credentials.json');
  const previous = process.env.TEAMCLAUDE_CONFIG;
  process.env.TEAMCLAUDE_CONFIG = path;
  t.after(async () => {
    if (previous === undefined) delete process.env.TEAMCLAUDE_CONFIG;
    else process.env.TEAMCLAUDE_CONFIG = previous;
    await rm(dir, { recursive: true, force: true });
  });
  const config = pending();
  const [row] = config.accounts;
  commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, credentials);
  const manager = new AccountManager(await resolveAccounts(config));
  const fileRow = { name: 'file', id: 'file-entry', type: 'oauth', importFrom: source };
  await writeFile(path, JSON.stringify(config));
  const original = await readFile(path, 'utf8');
  const withFile = { ...config, accounts: [row, fileRow] };
  for (const duplicate of [
    { ...credentials, accessToken: 'different-access' },
    { ...credentials, refreshToken: 'different-refresh' },
  ]) {
    await writeFile(source, JSON.stringify(duplicate));
    await assert.rejects(resolveAccounts(withFile), /credentials are already assigned/);
    await assert.rejects(syncAccountsFromDisk(withFile, config, manager), /credentials are already assigned/);
    assert.throws(() => manager.addAccount({ ...fileRow, ...duplicate }), /credentials are already assigned/);
    await assert.rejects(atomicConfigUpdate(disk => { disk.accounts.push(fileRow); }), /credentials are already assigned/);
    assert.equal(await readFile(path, 'utf8'), original);
    assert.equal(manager.accounts.length, 1);
  }
  assert.throws(() => manager.addAccount({ ...fileRow, ...pair, accessToken: 'different-access' }), /provider pair/);
});

for (const stage of ['route before write', 'route after write', 'credentials after write', 'policy before write']) {
  test(`managed refresh rechecks a change to ${stage}`, async t => {
    const dir = await mkdtemp(join(tmpdir(), 'tc-refresh-route-'));
    const path = join(dir, 'config.json');
    const previous = process.env.TEAMCLAUDE_CONFIG;
    process.env.TEAMCLAUDE_CONFIG = path;
    t.after(async () => {
      if (previous === undefined) delete process.env.TEAMCLAUDE_CONFIG;
      else process.env.TEAMCLAUDE_CONFIG = previous;
      await rm(dir, { recursive: true, force: true });
    });
    const config = pending();
    const [row] = config.accounts;
    commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, credentials);
    await writeFile(path, JSON.stringify(config));
    const target = snapshotManagedTarget(config, row);
    const created = gate(t.signal);
    const sent = gate(t.signal);
    const reply = gate(t.signal);
    let request;
    let writes = 0;
    t.mock.method(https, 'request', (_url, _options, callback) => {
      request = new EventEmitter();
      request.destroy = error => {
        request.destroyed = true;
        if (error) request.emit('error', error);
      };
      request.end = body => {
        writes++;
        assert.equal(JSON.parse(body).refresh_token, credentials.refreshToken);
        sent.open();
        void reply.opened.then(() => {
          const response = Readable.from([Buffer.from(JSON.stringify({
            access_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_in: 3600,
          }))]);
          Object.assign(response, { statusCode: 200, complete: true, headers: {} });
          callback(response);
        });
      };
      created.open();
      return request;
    });
    const nextRoute = 'http://localhost:6789';
    const refresh = persistManagedRefresh(target, credentials.refreshToken,
      (opts, route) => refreshAccessToken(credentials.refreshToken, undefined, route, opts), null,
      async (access, route) => {
        assert.equal(access, 'rotated-access', 'proof uses the access token issued by the refresh');
        if (route.kind === 'proxy') throw new Error('test: replacement proxy refused the connection');
        assert.equal(route.kind, 'direct', 'proof uses the route of the original grant');
        return pair;
      });
    const alreadySent = stage.endsWith('after write');
    const replaced = stage === 'credentials after write';
    const policyChange = stage === 'policy before write';
    const result = alreadySent && !replaced ? refresh : assert.rejects(refresh, policyChange ? /requires a restart/ : /target changed/);
    await created.opened;
    const ready = () => request.emit('socket', Object.assign(new EventEmitter(), { encrypted: true, authorized: true }));
    if (alreadySent) { ready(); await sent.opened; }
    await atomicConfigUpdate(disk => {
      if (policyChange) delete disk.proxy.egressPolicy;
      else if (replaced) commitManagedCredentials(disk, target, pair, { ...credentials, refreshToken: 'replacement-refresh' });
      else disk.accounts[0].routing = nextRoute;
    });
    if (!alreadySent) ready();
    else reply.open();
    await result;
    const [saved] = JSON.parse(await readFile(path, 'utf8')).accounts;
    assert.equal(saved.routing, policyChange || replaced ? null : nextRoute);
    assert.equal(writes, alreadySent ? 1 : 0);
    assert.equal(saved.refreshToken, replaced ? 'replacement-refresh' : alreadySent ? 'rotated-refresh' : credentials.refreshToken);
    assert.equal(saved.credentialsVersion, alreadySent ? 2 : 1);
  });
}

test('legacy managed refresh proves an incomplete rotation through the original route when the replacement proxy is down', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-refresh-legacy-route-'));
  const path = join(dir, 'config.json');
  const previous = process.env.TEAMCLAUDE_CONFIG;
  process.env.TEAMCLAUDE_CONFIG = path;
  t.after(async () => {
    if (previous === undefined) delete process.env.TEAMCLAUDE_CONFIG;
    else process.env.TEAMCLAUDE_CONFIG = previous;
    await rm(dir, { recursive: true, force: true });
  });
  const config = pending();
  config.proxy = { port: proxy.port };
  config.upstreamProxy = false;
  const [row] = config.accounts;
  const newRoute = 'http://localhost:6789';
  commitManagedCredentials(config, snapshotManagedTarget(config, row), pair, credentials);
  await writeFile(path, JSON.stringify(config));
  const direct = [];
  const dial = t.mock.method(https, 'request', () => { throw new Error('test: replacement proxy refused the connection'); });
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    direct.push(new URL(url).pathname);
    if (opts.method === 'POST') {
      assert.equal(JSON.parse(opts.body).refresh_token, credentials.refreshToken);
      await atomicConfigUpdate(disk => { disk.accounts[0].routing = newRoute; });
      return globalThis.Response.json({ access_token: 'rotated-access', refresh_token: 'rotated-refresh', expires_in: 3600 });
    }
    assert.equal(opts.headers.Authorization, 'Bearer rotated-access');
    return globalThis.Response.json({ account: { uuid: pair.accountUuid }, organization: { uuid: pair.orgUuid } });
  });
  const target = snapshotManagedTarget(config, row);
  await persistManagedRefresh(target, credentials.refreshToken,
    (opts, route) => refreshAccessToken(credentials.refreshToken, undefined, route, opts), null);
  assert.deepEqual(direct, ['/v1/oauth/token', '/api/oauth/profile']);
  assert.equal(dial.mock.callCount(), 0);
  const [saved] = JSON.parse(await readFile(path, 'utf8')).accounts;
  assert.equal(saved.routing, newRoute);
  assert.equal(saved.refreshToken, 'rotated-refresh');
  assert.equal(saved.credentialsVersion, 2);
  assert.deepEqual(saved.providerBinding, pair);
});

for (const change of ['route', 'route revision', 'account ID']) {
  test(`strict dashboard refuses renewal before OAuth write after a change to the ${change}`, async t => {
    const dir = await mkdtemp(join(tmpdir(), 'tc-panel-route-'));
    const path = join(dir, 'config.json');
    const previous = process.env.TEAMCLAUDE_CONFIG;
    process.env.TEAMCLAUDE_CONFIG = path;
    t.after(async () => {
      if (previous === undefined) delete process.env.TEAMCLAUDE_CONFIG;
      else process.env.TEAMCLAUDE_CONFIG = previous;
      await rm(dir, { recursive: true, force: true });
    });
    const config = { proxy, upstreamProxy: false, accounts: [{ id: 'existing', name: 'ordinary', type: 'oauth', ...credentials }] };
    const am = new AccountManager(config.accounts, 0.98, { egressPolicy: proxy.egressPolicy });
    await writeFile(path, JSON.stringify(config));
    const dial = t.mock.method(https, 'request', () => { throw new Error('unexpected OAuth request'); });
    const panel = createDashboardLogin({
      startLogin: startOAuthLogin,
      chooseRoute: () => strictPanelLoginRoute(config, am.accounts[0], null),
      upsert: () => assert.fail('stale OAuth flow was saved'),
      reload: () => assert.fail('stale OAuth flow triggered reload'),
    });
    const started = await panel.start({ account: 'ordinary' });
    assert.equal(started.ok, true, started.error);
    await atomicConfigUpdate(disk => {
      const [row] = disk.accounts;
      if (change === 'route') row.routing = 'http://localhost:6789';
      else if (change === 'route revision') row.routeVersion = 1;
      else row.id = 'replacement';
    });
    const result = await panel.finish(started.id, 'mock-code');
    assert.equal(result.ok, false);
    assert.match(result.error, /Login target or route changed/);
    assert.equal(dial.mock.callCount(), 0);
  });
}

test('typed inherit keeps the legacy fleet selector and rejects HTTP redirects', async t => {
  t.after(resetUpstreamProxy);
  setUpstreamProxy(null);
  const stub = t.mock.method(globalThis, 'fetch', async (_url, init) => {
    assert.equal(init.redirect, 'manual');
    return new globalThis.Response(null, { status: 302, headers: { location: 'https://redirect.invalid' } });
  });
  await assert.rejects(oauthRouteFetch('https://origin.invalid', {}, requireAccountRoute(null)), /redirect/);
  assert.equal(stub.mock.callCount(), 1);
});

test('config aliases share a lock and reject a timed-out modification', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-managed-lock-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'config.json');
  const alias = join(dir, 'alias.json');
  await writeFile(path, JSON.stringify(pending()));
  await symlink(path, alias);
  const original = await readFile(path, 'utf8');
  const before = process.env.TEAMCLAUDE_CONFIG;
  const beforeWait = process.env.TEAMCLAUDE_CONFIG_LOCK_WAIT_MS;
  t.after(() => {
    if (before === undefined) delete process.env.TEAMCLAUDE_CONFIG;
    else process.env.TEAMCLAUDE_CONFIG = before;
    if (beforeWait === undefined) delete process.env.TEAMCLAUDE_CONFIG_LOCK_WAIT_MS;
    else process.env.TEAMCLAUDE_CONFIG_LOCK_WAIT_MS = beforeWait;
  });
  process.env.TEAMCLAUDE_CONFIG = alias;
  process.env.TEAMCLAUDE_CONFIG_LOCK_WAIT_MS = '1';
  const owner = JSON.stringify({ pid: process.pid, at: Date.now() - 60_000 });
  await writeFile(`${path}.lock`, owner);
  await assert.rejects(atomicConfigUpdate(disk => { disk.proxy.port = 1001; }), /still held/);
  assert.equal(await readFile(path, 'utf8'), original);
  assert.equal(await readFile(`${path}.lock`, 'utf8'), owner);
  await rm(`${path}.lock`);
  await withConfigLock(alias, async canonical => {
    assert.equal(canonical, await realpath(path));
    assert.equal(JSON.parse(await readFile(`${path}.lock`, 'utf8')).pid, process.pid);
  });
});

test('strict exchange, profile and refresh choose the direct HTTPS agent despite a fleet proxy', async t => {
  const { default: https } = await import('node:https');
  const { PassThrough, Readable } = await import('node:stream');
  const { startOAuthLogin, refreshAccessToken, fetchProfile } = await import('../src/oauth.js');
  const { resolveUpstreamProxy } = await import('../src/upstream-proxy.js');
  t.after(resetUpstreamProxy);
  setUpstreamProxy(resolveUpstreamProxy({}, { HTTPS_PROXY: 'http://localhost:5901' }));
  const calls = [];
  let redirect = false;
  t.mock.method(https, 'request', (url, opts, callback) => {
    assert.equal(opts.agent.keepAlive, true, 'uses the direct pooled HTTPS agent');
    assert.equal(opts.agent.createConnection, https.Agent.prototype.createConnection);
    calls.push(url.pathname);
    const req = new PassThrough();
    req.once('finish', () => {
      const payload = {
        access_token: 'oauth-mock-access', refresh_token: 'oauth-mock-refresh', expires_in: 3600,
        account: { uuid: pair.accountUuid }, organization: { uuid: pair.orgUuid },
      };
      const res = Readable.from([Buffer.from(JSON.stringify(payload))]);
      res.statusCode = redirect ? 302 : 200;
      res.headers = redirect ? { location: 'https://other.invalid' } : {};
      callback(res);
    });
    return req;
  });
  const route = requireAccountRoute(null, { policy: 'inference-only' });
  const login = await startOAuthLogin({ loopback: false, routing: route });
  assert.equal(login.submit('mock-code'), true);
  const tokens = await login.tokens;
  assert.deepEqual(tokens.issuedTo, pair);
  const profile = await fetchProfile(tokens.accessToken, route);
  assert.deepEqual(confirmManagedBinding(tokens.issuedTo, profile), pair);
  const refresh = await refreshAccessToken(tokens.refreshToken, undefined, route);
  assert.deepEqual(refresh.issuedTo, pair);
  redirect = true;
  await assert.rejects(refreshAccessToken(tokens.refreshToken, undefined, route), /redirect/);
  assert.deepEqual(calls, ['/v1/oauth/token', '/api/oauth/profile', '/v1/oauth/token', '/v1/oauth/token']);
});

test('legacy identity and ramp data leave fleet, sx and per-account routing precedence intact', async t => {
  const { default: https } = await import('node:https');
  const { PassThrough, Readable } = await import('node:stream');
  const { upstreamFetch } = await import('../src/upstream-fetch.js');
  const { resolveUpstreamProxy } = await import('../src/upstream-proxy.js');
  t.after(resetUpstreamProxy);
  const row = { name: 'legacy', type: 'oauth', ...credentials, identity: { cliVersion: '1' }, rampIn: { level: 0 } };
  setUpstreamProxy(resolveUpstreamProxy({ upstreamProxy: 'http://localhost:5901' }, {}));
  const manager = new AccountManager([row]);
  const account = manager.accounts[0];
  assert.equal(account.accountRoute.kind, 'inherit');
  let sxReads = 0;
  const sx = { isProvisioned: () => true, getProxy: () => { sxReads++; return {}; } };
  const agents = [];
  t.mock.method(https, 'request', (_url, opts, callback) => {
    agents.push(opts.agent);
    const req = new PassThrough();
    req.once('finish', () => {
      const res = Readable.from([Buffer.from('{}')]);
      res.statusCode = 200;
      res.headers = {};
      callback(res);
    });
    return req;
  });
  const fetchLegacy = async useSx => {
    const response = await upstreamFetch('https://mock.invalid/legacy', { routing: account.routing }, sx, useSx);
    await response.text();
  };
  await fetchLegacy(false);
  assert.equal(agents[0].keepAlive, false, 'the fleet proxy is selected');
  assert.equal(sxReads, 0);
  await fetchLegacy(true);
  assert.equal(sxReads, 1, 'a legacy sx retry still uses sx');
  manager.setRouting(0, 'socks5h://localhost:5902');
  await fetchLegacy(true);
  assert.equal(sxReads, 1, 'account routing wins over sx and the fleet');
  assert.equal(account.routing.protocol, 'socks5h');
});
