import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { publishManagedAccount } from '../src/managed-account-config.js';

const cli = fileURLToPath(new URL('../src/index.js', import.meta.url));
const preload = fileURLToPath(new URL('../test-helpers/token-endpoint.js', import.meta.url));
const binding = { accountUuid: 'mock-account', orgUuid: 'mock-org' };
const future = 4_000_000_000_000;

async function cliFixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'tc-managed-cli-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const path = join(dir, 'config.json');
  const source = join(dir, 'credentials.json');
  const config = { proxy: {}, upstreamProxy: false, accounts: [] };
  const entry = publishManagedAccount(config, { externalAccountId: 'published' });
  entry.importFrom = source;
  await writeFile(path, JSON.stringify(config));
  await writeFile(source, JSON.stringify({ claudeAiOauth: { accessToken: 'import-access', refreshToken: 'import-refresh', expiresAt: future } }));
  const read = async () => JSON.parse(await readFile(path, 'utf8'));

  async function run(args, { profile = binding, tokens = binding, expiresIn = 3600, code, beforeCode } = {}) {
    const child = spawn(process.execPath, ['--import', preload, cli, ...args], {
      env: {
        ...process.env,
        TEAMCLAUDE_CONFIG: path,
        TEAMCLAUDE_TEST_TOKEN_RESPONSE: JSON.stringify({ access_token: 'login-access', refresh_token: 'login-refresh', expires_in: expiresIn, account: { uuid: tokens.accountUuid }, organization: { uuid: tokens.orgUuid } }),
        TEAMCLAUDE_TEST_PROFILE_RESPONSE: JSON.stringify({ account: { uuid: profile.accountUuid, email: 'different-name@example.test' }, organization: { uuid: profile.orgUuid } }),
      },
      stdio: ['pipe', 'pipe', 'pipe'],
      signal: t.signal,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    const output = once(child, 'close');
    let ready;
    const url = new Promise(resolve => { ready = resolve; });
    child.stdout.on('data', chunk => {
      stdout += chunk;
      if (/https:\/\/[^\n]+\n/.test(stdout)) ready();
    });
    child.stderr.on('data', chunk => { stderr += chunk; });
    try {
      if (code) {
        const result = await Promise.race([url, output]);
        if (result === undefined) {
          await beforeCode?.();
          child.stdin.end(`${code}\n`);
        }
      } else child.stdin.end();
      const [status] = await output;
      return { status, stdout, stderr };
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill();
    }
  }
  return { path, source, entry, read, run };
}

test('named CLI import consumes the configured file once and keeps the selected name and ID', async t => {
  const { entry, path, source, read, run } = await cliFixture(t);
  const out = await run(['import', '--name', entry.name]);
  assert.equal(out.status, 0, out.stderr);
  const { accounts } = await read();
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].id, entry.id);
  assert.equal(accounts[0].name, entry.name);
  assert.equal(accounts[0].accountUuid, entry.externalAccountId);
  assert.equal(accounts[0].accessToken, 'login-access');
  assert.equal(accounts[0].refreshToken, 'login-refresh');
  assert.match(out.stderr, /answered refresh_token/);
  assert.equal(accounts[0].credentialsVersion, 1);
  assert.deepEqual(accounts[0].providerBinding, binding);
  assert.equal(Object.hasOwn(accounts[0], 'importFrom'), false);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  await writeFile(source, JSON.stringify({ accessToken: 'replacement' }));
  assert.equal((await read()).accounts[0].accessToken, 'login-access');
  const wrong = await run(['import', '--name', entry.name, '--from', source], { profile: { ...binding, orgUuid: 'wrong-org' } });
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /does not match/);
  assert.deepEqual((await read()).accounts, accounts);
});

test('managed import rejects a refresh token for a different account even when the old profile matches', async t => {
  const { entry, read, run } = await cliFixture(t);
  const before = await read();
  const result = await run(['import', '--name', entry.name], { tokens: { ...binding, orgUuid: 'wrong-org' } });
  assert.equal(result.status, 1, result.stdout);
  assert.match(result.stderr, /answered refresh_token/);
  assert.match(result.stderr, /evidence disagree/);
  assert.deepEqual(await read(), before);
});

test('ordinary import refuses a grant already owned by a managed or file-backed row before renewing it', async t => {
  const { path, read, run, source } = await cliFixture(t);
  const config = await read();
  const [managed] = config.accounts;
  delete managed.importFrom;
  Object.assign(managed, { providerBinding: binding, accessToken: 'managed-access', refreshToken: 'managed-refresh' });
  config.accounts.push({ id: 'file', name: 'file', type: 'oauth', importFrom: source });
  await writeFile(path, JSON.stringify(config));
  for (const [accessToken, refreshToken] of [
    ['new-access', 'managed-refresh'], ['managed-access', 'new-refresh'],
    ['new-access', 'import-refresh'], ['import-access', 'new-refresh'],
  ]) {
    const result = await run(['import', '--json', JSON.stringify({ accessToken, refreshToken, expiresAt: 1 })]);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, /OAuth credential is already assigned/);
    assert.doesNotMatch(result.stderr, /answered refresh_token|answered authorization_code/);
    assert.deepEqual(await read(), config);
  }
});

test('ordinary import can reuse the grant of its explicitly named ordinary row', async t => {
  const { path, read, run, source } = await cliFixture(t);
  const config = await read();
  config.accounts.push({ id: 'file', name: 'file', type: 'oauth', importFrom: source, ...binding });
  await writeFile(path, JSON.stringify(config));
  const result = await run(['import', '--name', 'file', '--from', source]);
  assert.equal(result.status, 0, result.stderr);
  const saved = await read();
  assert.equal(saved.accounts.length, 2);
  assert.deepEqual(saved.accounts[0], config.accounts[0]);
  assert.equal(saved.accounts[1].id, 'file');
  assert.equal(saved.accounts[1].accessToken, 'import-access');
});

test('managed long-lived login saves the binding returned by the OAuth exchange', async t => {
  const { entry, read, run } = await cliFixture(t);
  const result = await run(['login', '--long-lived', '--name', entry.name], { code: 'mock-code', expiresIn: 31_536_000 });
  assert.equal(result.status, 0, result.stderr);
  const [row] = (await read()).accounts;
  assert.deepEqual(row.providerBinding, binding);
  assert.equal(row.longLived, true);
  assert.equal(row.accessToken, 'login-access');
  assert.equal(row.refreshToken, undefined);
});

test('run with an unavailable strict listener refuses auto-fallback before spawning Claude', async t => {
  const { path, read } = await cliFixture(t);
  const config = await read();
  config.proxy = { port: 3456, egressPolicy: 'inference-only' };
  await writeFile(path, JSON.stringify(config));
  const fake = `data:text/javascript,${encodeURIComponent(`
    import net from 'node:net';
    import child from 'node:child_process';
    import { EventEmitter } from 'node:events';
    import { syncBuiltinESMExports } from 'node:module';
    net.connect = () => {
      const peer = new EventEmitter();
      peer.setTimeout = () => {};
      queueMicrotask(() => peer.emit('error', new Error('test listener unavailable')));
      return peer;
    };
    child.spawnSync = () => { console.log('claude child started'); return { status: 0 }; };
    syncBuiltinESMExports();
  `)}`;
  const launch = async () => {
    const child = spawn(process.execPath, ['--import', fake, cli, 'run', '--no-mitm', '--auto-fallback'], {
      env: { ...process.env, TEAMCLAUDE_CONFIG: path, TEAMCLAUDE_DISABLE_AUTOUPDATE: '1' },
      signal: t.signal,
    });
    let output = '';
    child.stdout.on('data', chunk => { output += chunk; });
    child.stderr.on('data', chunk => { output += chunk; });
    const [status] = await once(child, 'close');
    return { status, output };
  };
  const strict = await launch();
  assert.equal(strict.status, 1, strict.output);
  assert.match(strict.output, /inference-only proxy is unavailable/);
  assert.doesNotMatch(strict.output, /claude child started/);
  delete config.proxy.egressPolicy;
  await writeFile(path, JSON.stringify(config));
  const legacy = await launch();
  assert.equal(legacy.status, 0, legacy.output);
  assert.match(legacy.output, /claude child started/);
});

test('named CLI login holds its selected ID across rename and refuses a route change during OAuth', async t => {
  const { entry, path, read, run } = await cliFixture(t);
  const first = await run(['login', '--token', '--name', entry.name], {
    code: 'mock-code',
    beforeCode: async () => {
      const disk = await read();
      disk.accounts[0].name = 'renamed-during-login';
      await writeFile(path, JSON.stringify(disk));
    },
  });
  assert.equal(first.status, 0, first.stderr);
  const saved = await read();
  assert.equal(saved.accounts[0].name, 'renamed-during-login');
  assert.equal(saved.accounts[0].id, entry.id);
  assert.equal(saved.accounts[0].accessToken, 'login-access');
  assert.equal(saved.accounts[0].credentialsVersion, 1);
  const second = await run(['login', '--token', '--name', 'renamed-during-login'], {
    code: 'mock-code',
    beforeCode: async () => {
      saved.accounts[0].routing = 'http://localhost:59321';
      await writeFile(path, JSON.stringify(saved));
    },
  });
  assert.equal(second.status, 1, second.stderr);
  assert.match(second.stderr, /target changed/);
  assert.deepEqual(await read(), saved);
});

test('an ambiguous managed name is refused before reading an import file', async t => {
  const { entry, path, read, run } = await cliFixture(t);
  const disk = await read();
  publishManagedAccount(disk, { externalAccountId: 'another', name: entry.name });
  await writeFile(path, JSON.stringify(disk));
  const result = await run(['import', '--name', entry.name, '--from', '/invalid-input']);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /target is ambiguous/);
  assert.doesNotMatch(result.stderr, /invalid-input/);
  assert.deepEqual(await read(), disk);
});

test('strict CLI routing refuses malformed and self routes before a config write', async t => {
  const { entry, path, read, run } = await cliFixture(t);
  const config = await read();
  config.proxy = { port: 3456, egressPolicy: 'inference-only' };
  await writeFile(path, JSON.stringify(config));
  for (const [routing, error] of [
    ['https://proxy.example.test:3128', /unsupported routing protocol/i],
    ['http://127.0.0.1:3456', /this server's own address/],
  ]) {
    const result = await run(['routing', entry.name, routing, '--no-check']);
    assert.equal(result.status, 1, result.stdout);
    assert.match(result.stderr, error);
    assert.deepEqual(await read(), config);
  }
});
