import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import { compileRampIn, createRampIn, rampInJournalPaths } from '../src/account-ramp-in.js';
import { managedScope } from '../src/managed-account-config.js';

const binding = { accountUuid: 'account-a', orgUuid: 'org-a' };
const scope = managedScope(binding);
const version = { bindingVersion: 'b1', credentialsVersion: 1, routeVersion: 'route1', policyVersion: 'p1' };
const models = { mapped: ['sonnet'], advisor: ['opus'], plain: [] };
const families = { sonnet: 'sevenDay', opus: 'sevenDay' };
const common = ['fiveHour', 'sevenDay'];
const all = [...common, 'sonnet', 'opus'];
const start = 10_000;
const reset = 1_000_000;
let nextPath = 0;

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

function memoryJournal() {
  const files = new Map();
  let onWrite;
  return {
    files,
    intercept(callback) { onWrite = callback; },
    io: {
      async read(path) {
        if (!files.has(path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
        return files.get(path);
      },
      async write(path, contents, exclusive) {
        if (exclusive && files.has(path)) throw Object.assign(new Error('exists'), { code: 'EEXIST' });
        const write = () => files.set(path, contents);
        if (onWrite) return onWrite(path, contents, write);
        write();
      },
    },
  };
}

function harness(t, { rampIn = { level: 0 }, evidence = {}, journalPath, disk = false } = {}) {
  const time = { now: start };
  const path = journalPath ?? `/mock/ramp-in-${++nextPath}`;
  const journal = memoryJournal();
  const row = { binding, versions: version, rampIn, modelWindows: models, windowFamilies: families,
    concurrentLimit: 5, accountingLagMs: 200, ...evidence };
  function controller() {
    const ramp = createRampIn({ journalPath: path, clock: () => time.now, ...(disk ? {} : { journalIO: journal.io }) });
    t.after(() => ramp.close());
    return ramp;
  }
  const ramp = controller();
  let id = 0;
  function attempt(overrides = {}) {
    const model = overrides.model ?? 'plain';
    const advisor = overrides.advisor ?? null;
    const windows = [...new Set([...common, ...models[model] ?? [], ...models[advisor] ?? []])];
    return { id: `attempt-${++id}`, scope, ...version, endpoint: '/v1/messages',
      url: 'https://example.test/v1/messages', bytes: Buffer.from(JSON.stringify({ model, advisor })),
      model, advisor, windows, upperBounds: Object.fromEntries(windows.map(key => [key, 0.02])), ...overrides };
  }
  function reading(windows = {}, overrides = {}) {
    return { scope, ...version, readStartedAt: time.now, observedAt: time.now,
      windows: { ...Object.fromEntries(all.map(key => [key, measured()])), ...windows }, ...overrides };
  }
  function advance(ms) { time.now += ms; }
  async function boot() { await ramp.restore([row], { initialize: true }); }
  return { ramp, row, journal, path, controller, attempt, reading, time, advance, boot };
}

function measured(usedUpper = 0, overrides = {}) {
  return { kind: 'measured', usedUpper, externalUpper: 0.01, resetAt: reset, ...overrides };
}

async function assertDenied(promise, reason, window) {
  const result = await promise;
  assert.equal(result.ok, false);
  assert.equal(result.reason, reason);
  if (window) assert.equal(result.window, window);
}

test('compiles shorthand and validates full config', () => {
  const config = compileRampIn({ level: 0, autoPromote: { minHours: 24 } });
  assert.equal(compileRampIn(undefined), null);
  assert.deepEqual(config.stages, [
    { concurrent: 1, fiveHour: 0.2, sevenDay: 0.15 },
    { concurrent: 2, fiveHour: 0.4, sevenDay: 0.3 },
    { concurrent: 3, fiveHour: 0.6, sevenDay: 0.5 },
  ]);
  assert.deepEqual(config.reserve, { fiveHour: 0.3, sevenDay: 0.4, concurrent: 1 });
  assert.deepEqual(config.autoPromote, { minHours: 24, minSuccesses: 8 });
  for (const raw of [null, { unknown: 1 }, { level: 3 }, { quotaMaxAgeSeconds: 0 },
    { reserve: { fiveHour: 1.1 } }, { reserve: { concurrent: 0.1 } },
    { stages: [{ concurrent: 2 }] }, { autoPromote: { minSuccesses: -1 } }]) {
    assert.throws(() => compileRampIn(raw), /Invalid rampIn/);
  }
  assert.equal(compileRampIn({ stages: [{ concurrent: 1, fiveHour: 1, sevenDay: 1 }] }).stages.length, 1);
});

test('each final model and advisor window is enforced for pin, fallback and count_tokens', async t => {
  const { ramp, boot, attempt, reading, advance } = harness(t);
  await boot();
  const waits = [attempt({ model: 'mapped', advisor: 'advisor' }), attempt({ model: 'mapped' }),
    attempt({ endpoint: '/v1/messages/count_tokens' })];
  const initial = reading({ opus: measured(0.14), sonnet: measured(0.14), fiveHour: measured(0.19) });
  await ramp.observe(initial);
  for (const candidate of waits) await assertDenied(ramp.evaluate(candidate, initial), 'window_limit', 'fiveHour');
  advance(1);
  await ramp.observe(reading({ sevenDay: measured(0.14), sonnet: measured(0.14), opus: measured(0.14) }));
  for (const candidate of waits) await assertDenied(ramp.tryReserve(candidate), 'window_limit', 'sevenDay');
  advance(1);
  await ramp.observe(reading({ sonnet: measured(0.14), opus: measured(0.14) }));
  await assertDenied(ramp.tryReserve(waits[0]), 'window_limit', 'sonnet');
  await assertDenied(ramp.tryReserve(waits[1]), 'window_limit', 'sonnet');
  advance(1);
  await ramp.observe(reading({ opus: measured(0.14) }));
  await assertDenied(ramp.tryReserve(waits[0]), 'window_limit', 'opus');
  assert.equal(ramp.evaluate(waits[1]).ok, true);
  assert.equal((await ramp.tryReserve(waits[2])).ok, true);
  await assertDenied(ramp.evaluate(attempt({ model: 'mapped', advisor: 'advisor', windows: common })), 'unbounded_attempt');
  await assertDenied(ramp.evaluate(attempt({ model: 'unmapped' })), 'unbounded_attempt');
  await assertDenied(ramp.evaluate(attempt({ upperBounds: { fiveHour: 0.02 } })), 'unbounded_attempt');
  await assertDenied(ramp.evaluate(attempt({ endpoint: '/v1/unknown' })), 'unbounded_attempt');
});

test('reserve and maxUsage cap quota, and external spend between readings eats headroom', async t => {
  const { ramp, boot, reading, advance, attempt } = harness(t, {
    rampIn: { stages: [{ concurrent: 4, fiveHour: 1, sevenDay: 1 }], reserve: { fiveHour: 0.55 } },
    evidence: { maxUsage: { sevenDay: 0.25 }, concurrentLimit: 2 },
  });
  await boot();
  await ramp.observe(reading({ fiveHour: measured(0.44) }));
  await assertDenied(ramp.tryReserve(attempt()), 'window_limit', 'fiveHour');
  advance(1);
  await ramp.observe(reading({ sevenDay: measured(0.2, { externalUpper: 0.04 }) }));
  await assertDenied(ramp.tryReserve(attempt()), 'window_limit', 'sevenDay');
  advance(1);
  await ramp.observe(reading({ sevenDay: measured(0.08, { externalUpper: 0.01 }) }));
  const first = attempt();
  assert.equal((await ramp.tryReserve(first)).ok, true);
  await assertDenied(ramp.tryReserve(attempt()), 'concurrency_limit');
  await ramp.finish(first.id, { kind: 'finished' });
  advance(1);
  await ramp.observe(reading({ sevenDay: measured(0.18, { externalUpper: 0.04 }) }));
  await assertDenied(ramp.tryReserve(attempt()), 'window_limit', 'sevenDay');
});

test('unknown limits and missing bound close admission; zero and verified absence count as known', async t => {
  const { ramp, row, boot, attempt, reading, advance } = harness(t, { evidence: { concurrentLimit: undefined } });
  await boot();
  await ramp.observe(reading());
  await assertDenied(ramp.tryReserve(attempt()), 'concurrency_unknown');
  await ramp.configure([{ ...row, concurrentLimit: 3, accountingLagMs: undefined }]);
  await ramp.observe(reading());
  await assertDenied(ramp.tryReserve(attempt()), 'accounting_lag_unknown');
  await ramp.configure([{ ...row, concurrentLimit: 3 }]);
  advance(1);
  await ramp.observe(reading({ sevenDay: measured(0, { externalUpper: undefined }) }));
  await assertDenied(ramp.tryReserve(attempt()), 'external_spend_unknown', 'sevenDay');
  advance(1);
  const known = reading({ sevenDay: { kind: 'absent' }, fiveHour: measured(0, { externalUpper: 0 }) });
  await ramp.observe(known);
  assert.equal(ramp.status(scope).quota.complete, true);
  assert.equal((await ramp.tryReserve(attempt({ upperBounds: { fiveHour: 0, sevenDay: 0 } }), known)).ok, true);
});

test('exact decimal ceiling admits and parameter reload applies the new cap to the same snapshot', async t => {
  const { ramp, row, boot, reading, attempt } = harness(t);
  await boot();
  await ramp.observe(reading({ sevenDay: measured(0.1, { externalUpper: 0 }) }));
  const a = attempt({ upperBounds: { fiveHour: 0.02, sevenDay: 0.05 } });
  assert.equal(ramp.evaluate(a).ok, true);
  await ramp.configure([{ ...row, maxUsage: { default: 0.14 } }]);
  assert.equal(ramp.status(scope).quota.fresh, true);
  await assertDenied(ramp.tryReserve(a), 'window_limit', 'sevenDay');
});

test('partial responses never compose a snapshot; probe deduplication and backoff with interval zero', async t => {
  const { ramp, boot, attempt, reading, advance } = harness(t, { rampIn: { quotaProbeSeconds: 0, quotaMaxAgeSeconds: 3 } });
  await boot();
  const first = ramp.needProbe(scope);
  assert.ok(first);
  assert.deepEqual(first.versions, version);
  assert.equal(ramp.needProbe(scope), null);
  await ramp.observe(reading({}, { windows: { fiveHour: measured() } }), { probeId: first.id });
  await assertDenied(ramp.evaluate(attempt()), 'quota_incomplete');
  assert.equal(ramp.needProbe(scope), null);
  advance(2000);
  const second = ramp.needProbe(scope);
  assert.ok(second);
  await ramp.observe(reading({}, { windows: { sevenDay: measured(), sonnet: measured(), opus: { kind: 'absent' } } }),
    { probeId: second.id });
  assert.equal(ramp.status(scope).quota.complete, false);
  advance(4000);
  const third = ramp.needProbe(scope);
  assert.ok(third);
  await ramp.observe(reading(), { probeId: third.id });
  assert.equal(ramp.status(scope).quota.fresh, true);
  advance(3000);
  assert.ok(ramp.needProbe(scope));
});

test('serial last slot and exact single-use send grant after durable commit', async t => {
  const { ramp, boot, journal, attempt, reading, path } = harness(t);
  await boot();
  await ramp.observe(reading());
  const writing = deferred();
  const release = deferred();
  journal.intercept(async (_path, _text, write) => {
    writing.resolve();
    await release.promise;
    write();
  });
  const a = attempt();
  const b = attempt();
  const first = ramp.tryReserve(a);
  await writing.promise;
  const second = ramp.tryReserve(b);
  await assertDenied(ramp.validateSend(a), 'reservation_unavailable');
  assert.equal(JSON.parse(journal.files.get(path)).scopes[0].attempts.length, 0);
  release.resolve();
  assert.equal((await first).ok, true);
  await assertDenied(second, 'concurrency_limit');
  assert.equal(JSON.parse(journal.files.get(path)).scopes[0].attempts[0].state, 'may_have_sent');
  await assertDenied(ramp.validateSend({ ...a, bytes: Buffer.from('different') }), 'attempt_changed');
  assert.equal(ramp.validateSend(a).ok, true);
  await assertDenied(ramp.validateSend(a), 'reservation_unavailable');
});

test('quota ages while queued, during commit, and between grant and first write', async t => {
  const { ramp, boot, journal, attempt, reading, advance } = harness(t, { rampIn: { quotaMaxAgeSeconds: 1 } });
  await boot();
  let snapshot = reading();
  await ramp.observe(snapshot);
  const queued = attempt();
  assert.equal(ramp.evaluate(queued, snapshot).ok, true);
  advance(1000);
  await assertDenied(ramp.tryReserve(queued, snapshot), 'quota_stale');
  snapshot = reading();
  await ramp.observe(snapshot);
  const writing = deferred();
  const release = deferred();
  journal.intercept(async (_path, _text, write) => {
    writing.resolve();
    await release.promise;
    write();
  });
  const waiting = ramp.tryReserve(attempt());
  await writing.promise;
  advance(1000);
  release.resolve();
  await assertDenied(waiting, 'quota_stale');
  assert.equal(ramp.status(scope).pendingQuota, 0);
  await ramp.observe(reading());
  await assertDenied(ramp.tryReserve(attempt(), snapshot), 'quota_changed');
  const late = attempt();
  assert.equal((await ramp.tryReserve(late)).ok, true);
  advance(1000);
  await assertDenied(ramp.validateSend(late), 'quota_stale');
  assert.equal(await ramp.finish(late.id, { kind: 'unsent' }), true);
  assert.equal(ramp.status(scope).pendingQuota, 0);
});

test('coverage needs every window, a current binding and a read started after accounting delay', async t => {
  const { ramp, row, boot, reading, attempt, advance, time } = harness(t);
  await boot();
  await ramp.observe(reading());
  const a = attempt({ model: 'mapped', advisor: 'advisor' });
  assert.equal((await ramp.tryReserve(a)).ok, true);
  assert.equal(ramp.validateSend(a).ok, true);
  advance(10);
  const early = reading();
  advance(10);
  assert.equal(await ramp.finish(a.id, { kind: 'finished' }), true);
  advance(1000);
  await ramp.observe(early);
  assert.equal(ramp.status(scope).pendingQuota, 1);
  assert.equal(ramp.status(scope).openSlots, 0);
  const versions = { ...version, bindingVersion: 'b2' };
  const oldProbe = ramp.needProbe(scope);
  assert.ok(oldProbe);
  await ramp.configure([{ ...row, versions }]);
  assert.equal(await ramp.observe(reading()), false);
  assert.equal(await ramp.observe(reading(), { probeId: oldProbe.id }), false);
  const missingAdvisor = reading({}, versions);
  delete missingAdvisor.windows.opus;
  await ramp.observe(missingAdvisor);
  assert.equal(ramp.status(scope).quota.complete, false);
  assert.equal(ramp.status(scope).pendingQuota, 1);
  advance(1);
  await ramp.observe(reading({ opus: { kind: 'absent' } }, versions));
  assert.equal(ramp.status(scope).pendingQuota, 1);
  advance(1);
  await ramp.observe(reading({ opus: measured(0, { watermark: time.now }) }, versions));
  assert.equal(ramp.status(scope).pendingQuota, 0);
});

test('reset needs new response and proof to drop prior-epoch spend; watermark can cover before lag', async t => {
  const { ramp, boot, reading, attempt, advance, time } = harness(t, { evidence: { accountingLagMs: 5000 } });
  await boot();
  const resetAt = time.now + 50;
  await ramp.observe(reading({ fiveHour: measured(0, { resetAt }) }));
  const a = attempt();
  await ramp.tryReserve(a);
  ramp.validateSend(a);
  advance(5);
  await ramp.finish(a.id, { kind: 'finished' });
  advance(1);
  assert.equal(await ramp.observe(reading()), false);
  advance(44);
  await assertDenied(ramp.evaluate(attempt()), 'quota_stale');
  assert.equal(ramp.status(scope).pendingQuota, 1);
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).pendingQuota, 1);
  advance(1);
  await ramp.observe(reading({
    fiveHour: measured(0, { previousEpochsEndAt: resetAt }),
    sevenDay: measured(0, { watermark: time.now }),
  }));
  assert.equal(ramp.status(scope).pendingQuota, 0);
  advance(1);
  assert.equal(await ramp.observe(reading({ fiveHour: measured(0, { resetAt: resetAt + 100 }) })), false);
});

test('local EOF, cancel and retry retain ambiguity independently of quota until remote lifetime passes', async t => {
  const { ramp, boot, reading, attempt, advance, time } = harness(t, {
    rampIn: { quotaMaxAgeSeconds: 1 }, evidence: { remoteLifetimeMs: 400 },
  });
  await boot();
  await ramp.observe(reading());
  const cancelledBeforeSend = attempt();
  await ramp.tryReserve(cancelledBeforeSend);
  assert.equal(await ramp.finish(cancelledBeforeSend.id, { kind: 'unsent' }), true);
  assert.equal(await ramp.finish(cancelledBeforeSend.id, { kind: 'unsent' }), false);
  const eof = attempt();
  const grant = await ramp.tryReserve(eof);
  ramp.validateSend(eof);
  assert.equal(await ramp.finish(eof.id, { kind: 'maybe_sent' }), true);
  assert.equal(await ramp.finish(eof.id, { kind: 'maybe_sent' }), false);
  assert.equal(await ramp.finish(eof.id, { kind: 'unsent' }), false);
  advance(500);
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).uncertainSlots, 1);
  await assertDenied(ramp.tryReserve(attempt()), 'concurrency_limit');
  advance(grant.sendBy + 400 - time.now);
  assert.equal(ramp.status(scope).openSlots, 0);
  assert.equal(ramp.status(scope).pendingQuota, 1);
  advance(201);
  assert.ok(ramp.needProbe(scope));
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).pendingQuota, 0);
  const retry = attempt();
  assert.equal((await ramp.tryReserve(retry)).ok, true);
});

test('an uncertain slot with unknown remote duration survives early readings until confirmed terminal', async t => {
  const { ramp, boot, reading, attempt, advance } = harness(t);
  await boot();
  await ramp.observe(reading());
  const a = attempt();
  await ramp.tryReserve(a);
  ramp.validateSend(a);
  await ramp.finish(a.id, { kind: 'maybe_sent' });
  advance(10000);
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).uncertainSlots, 1);
  assert.equal(ramp.status(scope).pendingQuota, 1);
  await ramp.finish(a.id, { kind: 'finished', failure: 'request_429' });
  assert.equal(ramp.status(scope).openSlots, 0);
  assert.equal(ramp.status(scope).pendingQuota, 1);
  advance(201);
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).pendingQuota, 0);
});

test('promotes only on completed inference, age and headroom; deduplicates account 429 and persists cooldown', async t => {
  const { ramp, boot, reading, attempt, advance, controller, row } = harness(t, {
    rampIn: { autoPromote: { minSuccesses: 1, minHours: 1 / 3600 }, cooldownSeconds: 2 },
  });
  await boot();
  await ramp.observe(reading());
  const count = attempt({ endpoint: '/v1/messages/count_tokens' });
  await ramp.tryReserve(count);
  await ramp.finish(count.id, { kind: 'finished', success: true });
  assert.equal(ramp.status(scope).successes, 0);
  const inference = attempt();
  await ramp.tryReserve(inference);
  await ramp.finish(inference.id, { kind: 'finished', success: true });
  await ramp.finish(inference.id, { kind: 'finished', success: true });
  assert.equal(ramp.status(scope).successes, 1);
  assert.equal(ramp.status(scope).level, 0);
  const requestLimited = attempt();
  await ramp.tryReserve(requestLimited);
  advance(1100);
  await ramp.finish(requestLimited.id, { kind: 'finished', failure: 'request_429' });
  assert.equal(ramp.status(scope).level, 0);
  await ramp.observe(reading({ sevenDay: measured(0.15) }));
  assert.equal(ramp.status(scope).level, 0);
  advance(1);
  await ramp.observe(reading());
  assert.equal(ramp.status(scope).level, 1);
  const a = attempt();
  const b = attempt();
  await ramp.tryReserve(a);
  await ramp.tryReserve(b);
  await ramp.finish(a.id, { kind: 'finished', failure: 'account_429', episode: 'provider-episode' });
  assert.equal(ramp.status(scope).level, 0);
  const cooldown = ramp.status(scope).cooldownUntil;
  advance(1);
  await ramp.finish(b.id, { kind: 'finished', failure: 'account_429', episode: 'provider-episode' });
  assert.equal(ramp.status(scope).cooldownUntil, cooldown);
  await assertDenied(ramp.tryReserve(attempt()), 'cooldown');
  await ramp.close();
  const restarted = controller();
  await restarted.restore([row]);
  assert.equal(restarted.status(scope).level, 0);
  assert.equal(restarted.status(scope).cooldownUntil, cooldown);
});

test('request 429 and abort preserve level; route failure resets streak and manual level preserves holds', async t => {
  const { ramp, boot, row, reading, attempt, advance } = harness(t, {
    rampIn: { level: 2, autoPromote: { minSuccesses: 7, minHours: 1 } },
  });
  await boot();
  await ramp.observe(reading());
  const [a, b, c] = [attempt(), attempt(), attempt()];
  for (const entry of [a, b, c]) {
    assert.equal((await ramp.tryReserve(entry)).ok, true);
    assert.equal(ramp.validateSend(entry).ok, true);
  }
  await ramp.finish(a.id, { kind: 'finished', success: true });
  await ramp.finish(b.id, { kind: 'finished', failure: 'request_429' });
  await ramp.finish(c.id, { kind: 'maybe_sent' });
  assert.equal(ramp.status(scope).level, 2);
  assert.equal(ramp.status(scope).successes, 1);
  await ramp.invalidate(scope, version, 'route');
  assert.equal(ramp.status(scope).successes, 0);
  assert.equal(ramp.status(scope).quota.complete, false);
  advance(1);
  await ramp.configure([{ ...row, rampIn: { ...row.rampIn, level: 1 } }]);
  assert.equal(ramp.status(scope).level, 1);
  assert.equal(ramp.status(scope).pendingQuota, 3);
  assert.equal(ramp.status(scope).uncertainSlots, 1);
});

test('config and restore reject duplicate scopes, removal and re-add retain the open slot', async t => {
  const { ramp, row, boot, reading, attempt, advance } = harness(t);
  await assert.rejects(ramp.restore([row, { ...row, rampIn: undefined }], { initialize: true }), /Duplicate/);
  await boot();
  await ramp.observe(reading());
  const a = attempt();
  await ramp.tryReserve(a);
  assert.equal(ramp.validateSend(a).ok, true);
  await assert.rejects(ramp.configure([row, row]), /Duplicate/);
  await ramp.configure([]);
  assert.equal(ramp.status(scope).active, false);
  assert.equal(ramp.status(scope).openSlots, 1);
  advance(1);
  await ramp.configure([{ ...row, name: 'renamed', id: 'new-row-id' }]);
  await assertDenied(ramp.evaluate(attempt()), 'quota_unknown');
  await ramp.observe(reading());
  await assertDenied(ramp.tryReserve(attempt()), 'concurrency_limit');
  await ramp.finish(a.id, { kind: 'finished' });
  assert.equal(ramp.status(scope).openSlots, 0);
  assert.equal(ramp.status(scope).pendingQuota, 1);
});

for (const phase of ['before write', 'after write before send', 'after possible send']) {
  test(`restart ${phase}`, async t => {
    const { ramp, boot, row, reading, attempt, journal, controller } = harness(t);
    await boot();
    await ramp.observe(reading());
    const a = attempt();
    if (phase === 'before write') {
      journal.intercept(() => { throw new Error('injected fsync failure'); });
      await assertDenied(ramp.tryReserve(a), 'journal_write');
      await assertDenied(ramp.validateSend(a), 'journal_unavailable');
      journal.intercept(null);
    } else {
      assert.equal((await ramp.tryReserve(a)).ok, true);
      if (phase === 'after possible send') assert.equal(ramp.validateSend(a).ok, true);
    }
    await ramp.close();
    const restarted = controller();
    await restarted.restore([row]);
    await assertDenied(restarted.evaluate(attempt()), 'quota_unknown');
    await restarted.observe(reading());
    const pending = phase === 'before write' ? 0 : 1;
    assert.equal(restarted.status(scope).uncertainSlots, pending);
    assert.equal(restarted.status(scope).pendingQuota, pending);
    if (pending) await assertDenied(restarted.tryReserve(attempt()), 'concurrency_limit');
  });
}

test('I/O reporting failure after replacement still restores the ambiguous record', async t => {
  const { ramp, boot, row, reading, attempt, journal, controller } = harness(t);
  await boot();
  await ramp.observe(reading());
  journal.intercept((_path, _text, write) => { write(); throw new Error('directory fsync failed'); });
  await assertDenied(ramp.tryReserve(attempt()), 'journal_write');
  journal.intercept(null);
  await ramp.close();
  const restarted = controller();
  await restarted.restore([row]);
  assert.equal(restarted.status(scope).uncertainSlots, 1);
});

test('disk journal is private; loss or corruption blocks even with initialization requested', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-ramp-test-'));
  const diskPath = join(dir, 'ramp.json');
  const { ramp, row, boot, controller, reading, attempt } = harness(t, { journalPath: diskPath, disk: true });
  await boot();
  assert.equal((await stat(diskPath)).mode & 0o777, 0o600);
  assert.equal((await stat(`${diskPath}.initialized`)).mode & 0o777, 0o600);
  assert.throws(controller, /already has an owner/);
  await ramp.observe(reading());
  await ramp.tryReserve(attempt());
  const { scopes } = JSON.parse(await readFile(diskPath, 'utf8'));
  assert.equal(scopes[0].attempts[0].state, 'may_have_sent');
  await unlink(diskPath);
  await assertDenied(ramp.tryReserve(attempt()), 'concurrency_limit');
  await assert.rejects(ramp.finish(scopes[0].attempts[0].id, { kind: 'finished' }), { code: 'ENOENT' });
  await ramp.close();
  const restarted = controller();
  t.after(() => rm(dir, { recursive: true, force: true }));
  await assert.rejects(restarted.restore([row], { initialize: true }), { code: 'ENOENT' });
  assert.ok(restarted.status(scope).reasons.includes('journal_unavailable'));
});

test('a second process cannot restore or overwrite an owned ramp journal through a symlink', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-ramp-owner-'));
  const diskPath = join(dir, 'ramp.json');
  const { ramp, row, boot, reading, attempt } = harness(t, { journalPath: diskPath, disk: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  await boot();
  await ramp.observe(reading());
  const request = attempt();
  assert.equal((await ramp.tryReserve(request)).ok, true);
  assert.equal(ramp.validateSend(request).ok, true);
  const before = await readFile(diskPath, 'utf8');
  const alias = join(dir, 'alias.json');
  await symlink(diskPath, alias);
  const run = promisify(execFile);
  const restore = () => run(process.execPath, ['--input-type=module', '-e', `
    import { createRampIn } from ${JSON.stringify(new URL('../src/account-ramp-in.js', import.meta.url).href)};
    const journal = createRampIn({ journalPath: process.argv[1] });
    const row = JSON.parse(process.argv[2]);
    try {
      await journal.restore([row]);
      console.log(journal.status(${JSON.stringify(scope)}).uncertainSlots);
    } finally { await journal.close(); }
  `, alias, JSON.stringify(row)], {
    env: { ...process.env, TEAMCLAUDE_CONFIG_LOCK_WAIT_MS: '1' }, signal: t.signal,
  });
  await assert.rejects(restore(), /ramp\.json\.lock is still held/);
  assert.equal(await readFile(diskPath, 'utf8'), before);
  await ramp.close();
  assert.equal((await restore()).stdout.trim(), '1', 'the next owner recovers the open reservation');
});

test('a renamed config alias refuses initialization until the old journal and marker are migrated', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-ramp-migrate-'));
  const config = join(dir, 'config.json');
  const alias = join(dir, 'old-name.json');
  await writeFile(config, JSON.stringify({
    proxy: { port: 3456, egressPolicy: 'inference-only' }, upstreamProxy: false,
    accounts: [{ id: 'key', name: 'key', type: 'apikey', apiKey: 'mock' }],
  }));
  await symlink(config, alias);
  const { legacy, current } = await rampInJournalPaths(alias);
  const { ramp, boot, row, reading, attempt } = harness(t, { journalPath: legacy, disk: true });
  t.after(() => rm(dir, { recursive: true, force: true }));
  const run = promisify(execFile);
  const cli = new URL('../src/index.js', import.meta.url).pathname;
  const runWith = (configPath, ...args) => run(process.execPath, [cli, ...args], {
    env: { ...process.env, TEAMCLAUDE_CONFIG: configPath, TEAMCLAUDE_CONFIG_LOCK_WAIT_MS: '1' }, signal: t.signal,
  });
  const command = (...args) => runWith(alias, ...args);
  await boot();
  await ramp.observe(reading());
  assert.equal((await ramp.tryReserve(attempt())).ok, true);
  await assert.rejects(command('ramp-in-migrate'), /still held by another process/);
  await ramp.close();
  const marker = await readFile(legacy + '.initialized', 'utf8');
  const journal = await readFile(legacy, 'utf8');
  // Either surviving source file is evidence of previous initialization.
  await unlink(legacy);
  await assert.rejects(command('server', '--headless', '--initialize-ramp-in'), /rampIn journal or marker exists at the old config path/);
  await assert.rejects(command('ramp-in-migrate'), /requires a complete journal/);
  await writeFile(legacy, journal, { mode: 0o600 });
  await assert.rejects(command('server', '--headless', '--initialize-ramp-in'), /rampIn journal or marker exists at the old config path/);
  await assert.rejects(runWith(config, 'server', '--headless', '--initialize-ramp-in'), /rampIn journal or marker exists at the old config path/);
  await assert.rejects(readFile(current), { code: 'ENOENT' });
  await assert.rejects(readFile(current + '.initialized'), { code: 'ENOENT' });
  await writeFile(current, 'another journal', { mode: 0o600 });
  await assert.rejects(command('ramp-in-migrate'), /journals differ/);
  assert.equal(await readFile(current, 'utf8'), 'another journal');
  assert.equal(await readFile(legacy, 'utf8'), journal);
  await unlink(current);
  await writeFile(current + '.initialized', marker, { mode: 0o600 });
  await assert.rejects(command('ramp-in-migrate'), /initialized destination rampIn journal is missing/);
  await assert.rejects(readFile(current), { code: 'ENOENT' });
  await unlink(current + '.initialized');
  await command('ramp-in-migrate');
  assert.equal(await readFile(current, 'utf8'), journal);
  assert.equal(await readFile(current + '.initialized', 'utf8'), marker);
  await assert.rejects(readFile(legacy), { code: 'ENOENT' });
  await assert.rejects(readFile(legacy + '.initialized'), { code: 'ENOENT' });
  // A retry can finish cleanup after a crash between the two unlinks.
  await writeFile(legacy + '.initialized', marker, { mode: 0o600 });
  await runWith(config, 'ramp-in-migrate', '--from-config', alias);
  await assert.rejects(readFile(legacy + '.initialized'), { code: 'ENOENT' });
  const restored = createRampIn({ journalPath: current, clock: () => start });
  try {
    await restored.restore([row]);
    const status = restored.status(scope);
    assert.equal(status.openSlots, 1);
    assert.equal(status.uncertainSlots, 1);
    assert.equal(status.pendingQuota, 1);
  } finally { await restored.close(); }
});

test('checksum and duplicate journal scopes fail closed', async t => {
  const { ramp, boot, row, journal, path, controller } = harness(t);
  await boot();
  const good = journal.files.get(path);
  const altered = JSON.parse(good);
  altered.scopes[0].successes = 3;
  journal.files.set(path, JSON.stringify(altered));
  await ramp.close();
  const restarted = controller();
  await assert.rejects(restarted.restore([row], { initialize: true }), /Invalid rampIn journal/);
  const duplicate = JSON.parse(good);
  duplicate.scopes.push(duplicate.scopes[0]);
  duplicate.checksum = createHash('sha256').update(JSON.stringify(duplicate.scopes)).digest('hex');
  journal.files.set(path, JSON.stringify(duplicate));
  await assert.rejects(restarted.restore([row]), /Duplicate or invalid rampIn journal scope/);
  journal.files.set(path, good);
  await restarted.restore([row]);
  assert.equal(restarted.status(scope).successes, 0);
});
