import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRampIn } from '../src/account-ramp-in.js';
import { connectRampIn, rampInQuotaWindows, rampInVersions } from '../src/ramp-in-integration.js';
import { Prober } from '../src/prober.js';
import { gate } from '../test-helpers/gate.js';

test('rampIn uses whole probe responses, final model windows and only covering reads', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-ramp-adapter-'));
  let now = Date.now();
  const controller = createRampIn({ journalPath: join(dir, 'journal'), clock: () => now });
  t.after(async () => { await controller.close(); await rm(dir, { recursive: true, force: true }); });
  const account = {
    strictEgress: true, index: 0, name: 'scope', type: 'oauth', externalAccountId: 'published',
    providerBinding: { accountUuid: 'a', orgUuid: 'o' }, credential: 'mock',
    credentialsVersion: 1, routeVersion: 'direct', accountRoute: { kind: 'direct' },
    maxUsage: { unified5h: 0.1, unified7d: 0.1, unified7dFable: 0.08 },
    rampIn: { quotaProbeSeconds: 1, quotaMaxAgeSeconds: 60 },
    rampInBounds: {
      modelWindows: { executor: [], advisor: ['unified7dFable'] }, scopedWeekly: { unified7dFable: 'fable' },
      concurrentLimit: 2, accountingLagMs: 2000, remoteLifetimeMs: 60_000,
      upperBounds: { '/v1/messages': { fiveHour: 0.04, sevenDay: 0.04, unified7dFable: 0.04 } },
      externalUpper: { fiveHour: 0.01, sevenDay: 0.01, unified7dFable: 0.01 },
      roundingUpper: { fiveHour: 0, sevenDay: 0, unified7dFable: 0 },
    },
  };
  const accounts = [account];
  const errors = [];
  const ramp = connectRampIn({ controller, accounts: () => accounts, onError: error => errors.push(error) });
  await ramp.restore(true);
  const scope = rampInVersions(account).bindingVersion;
  const signal = new AbortController().signal;
  const attempt = (id, opts = {}) => ({
    ...rampInVersions(account), id, scope, model: 'executor', advisor: 'advisor',
    bytes: Buffer.from(JSON.stringify({ model: 'executor', tools: [{ type: 'advisor_20260301', model: 'advisor' }] })),
    url: 'http://example.test/v1/messages', endpoint: '/v1/messages', windows: [], upperBounds: {}, ...opts,
  });
  const deny = async (id, reason, opts) => assert.rejects(ramp.prepare(attempt(id, opts), account, signal),
    { code: 'TEAMCLAUDE_ATTEMPT_DENIED', message: new RegExp(reason) });
  const epoch = now + 90_000;
  const bucket = (utilization, resetAt = epoch) => ({ utilization, resets_at: new Date(resetAt).toISOString() });
  async function observe(payload, readStartedAt = now) {
    const probe = await ramp.needProbe(account);
    assert.ok(probe, 'the controller issued a quota probe');
    // Build through the same provider adapter as Prober, with controlled timestamps.
    assert.equal(await controller.observe({
      ...probe.ticket.versions, scope, readStartedAt, observedAt: readStartedAt,
      windows: rampInQuotaWindows(payload, probe.bounds),
    }, { probeId: probe.ticket.id }), true);
  }
  const whole = (five = 0, week = 0, family = 0, resetAt = epoch) => ({
    five_hour: bucket(five, resetAt), seven_day: bucket(week, resetAt),
    limits: [{ group: 'weekly', scope: { model: { display_name: 'Fable' } },
      percent: family, resets_at: new Date(resetAt).toISOString() }],
  });
  await deny('unknown', 'quota_unknown');
  await observe({ five_hour: bucket(0) });
  await deny('partial', 'quota_incomplete');
  now += 2100;
  await observe(whole(6, 0, 0));
  await deny('five-hour', 'window_limit');
  assert.equal(ramp.status(account).lastRefusal.window, 'fiveHour');
  now += 1100;
  await observe(whole(0, 6, 0));
  await deny('weekly', 'window_limit');
  assert.equal(ramp.status(account).lastRefusal.window, 'sevenDay');
  now += 1100;
  await observe(whole(0, 0, 4));
  await deny('advisor-window', 'window_limit');
  assert.equal(ramp.status(account).lastRefusal.window, 'unified7dFable');

  now += 1100;
  await observe({ five_hour: bucket(0), seven_day: bucket(0), limits: [] });
  assert.equal(ramp.status(account).quota.complete, true);
  await deny('no-cost-evidence', 'unbounded_attempt', { endpoint: '/v1/messages/count_tokens' });
  await deny('unknown-model', 'unbounded_attempt', { model: 'client-alias' });
  const [first, second] = await Promise.allSettled([
    ramp.prepare(attempt('first'), account, signal), ramp.prepare(attempt('second'), account, signal),
  ]);
  assert.equal(first.status, 'fulfilled');
  assert.match(second.reason.message, /concurrency_limit/);
  first.value();
  now += 100;
  await ramp.finish(attempt('first'), { outcome: 'finished', successful: true, at: now });
  assert.equal(ramp.status(account).openSlots, 0);
  assert.equal(ramp.status(account).pendingQuota, 1);

  const earlyRead = now - 20;
  now += 2100;
  await observe({ five_hour: bucket(2), seven_day: bucket(0), limits: [] }, earlyRead);
  await deny('background', 'window_limit');
  assert.equal(ramp.status(account).pendingQuota, 1);
  now = epoch + 10;
  await observe(whole(0, 0, 0, epoch + 90_000));
  assert.equal(ramp.status(account).pendingQuota, 0);
  const unsent = attempt('unsent');
  const validate = await ramp.prepare(unsent, account, signal);
  account.credentialsVersion++;
  assert.throws(validate, /attempt_version/);
  await ramp.finish(unsent, { outcome: 'unsent', successful: false, at: now });
  assert.equal(ramp.status(account).pendingQuota, 0);
  now += 1100;
  await observe(whole(0, 0, 0, epoch + 90_000));
  const stale = attempt('stale-grant');
  const validateStale = await ramp.prepare(stale, account, signal);
  now += 60_001;
  assert.throws(validateStale, /quota_stale/);
  await ramp.finish(stale, { outcome: 'unsent', successful: false, at: now });
  assert.equal(ramp.status(account).pendingQuota, 0);
  const old = await ramp.needProbe(account);
  account.providerBinding = { accountUuid: 'b', orgUuid: 'o' };
  await ramp.reload(async () => {});
  assert.equal(await controller.observe({
    ...old.ticket.versions, scope: old.ticket.scope, readStartedAt: now, observedAt: now, windows: {},
  }, { probeId: old.ticket.id }), false);
  assert.equal(ramp.status(account).quota.complete, false);
  assert.deepEqual(errors, []);
});

test('one ramp probe with global quota probing off, dedup and no snapshot from UI updates', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'tc-ramp-prober-'));
  const controller = createRampIn({ journalPath: join(dir, 'journal') });
  t.after(async () => { await controller.close(); await rm(dir, { recursive: true, force: true }); });
  const route = { kind: 'direct' };
  const account = {
    strictEgress: true, index: 0, name: 'a', type: 'oauth', externalAccountId: 'published',
    providerBinding: { accountUuid: 'a', orgUuid: 'o' }, credential: 'mock',
    credentialsVersion: 1, routeVersion: 'direct', accountRoute: route, rampIn: {},
    rampInBounds: { roundingUpper: { fiveHour: 0, sevenDay: 0 } },
  };
  const am = {
    accounts: [account], egressPolicy: 'inference-only', async ensureTokenFresh() {},
    applyUsageData(_index, usage) { this.usage = usage; },
  };
  am.rampIn = connectRampIn({ controller, accounts: () => am.accounts, onError: assert.fail });
  await am.rampIn.restore(true);
  am.applyUsageData(0, { fiveHour: { utilization: 0 }, sevenDay: { utilization: 0 } });
  assert.equal(am.rampIn.status(account).quota.complete, false);
  const writing = gate(t.signal);
  const release = gate(t.signal);
  const applied = gate(t.signal);
  const apply = am.applyUsageData.bind(am);
  am.applyUsageData = (index, usage) => { apply(index, usage); applied.open(); };
  let reads = 0;
  const prober = new Prober(am, { intervalMs: 0, async probeFn(token, pinned, options) {
    reads++;
    assert.equal(token, 'mock');
    assert.equal(pinned, route);
    options.checkWrite();
    writing.open();
    await release.opened;
    options.onPayload({ five_hour: { utilization: 0, resets_at: Date.now() + 60_000 }, seven_day: null, limits: [] });
    return { fiveHour: { utilization: 0 } };
  } });
  t.after(() => prober.stop());
  prober.start();
  await writing.opened;
  await prober.probeAccount(account);
  assert.equal(reads, 1);
  release.open();
  await applied.opened;
  assert.equal(am.rampIn.status(account).quota.complete, true);
  assert.equal(am.rampIn.status(account).quota.fresh, true);
});

for (const rejected of [false, true]) {
  test(`ramp probe ${rejected ? 'refreshes' : 'updates'} the original account after reindexing`, async t => {
    const account = { index: 1, name: 'ramp', type: 'oauth', credential: 'mock-access', refreshToken: 'mock-refresh',
      strictEgress: true, externalAccountId: 'published', rampIn: {}, providerBinding: { accountUuid: 'a', orgUuid: 'o' } };
    const earlier = { index: 0 };
    const later = { index: 2 };
    const entered = gate(t.signal);
    const release = gate(t.signal);
    const versions = {};
    const updates = [];
    const forced = [];
    const am = {
      accounts: [earlier, account, later],
      rampIn: {
        async needProbe() { return { ticket: { id: 'one', versions }, bounds: { scopedWeekly: {} }, route: { kind: 'direct' } }; },
        isCurrent(row, expected) { return this.am.accounts[row.index] === row && expected === versions; },
        async invalidate() { entered.open(); await release.opened; },
        controller: { async observe() { return true; }, endProbe() {} },
      },
      async ensureTokenFresh(index, force) { if (force) forced.push(this.accounts[index]); },
      applyUsageData(index) { updates.push(this.accounts[index]); },
    };
    am.rampIn.am = am;
    const prober = new Prober(am, { async probeFn(_token, _route, options) {
      options.checkWrite();
      if (rejected) return { status: 401, error: 'expired test credential' };
      options.onPayload({});
      entered.open();
      await release.opened;
      return { fiveHour: { utilization: 0 } };
    } });
    const probing = prober.probeAccount(account);
    await entered.opened;
    am.accounts.shift();
    account.index = 0;
    later.index = 1;
    release.open();
    await probing;
    assert.deepEqual(updates, rejected ? [] : [account]);
    assert.deepEqual(forced, rejected ? [account] : []);
  });
}
