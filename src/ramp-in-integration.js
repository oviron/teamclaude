import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import { compileRampIn } from './account-ramp-in.js';
import { strictRouteFor } from './account-egress.js';
import { isManagedAccount, managedScope } from './managed-account-config.js';
import { resolveMaxUsage, weeklyBucketForModel } from './model.js';
import { normalizeUsageBucket } from './oauth.js';

/** @typedef {import('./types.js').Attempt} Attempt */
/** @typedef {import('./account-ramp-in.js').ScopeConfig} ScopeConfig */
/** @typedef {import('./account-ramp-in.js').QuotaReadings} QuotaReadings */
/** @typedef {ReturnType<typeof import('./account-ramp-in.js').createRampIn>} Controller */
/** @typedef {Record<string, any>} Account */

/** @type {Readonly<Record<string, string>>} */
const common = { fiveHour: 'unified5h', sevenDay: 'unified7d' };
const endpoints = ['/v1/messages', '/v1/messages/count_tokens'];

/** @param {unknown} value @param {string[]} [keys] */
function object(value, keys) {
  if (!value || typeof value !== 'object' || Object.getPrototypeOf(value) !== Object.prototype ||
      keys && Object.keys(value).some(key => !keys.includes(key))) throw new Error('Invalid rampInBounds object');
  return /** @type {Record<string, any>} */ (value);
}

/** @param {unknown} value @param {string[]} keys */
function fractions(value, keys) {
  const values = object(value ?? {}, keys);
  if (Object.values(values).some(n => typeof n !== 'number' || !Number.isFinite(n) || n < 0 || n > 1)) {
    throw new Error('Invalid rampInBounds fraction');
  }
  return /** @type {Record<string, number>} */ (values);
}

/**
 * Bounds are operator-confirmed. Each endpoint bound covers one entire request
 * of any registered model/advisor combination. The external bound covers use
 * through the new request's accounting horizon starting at the quota reading.
 * @param {Account} row
 */
function evidence(row) {
  compileRampIn(row.rampIn);
  const input = object(row.rampInBounds === undefined ? {} : row.rampInBounds, [
    'modelWindows', 'scopedWeekly', 'upperBounds', 'externalUpper', 'roundingUpper',
    'concurrentLimit', 'accountingLagMs', 'remoteLifetimeMs',
  ]);
  const scopedWeekly = object(input.scopedWeekly ?? {});
  for (const [key, providerName] of Object.entries(scopedWeekly)) {
    if (!key.trim() || Object.hasOwn(common, key) || ['concurrent', 'default'].includes(key) ||
        typeof providerName !== 'string' || !providerName.trim() || providerName !== providerName.trim().toLowerCase()) {
      throw new Error('Invalid rampInBounds scopedWeekly');
    }
  }
  if (new Set(Object.values(scopedWeekly)).size !== Object.keys(scopedWeekly).length) {
    throw new Error('Duplicate rampInBounds scoped weekly window');
  }
  const keys = [...Object.keys(common), ...Object.keys(scopedWeekly)];
  const modelWindows = object(input.modelWindows ?? {});
  for (const [model, windows] of Object.entries(modelWindows)) {
    if (!model.trim() || !Array.isArray(windows) || windows.some(key => !Object.hasOwn(scopedWeekly, key))) {
      throw new Error('Invalid rampInBounds modelWindows');
    }
  }
  const upper = object(input.upperBounds ?? {}, endpoints);
  const { concurrentLimit, accountingLagMs, remoteLifetimeMs } = input;
  for (const value of [concurrentLimit, accountingLagMs, remoteLifetimeMs]) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0)) throw new Error('Invalid rampInBounds limit');
  }
  // Existing named buckets keep their maxUsage keys. Where the account has
  // both a documented alias and a window key, apply the stricter cap.
  const caps = row.maxUsage;
  if (typeof caps === 'number') fractions({ default: caps }, ['default']);
  else if (caps != null) fractions(caps, Object.keys(caps));
  const maxUsage = Object.fromEntries([...keys, 'default'].flatMap(key => {
    const weeklyAlias = Object.hasOwn(scopedWeekly, key) ? weeklyBucketForModel(scopedWeekly[key]) : null;
    const alias = Object.hasOwn(common, key) ? common[key]
      : weeklyAlias && weeklyAlias !== 'unified7d' ? weeklyAlias : key;
    const explicit = [key, alias].filter(name => caps != null && Object.hasOwn(caps, name)).map(name => caps[name]);
    const cap = explicit.length ? Math.min(...explicit) : resolveMaxUsage(caps, 'default');
    return cap !== null ? [[key, cap]] : [];
  }));
  return {
    scopedWeekly, modelWindows,
    windowFamilies: /** @type {ScopeConfig['windowFamilies']} */ (Object.fromEntries(
      Object.keys(scopedWeekly).map(key => [key, 'sevenDay']))),
    upperBounds: Object.fromEntries(endpoints.map(endpoint => [endpoint, fractions(upper[endpoint], keys)])),
    externalUpper: fractions(input.externalUpper, keys),
    roundingUpper: fractions(input.roundingUpper, keys),
    concurrentLimit, accountingLagMs, remoteLifetimeMs, maxUsage,
  };
}

/** @param {Account} account */
export function usesRampIn(account) {
  return account?.strictEgress === true && isManagedAccount(account) && account.rampIn !== undefined;
}

/** @param {Account[]} rows */
export function validateRampInRows(rows) {
  for (const row of rows) {
    if (isManagedAccount(row) && row.rampIn !== undefined) evidence(row);
  }
}

/** @param {Account} account @returns {ScopeConfig['versions']} */
export function rampInVersions(account) {
  return {
    bindingVersion: managedScope(account.providerBinding),
    credentialsVersion: account.credentialsVersion,
    routeVersion: account.routeVersion,
    policyVersion: createHash('sha256').update(JSON.stringify([
      account.credential, account.identity, account.modelMap, account.stripRequestFields,
      account.rampIn, account.rampInBounds, account.maxUsage,
    ])).digest('hex'),
  };
}

/** @param {Account} account */
function scopeRow(account) {
  return { ...evidence(account), binding: account.providerBinding, versions: rampInVersions(account), rampIn: account.rampIn };
}

/** @param {any} payload @param {ReturnType<typeof evidence>} bounds @returns {QuotaReadings['windows']} */
export function rampInQuotaWindows(payload, bounds) {
  if (!payload || typeof payload !== 'object') return {};
  // A malformed list or a malformed entry for a named window cannot certify
  // absence. Common windows also require the provider's explicit null.
  /** @type {{kind?: string, group?: string, scope?: {model?: {display_name?: string}}, percent?: number, resets_at?: string}[]|null} */
  const limits = Array.isArray(payload.limits) && payload.limits.every((/** @type {any} */ entry) =>
    entry && typeof entry === 'object' && (typeof entry.kind === 'string' || typeof entry.group === 'string'))
    ? payload.limits : null;
  /** @type {[string, any, boolean][]} */
  const sources = [
    ['fiveHour', payload.five_hour, payload.five_hour === null && !!limits &&
      !limits.some(entry => entry.kind === 'session')],
    ['sevenDay', payload.seven_day, payload.seven_day === null && !!limits &&
      !limits.some(entry => entry.group === 'weekly' && !entry.scope?.model ||
        entry.kind === 'weekly' && !entry.scope?.model)],
  ];
  for (const [key, name] of Object.entries(bounds.scopedWeekly)) {
    const entries = limits?.filter(entry => {
      const displayName = entry.scope?.model?.display_name;
      return entry.group === 'weekly' && typeof displayName === 'string' && displayName.trim().toLowerCase() === name;
    });
    const legacy = payload[`seven_day_${name}`];
    const entry = entries?.length === 1 ? entries[0] : null;
    sources.push([key, entry ? { utilization: entry.percent, resets_at: entry.resets_at }
      : (entries?.length ?? 0) > 1 ? null : legacy, !!entries && entries.length === 0 && legacy == null &&
      !limits?.some(item => item.group === 'weekly' && item.scope?.model &&
        typeof item.scope.model.display_name !== 'string')]);
  }
  /** @type {Record<string, import('./account-ramp-in.js').WindowReading>} */
  const windows = Object.create(null);
  for (const [key, raw, absent] of sources) {
    if (absent) {
      windows[key] = { kind: 'absent' };
      continue;
    }
    const percent = raw?.used_percentage ?? raw?.utilization ?? raw?.usedPercentage;
    if (typeof percent !== 'number' && (typeof percent !== 'string' || !/^\d+(?:\.\d+)?$/.test(percent))) continue;
    const bucket = normalizeUsageBucket(raw);
    const rounding = bounds.roundingUpper[key];
    if (!bucket || bucket.utilization === null || bucket.utilization < 0 ||
        bucket.resetAt === null || rounding === undefined) continue;
    windows[key] = { kind: 'measured', usedUpper: bucket.utilization + rounding,
      externalUpper: bounds.externalUpper[key], resetAt: bucket.resetAt };
  }
  return windows;
}

/** @param {string} reason */
function denied(reason) {
  return Object.assign(new Error(`rampIn admission refused (${reason})`), { code: 'TEAMCLAUDE_ATTEMPT_DENIED' });
}

/**
 * Keep the live manager and journal versions in step. A reload gates queued
 * sends while syncAccountsFromDisk can yield with a partially updated list.
 * @param {object} options
 * @param {Controller} options.controller
 * @param {() => Account[]} options.accounts
 * @param {(error: unknown) => void} options.onError
 */
export function connectRampIn({ controller, accounts, onError }) {
  /** @type {ReturnType<typeof scopeRow>[]} */
  let configured = [];
  let reloading = false;
  let restored = false;
  /** @type {Promise<void>|null} */
  let updating = null;
  /** @type {Set<string>} */
  const reserved = new Set();

  const rows = () => accounts().filter(a => usesRampIn(a) && a.providerBinding && a.credential).map(scopeRow);
  /** @param {boolean} initialize */
  async function restore(initialize) {
    const next = rows();
    await controller.restore(next, { initialize });
    configured = next;
    restored = true;
  }

  async function configure() {
    while (updating) await updating;
    const next = rows();
    if (isDeepStrictEqual(next, configured)) return;
    if (!restored) throw denied('journal_unavailable');
    const pending = controller.configure(next).then(() => { configured = next; });
    updating = pending;
    try { await pending; }
    finally { if (updating === pending) updating = null; }
  }

  /** @template T @param {() => Promise<T>} sync */
  async function reload(sync) {
    reloading = true;
    try {
      const result = await sync();
      if (restored) await configure().catch(onError);
      return result;
    } finally { reloading = false; }
  }

  /** @param {Account} account @param {ScopeConfig['versions']} versions */
  function isCurrent(account, versions) {
    if (reloading || accounts()[account.index] !== account || !usesRampIn(account) || !account.providerBinding) return false;
    const current = rampInVersions(account);
    return /** @type {(keyof typeof current)[]} */ (Object.keys(current)).every(key => current[key] === versions[key]);
  }

  /** @param {Attempt} attempt @param {Account} account @param {AbortSignal} signal */
  async function prepare(attempt, account, signal) {
    if (!usesRampIn(account)) return;
    if (!isCurrent(account, attempt)) throw denied('attempt_version');
    try { await configure(); }
    catch (error) { onError(error); throw denied('journal_unavailable'); }
    signal?.throwIfAborted();
    if (!isCurrent(account, attempt)) throw denied('attempt_version');
    const bounds = evidence(account);
    // The transport snapshot names one advisor. Refuse a body naming more,
    // since its additional model windows cannot be represented by Attempt.
    /** @type {{tools?: {type: string}[]}} */
    const { tools } = JSON.parse(Buffer.from(attempt.bytes).toString('utf8'));
    if ((tools?.filter(tool => tool.type === 'advisor_20260301').length ?? 0) > 1) throw denied('unbounded_attempt');
    const windows = [...new Set([...Object.keys(common),
      ...(Object.hasOwn(bounds.modelWindows, attempt.model) ? bounds.modelWindows[attempt.model] : []),
      ...(attempt.advisor !== null && Object.hasOwn(bounds.modelWindows, attempt.advisor) ? bounds.modelWindows[attempt.advisor] : []),
    ])];
    const bounded = Object.freeze({ ...attempt, windows: Object.freeze(windows),
      upperBounds: Object.freeze(bounds.upperBounds[attempt.endpoint]) });
    const result = await controller.tryReserve(bounded);
    if ('reason' in result) throw denied(result.reason);
    reserved.add(attempt.id);
    return () => {
      if (!isCurrent(account, attempt)) throw denied('attempt_version');
      const verdict = controller.validateSend(bounded);
      if ('reason' in verdict) throw denied(verdict.reason);
    };
  }

  /** @param {ScopeConfig['versions']} versions @param {'credentials'|'entitlement'|'route'} failure @param {number} [now] */
  async function invalidate(versions, failure, now) {
    if (!restored) return;
    try { await controller.invalidate(String(versions.bindingVersion), versions, failure, now); }
    catch (error) { onError(error); }
  }

  /** @param {Attempt} attempt @param {import('./upstream-fetch.js').AttemptResult} result */
  async function finish(attempt, result) {
    const { outcome: kind, successful: success, failure, episode, at } = result;
    try {
      if (reserved.delete(attempt.id)) await controller.finish(attempt.id, { kind, success, failure, episode }, at);
      else if (failure === 'credentials' || failure === 'entitlement' || failure === 'route') {
        await invalidate(attempt, failure, at);
      }
    } catch (error) {
      // The module faults the journal on a failed commit. The previous
      // durable hold survives, and any retry meets the closed admission gate.
      onError(error);
    }
  }

  /** @param {Account} account */
  async function needProbe(account) {
    if (!restored || reloading || !usesRampIn(account) || !account.providerBinding) return null;
    await configure();
    if (reloading || accounts()[account.index] !== account) return null;
    const ticket = controller.needProbe(managedScope(account.providerBinding));
    return ticket && { ticket, bounds: evidence(account), route: strictRouteFor(account) };
  }

  /** @param {Account} account */
  function status(account) {
    if (!usesRampIn(account) || !account.providerBinding) return undefined;
    return controller.status(managedScope(account.providerBinding));
  }

  return { restore, reload, prepare, finish, invalidate, needProbe, isCurrent, status, controller };
}
