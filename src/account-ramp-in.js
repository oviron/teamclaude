import { createHash, randomUUID } from 'node:crypto';
import { lstat, open, readdir, readFile, realpath, rename, unlink } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { managedScope } from './managed-account-config.js';
import { resolveMaxUsage } from './model.js';
import { acquireConfigFileLock, canonicalConfigPath, getStatePath, withConfigLock } from './config.js';

/** @typedef {import('./types.js').Attempt} Attempt */
/** @typedef {import('./managed-account-config.js').ProviderBinding} ProviderBinding */
/** @typedef {Pick<Attempt, 'bindingVersion'|'credentialsVersion'|'routeVersion'|'policyVersion'>} Versions */
/** @typedef {'fiveHour'|'sevenDay'} WindowFamily */
/** @typedef {Readonly<Record<WindowFamily|'concurrent', number>>} Limits */
/**
 * @typedef {Readonly<{
 *   level: number, stages: readonly Limits[], reserve: Limits,
 *   autoPromote: Readonly<{minHours: number, minSuccesses: number}>|false,
 *   quotaMaxAgeSeconds: number, quotaProbeSeconds: number, cooldownSeconds: number
 * }>} RampConfig
 */
/**
 * The trusted adapter lists the scoped windows for every supported final model,
 * including advisor models. An empty list explicitly means common windows only.
 * concurrentLimit is the confirmed shared limit under the configured reserve
 * for external work. remoteLifetimeMs bounds remote work from the first write.
 * maxUsage uses normalized window keys and the usual optional default cap.
 * @typedef {Readonly<{
 *   binding: ProviderBinding, versions: Versions, rampIn?: unknown,
 *   modelWindows: Readonly<Record<string, readonly string[]>>,
 *   windowFamilies: Readonly<Record<string, WindowFamily>>,
 *   concurrentLimit?: number, accountingLagMs?: number, remoteLifetimeMs?: number,
 *   maxUsage?: number|Readonly<Record<string, number>>|null
 * }>} ScopeConfig
 */
/**
 * Fractions of window capacity. usedUpper includes rounding. externalUpper is
 * the bound for unreported/external spend through the lifetime of a new request.
 * An epoch is identified by its provider-confirmed reset timestamp.
 * previousEpochsEndAt requires provider evidence that spend before that boundary
 * in previous epochs is excluded from this window. A watermark certifies usage
 * accounting through that time. An absent window requires known non-applicability
 * over the admission horizon.
 * @typedef {{kind: 'measured', usedUpper: number, externalUpper?: number, resetAt: number,
 *   watermark?: number, previousEpochsEndAt?: number} | {kind: 'absent'}} WindowReading
 */
/**
 * A single response from the trusted quota adapter. 'absent' requires verified
 * absence in that response. Times are epoch milliseconds on the same clock.
 * @typedef {Versions & {scope: string, readStartedAt: number, observedAt: number,
 *   windows: Readonly<Record<string, WindowReading>>}} QuotaReadings
 */
/**
 * Only provider-confirmed terminal events qualify as finished. A maybe_sent
 * notice may be followed by authoritative completion. episode identifies an
 * account-scoped 429 episode across attempts and restarts.
 * @typedef {{kind: 'unsent'|'finished'|'maybe_sent', success?: boolean,
 *   failure?: 'credentials'|'entitlement'|'route'|'request_429'|'account_429', episode?: string}} Outcome
 */
/** @typedef {{ok: false, reason: string, window?: string, error?: unknown}} Denied */
/** @typedef {{ok: true, attemptId: string, sendBy: number}} Granted */
/**
 * write resolves only after the file and directory are durable. An exclusive
 * write creates the initialization marker and must fail if it already exists.
 * @typedef {{read(path: string): Promise<string>,
 *   write(path: string, contents: string, exclusive: boolean): Promise<void>}} JournalIO
 */
/** @typedef {{upper: number, resetAt: number|null}} Hold */
/**
 * @typedef {{id: string, endpoint: Attempt['endpoint'], versions: Versions, period: number,
 *   state: 'may_have_sent'|'maybe_sent'|'finished', sendBy: number,
 *   latestSpendAt: number|null, accountingLagMs: number, holds: Record<string, Hold>}} Reservation
 */
/**
 * @typedef {{scope: string, config: RampConfig, level: number, since: number, period: number,
 *   successes: number, cooldownUntil: number, episodes: string[], attempts: Reservation[]}} Budget
 */
/** @typedef {Omit<ScopeConfig, 'versions'> & {versions: Versions|undefined, scope: string, config: RampConfig|null, windows: Record<string, WindowFamily>}} CompiledScope */
/** @typedef {{readings: QuotaReadings, complete: boolean}} Snapshot */
/** @typedef {{id: string, scope: string, versions: Versions}} Probe */
/** @typedef {{active?: Probe, invalidated?: boolean, nextAt: number, failures: number}} ProbeState */

const common = /** @type {const} */ (['fiveHour', 'sevenDay']);
const defaultStages = [
  { concurrent: 1, fiveHour: 0.2, sevenDay: 0.15 },
  { concurrent: 2, fiveHour: 0.4, sevenDay: 0.3 },
  { concurrent: 3, fiveHour: 0.6, sevenDay: 0.5 },
];
const defaultReserve = { concurrent: 1, fiveHour: 0.3, sevenDay: 0.4 };
const journalVersion = 1;
const quotaScale = 1_000_000_000_000;

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function record(value) {
  return !!value && typeof value === 'object' &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value));
}

/** @param {unknown} value @returns {value is string} */
function nonblank(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

/** @param {unknown} value @returns {value is number} */
function nonnegative(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/** @param {unknown} value @returns {value is number} */
function integer(value) {
  return nonnegative(value) && Number.isSafeInteger(value);
}

/** @param {unknown} value @returns {value is number} */
function fraction(value) {
  return nonnegative(value) && value <= 1;
}

/** Convert to units with directional rounding at the accounting boundary.
 * @param {number} fraction @param {'up'|'down'} direction
 */
function quotaUnits(fraction, direction) {
  if (fraction > 1) return quotaScale + 1;
  const nearest = Math.round(fraction * quotaScale);
  if (direction === 'up' && nearest / quotaScale < fraction) return nearest + 1;
  if (direction === 'down' && nearest / quotaScale > fraction) return nearest - 1;
  return nearest;
}

/** @param {unknown} value @param {string[]} keys @param {string} name */
function fields(value, keys, name) {
  if (!record(value) || Object.keys(value).some(key => !keys.includes(key))) {
    throw new Error(`Invalid rampIn ${name}`);
  }
  return value;
}

/** @param {unknown} value @param {Limits|undefined} defaults @param {string} name */
function limits(value, defaults, name) {
  const values = { ...defaults, ...fields(value, [...common, 'concurrent'], name) };
  const { concurrent, fiveHour, sevenDay } = values;
  if (!integer(concurrent) || !fraction(fiveHour) || !fraction(sevenDay)) {
    throw new Error(`Invalid rampIn ${name}`);
  }
  return Object.freeze({ concurrent, fiveHour, sevenDay });
}

/** @param {unknown} value @param {number} fallback @param {string} name */
function seconds(value, fallback, name) {
  if (value === undefined) return fallback;
  if (!nonnegative(value) || !Number.isSafeInteger(Math.ceil(value * 1000))) {
    throw new Error(`Invalid rampIn ${name}`);
  }
  return value;
}

/**
 * Compile operator policy. Runtime evidence and limits are provided by the
 * adapter independently of the stage defaults.
 * @param {unknown} raw @returns {RampConfig|null}
 */
export function compileRampIn(raw) {
  if (raw === undefined) return null;
  const input = fields(raw, [
    'level', 'stages', 'reserve', 'autoPromote', 'quotaMaxAgeSeconds', 'quotaProbeSeconds', 'cooldownSeconds',
  ], 'config');
  const stageInput = input.stages === undefined ? defaultStages : input.stages;
  if (!Array.isArray(stageInput) || stageInput.length === 0) throw new Error('Invalid rampIn stages');
  const stages = Object.freeze(Array.from(stageInput, stage => limits(stage, undefined, 'stage')));
  const level = input.level === undefined ? 0 : input.level;
  if (!integer(level) || level >= stages.length) throw new Error('Invalid rampIn level');
  const reserve = limits(input.reserve === undefined ? {} : input.reserve, defaultReserve, 'reserve');
  const promotion = input.autoPromote === undefined || input.autoPromote === false
    ? null
    : fields(input.autoPromote, ['minHours', 'minSuccesses'], 'autoPromote');
  const minHours = promotion?.minHours === undefined ? 24 : promotion.minHours;
  const minSuccesses = promotion?.minSuccesses === undefined ? 8 : promotion.minSuccesses;
  if (!nonnegative(minHours) || !Number.isSafeInteger(Math.ceil(minHours * 3600000)) || !integer(minSuccesses)) {
    throw new Error('Invalid rampIn autoPromote');
  }
  const quotaMaxAgeSeconds = seconds(input.quotaMaxAgeSeconds, 120, 'quotaMaxAgeSeconds');
  if (quotaMaxAgeSeconds === 0) throw new Error('Invalid rampIn quotaMaxAgeSeconds');
  return Object.freeze({
    level, stages, reserve, autoPromote: promotion ? Object.freeze({ minHours, minSuccesses }) : false,
    quotaMaxAgeSeconds, quotaProbeSeconds: seconds(input.quotaProbeSeconds, 0, 'quotaProbeSeconds'),
    cooldownSeconds: seconds(input.cooldownSeconds, 300, 'cooldownSeconds'),
  });
}

/** @param {Versions} value */
function versionsOf({ bindingVersion, credentialsVersion, routeVersion, policyVersion }) {
  return { bindingVersion, credentialsVersion, routeVersion, policyVersion };
}

/** @param {unknown} value @returns {value is Versions} */
function validVersions(value) {
  return record(value) && (nonblank(value.bindingVersion) || integer(value.bindingVersion)) &&
    integer(value.credentialsVersion) && nonblank(value.routeVersion) &&
    (nonblank(value.policyVersion) || integer(value.policyVersion));
}

/** @param {ScopeConfig[]} rows */
function compileScopes(rows) {
  /** @type {Map<string, CompiledScope>} */
  const result = new Map();
  for (const row of rows) {
    if (!nonblank(row.binding?.accountUuid) || !nonblank(row.binding?.orgUuid)) {
      throw new Error('Missing confirmed rampIn binding');
    }
    const scope = managedScope(row.binding);
    if (result.has(scope)) throw new Error('Duplicate rampIn scope');
    const config = compileRampIn(row.rampIn);
    /** @type {Record<string, WindowFamily>} */
    const windows = { ...row.windowFamilies, fiveHour: 'fiveHour', sevenDay: 'sevenDay' };
    if (config && (
      !validVersions(row.versions) ||
      !record(row.modelWindows) || !record(row.windowFamilies) ||
      Object.entries(row.windowFamilies).some(([window, family]) =>
        !nonblank(window) || !common.includes(family) ||
        (Object.hasOwn(defaultReserve, window) && window !== family)) ||
      Object.values(row.modelWindows).some(keys =>
        !Array.isArray(keys) || [...keys].some(key => !nonblank(key) || !Object.hasOwn(windows, key))) ||
      (row.maxUsage != null && !fraction(row.maxUsage) &&
        (!record(row.maxUsage) || !Object.values(row.maxUsage).every(fraction))) ||
      (row.concurrentLimit !== undefined && !integer(row.concurrentLimit)) ||
      (row.accountingLagMs !== undefined && !integer(row.accountingLagMs)) ||
      (row.remoteLifetimeMs !== undefined && !integer(row.remoteLifetimeMs))
    )) throw new Error('Invalid rampIn scope evidence');
    result.set(scope, {
      scope, config, windows,
      binding: { accountUuid: row.binding.accountUuid, orgUuid: row.binding.orgUuid },
      versions: config ? versionsOf(row.versions) : undefined,
      modelWindows: globalThis.structuredClone(row.modelWindows),
      windowFamilies: globalThis.structuredClone(row.windowFamilies),
      concurrentLimit: row.concurrentLimit,
      accountingLagMs: row.accountingLagMs,
      remoteLifetimeMs: row.remoteLifetimeMs,
      maxUsage: record(row.maxUsage) ? Object.assign(Object.create(null), row.maxUsage) : row.maxUsage,
    });
  }
  return result;
}

/** @param {string} data */
function digest(data) {
  return createHash('sha256').update(data).digest('hex');
}

/** @param {string} path */
async function syncDirectory(path) {
  const directory = await open(path, 'r');
  try { await directory.sync(); }
  finally { await directory.close(); }
}

/** @type {JournalIO} */
const fileJournal = {
  read: path => readFile(path, 'utf8'),
  async write(path, contents, exclusive) {
    const temporary = exclusive ? path : `${path}.${randomUUID()}.tmp`;
    const file = await open(temporary, 'wx', 0o600);
    try {
      try {
        await file.writeFile(contents, 'utf8');
        await file.sync();
      } finally {
        await file.close();
      }
      if (!exclusive) await rename(temporary, path);
      await syncDirectory(dirname(path));
    } catch (error) {
      // A partially written initialization marker must prevent automatic reset.
      if (!exclusive) await unlink(temporary).catch(() => {});
      throw error;
    }
  },
};

/** @param {unknown} error */
function missing(error) {
  return /** @type {NodeJS.ErrnoException} */ (error)?.code === 'ENOENT';
}

/** @param {Budget} budget @param {number} level @param {number} now */
function newPeriod(budget, level, now) {
  budget.level = level;
  budget.since = now;
  budget.successes = 0;
  budget.period++;
}

/** @param {string} text @param {string} identity @returns {Map<string, Budget>} */
function decodeJournal(text, identity) {
  const { version, journalId, scopes, checksum } = JSON.parse(text);
  if (version !== journalVersion || journalId !== identity || !Array.isArray(scopes) ||
      checksum !== digest(JSON.stringify(scopes))) throw new Error('Invalid rampIn journal');
  /** @type {Map<string, Budget>} */
  const budgets = new Map();
  const ids = new Set();
  for (const budget of scopes) {
    const pair = JSON.parse(budget.scope);
    if (!Array.isArray(pair) || pair.length !== 3 || !nonblank(pair[1]) || !nonblank(pair[2]) ||
        budget.scope !== managedScope({ accountUuid: pair[1], orgUuid: pair[2] }) || budgets.has(budget.scope)) {
      throw new Error('Duplicate or invalid rampIn journal scope');
    }
    const config = compileRampIn(budget.config);
    if (!config || !integer(budget.level) || budget.level >= config.stages.length ||
        !nonnegative(budget.since) || !integer(budget.period) || !integer(budget.successes) ||
        !nonnegative(budget.cooldownUntil) || !Array.isArray(budget.episodes) ||
        !budget.episodes.every(nonblank) || !Array.isArray(budget.attempts)) {
      throw new Error('Invalid rampIn journal budget');
    }
    for (const attempt of budget.attempts) {
      if (!nonblank(attempt.id) || ids.has(attempt.id) || !validVersions(attempt.versions) ||
          !['may_have_sent', 'maybe_sent', 'finished'].includes(attempt.state) ||
          !['/v1/messages', '/v1/messages/count_tokens'].includes(attempt.endpoint) ||
          !integer(attempt.period) || attempt.period > budget.period ||
          !nonnegative(attempt.sendBy) || !integer(attempt.accountingLagMs) ||
          (attempt.latestSpendAt !== null && !nonnegative(attempt.latestSpendAt)) ||
          (attempt.state === 'finished' && attempt.latestSpendAt === null) ||
          !record(attempt.holds) || !common.every(window => Object.hasOwn(attempt.holds, window)) ||
          !Object.values(attempt.holds).every(hold => record(hold) && fraction(hold.upper) &&
            (hold.resetAt === null || nonnegative(hold.resetAt)))) throw new Error('Invalid rampIn journal attempt');
      ids.add(attempt.id);
      if (attempt.state === 'may_have_sent') attempt.state = 'maybe_sent';
    }
    budgets.set(budget.scope, { ...budget, config });
  }
  return budgets;
}

/** @param {string} configPath */
function journalForConfig(configPath) {
  return getStatePath(configPath) + '.ramp-in.json';
}

/** @param {string} configPath @param {string} [oldConfigPath] */
export async function rampInJournalPaths(configPath, oldConfigPath = configPath) {
  const path = resolve(oldConfigPath);
  const oldName = join(await realpath(dirname(path)), basename(path));
  const canonical = await canonicalConfigPath(configPath);
  return { legacy: journalForConfig(oldName), current: journalForConfig(canonical), canonical, oldName };
}

/** @param {string} path */
async function journalEntry(path) {
  try { return await lstat(path); }
  catch (error) { if (!missing(error)) throw error; return null; }
}

/** @param {string} path */
async function hasJournalFiles(path) {
  return Boolean(await journalEntry(path) || await journalEntry(path + '.initialized'));
}

/** @param {Awaited<ReturnType<typeof rampInJournalPaths>>} paths */
export async function assertRampInJournalLocation({ legacy, current, canonical, oldName }) {
  const migrationRequired = (/** @type {string} */ path) =>
    new Error(`A rampIn journal or marker exists at the old config path ${JSON.stringify(path)}. Stop the daemon and run teamclaude ramp-in-migrate --from-config <old-config-path>.`);
  if (legacy !== current && await hasJournalFiles(legacy)) throw migrationRequired(oldName);
  // A launch through the canonical name may still have the former symlink
  // alongside it. Only inspect links whose corresponding journal files exist.
  for (const dir of new Set([dirname(canonical), dirname(oldName)])) {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      if (!entry.isSymbolicLink()) continue;
      const alias = join(dir, entry.name);
      if (alias === oldName || !await hasJournalFiles(journalForConfig(alias))) continue;
      const target = await realpath(alias).catch(error => {
        if (missing(error)) return null;
        throw error;
      });
      if (target === canonical) throw migrationRequired(alias);
    }
  }
}

/** @param {string} path */
async function readMigrationFile(path) {
  const entry = await journalEntry(path);
  if (!entry) return null;
  if (!entry.isFile()) throw new Error('rampIn migration requires regular journal and marker files');
  return fileJournal.read(path);
}

/** @param {Awaited<ReturnType<typeof rampInJournalPaths>>} paths */
export async function migrateRampInJournal({ legacy, current }) {
  if (legacy === current) throw new Error('The old and current rampIn journal paths are the same');
  if (await canonicalConfigPath(legacy) !== legacy || await canonicalConfigPath(current) !== current) {
    throw new Error('rampIn migration requires distinct journal paths without file symlinks');
  }
  const [first, second] = [legacy, current].sort();
  await withConfigLock(first, () => withConfigLock(second, async () => {
    const oldMarker = legacy + '.initialized';
    const newMarker = current + '.initialized';
    const [oldData, oldId, newData, newId] = await Promise.all(
      [legacy, oldMarker, current, newMarker].map(readMigrationFile),
    );
    if (oldData === null && oldId === null) throw new Error('No rampIn journal or marker exists at the old config path');
    if (newId !== null && newData === null) throw new Error('The initialized destination rampIn journal is missing');
    if ((oldData !== null && newData !== null && oldData !== newData) ||
        (oldId !== null && newId !== null && oldId !== newId)) {
      throw new Error('The old and current rampIn journals differ. Resolve the conflict before migration.');
    }
    // Keep the source intact until both destination files are durable. A
    // retry can finish an interrupted copy or clean up one remaining source file.
    const data = oldData ?? newData;
    const id = oldId ?? newId;
    if (!data || !id || !/^[\da-f-]{36}$/.test(id) ||
        ((oldData === null || oldId === null) && (newData === null || newId === null))) {
      throw new Error('rampIn migration requires a complete journal and initialization marker');
    }
    decodeJournal(data, id);
    if (newData === null) await fileJournal.write(current, data, false);
    if (newId === null) await fileJournal.write(newMarker, id, false);
    await syncDirectory(dirname(current));
    if (oldData !== null) await unlink(legacy);
    if (oldId !== null) await unlink(oldMarker);
    await syncDirectory(dirname(legacy));
  }));
}

/** @param {Map<string, Budget>} budgets @param {Map<string, CompiledScope>} live @param {number} now */
function applyConfig(budgets, live, now) {
  for (const { scope, config } of live.values()) {
    if (!config) continue;
    const budget = budgets.get(scope);
    if (!budget) {
      budgets.set(scope, { scope, config, level: config.level, since: now, period: 0,
        successes: 0, cooldownUntil: 0, episodes: [], attempts: [] });
      continue;
    }
    if (config.level !== budget.config.level) newPeriod(budget, config.level, now);
    else if (budget.level >= config.stages.length) newPeriod(budget, config.stages.length - 1, now);
    budget.config = config;
  }
}

/** @param {string} reason @param {string} [window] @param {unknown} [error] @returns {Denied} */
function deny(reason, window, error) {
  return { ok: false, reason, ...(window !== undefined && { window }), ...(error !== undefined && { error }) };
}

/** @param {QuotaReadings} readings @param {CompiledScope} row @param {number} now */
function normalizeSnapshot(readings, row, now) {
  if (!isDeepStrictEqual(versionsOf(readings), row.versions) || !nonnegative(readings.readStartedAt) ||
      readings.readStartedAt > now || !nonnegative(readings.observedAt) ||
      readings.observedAt > readings.readStartedAt || !record(readings.windows)) return null;
  const windows = Object.fromEntries(Object.entries(readings.windows).filter(([, window]) =>
    record(window) && (window.kind === 'absent' ||
      (window.kind === 'measured' && nonnegative(window.usedUpper) && nonnegative(window.resetAt) &&
        window.resetAt > readings.observedAt &&
        (window.externalUpper === undefined || nonnegative(window.externalUpper)) &&
        (window.watermark === undefined || (nonnegative(window.watermark) && window.watermark <= now)) &&
        (window.previousEpochsEndAt === undefined || (nonnegative(window.previousEpochsEndAt) &&
          window.previousEpochsEndAt <= now))))));
  return {
    readings: { ...versionsOf(readings), scope: row.scope, readStartedAt: readings.readStartedAt,
      observedAt: readings.observedAt, windows },
    complete: Object.keys(row.windows).every(window => Object.hasOwn(windows, window)),
  };
}

/** @param {Snapshot|undefined} snapshot @param {RampConfig} config */
function snapshotDeadline(snapshot, config) {
  if (!snapshot?.complete) return 0;
  let deadline = snapshot.readings.observedAt + config.quotaMaxAgeSeconds * 1000;
  for (const window of Object.values(snapshot.readings.windows)) {
    if (window.kind === 'measured') deadline = Math.min(deadline, window.resetAt);
  }
  return deadline;
}

/** @param {Reservation} attempt @param {number} now */
function holdsSlot(attempt, now) {
  return attempt.state !== 'finished' && (attempt.latestSpendAt === null || now < attempt.latestSpendAt);
}

/** @param {Reservation} attempt @param {QuotaReadings} readings @param {number} lag @param {number} now */
function covered(attempt, readings, lag, now) {
  const last = attempt.latestSpendAt;
  if (last === null || now < last) return false;
  const accountedAt = last + Math.max(lag, attempt.accountingLagMs);
  const afterAccounting = readings.readStartedAt > accountedAt && readings.observedAt >= accountedAt;
  return Object.entries(attempt.holds).every(([key, hold]) => {
    const window = Object.hasOwn(readings.windows, key) && readings.windows[key];
    if (!window) return false;
    if (window.kind === 'absent') return hold.resetAt === null && afterAccounting;
    return (window.watermark !== undefined && window.watermark > last) || afterAccounting ||
      (hold.resetAt !== null && window.resetAt > hold.resetAt && window.previousEpochsEndAt !== undefined && window.previousEpochsEndAt > last);
  });
}

/** @param {Budget} budget @param {CompiledScope} row @param {string} key @param {WindowReading} window */
function headroom(budget, row, key, window) {
  if (window.kind === 'absent') return Infinity;
  if (!nonnegative(window.externalUpper)) return null;
  const family = row.windows[key];
  const maxUsage = resolveMaxUsage(row.maxUsage, key) ?? 1;
  const ceiling = Math.min(quotaUnits(budget.config.stages[budget.level][family], 'down'),
    quotaScale - quotaUnits(budget.config.reserve[family], 'up'), quotaUnits(maxUsage, 'down'));
  let occupied = quotaUnits(window.usedUpper, 'up') + quotaUnits(window.externalUpper, 'up');
  for (const attempt of budget.attempts) {
    if (occupied > quotaScale) break;
    if (Object.hasOwn(attempt.holds, key)) occupied += quotaUnits(attempt.holds[key].upper, 'up');
  }
  return ceiling - occupied;
}

/** @param {Budget} budget @param {Snapshot|undefined} snapshot @param {CompiledScope} row @param {number} now */
function promotionAt(budget, snapshot, row, now) {
  const { autoPromote, stages } = budget.config;
  if (!snapshot?.complete || !autoPromote || budget.level + 1 >= stages.length ||
      budget.successes < autoPromote.minSuccesses || now >= snapshotDeadline(snapshot, budget.config) ||
      row.accountingLagMs === undefined || row.concurrentLimit === undefined ||
      row.concurrentLimit <= budget.config.reserve.concurrent) return null;
  for (const key of Object.keys(row.windows)) {
    const remaining = headroom(budget, row, key, snapshot.readings.windows[key]);
    if (remaining === null || !(remaining > 0)) return null;
  }
  return Math.max(budget.cooldownUntil, budget.since + autoPromote.minHours * 3600000);
}

/** @param {Attempt} attempt @param {CompiledScope} row */
function attemptWindows(attempt, row) {
  if (!nonblank(attempt.id) || !['/v1/messages', '/v1/messages/count_tokens'].includes(attempt.endpoint) ||
      !nonblank(attempt.url) || !(attempt.bytes instanceof Uint8Array) || attempt.bytes.length === 0 ||
      !nonblank(attempt.model) || !Object.hasOwn(row.modelWindows, attempt.model) ||
      (attempt.advisor !== null && (!nonblank(attempt.advisor) || !Object.hasOwn(row.modelWindows, attempt.advisor))) ||
      !Array.isArray(attempt.windows) || !record(attempt.upperBounds)) return null;
  const windows = new Set([...common, ...row.modelWindows[attempt.model],
    ...(attempt.advisor === null ? [] : row.modelWindows[attempt.advisor])]);
  if (windows.size !== attempt.windows.length || ![...windows].every(key =>
    attempt.windows.includes(key) && Object.hasOwn(attempt.upperBounds, key) && fraction(attempt.upperBounds[key]))) return null;
  return windows;
}

/** @param {Attempt} attempt */
function fingerprint(attempt) {
  const { id, scope, endpoint, url, model, advisor, windows, upperBounds, bytes } = attempt;
  return createHash('sha256')
    .update(JSON.stringify([id, scope, endpoint, url, model, advisor, windows, upperBounds, versionsOf(attempt)]))
    .update(bytes)
    .digest('hex');
}

const journalOwners = new Set();

/**
 * The controller holds the journal's file lock from restore through close.
 * @param {{journalPath: string, clock?: () => number, journalIO?: JournalIO}} options
 */
export function createRampIn({ journalPath, clock = Date.now, journalIO = fileJournal }) {
  const ownerKey = resolve(journalPath);
  let path = ownerKey;
  let marker = `${path}.initialized`;
  /** @type {Awaited<ReturnType<typeof acquireConfigFileLock>>|undefined} */
  let fileOwner;
  if (journalOwners.has(ownerKey)) throw new Error('rampIn journal already has an owner');
  journalOwners.add(ownerKey);
  /** @type {Map<string, Budget>} */
  let budgets = new Map();
  /** @type {Map<string, CompiledScope>} */
  let live = new Map();
  /** @type {Map<string, Snapshot>} */
  const snapshots = new Map();
  // Keep the last complete epoch evidence across partial responses.
  /** @type {Map<string, QuotaReadings>} */
  const lastComplete = new Map();
  /** @type {Map<string, number>} */
  const observationFloor = new Map();
  /** @type {Map<string, ProbeState>} */
  const probes = new Map();
  /** @type {Map<string, Denied>} */
  const refusals = new Map();
  // Only reservations from this process can authorize a write. The journal
  // carries no request body, URL, or fingerprint.
  /** @type {Map<string, string>} */
  const leases = new Map();
  let ready = false;
  let closed = false;
  let restoring = false;
  let fault = false;
  let identity = '';
  let durable = '';
  let tail = Promise.resolve();
  let lastTime = 0;

  /** @param {number} [now] */
  function currentTime(now = 0) {
    const value = clock();
    if (!nonnegative(value) || !nonnegative(now)) throw new Error('Invalid rampIn clock');
    lastTime = Math.max(lastTime, value, now);
    return lastTime;
  }

  /** @template T @param {() => Promise<T>|T} operation @returns {Promise<T>} */
  function serial(operation) {
    const result = tail.then(operation);
    tail = result.then(() => {}, () => {});
    return result;
  }

  /** @param {Map<string, Budget>} next @param {boolean} [firstWrite] */
  async function commit(next, firstWrite = false) {
    const scopes = [...next.values()];
    const text = JSON.stringify({ version: journalVersion, journalId: identity, scopes,
      checksum: digest(JSON.stringify(scopes)) });
    try {
      if (await journalIO.read(marker) !== identity || (!firstWrite && await journalIO.read(path) !== durable)) {
        throw new Error('rampIn journal changed outside its owner');
      }
      await journalIO.write(path, text, false);
    } catch (error) {
      fault = true;
      throw error;
    }
    durable = text;
    budgets = next;
  }

  /** @param {ScopeConfig[]} rows @param {{initialize?: boolean}} [options] */
  async function restore(rows, { initialize = false } = {}) {
    const candidate = compileScopes(rows);
    if (closed || (ready && !fault) || restoring) throw new Error('rampIn restore requires an inactive controller');
    restoring = true;
    return serial(async () => {
      try {
        if (journalIO === fileJournal && !fileOwner) {
          fileOwner = await acquireConfigFileLock(path);
          path = fileOwner.path;
          marker = `${path}.initialized`;
        }
        let firstWrite = false;
        try {
          identity = await journalIO.read(marker);
        } catch (error) {
          if (!missing(error) || !initialize || fault || identity) throw error;
          try {
            await journalIO.read(path);
          } catch (readError) {
            if (!missing(readError)) throw readError;
            firstWrite = true;
          }
          if (!firstWrite) throw new Error('rampIn journal exists without its initialization marker');
          identity = randomUUID();
          await journalIO.write(marker, identity, true);
        }
        if (!/^[\da-f-]{36}$/.test(identity)) throw new Error('Invalid rampIn journal marker');
        durable = firstWrite ? '' : await journalIO.read(path);
        const next = firstWrite ? new Map() : decodeJournal(durable, identity);
        applyConfig(next, candidate, currentTime());
        await commit(next, firstWrite);
        live = candidate;
        snapshots.clear();
        lastComplete.clear();
        observationFloor.clear();
        const at = currentTime();
        for (const scope of live.keys()) observationFloor.set(scope, at);
        probes.clear();
        refusals.clear();
        leases.clear();
        fault = false;
        ready = true;
      } catch (error) {
        fault = true;
        throw error;
      } finally {
        restoring = false;
      }
    });
  }

  /** @param {ScopeConfig[]} rows */
  async function configure(rows) {
    const candidate = compileScopes(rows);
    return serial(async () => {
      if (!ready || fault || closed) throw new Error('rampIn journal is unavailable');
      const next = globalThis.structuredClone(budgets);
      applyConfig(next, candidate, currentTime());
      await commit(next);
      for (const scope of new Set([...live.keys(), ...candidate.keys()])) {
        const previous = live.get(scope);
        const current = candidate.get(scope);
        if (!isDeepStrictEqual(previous, current)) {
          refusals.delete(scope);
          for (const attempt of budgets.get(scope)?.attempts ?? []) leases.delete(attempt.id);
        }
        if (!previous?.config || !current?.config || !isDeepStrictEqual(previous.versions, current.versions) ||
            !isDeepStrictEqual(previous.modelWindows, current.modelWindows) || !isDeepStrictEqual(previous.windows, current.windows)) {
          invalidateQuota(scope);
          lastComplete.delete(scope);
        }
      }
      live = candidate;
    });
  }

  /** @param {Attempt} attempt @param {Budget} budget @param {CompiledScope} row
   * @param {Snapshot|undefined} snapshot @param {number} now @param {string} [reservedId] */
  function check(attempt, budget, row, snapshot, now, reservedId) {
    if (!isDeepStrictEqual(versionsOf(attempt), row.versions)) return deny('attempt_version');
    const windows = attemptWindows(attempt, row);
    if (!windows) return deny('unbounded_attempt');
    if (!snapshot?.complete) return deny(snapshot ? 'quota_incomplete' : 'quota_unknown');
    if (now >= snapshotDeadline(snapshot, budget.config)) return deny('quota_stale');
    if (row.concurrentLimit === undefined) return deny('concurrency_unknown');
    if (row.accountingLagMs === undefined) return deny('accounting_lag_unknown');
    if (now < budget.cooldownUntil) return deny('cooldown');
    const slots = budget.attempts.filter(entry => entry.id !== reservedId && holdsSlot(entry, now)).length;
    const max = Math.min(budget.config.stages[budget.level].concurrent, row.concurrentLimit - budget.config.reserve.concurrent);
    if (slots >= max) return deny('concurrency_limit');
    for (const key of windows) {
      const window = snapshot.readings.windows[key];
      const remaining = headroom(budget, row, key, window);
      if (remaining === null) return deny('external_spend_unknown', key);
      if (remaining < (reservedId ? 0 : quotaUnits(attempt.upperBounds[key], 'up'))) return deny('window_limit', key);
    }
    return { ok: true, windows };
  }

  /**
   * Optional readings pin the decision to a previously observed response.
   * A time may be passed as the second argument when using the latest response.
   * @param {Attempt} attempt @param {QuotaReadings|number} [readings] @param {number} [now]
   */
  function evaluate(attempt, readings, now) {
    return evaluateAt(attempt, currentTime(typeof readings === 'number' ? readings : now),
      typeof readings === 'number' ? undefined : readings);
  }

  /** @param {Attempt} attempt @param {number} now @param {QuotaReadings} [expected] */
  function evaluateAt(attempt, now, expected) {
    if (!ready || fault || closed) return deny('journal_unavailable');
    const row = live.get(attempt.scope);
    const budget = budgets.get(attempt.scope);
    if (!row?.config || !budget) return deny('scope_inactive');
    const snapshot = snapshots.get(attempt.scope);
    if (expected && (expected.scope !== attempt.scope ||
        !snapshot || !isDeepStrictEqual(normalizeSnapshot(expected, row, now), snapshot))) return deny('quota_changed');
    return check(attempt, budget, row, snapshot, now);
  }

  /** @param {Attempt} attempt @param {QuotaReadings|number} [readings] @param {number} [now]
   * @returns {Promise<Granted|Denied>} */
  function tryReserve(attempt, readings, now) {
    // Capture the structural fields before waiting for any earlier mutation.
    attempt = { ...attempt, windows: Array.isArray(attempt.windows) ? [...attempt.windows] : attempt.windows,
      upperBounds: record(attempt.upperBounds) ? { ...attempt.upperBounds } : attempt.upperBounds };
    const captured = Array.isArray(attempt.windows) && record(attempt.upperBounds) && attempt.bytes instanceof Uint8Array
      ? fingerprint(attempt) : null;
    const expected = typeof readings === 'object' ? globalThis.structuredClone(readings) : undefined;
    return serial(async () => {
      const at = currentTime(typeof readings === 'number' ? readings : now);
      const row = live.get(attempt.scope);
      const snapshot = snapshots.get(attempt.scope);
      let decision = evaluateAt(attempt, at, expected);
      if (!ready || fault || closed || !row?.config) return /** @type {Denied} */ (decision);
      if ('reason' in decision && decision.reason === 'quota_changed') return decision;
      if ([...budgets.values()].some(budget => budget.attempts.some(entry => entry.id === attempt.id))) {
        return deny('duplicate_attempt');
      }
      const next = globalThis.structuredClone(budgets);
      const budget = next.get(attempt.scope);
      if (!budget) return /** @type {Denied} */ (decision);
      const promoteAt = promotionAt(budget, snapshot, row, at);
      if (promoteAt !== null && at >= promoteAt) {
        newPeriod(budget, budget.level + 1, at);
        decision = check(attempt, budget, row, snapshot, at);
      }
      /** @type {Granted|Denied} */
      let result;
      if ('windows' in decision) {
        if (!snapshot?.complete || row.accountingLagMs === undefined) return deny('quota_changed');
        const sendBy = snapshotDeadline(snapshot, budget.config);
        const latestSpendAt = row.remoteLifetimeMs === undefined ? null : sendBy + row.remoteLifetimeMs;
        /** @type {Record<string, Hold>} */
        const holds = Object.fromEntries([...decision.windows].map(key => {
          const window = snapshot.readings.windows[key];
          return [key, { upper: attempt.upperBounds[key], resetAt: window.kind === 'measured' ? window.resetAt : null }];
        }));
        budget.attempts.push({ id: attempt.id, endpoint: attempt.endpoint, versions: versionsOf(attempt),
          period: budget.period, state: 'may_have_sent', sendBy, latestSpendAt,
          accountingLagMs: row.accountingLagMs, holds });
        result = { ok: true, attemptId: attempt.id, sendBy };
      } else result = decision;
      try {
        if (result.ok || (promoteAt !== null && at >= promoteAt)) await commit(next);
        if (result.ok && (closed || currentTime() >= result.sendBy)) {
          const unsent = globalThis.structuredClone(budgets);
          unsent.set(attempt.scope, { ...budget, attempts: budget.attempts.filter(entry => entry.id !== attempt.id) });
          await commit(unsent);
          result = deny(closed ? 'journal_unavailable' : 'quota_stale');
        }
        if (result.ok && captured !== null) leases.set(attempt.id, captured);
      } catch (error) {
        result = deny('journal_write', undefined, error);
      }
      if ('reason' in result) refusals.set(attempt.scope, result);
      else refusals.delete(attempt.scope);
      return result;
    });
  }

  /**
   * Synchronous, single-use final check at the first possible provider write. The caller
   * also checks cancellation and live transport versions, without another wait
   * or a hidden Agent queue before the write.
   * @param {Attempt} attempt @param {number} [now]
   */
  function validateSend(attempt, now) {
    const at = currentTime(now);
    if (!ready || fault || closed) return deny('journal_unavailable');
    const row = live.get(attempt.scope);
    const budget = budgets.get(attempt.scope);
    const entry = budget?.attempts.find(item => item.id === attempt.id);
    if (!row?.config || !budget || entry?.state !== 'may_have_sent' || !leases.has(attempt.id)) return deny('reservation_unavailable');
    if (!isDeepStrictEqual(entry.versions, versionsOf(attempt))) return deny('attempt_version');
    if (!attemptWindows(attempt, row) || leases.get(attempt.id) !== fingerprint(attempt)) return deny('attempt_changed');
    const snapshot = snapshots.get(attempt.scope);
    if (at >= entry.sendBy || !snapshot?.complete || at >= snapshotDeadline(snapshot, budget.config)) return deny('quota_stale');
    if (entry.period !== budget.period || Object.entries(entry.holds).some(([key, hold]) => {
      const reading = snapshot.readings.windows[key];
      return (reading?.kind === 'measured' ? reading.resetAt : null) !== hold.resetAt;
    })) return deny('reservation_changed');
    const decision = check(attempt, budget, row, snapshot, at, attempt.id);
    if (decision.ok) leases.delete(attempt.id);
    return decision.ok ? { ok: true } : decision;
  }

  /** @param {string} attemptId @param {Outcome} outcome @param {number} [now] */
  function finish(attemptId, outcome, now) {
    const terminal = { ...outcome };
    return serial(async () => {
      if (!ready || fault || closed) throw new Error('rampIn journal is unavailable');
      if (!['unsent', 'finished', 'maybe_sent'].includes(terminal.kind) ||
          (terminal.failure === 'account_429' && !nonblank(terminal.episode))) {
        throw new Error('Invalid rampIn attempt outcome');
      }
      const at = currentTime(now);
      const owner = [...budgets.values()].find(budget => budget.attempts.some(entry => entry.id === attemptId));
      if (!owner) return false;
      const budget = globalThis.structuredClone(owner);
      const entry = budget.attempts.find(entry => entry.id === attemptId);
      if (!entry || entry.state === 'finished' || (entry.state === 'maybe_sent' && terminal.kind !== 'finished')) return false;
      const row = live.get(budget.scope);
      const sameVersion = row?.config && isDeepStrictEqual(entry.versions, row.versions);
      const invalidated = sameVersion && invalidatingFailure(terminal.failure);
      if (terminal.kind === 'unsent') budget.attempts = budget.attempts.filter(item => item !== entry);
      else {
        entry.state = terminal.kind;
        if (terminal.kind === 'finished') entry.latestSpendAt = Math.min(entry.latestSpendAt ?? at, at);
        if (sameVersion) {
          if (terminal.failure === 'account_429' && nonblank(terminal.episode) && !budget.episodes.includes(terminal.episode)) {
            budget.episodes.push(terminal.episode);
            newPeriod(budget, Math.max(0, budget.level - 1), at);
            budget.cooldownUntil = at + budget.config.cooldownSeconds * 1000;
          } else if (terminal.kind === 'finished' && terminal.success === true && !terminal.failure &&
              entry.endpoint === '/v1/messages' && entry.period === budget.period) {
            budget.successes++;
            const promoteAt = promotionAt(budget, snapshots.get(budget.scope), row, at);
            if (promoteAt !== null && at >= promoteAt) newPeriod(budget, budget.level + 1, at);
          }
        }
      }
      if (invalidated) newPeriod(budget, budget.level, at);
      const next = new Map(budgets).set(budget.scope, budget);
      await commit(next);
      if (invalidated) invalidateQuota(budget.scope);
      leases.delete(attemptId);
      return true;
    });
  }

  /** @param {Outcome['failure']} failure */
  function invalidatingFailure(failure) {
    return failure === 'credentials' || failure === 'entitlement' || failure === 'route';
  }

  /** @param {string} scope */
  function invalidateQuota(scope) {
    snapshots.delete(scope);
    observationFloor.set(scope, currentTime());
    const probe = probes.get(scope);
    if (probe) probe.invalidated = true;
  }

  /**
   * Report a confirmed account failure outside a reserved attempt, for example
   * during route setup or a quota probe.
   * @param {string} scope @param {Versions} versions
   * @param {'credentials'|'entitlement'|'route'} failure @param {number} [now]
   */
  function invalidate(scope, versions, failure, now) {
    const expected = versionsOf(versions);
    return serial(async () => {
      if (!ready || fault || closed) throw new Error('rampIn journal is unavailable');
      if (!invalidatingFailure(failure)) throw new Error('Invalid rampIn account failure');
      const row = live.get(scope);
      if (!row?.config || !isDeepStrictEqual(expected, row.versions)) return false;
      const budget = globalThis.structuredClone(budgets.get(scope));
      if (!budget) return false;
      newPeriod(budget, budget.level, currentTime(now));
      await commit(new Map(budgets).set(scope, budget));
      invalidateQuota(scope);
      return true;
    });
  }

  /**
   * A manual claim can replace a window before its advertised reset.
   * Invalidate outstanding reads and send grants while retaining accrued holds.
   * @param {string} scope
   */
  function invalidateAfterReset(scope) {
    return serial(() => {
      invalidateQuota(scope);
      lastComplete.delete(scope);
      for (const attempt of budgets.get(scope)?.attempts ?? []) leases.delete(attempt.id);
    });
  }

  /** @param {string} scope @param {string} id @param {boolean} [success] @param {number} [now] */
  function endProbe(scope, id, success = false, now) {
    const state = probes.get(scope);
    if (state?.active?.id !== id) return false;
    const at = currentTime(now);
    delete state.active;
    delete state.invalidated;
    state.failures = success ? 0 : Math.min(7, state.failures + 1);
    state.nextAt = at + Math.min(60000, 1000 * 2 ** state.failures);
    return true;
  }

  /** @param {QuotaReadings} readings @param {{probeId?: string, now?: number}} [options] */
  function observe(readings, { probeId, now } = {}) {
    readings = globalThis.structuredClone(readings);
    return serial(async () => {
      let accepted = false;
      let complete = false;
      try {
        if (!ready || fault || closed) throw new Error('rampIn journal is unavailable');
        const at = currentTime(now);
        const row = live.get(readings.scope);
        if (!row?.config) return false;
        const probe = probes.get(row.scope);
        if (probeId !== undefined && (probe?.active?.id !== probeId || probe.invalidated)) return false;
        const snapshot = normalizeSnapshot(readings, row, at);
        if (!snapshot || readings.readStartedAt < (observationFloor.get(row.scope) ?? -Infinity)) return false;
        const previous = snapshots.get(row.scope)?.readings;
        if (previous && (readings.readStartedAt <= previous.readStartedAt ||
            readings.observedAt < previous.observedAt)) return false;
        const epochs = lastComplete.get(row.scope)?.windows ?? {};
        for (const [key, window] of Object.entries(snapshot.readings.windows)) {
          const old = Object.hasOwn(epochs, key) ? epochs[key] : undefined;
          if (old?.kind !== 'measured' || window.kind !== 'measured') continue;
          if (window.resetAt < old.resetAt || (window.resetAt > old.resetAt &&
              readings.observedAt < old.resetAt && window.previousEpochsEndAt === undefined)) return false;
        }
        const previousBudget = budgets.get(row.scope);
        if (!previousBudget) return false;
        const budget = globalThis.structuredClone(previousBudget);
        if (snapshot.complete && at < snapshotDeadline(snapshot, row.config)) {
          const lag = row.accountingLagMs;
          if (lag !== undefined) {
            budget.attempts = budget.attempts.filter(entry =>
              !covered(entry, snapshot.readings, lag, at));
          }
          const promoteAt = promotionAt(budget, snapshot, row, at);
          if (promoteAt !== null && at >= promoteAt) newPeriod(budget, budget.level + 1, at);
          if (!isDeepStrictEqual(budget, previousBudget)) {
            await commit(new Map(budgets).set(row.scope, budget));
            for (const entry of previousBudget.attempts) {
              if (!budget.attempts.some(item => item.id === entry.id)) leases.delete(entry.id);
            }
          }
        }
        snapshots.set(row.scope, snapshot);
        if (snapshot.complete) lastComplete.set(row.scope, snapshot.readings);
        complete = snapshot.complete && at < snapshotDeadline(snapshot, row.config);
        accepted = true;
        return true;
      } finally {
        if (probeId !== undefined) endProbe(readings.scope, probeId, accepted && complete);
      }
    });
  }

  /** Acquire a probe ticket synchronously. Release it via observe or endProbe. @param {string} scope @param {number} [now] */
  function needProbe(scope, now) {
    const at = currentTime(now);
    const row = live.get(scope);
    if (!ready || fault || closed || !row?.config || !row.versions) return null;
    const state = probes.get(scope) ?? { failures: 0, nextAt: 0 };
    if (state.active || at < state.nextAt) return null;
    const snapshot = snapshots.get(scope);
    const interval = row.config.quotaProbeSeconds * 1000;
    const due = !snapshot?.complete || at >= snapshotDeadline(snapshot, row.config) ||
      (interval > 0 && at >= snapshot.readings.observedAt + interval) ||
      budgets.get(scope)?.attempts.some(entry =>
        entry.latestSpendAt !== null && at > entry.latestSpendAt + entry.accountingLagMs);
    if (!due) return null;
    const ticket = Object.freeze({ id: randomUUID(), scope, versions: Object.freeze({ ...row.versions }) });
    state.active = ticket;
    delete state.invalidated;
    probes.set(scope, state);
    return ticket;
  }

  /** @param {string} scope @param {number} [now] */
  function status(scope, now) {
    const at = currentTime(now);
    const row = live.get(scope);
    const budget = budgets.get(scope);
    const snapshot = snapshots.get(scope);
    const active = !!row?.config;
    const fresh = !!row?.config && at < snapshotDeadline(snapshot, row.config);
    const attempts = budget?.attempts ?? [];
    const open = attempts.filter(entry => holdsSlot(entry, at));
    const reasons = [];
    if (!ready || fault || closed) reasons.push('journal_unavailable');
    if (!active) reasons.push('scope_inactive');
    if (!snapshot?.complete) reasons.push(snapshot ? 'quota_incomplete' : 'quota_unknown');
    else if (!fresh) reasons.push('quota_stale');
    if (active && row.concurrentLimit === undefined) reasons.push('concurrency_unknown');
    if (active && row.accountingLagMs === undefined) reasons.push('accounting_lag_unknown');
    if (budget && at < budget.cooldownUntil) reasons.push('cooldown');
    if (active && budget && row.concurrentLimit !== undefined && open.length >= Math.min(
      budget.config.stages[budget.level].concurrent, row.concurrentLimit - budget.config.reserve.concurrent,
    )) reasons.push('concurrency_limit');
    const refusal = refusals.get(scope);
    const promotion = budget?.config.autoPromote;
    return {
      active, level: budget?.level ?? null, levelSince: budget?.since ?? null,
      successes: budget?.successes ?? 0, reasons,
      lastRefusal: refusal ? { reason: refusal.reason, window: refusal.window } : null,
      quota: { complete: snapshot?.complete ?? false, fresh, observedAt: snapshot?.readings.observedAt ?? null },
      openSlots: open.length, uncertainSlots: open.filter(entry => entry.state === 'maybe_sent').length,
      pendingQuota: attempts.length, cooldownUntil: budget?.cooldownUntil ?? null,
      promotion: budget && promotion && budget.level + 1 < budget.config.stages.length
        ? { earliestAt: Math.max(budget.cooldownUntil, budget.since + promotion.minHours * 3600000),
          successesNeeded: Math.max(0, promotion.minSuccesses - budget.successes),
          readyAt: row?.config ? promotionAt(budget, snapshot, row, at) : null }
        : null,
    };
  }

  function close() {
    if (closed) return tail;
    closed = true;
    return serial(async () => {
      try { await fileOwner?.release(); }
      finally { journalOwners.delete(ownerKey); }
    });
  }

  return { restore, configure, evaluate, tryReserve, validateSend, finish, invalidate, invalidateAfterReset, observe, needProbe, endProbe, status, close };
}
