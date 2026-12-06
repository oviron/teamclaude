import { readFile, open, mkdir, chmod, rename, unlink, realpath, lstat } from 'node:fs/promises';
import { openSync, writeSync, closeSync, readFileSync, existsSync } from 'node:fs';
import { join, dirname, resolve, basename } from 'node:path';
import { homedir } from 'node:os';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { resolveUpstreamProxy, setUpstreamProxy } from './upstream-proxy.js';
import { ensureAccountIds, accountIdsComplete } from './account-id.js';
import { advanceRouteVersions, validateManagedConfig } from './managed-account-config.js';
import { validateResolvedManagedGrants } from './resolve-accounts.js';
import { envVar, NAME, LEGACY_NAME } from './brand.js';

export function getConfigPath() {
  const fromEnv = envVar('CONFIG');
  if (fromEnv) return fromEnv;
  const configDir = process.env.XDG_CONFIG_HOME || join(homedir(), '.config');
  // The renamed file is used when it exists; until then, and for a fresh
  // install, the file keeps its current name (issue #72, phase 1). The state
  // file, crash log and certificates sit beside whichever one this returns.
  const renamed = join(configDir, `${NAME}.json`);
  if (existsSync(renamed)) return renamed;
  return join(configDir, `${LEGACY_NAME}.json`);
}

/**
 * Path to the runtime state file (a sibling of the config). This holds volatile
 * data learned at runtime — e.g. quota utilization observed passively from
 * traffic — kept out of the hand-editable config so config stays clean and
 * isn't rewritten on every state save.
 */
export function getStatePath(cfg = getConfigPath()) {
  return cfg.endsWith('.json') ? cfg.replace(/\.json$/, '.state.json') : cfg + '.state';
}

/**
 * Path to the quota series behind the fleet forecast (a sibling of the state
 * file, see quota-series.js). Kept out of the state file: it is the one piece
 * of runtime state that grows with time, so it carries bounds of its own.
 */
export function getQuotaSeriesPath() {
  const cfg = getConfigPath();
  return cfg.endsWith('.json') ? cfg.replace(/\.json$/, '.quota-series.json') : cfg + '.quota-series';
}

/**
 * Path to the usage history (a sibling of the config, see usage/db.js), named
 * after it so two configs in one directory keep separate histories.
 */
export function getUsageDbPath() {
  const cfg = getConfigPath();
  return cfg.endsWith('.json') ? cfg.replace(/\.json$/, '.usage.db') : cfg + '.usage.db';
}

/**
 * Path to the crash log (a sibling of the config), where a fatal error is
 * recorded before the process exits.
 */
export function getCrashLogPath() {
  const cfg = getConfigPath();
  return cfg.endsWith('.json') ? cfg.replace(/\.json$/, '-crash.log') : cfg + '-crash.log';
}

export async function loadState() {
  try {
    return JSON.parse(await readFile(getStatePath(), 'utf-8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

export async function saveState(state) {
  await writeJsonAtomic(getStatePath(), state);
}

/**
 * One writer and at most one pending snapshot, read only when its write starts.
 * Each caller waits for the batch containing its request, including final saves.
 * @param {() => any} readState
 * @param {{save?: (state: any) => Promise<void>, onError?: (err: any) => void}} [opts]
 */
export function createStatePersister(readState, { save = saveState, onError = () => {} } = {}) {
  /** @typedef {{promise: Promise<void>, resolve: () => void}} Batch */
  /** @type {Batch|null} */
  let active = null;
  /** @type {Batch|null} */
  let pending = null;
  /** @returns {Batch} */
  const batch = () => {
    let resolve = () => {};
    /** @type {Promise<void>} */
    const promise = new Promise(done => { resolve = done; });
    return { promise, resolve };
  };
  /** @param {Batch} current */
  const start = async current => {
    active = current;
    try { await save(readState()); }
    catch (err) { onError(err); }
    finally {
      active = null;
      current.resolve();
      if (pending) {
        const next = pending;
        pending = null;
        void start(next);
      }
    }
  };
  return () => {
    if (active) return (pending ??= batch()).promise;
    const current = batch();
    void start(current);
    return current.promise;
  };
}

/**
 * Write a JSON document so that the file at `path` is, at every instant, either
 * the previous complete document or the new one.
 *
 * A plain writeFile truncates first and fills in afterwards. The config holds
 * every account's OAuth tokens and the proxy key; a crash or power loss in that
 * gap left an empty or half-written file, and the next start threw on
 * JSON.parse with the credentials gone. So the document goes to a sibling
 * temp file, is fsynced so it is on disk before it is named, and is renamed
 * over the target — rename replaces atomically on POSIX and, in Node, on
 * Windows too (same scheme mitm.js uses for the leaf key).
 *
 * The temp file is created 0600 and chmod'ed before the rename, so the
 * "enforce 0600 on every save" behaviour of the old code holds: a config that
 * was once world-readable becomes 0600 on the next save, and the tokens are
 * never on disk under a looser mode even for an instant.
 *
 * `space` is JSON.stringify's indent: 2 for the hand-readable files, 0 for
 * the quota series, whose thousands of rows would otherwise take a line per
 * number.
 */
export async function writeJsonAtomic(path, value, { space = 2 } = {}) {
  // A rename replaces the NAME, so a config that is a symlink (a dotfiles
  // checkout, say) would silently become a regular file where the old in-place
  // write followed the link. Resolve it first; a dangling or absent path is
  // written where it is.
  path = await realpath(path).catch(() => path);
  await mkdir(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  try {
    const fh = await open(tmp, 'w', 0o600);
    try {
      await fh.writeFile(JSON.stringify(value, null, space) + '\n');
      await fh.sync();
    } finally {
      await fh.close();
    }
    // `open`'s mode is masked by the umask; make the mode exact regardless.
    await chmod(tmp, 0o600);
    await rename(tmp, path);
  } catch (err) {
    // Never leave a half-written copy of the credentials lying beside the config.
    await unlink(tmp).catch(() => {});
    throw err;
  }
}

export function createDefaultConfig() {
  return {
    proxy: {
      port: 3456,
      apiKey: 'tc-' + randomBytes(24).toString('base64url'),
    },
    upstream: 'https://api.anthropic.com',
    switchThreshold: 0.98,
    holdSeconds: 0,
    distributeSessions: false,
    persistSessionAffinity: false,
    sessionTitles: { enabled: false, width: 18 },
    quotaBarPercent: false,
    quotaBarStretch: true,
    probeDisabledAccounts: false,
    accountSort: 'arranged',
    eventLogging: 'hide',
    defaultClientMode: 'mitm',
    // Written out rather than left absent, so a fresh config states the one
    // setting whose default matters most: a redemption cannot be undone and the
    // credits are scarce, so nothing spends one until this is switched on.
    autoRedeemResets: false,
    blockedModels: [],
    stripOverageHeaders: false,
    synthesizeQuotaHeaders: false,
    poolQuotaHeaders: false,
    accounts: [],
  };
}

/**
 * The config file, or null when there is none. `applyProxy: false` skips the
 * egress proxy, for a command that only talks to the local server.
 * @param {{ applyProxy?: boolean }} [opts]
 */
export async function loadConfig({ applyProxy = true } = {}) {
  const path = getConfigPath();
  try {
    return configFromFile(JSON.parse(await readFile(path, 'utf-8')), { applyProxy });
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

/** The config loadConfig hands out, made from the file's parsed contents.
 * @param {any} config
 * @param {{ applyProxy?: boolean }} [opts] */
function configFromFile(config, { applyProxy = true } = {}) {
  // A file with no `accounts` key is what an empty or hand-trimmed config
  // looks like. Every reader treats the list as always present, and the first
  // one to trip was the save path — so the failure arrived while writing,
  // long after the read that could have explained it (#330). A missing list
  // is an empty one.
  if (!Array.isArray(config.accounts)) config.accounts = [];
  // Everything downstream pairs config entries to running accounts by entry id,
  // so a config written before the field existed — or edited by hand — is given
  // ids here, before anything can read one. The next save persists them.
  validateManagedConfig(config);
  ensureAccountIds(config.accounts);
  if (applyProxy) applyUpstreamProxy(config);
  return config;
}

/**
 * Publish the config's egress proxy to the process-wide setting.
 *
 * Done here, in the one place every command loads its config, rather than at
 * each of the sixteen call sites: `login`, `import`, `accounts`, `probe` and the
 * server all reach the network, and a proxy that applied to only some of them
 * would be worse than none — the account list would refresh while logging in
 * failed, or vice versa.
 *
 * A bad value is fatal on purpose. Falling back to a direct connection on a host
 * that has no route to the internet would turn one clear error into a pile of
 * ETIMEDOUTs pointing nowhere near the typo that caused them.
 */
function applyUpstreamProxy(config) {
  try {
    setUpstreamProxy(resolveUpstreamProxy(config));
  } catch (err) {
    console.error(`[TeamClaude] Bad proxy setting in ${getConfigPath()}: ${err.message}`);
    process.exit(1);
  }
}

export async function loadOrCreateConfig() {
  let config = await loadConfig();
  if (!config) {
    config = await atomicConfigUpdate(() => {});
    console.log(`Created config at ${getConfigPath()}`);
    // loadConfig applies this only when a file already existed — it returns
    // early on ENOENT. Without it here, the FIRST run of a network command
    // (`login` on a fresh install) leaves the process-wide setting unset, and
    // the lazy fallback resolves it from the environment against an EMPTY
    // config. That fallback has no listener to compare against, so the
    // self-proxy guard cannot fire: an operator whose HTTPS_PROXY points at
    // their own TeamClaude gets a CONNECT back into the proxy and a timeout,
    // on the one run where there is no config to explain it.
    applyUpstreamProxy(config);
  }
  return config;
}

// Every writer of the config — the server rotating a refresh token, a CLI
// command, a GUI client — does its own read-modify-write with a temp+rename.
// Two of them racing keep only the later write, and the edit that is lost is
// as likely as not a freshly rotated refresh token, which costs a re-login.
// The lock below is the coordination point. It is advisory and file-based so
// that clients outside this package can honour it with no shared code:
//
//   path     <configPath>.lock
//   acquire  open(O_CREAT|O_EXCL, 0600), then write {"pid":<pid>,"at":<ms epoch>}
//   stale    a confirmed dead pid, rechecked under an exclusive break guard
//   busy     poll every 25 ms up to the wait budget, then fail the write
//   release  unlink
//
// Malformed lock files require operator recovery: a writer may have opened
// its lock and not yet written the ownership record.
const LOCK_WAIT_MS = 2_000;
const LOCK_POLL_MS = 25;

/** The wait budget, read per acquisition: TEAMCLAUDE_CONFIG_LOCK_WAIT_MS
 * overrides the 2 s for a deployment whose writers are known to hold the
 * lock longer (and lets a test pick a budget its assertions do not race). */
function lockWaitMs() {
  const env = Number(envVar('CONFIG_LOCK_WAIT_MS'));
  return Number.isFinite(env) && env > 0 ? env : LOCK_WAIT_MS;
}

function lockIsStale(lockPath) {
  let pid;
  try {
    ({ pid } = JSON.parse(readFileSync(lockPath, 'utf8')));
  } catch {
    return false;
  }
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return false; } catch (err) { return err.code === 'ESRCH'; }
}

/** Break a stale lock. True when this caller attempted the break and should
 * retry the acquire at once; false when another waiter holds the break guard
 * (or the lock turned out live), so the caller should poll as for a busy lock.
 * @param {string} lockPath
 * @returns {Promise<boolean>} */
async function breakStaleLock(lockPath) {
  const guardPath = `${lockPath}.steal`;
  try {
    const fd = openSync(guardPath, 'wx', 0o600);
    closeSync(fd);
  } catch (err) {
    if (err.code !== 'EEXIST') throw err;
    return false;
  }
  try {
    // Re-judge under the guard: the lock we saw may have been replaced since.
    if (!lockIsStale(lockPath)) return false;
    // Retry at once only if the lock is really gone; a stale lock we cannot
    // remove (EPERM, EBUSY) must fall back to the wait budget, not spin.
    try { await unlink(lockPath); } catch (err) { return /** @type {NodeJS.ErrnoException} */ (err).code === 'ENOENT'; }
    return true;
  } finally {
    await unlink(guardPath).catch(() => {});
  }
}

/** @param {string} lockPath */
async function acquireConfigLock(lockPath) {
  const waitMs = lockWaitMs();
  const deadline = performance.now() + waitMs;
  do {
    let fd;
    try {
      fd = openSync(lockPath, 'wx', 0o600);
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
    }
    if (fd !== undefined) {
      try {
        try { writeSync(fd, JSON.stringify({ pid: process.pid, at: Date.now() })); }
        finally { closeSync(fd); }
      } catch (err) {
        await unlink(lockPath);
        throw err;
      }
      return;
    }
    if (lockIsStale(lockPath) && await breakStaleLock(lockPath)) continue;
    const remaining = deadline - performance.now();
    if (remaining > 0) await new Promise(resolve => setTimeout(resolve, Math.min(LOCK_POLL_MS, remaining)));
  } while (performance.now() < deadline);
  throw new Error(`${lockPath} is still held by another process after ${waitMs}ms`);
}

/** @param {string} path */
export async function canonicalConfigPath(path) {
  try {
    return await realpath(path);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    const present = await lstat(path).catch(error => {
      if (error.code !== 'ENOENT') throw error;
      return null;
    });
    if (present?.isSymbolicLink()) throw new Error('Config path is a dangling symlink');
    await mkdir(dirname(path), { recursive: true });
    return join(await realpath(dirname(resolve(path))), basename(path));
  }
}

/** @param {string} configPath */
export async function acquireConfigFileLock(configPath) {
  const path = await canonicalConfigPath(configPath);
  const lockPath = `${path}.lock`;
  await acquireConfigLock(lockPath);
  return { path, release: () => unlink(lockPath) };
}

/** @template T @param {string} configPath @param {(path: string) => T|Promise<T>} fn */
export async function withConfigLock(configPath, fn) {
  const { path, release } = await acquireConfigFileLock(configPath);
  try {
    return await fn(path);
  } finally {
    await release();
  }
}

export async function saveConfig(config) {
  const path = getConfigPath();
  // Every row leaves with an id; see atomicConfigUpdate.
  validateManagedConfig(config);
  ensureAccountIds(config.accounts);
  // The proxy apiKey and every account's tokens live here: see writeJsonAtomic
  // for why this is not a plain writeFile.
  await withConfigLock(path, async canonical => {
    await validateResolvedManagedGrants(config);
    await writeJsonAtomic(canonical, config);
  });
}

/**
 * Atomically update the config: re-reads from disk, calls updater(config),
 * then saves. Returns the updated config. This prevents overwriting changes
 * made by other processes (e.g. `teamclaude import` while the server runs), and
 * holds the config lock across the read and the write so a concurrent writer —
 * in this process or another — waits its turn instead of clobbering the update.
 */
export function atomicConfigUpdate(updater) {
  const path = getConfigPath();
  return withConfigLock(path, async canonical => {
    const raw = await readFile(canonical, 'utf8').catch(err => {
      if (err.code !== 'ENOENT') throw err;
      return null;
    });
    const config = raw === null ? createDefaultConfig() : configFromFile(JSON.parse(raw), { applyProxy: false });
    const before = new Map(config.accounts.filter(Boolean).map(row => [row.id, { ...row }]));
    await updater(config);
    advanceRouteVersions(config, before);
    validateManagedConfig(config);
    await validateResolvedManagedGrants(config);
    // A row the updater added (a login, an API key, an import) is written with
    // its id, minted here rather than by every reader. A row written without
    // one is given a fresh id by each read: the running server pairs its token
    // writes by id, so the id it minted on reload matched no row on disk, and
    // the account's refreshed tokens were never saved (#564).
    ensureAccountIds(config.accounts);
    await writeJsonAtomic(canonical, config);
    return config;
  });
}

/**
 * loadConfig, with any entry id it had to mint written back to the file before
 * the config is handed out. null when there is no file.
 *
 * For a reader that builds running accounts from what it loads: a running
 * account keeps its entry's id, and every token write pairs it with its row by
 * that id. A row the file holds without one (a hand edit, an older CLI) would
 * get a different id on each read, and the account built from it would find no
 * row to save to. Under the config lock, so no writer lands between the read
 * and the write; a file that already carries every id is not rewritten.
 */
/** @param {{applyProxy?: boolean}} [options] */
export function loadConfigPersistingIds(options) {
  const path = getConfigPath();
  return withConfigLock(path, async canonical => {
    let raw;
    try {
      raw = JSON.parse(await readFile(canonical, 'utf-8'));
    } catch (err) {
      if (/** @type {any} */ (err).code === 'ENOENT') return null;
      throw err;
    }
    const needsIds = !accountIdsComplete(raw?.accounts);
    const config = configFromFile(raw, options);
    if (needsIds) {
      await validateResolvedManagedGrants(config);
      await writeJsonAtomic(canonical, config);
    }
    return config;
  });
}

/**
 * loadConfigPersistingIds for a reader that usually has nothing to write. The
 * file is read without the lock, and a read that carries every id is the copy
 * handed out; only one that lacks an id goes to loadConfigPersistingIds, which
 * reads again and writes the ids under the lock. Loading through
 * loadConfigPersistingIds alone would take the lock on every run, and a command
 * that writes nothing would wait out another writer's hold on it (the 2 s
 * budget, and its warning). null when there is no file.
 */
/** @param {{applyProxy?: boolean}} [options] */
export async function loadConfigEnsuringIds(options) {
  let raw;
  try {
    raw = JSON.parse(await readFile(getConfigPath(), 'utf-8'));
  } catch (err) {
    if (/** @type {any} */ (err).code === 'ENOENT') return null;
    throw err;
  }
  if (accountIdsComplete(raw?.accounts)) return configFromFile(raw, options);
  return loadConfigPersistingIds(options);
}
