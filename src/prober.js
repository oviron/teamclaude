import { rampInQuotaWindows, usesRampIn } from './ramp-in-integration.js';
import { isRoutingFailure } from './account-routing.js';
import { strictRouteFor } from './account-egress.js';
// Opt-in background quota probe.
//
// DISABLED BY DEFAULT. When enabled (config.quotaProbeSeconds > 0), periodically
// reads an OAuth account's quota zero-spend /api/oauth/usage endpoint so idle
// accounts' utilization/reset stay fresh without waiting to rotate onto them.
// A sanctioned active-upstream feature (the other is the opt-in keep-warm
// scheduler, warmer.js); the proxy is otherwise passive. Unlike keep-warm, this
// probe reads a zero-spend endpoint and never consumes message quota.

import { fetchUsage, isTokenExpired } from './oauth.js';
import { parseResetStatus } from './claude-resets.js';
import { rememberResetReading } from './reset-readings.js';
import { fetchBackendQuota, hasBackendQuota } from './backend-quota.js';
import { providerOf } from './provider.js';
import { fetchCodexUsage } from './codex-usage.js';

// Node's timers take a 32-bit signed delay: anything above 2^31-1 ms is
// coerced to 1 ms, so an interval large enough to mean "practically never"
// would instead probe in a tight loop. The TUI and CLI accept any number of
// seconds, so the ceiling lives here where the timer is armed.
export const MAX_PROBE_INTERVAL_MS = 7 * 24 * 60 * 60 * 1000;

// How often an account's OAuth profile is read again once its plan is known. A
// plan that lapses shows there (see AccountManager.applyProfileData), and it
// changes far more rarely than quota does.
export const PROFILE_RECHECK_MS = 60 * 60 * 1000;

function clampInterval(ms) {
  return ms > 0 ? Math.min(ms, MAX_PROBE_INTERVAL_MS) : 0;
}

// Which accounts the probe reads, one rule per source. Exported so the status
// payload a server builds before its Prober exists states the same answer the
// Prober will (#512), instead of keeping a copy of the rule.
//
// A long-lived account (long-lived.js) is not one: its token carries
// `user:inference` alone, and the usage and profile reads both answer it 403
// `oauth_scope_insufficient`, every cycle. Its quota comes from the headers of
// its own responses.
const isAnthropicProbeTarget = (/** @type {any} */ account) => !!account && providerOf(account) === 'anthropic'
  && account.type === 'oauth' && !!account.credential && !account.upstream && account.longLived !== true;

const isCodexProbeTarget = (/** @type {any} */ account) => !!account && providerOf(account) === 'codex'
  && account.type === 'oauth' && !!account.credential && !!account.accountId && !account.upstream;

const isBackendProbeTarget = (/** @type {any} */ account) => !!account?.credential && hasBackendQuota(account);

/**
 * True when the quota probe has something to read for this account: an
 * Anthropic or Codex subscription, or a third-party backend that publishes a
 * quota of its own. Anything else reads `not-applicable` in the probe status.
 * @param {any} account
 * @returns {boolean}
 */
export function probeApplicable(account) {
  return isAnthropicProbeTarget(account) || isCodexProbeTarget(account) || isBackendProbeTarget(account);
}

export class Prober {
  // `log` resolves the console per call rather than capturing it. A default
  // parameter is evaluated when the constructor runs, and the server builds its
  // prober in the same tick as `server.listen()` — before the listen callback
  // reaches `tui.start()`, which swaps `console.log` for the activity log. The
  // notices below are produced later still, by a reload that changes the probe
  // interval, so a captured `console.log` would put them on a terminal the
  // alternate screen has already covered.
  //
  // `config` is the SHARED config object, not a snapshot: `probeDisabledAccounts`
  // is read off it per cycle, so a TUI toggle or a reload applies on the next
  // probe without a reschedule.
  constructor(accountManager, { intervalMs = 0, probeFn = fetchUsage, codexProbeFn = fetchCodexUsage, profileFn = /** @type {typeof import('./oauth.js').fetchProfile|null} */ (null), profileIntervalMs = PROFILE_RECHECK_MS, backendFn = fetchBackendQuota, timeoutMs = 10_000, config = null, log = (/** @type {string} */ line) => console.log(line) } = {}) {
    this.am = accountManager;
    /** @type {{ probeDisabledAccounts?: boolean } | null} */
    this.config = config;
    this.intervalMs = clampInterval(intervalMs);
    this.probeFn = probeFn;
    this.codexProbeFn = codexProbeFn;
    this.profileFn = profileFn;
    this.profileIntervalMs = profileIntervalMs;
    // By account object: names are not unique.
    this.profileReadAt = new WeakMap();
    this.backendFn = backendFn;
    this.timeoutMs = timeoutMs;
    this.log = log;
    this.timer = null;
    this.rampTimer = null;
    this.rampAbort = new AbortController();
    this._running = false;
    this.lastRunStartedAt = null;
    this.lastRunFinishedAt = null;
    this.nextRunAt = this.intervalMs > 0 ? Date.now() + this.intervalMs : null;
    this.accountStatus = new Map();
  }

  start() {
    if (this.intervalMs > 0) this.reschedule(this.intervalMs);
    if (this.am.rampIn) {
      this.rampAbort = new AbortController();
      this._probeRampInAccounts();
      this.rampTimer = setInterval(() => this._probeRampInAccounts(), 1000);
      this.rampTimer.unref?.();
    }
  }

  /** Change interval at runtime (0 = off). Probes once immediately when on. */
  reschedule(intervalMs) {
    const wasOn = this.intervalMs > 0 && this.timer;
    intervalMs = clampInterval(intervalMs);
    this.intervalMs = intervalMs;
    if (this.timer) { clearInterval(this.timer); this.timer = null; }

    if (intervalMs > 0) {
      this.nextRunAt = Date.now() + intervalMs;
      // Immediate probe only on an off→on transition — not on every interval
      // change (mirrors warmer.js; avoids an extra burst when the interval is edited).
      if (!wasOn) this.probeAll().catch(() => {});
      this.timer = setInterval(() => this.probeAll().catch(() => {}), intervalMs);
      this.timer.unref?.();
      this.log(`[TeamClaude] Quota probe enabled (every ${Math.round(intervalMs / 1000)}s)`);
    } else if (wasOn) {
      this.nextRunAt = null;
      this.log('[TeamClaude] Quota probe disabled');
    }
  }

  stop() {
    if (this.rampTimer) { clearInterval(this.rampTimer); this.rampTimer = null; }
    this.rampAbort.abort();
    if (this.timer) { clearInterval(this.timer); this.timer = null; }
    this.nextRunAt = null;
  }

  /** Probe every OAuth account once. Overlapping cycles are skipped. */
  async probeAll() {
    if (this._running) return;
    this._running = true;
    this.lastRunStartedAt = Date.now();
    this.nextRunAt = this.intervalMs > 0 ? this.lastRunStartedAt + this.intervalMs : null;
    try {
      const accounts = this.am.accounts.filter((/** @type {Record<string, any>} */ account) =>
        this._probeable(account) && (this._isProbeTarget(account) || this._isCodexProbeTarget(account) || this._isBackendTarget(account)));
      await Promise.all(accounts.map(account => this.probeAccount(account)));
    } finally {
      this.lastRunFinishedAt = Date.now();
      this._running = false;
    }
  }

  /**
   * Whether this account has Anthropic subscription usage to read.
   *
   * `/api/oauth/usage` is Anthropic's own endpoint, and its URL is fixed — a
   * third-party backend account (`upstream` set) carries a DIFFERENT provider's
   * key, which the probe would send to api.anthropic.com every cycle. That
   * leaks the key to a party it was never issued for, and the answer it gets
   * back (429) is recorded as a permanent probe error against an account that
   * is serving traffic perfectly well. The keep-warm scheduler already draws
   * this line (warmer.js `_isWarmTarget`); the probe did not.
   */
  _isProbeTarget(account) {
    return isAnthropicProbeTarget(account);
  }

  _isCodexProbeTarget(account) {
    if (this.am.egressPolicy === 'inference-only') return false;
    return isCodexProbeTarget(account);
  }

  /** A third-party backend that publishes a quota of its own. The provider
   * module decides which; nothing in this file knows one by name. */
  _isBackendTarget(account) {
    if (this.am.egressPolicy === 'inference-only') return false;
    return isBackendProbeTarget(account);
  }

  // Only accounts in rotation are probed. A probe forces a token refresh and
  // sends the access token upstream, and neither belongs to an account the
  // operator took out of service (`disabled`) or one whose refresh token upstream
  // has already rejected — refreshing it again only rotates the token family
  // once more, and its access token cannot be trusted either. The manager's
  // dead-token guard is keyed on the token value, so a re-login lifts this skip
  // on its own.
  //
  // `probeDisabledAccounts` lifts the first skip, and only that one: the
  // operator asked for a disabled account's quota to stay current while it is
  // out of rotation, and accepts the refresh that comes with it. A dead token
  // stays skipped either way. So does an access token upstream rejected with
  // nothing to refresh it: new tokens put the account back to 'active'.
  _probeable(account) {
    if (!account?.credential) return false;
    if (account.disabled && this.config?.probeDisabledAccounts !== true) return false;
    if (account._deadRefreshToken && account._deadRefreshToken === account.refreshToken) return false;
    if (account.status === 'error' && account.errorReason?.code === 'credential_rejected') return false;
    return true;
  }

  // A 401 on a token with no refresh token behind it: the same verdict a
  // request routed to it would reach, without waiting for one. An account that
  // holds a refresh token is left to the refresh.
  /** @param {Record<string, any>} account @param {any} reading */
  _checkRejected(account, reading) {
    if (reading?.status !== 401 || account.refreshToken) return false;
    this.am.markCredentialRejected(account.index, 'upstream rejected its token (401) and it has no refresh token');
    return true;
  }

  _route(account) {
    return this.am.egressPolicy === 'inference-only' ? strictRouteFor(account) : account.routing ?? null;
  }

  _probeRampInAccounts() {
    for (const account of this.am.accounts) {
      if (usesRampIn(account) && this._probeable(account) && this._isProbeTarget(account)) {
        void this.probeAccount(account);
      }
    }
  }

  /** @param {Record<string, any>} account */
  async _probeRampIn(account) {
    const ramp = this.am.rampIn;
    const shutdown = this.rampAbort.signal;
    let probe;
    try {
      if (shutdown.aborted || !this._probeable(account) || !this._isProbeTarget(account)) return;
      probe = await ramp.needProbe(account);
      if (!probe) return;
      const { ticket, bounds, route } = probe;
      const { controller } = ramp;
      const startedAt = Date.now();
      this._recordAccount(account, { status: 'running', startedAt });
      await this.am.ensureTokenFresh(account.index);
      // Refresh can change credentialsVersion. Release this ticket and let
      // the scheduler acquire one for the newly committed credentials.
      if (!ramp.isCurrent(account, ticket.versions) || !this._probeable(account) || isTokenExpired(account.expiresAt)) return;
      let readStartedAt;
      /** @type {any} */
      let payload;
      const abort = new AbortController();
      const stop = () => abort.abort(shutdown.reason);
      if (shutdown.aborted) stop();
      else shutdown.addEventListener('abort', stop, { once: true });
      const timeout = setTimeout(() => abort.abort(new Error('Quota probe timed out')), this.timeoutMs);
      timeout.unref?.();
      const signal = abort.signal;
      const usage = await this.probeFn(account.credential, route, {
        signal,
        checkWrite: () => {
          signal.throwIfAborted();
          if (!ramp.isCurrent(account, ticket.versions) || !this._probeable(account) || isTokenExpired(account.expiresAt)) {
            throw new Error('Quota probe account changed before send');
          }
          readStartedAt = Date.now();
        },
        onPayload: data => { payload = data; },
      }).finally(() => {
        clearTimeout(timeout);
        shutdown.removeEventListener('abort', stop);
      });
      if (shutdown.aborted || !ramp.isCurrent(account, ticket.versions)) return;
      if (!usage || 'error' in usage || readStartedAt === undefined) {
        const error = usage && 'error' in usage ? usage : null;
        const failure = error?.status === 401 ? 'credentials'
          : isRoutingFailure(error) || (error && 'code' in error && error.code === 'TEAMCLAUDE_EGRESS_UNVERIFIED') ? 'route'
          : undefined;
        if (failure) await ramp.invalidate(ticket.versions, failure);
        if (error?.status === 401 && !shutdown.aborted && ramp.isCurrent(account, ticket.versions) &&
            this._probeable(account) && !this._checkRejected(account, error)) {
          await this.am.ensureTokenFresh(account.index, true);
        }
        this._recordAccount(account, { status: 'error', startedAt, finishedAt: Date.now(), error: 'Quota read failed' });
        return;
      }
      // Provider observations have no watermark. The first possible write is
      // the lower bound on observation time, even if the body arrives later.
      const accepted = await controller.observe({
        ...ticket.versions, scope: ticket.scope, readStartedAt, observedAt: readStartedAt,
        windows: rampInQuotaWindows(payload, bounds),
      }, { probeId: ticket.id });
      if (accepted && !shutdown.aborted && ramp.isCurrent(account, ticket.versions) && this._probeable(account)) {
        rememberResetReading(account, 'claude', { reset: parseResetStatus(payload?.cedar_ember) });
        this.am.applyUsageData(account.index, usage);
        const finishedAt = Date.now();
        this._recordAccount(account, { status: 'ok', error: null, startedAt, finishedAt, durationMs: finishedAt - startedAt });
      }
    } catch {
      this._recordAccount(account, { status: 'error', finishedAt: Date.now(), error: 'Quota read failed' });
    } finally {
      if (probe) ramp.controller.endProbe(probe.ticket.scope, probe.ticket.id);
    }
  }

  async probeAccount(account) {
    if (this.am.rampIn && usesRampIn(account)) return this._probeRampIn(account);
    if (this.am.egressPolicy === 'inference-only' && !this._isProbeTarget(account)) return;
    const startedAt = Date.now();
    this._recordAccount(account, { status: 'running', startedAt });
    // A third-party backend has no Anthropic usage to read; it publishes its own
    // figure, or none. Same schedule, same status row, different source.
    if (this._isBackendTarget(account)) return this._probeBackend(account, startedAt);
    if (this._isCodexProbeTarget(account)) return this._probeCodex(account, startedAt);
    try {
      await this.am.ensureTokenFresh(account.index);
      const readOptions = {
        onPayload: (/** @type {any} */ data) => rememberResetReading(account, 'claude', { reset: parseResetStatus(data?.cedar_ember) }),
      };
      let usage = await this._withTimeout(this.probeFn(account.credential, this._route(account), readOptions));
      if (usage?.status === 401) {
        // Token rejected: force refresh and retry once.
        await this.am.ensureTokenFresh(account.index, true);
        usage = await this._withTimeout(this.probeFn(account.credential, this._route(account), readOptions));
      }

      if (!usage || usage.error) {
        rememberResetReading(account, 'claude', usage ?? { error: 'probe timed out' });
        // A refused usage read can be the lapsed plan itself, or a dead token
        // the usage endpoint answers 429 instead of 401; the profile says.
        if (usage && !this._checkRejected(account, usage)) await this._readProfile(account);
        const finishedAt = Date.now();
        this._recordAccount(account, {
          status: usage?.error ? 'error' : 'timeout',
          error: usage?.error || 'probe timed out',
          startedAt,
          finishedAt,
          durationMs: finishedAt - startedAt,
        });
        return;
      }

      this.am.applyUsageData(account.index, usage);
      await this._readProfile(account);
      const finishedAt = Date.now();
      this._recordAccount(account, {
        status: 'ok',
        error: null,
        startedAt,
        finishedAt,
        durationMs: finishedAt - startedAt,
      });
    } catch (err) {
      const finishedAt = Date.now();
      this._recordAccount(account, {
        status: 'error',
        error: err?.message || String(err),
        startedAt,
        finishedAt,
        durationMs: finishedAt - startedAt,
      });
    }
  }

  /** @param {Record<string, any>} account */
  async _readProfile(account) {
    if (!this.profileFn) return;
    const missingTier = !account.rateLimitTier && !account.seatTier
      && account.hasClaudeMax == null && account.hasClaudePro == null;
    const now = Date.now();
    if (!missingTier && now - (this.profileReadAt.get(account) ?? -Infinity) < this.profileIntervalMs) return;
    this.profileReadAt.set(account, now);
    const profile = await this._withTimeout(this.profileFn(account.credential, this._route(account)));
    if (this._checkRejected(account, profile)) return;
    this.am.applyProfileData(account.index, profile);
  }

  async _probeCodex(account, startedAt) {
    try {
      await this.am.ensureTokenFresh(account.index);
      let usage = await this._withTimeout(this.codexProbeFn(account));
      if (usage?.status === 401) {
        await this.am.ensureTokenFresh(account.index, true);
        usage = await this._withTimeout(this.codexProbeFn(account));
      }
      if (!usage || usage.error) {
        const finishedAt = Date.now();
        this._recordAccount(account, { status: usage?.error ? 'error' : 'timeout', error: usage?.error || 'probe timed out', startedAt, finishedAt, durationMs: finishedAt - startedAt });
        return;
      }
      this.am.applyCodexUsageData(account.index, usage);
      const finishedAt = Date.now();
      this._recordAccount(account, { status: 'ok', error: null, startedAt, finishedAt, durationMs: finishedAt - startedAt });
    } catch (err) {
      const finishedAt = Date.now();
      this._recordAccount(account, { status: 'error', error: err?.message || String(err), startedAt, finishedAt, durationMs: finishedAt - startedAt });
    }
  }

  /** Read one backend account's own quota through the provider module. */
  async _probeBackend(account, startedAt) {
    const reading = await this.backendFn(account, { timeoutMs: this.timeoutMs })
      .catch(err => ({ error: err?.message || String(err) }));
    const finishedAt = Date.now();
    const failure = reading && 'error' in reading ? reading.error : null;
    const failed = !reading || !!failure;
    if (!failed) this.am.applyBackendQuota(account.index, reading);
    this._recordAccount(account, {
      status: failed ? 'error' : 'ok',
      error: failed ? (failure || 'no reading') : null,
      startedAt, finishedAt, durationMs: finishedAt - startedAt,
    });
  }

  getStatus() {
    return {
      enabled: this.intervalMs > 0,
      intervalSeconds: Math.round(this.intervalMs / 1000),
      running: this._running,
      lastRunStartedAt: iso(this.lastRunStartedAt),
      lastRunFinishedAt: iso(this.lastRunFinishedAt),
      nextRunAt: iso(this.nextRunAt),
      accounts: this.am.accounts.map(account => {
        const status = this.accountStatus.get(account.name);
        return {
          name: account.name,
          status: probeApplicable(account) ? (status?.status || 'never') : 'not-applicable',
          lastProbedAt: iso(status?.finishedAt),
          startedAt: iso(status?.startedAt),
          durationMs: status?.durationMs ?? null,
          error: status?.error || null,
        };
      }),
    };
  }

  _recordAccount(account, status) {
    this.accountStatus.set(account.name, {
      ...(this.accountStatus.get(account.name) || {}),
      ...status,
    });
  }

  _withTimeout(promise) {
    return Promise.race([
      promise,
      new Promise(resolve => {
        const t = setTimeout(() => resolve(null), this.timeoutMs);
        t.unref?.();
      }),
    ]);
  }
}

function iso(ts) {
  return ts ? new Date(ts).toISOString() : null;
}
