import { readFileSync } from 'node:fs';
import { atomicConfigUpdate, canonicalConfigPath, getConfigPath, withConfigLock } from './config.js';
import { accountRouteVersion, checkAccountRouteWrite, guardAccountRoute, requireAccountRoute } from './account-egress.js';
import { commitManagedCredentials, confirmManagedBinding, isManagedAccount, requireManagedTarget, snapshotManagedTarget } from './managed-account-config.js';
import { fetchProfile, isTokenExpired } from './oauth.js';
import { localListener } from './upstream-proxy.js';
import { providerOf } from './provider.js';

/** @typedef {import('./managed-account-config.js').ManagedLoginTarget} Target */
/** @typedef {import('./account-egress.js').AccountRoute} Route */
/** @typedef {import('./egress-guard.js').EgressGuard} Guard */

/** @param {Record<string, any>} disk @param {unknown} policy */
export function requireEgressPolicy(disk, policy) {
  if (disk.proxy?.egressPolicy !== policy) throw new Error('Changing proxy.egressPolicy requires a restart');
}

export function readOAuthConfig() {
  const contents = readFileSync(getConfigPath(), 'utf8');
  try { return /** @type {Record<string, any>} */ (JSON.parse(contents)); }
  catch { throw new Error('Could not read the OAuth config snapshot'); }
}

/** @template T @param {() => Promise<T>} fn */
export async function withManagedRefreshLock(fn) {
  const path = await canonicalConfigPath(getConfigPath());
  return withConfigLock(`${path}.oauth-refresh`, fn);
}

/** @param {Target} target @param {Guard|null} guard */
export function managedLoginRoute(target, guard) {
  return checkAccountRouteWrite(guardAccountRoute(target.route, guard, target.routeVersion), () => {
    const disk = readOAuthConfig();
    requireEgressPolicy(disk, target.egressPolicy);
    requireManagedTarget(disk, target);
  });
}

/** @param {Record<string, any>} config @param {Record<string, any>|null} account @param {Guard|null} guard */
export function strictPanelLoginRoute(config, account, guard) {
  const policy = config.proxy?.egressPolicy;
  const listener = localListener(config);
  const route = requireAccountRoute(account?.routing, { policy, listener });
  const id = account?.id;
  const version = account?.routeVersion;
  const check = () => {
    const disk = readOAuthConfig();
    requireEgressPolicy(disk, policy);
    if (!account) return;
    const row = id && disk.accounts?.find((/** @type {Record<string, any>} */ entry) => entry?.id === id);
    if (!row || isManagedAccount(row) || row.type !== 'oauth' || providerOf(row) !== 'anthropic' ||
        accountRouteVersion(requireAccountRoute(row.routing, { policy, listener }), row.routeVersion) !== version) {
      throw new Error('Login target or route changed; start again');
    }
  };
  check();
  return checkAccountRouteWrite(guardAccountRoute(route, guard, version), check);
}

/** @param {Record<string, any>} tokens @param {Route} route @param {typeof fetchProfile} [profile] */
export async function confirmIssuedGrant(tokens, route, profile = fetchProfile) {
  const issued = tokens.issuedTo;
  const complete = typeof issued?.accountUuid === 'string' && issued.accountUuid.trim() &&
    typeof issued?.orgUuid === 'string' && issued.orgUuid.trim();
  return confirmManagedBinding(issued, complete ? null : await profile(tokens.accessToken, route));
}

/** @param {Record<string, any>} tokens @param {Target} target @param {() => Promise<Record<string, any>>} renew */
export async function verifyManagedImport(tokens, target, renew) {
  const original = isTokenExpired(tokens.expiresAt) ? null : await fetchProfile(tokens.accessToken, target.route);
  if (target.providerBinding) confirmManagedBinding(target.providerBinding, original);
  const creds = await renew();
  const binding = await confirmIssuedGrant(creds, target.route);
  confirmManagedBinding(binding, original);
  return { creds, binding };
}

/**
 * @param {Target} target
 * @param {string} sent
 * @param {(opts?: {budgetMs?: number}, route?: Route) => Promise<Record<string, any>>} refresh
 * @param {Guard|null} guard
 * @param {typeof fetchProfile} [profile]
 */
export function persistManagedRefresh(target, sent, refresh, guard, profile = fetchProfile) {
  return withManagedRefreshLock(async () => {
    /** @param {Record<string, any>} disk @param {boolean} [allowRouteChange] */
    const currentGrant = (disk, allowRouteChange = false) => {
      requireEgressPolicy(disk, target.egressPolicy);
      const row = requireManagedTarget(disk, target, { allowRouteChange });
      if (row.refreshToken !== sent) throw new Error('Managed refresh token changed; reload the config');
      return row;
    };
    const disk = readOAuthConfig();
    const snapshot = snapshotManagedTarget(disk, currentGrant(disk));
    const route = checkAccountRouteWrite(guardAccountRoute(snapshot.route, guard, snapshot.routeVersion), () => {
      const current = readOAuthConfig();
      currentGrant(current);
      requireManagedTarget(current, snapshot);
    });
    const tokens = await refresh({}, route);
    // The grant is already spent. Verification belongs to that exchange and
    // uses its route. Future operations take the route now on disk.
    const proofRoute = checkAccountRouteWrite(route, () => {
      currentGrant(readOAuthConfig(), true);
    });
    const binding = await confirmIssuedGrant(tokens, proofRoute, profile);
    await atomicConfigUpdate((/** @type {Record<string, any>} */ disk) => {
      const row = currentGrant(disk, true);
      commitManagedCredentials(disk, snapshotManagedTarget(disk, row), binding, tokens);
    });
    return tokens;
  });
}
