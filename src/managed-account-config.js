import { isDeepStrictEqual } from 'node:util';
import { accountRouteVersion, requireAccountRoute } from './account-egress.js';
import { localListener, resolveUpstreamProxy } from './upstream-proxy.js';
import { mintAccountId } from './account-id.js';

/** @typedef {Readonly<{accountUuid: string, orgUuid: string}>} ProviderBinding */
/**
 * @typedef {object} ManagedAccountRow
 * @property {string} id
 * @property {string} name
 * @property {'oauth'} type
 * @property {string} externalAccountId
 * @property {string} [accountUuid] Legacy stand-local value on disk only.
 * @property {ProviderBinding} [providerBinding]
 * @property {Record<string, unknown>} [identity]
 * @property {Record<string, unknown>} [rampIn]
 * @property {string|null} [routing]
 * @property {number} [routeVersion]
 * @property {number} [credentialsVersion]
 * @property {string} [accessToken]
 * @property {string} [refreshToken]
 * @property {number} [expiresAt]
 * @property {number} [refreshTokenExpiresAt]
 * @property {string} [importFrom]
 * @property {boolean} [longLived]
 */

/** @typedef {Record<string, any>} Row */

/** @param {Row} row */
export function isManagedAccount(row) {
  return row?.externalAccountId !== undefined;
}

/** @param {Row} row */
export function isPendingLogin(row) {
  return isManagedAccount(row) && !!(row.importFrom || !row.providerBinding || !row.accessToken);
}

/** @param {unknown} value @returns {value is string} */
function nonblank(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

/** @param {Row|null|undefined} value @returns {ProviderBinding|null} */
function bindingOf(value) {
  if (!nonblank(value?.accountUuid) || !nonblank(value?.orgUuid)) return null;
  return { accountUuid: value.accountUuid, orgUuid: value.orgUuid };
}

/** @param {ProviderBinding|null} a @param {ProviderBinding|null} b */
function sameBinding(a, b) {
  return a?.accountUuid === b?.accountUuid && a?.orgUuid === b?.orgUuid;
}

/** @param {Row} row @returns {Row} */
export function decodeManagedAccount(row) {
  if (!isManagedAccount(row)) return row;
  const rest = { ...row };
  delete rest.accountUuid;
  delete rest.orgUuid;
  return { ...rest, ...bindingOf(row.providerBinding) };
}

/** @param {Row} account @param {Row} diskRow The original disk representation. */
export function encodeManagedAccount(account, diskRow) {
  const rest = { ...account };
  delete rest.accountUuid;
  delete rest.orgUuid;
  if (Object.hasOwn(diskRow, 'accountUuid')) rest.accountUuid = diskRow.accountUuid;
  if (Object.hasOwn(diskRow, 'orgUuid')) rest.orgUuid = diskRow.orgUuid;
  return rest;
}

const standFields = ['externalAccountId', 'identity', 'routing', 'routeVersion', 'rampIn', 'rampInBounds'];
const credentialFields = ['providerBinding', 'accessToken', 'refreshToken', 'expiresAt', 'refreshTokenExpiresAt', 'importFrom', 'longLived', 'credentialsVersion'];

/** @param {Row} to @param {Row} from @param {string[]} fields */
function mirror(to, from, fields) {
  for (const field of fields) {
    if (Object.hasOwn(from, field)) to[field] = from[field];
    else delete to[field];
  }
}

/** @param {Row} to @param {Row} from */
export function mirrorManagedFields(to, from) {
  mirror(to, from, standFields);
}

/** @param {Row} to @param {Row} from */
export function mirrorManagedCredentials(to, from) {
  mirror(to, from, credentialFields);
}

/** @param {Row} config @param {ReturnType<typeof localListener>} [listener] */
export function validateManagedConfig(config, listener = localListener(config)) {
  const policy = config.proxy?.egressPolicy;
  if (policy !== undefined && policy !== 'inference-only') throw new Error('Invalid proxy.egressPolicy: expected inference-only');
  const externalIds = new Set();
  const ids = new Set();
  const scopes = new Set();
  for (const row of config.accounts || []) {
    if (!row) continue;
    if (policy || isManagedAccount(row)) requireAccountRoute(row.routing, { policy, listener });
    if (!isManagedAccount(row)) continue;
    if (row.type !== 'oauth' || (row.provider != null && row.provider !== 'anthropic') || row.upstream ||
        !nonblank(row.name) || !nonblank(row.externalAccountId)) throw new Error('Invalid managed account row');
    if (externalIds.has(row.externalAccountId)) throw new Error('Duplicate externalAccountId');
    externalIds.add(row.externalAccountId);
    if (row.id != null && (!nonblank(row.id) || ids.has(row.id) || config.accounts.filter((/** @type {Row} */ a) => a?.id === row.id).length !== 1)) {
      throw new Error('Duplicate or invalid managed account id');
    }
    ids.add(row.id);
    for (const field of ['credentialsVersion', 'routeVersion']) {
      if (row[field] !== undefined && (!Number.isSafeInteger(row[field]) || row[field] < 0)) throw new Error(`Invalid managed ${field}`);
    }
    for (const field of ['identity', 'rampIn']) {
      if (row[field] != null && (typeof row[field] !== 'object' || Array.isArray(row[field]))) throw new Error(`Invalid managed ${field}`);
    }
    for (const field of ['accessToken', 'refreshToken', 'importFrom']) {
      if (row[field] != null && !nonblank(row[field])) throw new Error(`Invalid managed ${field}`);
    }
    for (const field of ['expiresAt', 'refreshTokenExpiresAt']) {
      if (row[field] != null && (!Number.isFinite(row[field]) || row[field] <= 0)) throw new Error(`Invalid managed ${field}`);
    }
    const binding = bindingOf(row.providerBinding);
    if (row.providerBinding != null && !binding) throw new Error('Incomplete managed provider binding');
    // Old file-backed imports must be explicitly confirmed, even if an old
    // writer left inline tokens alongside the file path.
    if (!row.importFrom && (Boolean(row.accessToken) !== Boolean(binding) || (!binding && row.refreshToken))) {
      throw new Error('Managed binding and credentials must be saved together');
    }
    if (binding) {
      const key = managedScope(binding);
      if (scopes.has(key) || config.accounts.some((/** @type {Row} */ a) => a && !isManagedAccount(a) && ownsBinding(a, binding))) {
        throw new Error('Managed provider pair is already assigned');
      }
      scopes.add(key);
    }
  }
  validateManagedGrants(config.accounts || []);
}

/** @param {Row[]} rows Disk, resolved or live rows. */
export function validateManagedGrants(rows) {
  for (const row of rows) {
    if (!isManagedAccount(row) || isPendingGrant(row)) continue;
    const binding = bindingOf(row.providerBinding);
    const access = row.credential ?? row.accessToken;
    for (const other of rows) {
      if (!other || row === other || other.type !== 'oauth' || other.provider === 'codex' || other.upstream) continue;
      if ((binding && ownsBinding(other, binding)) ||
          (access && access === (other.credential ?? other.accessToken)) ||
          (row.refreshToken && row.refreshToken === other.refreshToken)) {
        throw new Error('Managed provider pair or credentials are already assigned');
      }
    }
  }
}

/** @param {Row} row */
function isPendingGrant(row) {
  return row.importFrom || !row.providerBinding || !(row.credential ?? row.accessToken);
}

/** @param {ProviderBinding} binding */
export function managedScope(binding) {
  return JSON.stringify(['anthropic', binding.accountUuid, binding.orgUuid]);
}

/** @param {Row} row @param {ProviderBinding} binding */
function ownsBinding(row, binding) {
  if (isManagedAccount(row)) return sameBinding(bindingOf(row.providerBinding), binding);
  return row.type === 'oauth' && row.provider !== 'codex' && !row.upstream &&
    row.accountUuid === binding.accountUuid && (!row.orgUuid || row.orgUuid === binding.orgUuid);
}

/** @param {Row} config @param {Row} row */
export function configuredAccountRoute(config, row) {
  return requireAccountRoute(row.routing, { policy: config.proxy?.egressPolicy, listener: localListener(config) });
}

/**
 * @typedef {Readonly<{
 *   id: string,
 *   externalAccountId: string,
 *   providerBinding: ProviderBinding|null,
 *   credentialsVersion: number,
 *   egressPolicy?: 'inference-only',
 *   route: import('./account-egress.js').AccountRoute,
 *   routeVersion: string,
 *   importFrom?: string
 * }>} ManagedLoginTarget
 */

/** @param {Row} config @param {Row} row @returns {ManagedLoginTarget} */
export function snapshotManagedTarget(config, row) {
  const resolved = configuredAccountRoute(config, row);
  const route = resolved.kind === 'inherit'
    ? Object.freeze({ ...resolved, fleet: Object.freeze(resolveUpstreamProxy(config)) })
    : resolved;
  const binding = bindingOf(row.providerBinding);
  return Object.freeze({
    id: row.id,
    externalAccountId: row.externalAccountId,
    providerBinding: binding && Object.freeze(binding),
    credentialsVersion: row.credentialsVersion ?? 0,
    egressPolicy: config.proxy?.egressPolicy,
    route,
    routeVersion: accountRouteVersion(route, row.routeVersion),
    importFrom: row.importFrom,
  });
}

/** @param {Row} config @param {ManagedLoginTarget} target */
export function requireManagedTarget(config, target, { allowRouteChange = false } = {}) {
  const row = config.accounts.find((/** @type {Row} */ a) => a?.id === target.id && isManagedAccount(a));
  const live = row && snapshotManagedTarget(config, row);
  if (!live || live.externalAccountId !== target.externalAccountId ||
      live.credentialsVersion !== target.credentialsVersion || live.egressPolicy !== target.egressPolicy ||
      live.importFrom !== target.importFrom || !sameBinding(live.providerBinding, target.providerBinding) ||
      (!allowRouteChange && (live.routeVersion !== target.routeVersion ||
        (target.route.kind === 'inherit' && target.route.fleet && !isDeepStrictEqual(target.route, live.route))))) {
    throw new Error('Managed login target changed; start again');
  }
  return row;
}

/** @param {Row|null|undefined} issuedTo @param {Row|null|undefined} profile @returns {ProviderBinding} */
export function confirmManagedBinding(issuedTo, profile) {
  const pair = bindingOf(issuedTo) || bindingOf(profile);
  if (!pair) throw new Error('Could not confirm the OAuth account and organization');
  for (const evidence of [issuedTo, profile]) {
    if ((evidence?.accountUuid && evidence.accountUuid !== pair.accountUuid) ||
        (evidence?.orgUuid && evidence.orgUuid !== pair.orgUuid)) throw new Error('OAuth account and organization evidence disagree');
  }
  return pair;
}

/** @param {Row} config @param {ManagedLoginTarget} target @param {ProviderBinding} binding @param {Row} tokens */
export function commitManagedCredentials(config, target, binding, tokens) {
  const row = requireManagedTarget(config, target);
  if (target.providerBinding && !sameBinding(binding, target.providerBinding)) throw new Error('OAuth account or organization does not match the selected account');
  if (config.accounts.some((/** @type {Row} */ a) => a && a.id !== target.id && ownsBinding(a, binding))) throw new Error('OAuth account and organization are already assigned');
  if (!nonblank(tokens.accessToken)) throw new Error('OAuth credential has no access token');
  const updated = { ...row };
  mirrorManagedCredentials(updated, { ...tokens, providerBinding: binding, credentialsVersion: target.credentialsVersion + 1 });
  delete updated.importFrom;
  validateManagedGrants(config.accounts.map((/** @type {Row} */ other) => other === row ? updated : other));
  mirrorManagedCredentials(row, updated);
  return row;
}

/** @param {Row} config @param {Map<string, Row>} before */
export function advanceRouteVersions(config, before) {
  for (const row of config.accounts || []) {
    if (!isManagedAccount(row) && config.proxy?.egressPolicy !== 'inference-only') continue;
    const previous = before.get(row.id);
    if (previous && !isDeepStrictEqual(row.routing, previous.routing)) row.routeVersion = (previous.routeVersion ?? 0) + 1;
  }
}

/**
 * Merge a stand publication under the config lock. The initial local UUID is
 * retained on disk for existing stand readers. Subsequent publications own
 * the profile, route and supplied ramp parameters; the operator owns level.
 * @param {Row} config @param {Row} publication
 */
export function publishManagedAccount(config, publication) {
  validateManagedConfig(config);
  const { externalAccountId, name = externalAccountId, identity, routing, rampIn } = publication;
  if (!nonblank(externalAccountId)) throw new Error('Missing externalAccountId');
  const index = (config.accounts ??= []).findIndex((/** @type {Row} */ a) => a?.externalAccountId === externalAccountId);
  const previous = config.accounts[index];
  const row = previous ? { ...previous } : { id: mintAccountId(), type: 'oauth', name, externalAccountId, accountUuid: externalAccountId };
  if (identity === undefined) delete row.identity;
  else row.identity = identity;
  if (routing === undefined) delete row.routing;
  else row.routing = routing;
  if (previous && !isDeepStrictEqual(previous.routing, routing)) row.routeVersion = (previous.routeVersion ?? 0) + 1;
  const level = previous?.rampIn?.level ?? rampIn?.level;
  if (rampIn != null || level !== undefined) row.rampIn = { ...rampIn, ...(level !== undefined && { level }) };
  else delete row.rampIn;
  const candidate = [...config.accounts];
  if (previous) candidate[index] = row;
  else candidate.push(row);
  validateManagedConfig({ ...config, accounts: candidate });
  config.accounts = candidate;
  return row;
}
