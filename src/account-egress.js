import { inferenceEndpoint } from './account-profile.js';
import { createHash } from 'node:crypto';
import { parseRoutingUrl, routingToUrl, describeRouting } from './account-routing.js';
import { bypassesProxy, isSelfProxy } from './upstream-proxy.js';
import { proxyFetch } from './upstream-fetch.js';

/**
 * @typedef {Readonly<{kind: 'inherit', fleet?: Readonly<ReturnType<typeof import('./upstream-proxy.js').resolveUpstreamProxy>>}>
 *   | Readonly<{kind: 'direct'}>
 *   | Readonly<{kind: 'proxy', proxy: Readonly<import('./account-routing.js').RoutingProxy>}>} AccountRoute
 */
/** @typedef {{route: AccountRoute, error: null} | {route: null, error: Error}} RouteValidation */
/** @typedef {import('./account-routing.js').RoutingProxy | AccountRoute | null} OAuthRoute */

const strictRoutes = new WeakSet();

/** @param {AccountRoute} route */
function isStrictRoute(route) { return route.kind === 'direct' || strictRoutes.has(route); }

/**
 * @param {unknown} value A disk value or a parsed proxy from a live editor.
 * @param {{policy?: unknown, listener?: {host: string, port: number}|null}} [options]
 * @returns {RouteValidation}
 */
export function validateAccountRoute(value, { policy, listener = null } = {}) {
  try {
    let raw = value;
    if (value && typeof value === 'object') {
      const parsed = /** @type {import('./account-routing.js').RoutingProxy} */ (value);
      if (typeof parsed.host !== 'string' || typeof parsed.protocol !== 'string' ||
          !Number.isInteger(parsed.port) || parsed.port < 1 || parsed.port > 65535) throw new Error('Invalid parsed routing proxy');
      raw = routingToUrl(parsed);
    }
    if (raw != null && typeof raw !== 'string') throw new Error('Routing must be a proxy URL or empty');
    const proxy = parseRoutingUrl(typeof raw === 'string' && raw.trim() === '-' ? null : raw);
    if (!proxy) return { route: Object.freeze({ kind: policy === 'inference-only' ? 'direct' : 'inherit' }), error: null };
    if (isSelfProxy(proxy, listener)) throw Object.assign(new Error(`${describeRouting(proxy)} is this server's own address and would loop back here`), { code: 'self_routing' });
    const route = Object.freeze({ kind: /** @type {const} */ ('proxy'), proxy: Object.freeze(proxy) });
    if (policy === 'inference-only') strictRoutes.add(route);
    return { route, error: null };
  } catch (error) {
    return { route: null, error: error instanceof Error ? error : new Error('Invalid routing proxy') };
  }
}

/** @param {unknown} value @param {Parameters<typeof validateAccountRoute>[1]} [options] @returns {AccountRoute} */
export function requireAccountRoute(value, options) {
  const validated = validateAccountRoute(value, options);
  if (validated.error) throw validated.error;
  return validated.route;
}

/** @param {AccountRoute} route @param {number} [revision] */
export function accountRouteVersion(route, revision = 0) {
  // Include the effective route so older publishers or hand edits cannot reuse
  // a snapshot simply by leaving the revision unchanged.
  const key = route.kind === 'proxy' ? /** @type {string} */ (routingToUrl(route.proxy)) : route.kind;
  return `${revision}:${createHash('sha256').update(key).digest('hex')}`;
}

/** @param {string} url @param {Record<string, any>} options @param {OAuthRoute} routing */
export async function oauthRouteFetch(url, options, routing) {
  if (!routing || !('kind' in routing)) return proxyFetch(url, { ...options, routing });
  const inherited = routing.kind === 'inherit' ? routing.fleet : null;
  const fleetProxy = inherited
    ? (bypassesProxy(new URL(url).hostname, inherited.noProxy) ? null : inherited.proxy)
    : undefined;
  const response = await proxyFetch(url, {
    ...options,
    redirect: 'manual',
    routing: routing.kind === 'proxy' ? routing.proxy : null,
    bypassProxy: routing.kind === 'direct',
    fleetProxy,
  });
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    const error = /** @type {import('./types.js').CodedError} */ (new Error('OAuth endpoint returned a redirect'));
    error.code = 'TEAMCLAUDE_OAUTH_REDIRECT';
    throw error;
  }
  return response;
}

/** @param {string} value */
export function strictOrigin(value) {
  const url = new URL(value);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      url.pathname !== '/' || url.search || url.hash) throw new Error('Invalid strict upstream origin');
  return url.origin;
}

/** @param {any} account @returns {AccountRoute} */
export function strictRouteFor(account) {
  const route = account.accountRoute;
  if (route?.kind !== 'direct' && route?.kind !== 'proxy') throw new Error('Missing strict account route');
  return route;
}

/** @param {string} origin @param {AccountRoute} route @param {ReturnType<typeof import('./upstream-fetch.js').createAttemptLifecycle>} lifecycle @param {Record<string, any>} options */
export function strictInferenceFetch(origin, route, lifecycle, options) {
  const { url, endpoint } = lifecycle.attempt;
  const target = new URL(url);
  if (target.origin !== strictOrigin(origin) || target.username || target.password || target.hash ||
      inferenceEndpoint('POST', target.pathname + target.search) !== endpoint ||
      url !== target.origin + target.pathname + target.search || !Buffer.from(lifecycle.attempt.bytes).equals(options.body)) {
    throw new Error('Invalid strict inference target or body');
  }
  return strictWireFetch(url, { ...options, method: 'POST', signal: lifecycle.signal, lifecycle }, route);
}

/** @param {string} url @param {Record<string, any>} options @param {AccountRoute} route */
export function strictWireFetch(url, options, route) {
  if (route.kind === 'inherit') throw new Error('Strict egress cannot inherit a route');
  return proxyFetch(url, {
    ...options, redirect: 'manual', strictWire: true,
    bypassProxy: route.kind === 'direct',
    routing: route.kind === 'proxy' ? route.proxy : null,
  });
}

const routeGuards = new WeakMap();
/** @type {WeakMap<AccountRoute, () => void>} */
const routeWriteChecks = new WeakMap();

/** @param {AccountRoute} route @param {() => void} check */
export function checkAccountRouteWrite(route, check) {
  routeWriteChecks.set(route, check);
  return route;
}

/**
 * Bind a control operation's route snapshot to the instance's egress check.
 * @param {AccountRoute} route
 * @param {import('./egress-guard.js').EgressGuard|null} guard
 * @param {string} [version]
 */
export function guardAccountRoute(route, guard, version = accountRouteVersion(route)) {
  if (guard?.enabled() && isStrictRoute(route)) routeGuards.set(route, { guard, version });
  return route;
}

const API = 'https://api.anthropic.com';
/** @typedef {'token'|'profile'|'roles'|'usage'|'reset'|'orgSpend'} ServerOperation */
/** @type {Record<string, ServerOperation>} */
const CLI_READS = {
  '/api/oauth/profile': 'profile',
  '/api/oauth/usage': 'usage',
  '/api/oauth/claude_cli/roles': 'roles',
};

/** @param {string} path */
export function strictCliRead(path) {
  if (!Object.hasOwn(CLI_READS, path)) throw new Error('Unsupported strict API operation');
  return { operation: CLI_READS[path], url: API + path + (path === '/api/oauth/usage' ? '?cedar_ember=1' : '') };
}

/**
 * Server-owned control operations have fixed destinations independent of the
 * inference origin. A token endpoint override at the OAuth module boundary is
 * available for local exchange/refresh tests.
 * @param {ServerOperation} operation
 * @param {string} url
 * @param {Record<string, any>} options
 * @param {OAuthRoute} route
 * @param {Function} [legacyFetch]
 */
export async function serverOperationFetch(operation, url, options, route, legacyFetch = proxyFetch) {
  if (!route || !('kind' in route)) return legacyFetch(url, { ...options, routing: route });
  const checkRoute = routeWriteChecks.get(route);
  if (!isStrictRoute(route)) {
    checkRoute?.();
    return oauthRouteFetch(url, options, route);
  }
  const target = new URL(url);
  const method = options.method ?? 'GET';
  const path = target.pathname + target.search;
  const read = target.origin === API && method === 'GET';
  const localToken = ['http:', 'https:'].includes(target.protocol) &&
    ['127.0.0.1', '[::1]', 'localhost'].includes(target.hostname) && target.port;
  const valid = target.href === url && !target.username && !target.password && !target.hash && (
    (operation === 'token' && method === 'POST' && path === '/v1/oauth/token' &&
      (target.origin === 'https://platform.claude.com' || localToken)) ||
    (operation === 'profile' && read && path === '/api/oauth/profile') ||
    (operation === 'roles' && read && path === '/api/oauth/claude_cli/roles') ||
    (operation === 'usage' && read && ['/api/oauth/usage?cedar_ember=1', '/api/oauth/usage?cedar_ember=1&skip_spend=1'].includes(path)) ||
    (operation === 'reset' && target.origin === API && method === 'POST' &&
      /^\/api\/organizations\/[A-Za-z0-9_-]+\/reset_rate_limits$/.test(path)) ||
    (operation === 'orgSpend' && read && target.pathname === '/v1/organizations/cost_report' &&
      [...target.searchParams.keys()].every(key => ['starting_at', 'bucket_width', 'limit', 'page'].includes(key)))
  );
  if (!valid) throw new Error('Unsupported strict server operation');
  const guarded = routeGuards.get(route);
  if (!guarded && !options.checkWrite && !checkRoute) return oauthRouteFetch(url, options, route);
  checkRoute?.();
  const egressError = (/** @type {string} */ message) => Object.assign(new Error(message), { code: 'TEAMCLAUDE_EGRESS_UNVERIFIED' });
  if (guarded && !await guarded.guard.checkRoute(route, guarded.version)) throw egressError('Strict egress check failed');
  const response = await strictWireFetch(url, {
    ...options,
    checkWrite: () => {
      checkRoute?.();
      if (guarded && !guarded.guard.routeIsPinned(guarded.version)) throw egressError('Strict egress check is no longer current');
      options.checkWrite?.();
    },
  }, route);
  if (response.status >= 300 && response.status < 400) {
    await response.body?.cancel();
    throw Object.assign(new Error('Strict operation returned a redirect'), { code: 'TEAMCLAUDE_OAUTH_REDIRECT' });
  }
  return response;
}
