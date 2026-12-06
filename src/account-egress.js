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
    return { route: Object.freeze({ kind: 'proxy', proxy: Object.freeze(proxy) }), error: null };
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
  const key = route.kind === 'proxy' ? routingToUrl(route.proxy) : route.kind;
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
