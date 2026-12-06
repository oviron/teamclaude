import { decodeManagedAccount, isManagedAccount, isPendingLogin, validateManagedGrants } from './managed-account-config.js';
import { setRefreshTokenExpiry } from './refresh-token-expiry.js';
import { importCredentials } from './oauth.js';
import { importCodexCredentials, DEFAULT_CODEX_CREDENTIALS_PATH } from './codex-auth.js';
import { providerOf } from './provider.js';

/**
 * Turn configured accounts into the objects the AccountManager is built from:
 * `importFrom` entries have their credentials read from disk, and entries with
 * no usable credential are dropped with a message.
 *
 * Config fields are carried through verbatim — the import supplies ONLY the
 * credential fields. Rebuilding an imported account as `{ name, type, ...creds }`
 * used to discard everything else on it (`disabled`, `priority`, `upstream`,
 * `modelMap`, `models`), so an account disabled on disk silently rejoined
 * rotation on every restart and a third-party backend lost its upstream.
 * @param {{ accounts: Array<Record<string, any>> }} config
 */
export async function resolveAccounts(config) {
  const accounts = [];
  for (const acct of config.accounts) {
    if (isManagedAccount(acct)) {
      if (!isPendingLogin(acct)) accounts.push(decodeManagedAccount(acct));
      continue;
    }
    if (acct.type === 'oauth') {
      // A Codex account defaults to the Codex CLI's own credentials file, so
      // `{ "name": "...", "type": "oauth", "provider": "codex" }` is enough to
      // pool an already-signed-in Codex login. A default, not an override: that
      // file holds ONE ChatGPT login, and importing it over an account that has
      // its own credential collapsed every Codex row onto that login, discarding
      // what `teamclaude login --codex` had stored.
      const isCodex = providerOf(acct) === 'codex';
      if (acct.importFrom || (isCodex && !acct.accessToken)) {
        const from = acct.importFrom || (isCodex ? DEFAULT_CODEX_CREDENTIALS_PATH : null);
        if (!from) { console.error(`No token for "${acct.name}", skipping`); continue; }
        try {
          const creds = isCodex ? await importCodexCredentials(from) : await importCredentials(from);
          // A readable file with no token is as unusable as a missing one; the
          // non-import branch below already refuses that case, and pushing it
          // anyway would send `Bearer undefined` upstream on every request.
          if (!creds.accessToken) {
            console.error(`No token in ${from} for "${acct.name}", skipping`);
            continue;
          }
          // The file's tokens win, so the date is the file's too: one the
          // entry kept from an earlier token says nothing about these.
          /** @type {any} */
          const row = { ...acct, ...creds };
          setRefreshTokenExpiry(row, /** @type {Record<string, any>} */ (creds).refreshTokenExpiresAt);
          accounts.push(row);
          console.log(`Imported "${acct.name}" from ${from}`);
        } catch (/** @type {any} */ err) {
          console.error(`Failed to import "${acct.name}": ${err.message}`);
        }
      } else if (acct.accessToken) {
        accounts.push(acct);
      } else {
        console.error(`No token for "${acct.name}", skipping`);
      }
    } else if (acct.type === 'apikey' && acct.apiKey) {
      accounts.push(acct);
    }
  }
  validateManagedGrants(accounts);
  return accounts;
}

/** @param {Record<string, any>} row */
export function importsUnmanagedClaudeGrant(row) {
  return row?.type === 'oauth' && row.importFrom && !isManagedAccount(row) && providerOf(row) === 'anthropic' && !row.upstream;
}

/**
 * Check effective file-backed grants before saving or rotating a grant.
 * @param {Record<string, any>} config
 * @param {{id?: string, accessToken?: string, refreshToken?: string}|null} [claim]
 * @returns {Promise<boolean>} whether the claimed credential already belongs to the selected row
 */
export async function validateResolvedManagedGrants(config, claim = null) {
  /** @type {Record<string, any>[]} */
  const rows = config.accounts || [];
  if (!rows.some(isManagedAccount) && !(claim && config.proxy?.egressPolicy === 'inference-only')) return false;
  const resolved = await Promise.all(rows.map(async row => {
    if (!importsUnmanagedClaudeGrant(row)) return row;
    const credentials = await importCredentials(row.importFrom).catch(() => null);
    return credentials?.accessToken ? { ...row, ...credentials } : row;
  }));
  validateManagedGrants(resolved);
  if (!claim) return false;
  const owners = resolved.filter(row => row &&
    ((claim.accessToken && row.accessToken === claim.accessToken) ||
     (claim.refreshToken && row.refreshToken === claim.refreshToken)));
  if (owners.some(row => !claim.id || row.id !== claim.id)) {
    throw new Error('This OAuth credential is already assigned');
  }
  return owners.length > 0;
}
