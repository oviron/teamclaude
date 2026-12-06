import { createHash, createHmac } from 'node:crypto';
import { validateHeaderValue } from 'node:http';

const IDENTITY_HEADERS = {
  'user-agent': 'ua',
  'anthropic-version': 'anthropicVersion',
  'anthropic-beta': 'anthropicBetas',
  'x-app': 'xApp',
  'x-claude-code-version': 'cliVersion',
  'x-stainless-os': 'platform.os',
  'x-stainless-arch': 'platform.arch',
  'x-stainless-runtime': 'platform.runtime',
  'x-stainless-runtime-version': 'platform.runtimeVersion',
  'x-stainless-lang': 'platform.lang',
  'x-stainless-package-version': 'platform.packageVersion',
  'x-claude-code-device-id': 'deviceId',
  'x-claude-code-client-id': 'clientId',
  'x-claude-code-install-id': 'installId',
};
const SESSION_HEADERS = ['x-claude-code-session-id', 'session-id'];
const BETAS = new Set([
  'oauth-2025-04-20', 'claude-code-20250219', 'interleaved-thinking-2025-05-14',
  'context-1m-2025-08-07', 'token-counting-2024-11-01',
]);
const INPUT_FIELDS = [
  'model', 'messages', 'system', 'tools', 'tool_choice', 'thinking', 'cache_control',
];
const MESSAGE_FIELDS = [
  ...INPUT_FIELDS, 'max_tokens', 'stream', 'stop_sequences', 'temperature',
  'top_k', 'top_p', 'output_config', 'output_format', 'service_tier',
];
const BODY_RULES = [...MESSAGE_FIELDS, 'metadata', 'metadata.user_id', 'session_id'];
const HEADER_RULES = [...Object.keys(IDENTITY_HEADERS), ...SESSION_HEADERS, 'accept'];

/** @param {unknown} value @returns {value is Record<string, any>} */
function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** @param {string} message */
function invalid(message) {
  return Object.assign(new Error(message), { code: 'TEAMCLAUDE_INFERENCE_SCHEMA' });
}

/** @param {unknown} raw @param {readonly string[]} allowed @param {readonly string[]} keep */
function rules(raw, allowed, keep) {
  if (!record(raw)) throw invalid('Invalid identity field policy');
  for (const [field, action] of Object.entries(raw)) {
    if (!allowed.includes(field) || !['profile', 'drop', 'keep'].includes(action)
        || (action === 'keep' && !keep.includes(field))
        || (action === 'profile' && keep.includes(field))) {
      throw invalid('Unsupported identity field policy');
    }
  }
  return Object.freeze({ ...raw });
}

/** @param {any} policy */
export function compileIdentityPolicy(policy) {
  if (policy !== undefined && (!record(policy) || Object.keys(policy).some(k => k !== 'headers' && k !== 'body'))) {
    throw invalid('Invalid identity policy');
  }
  return {
    headerRules: rules(policy?.headers === undefined ? {} : policy.headers, HEADER_RULES, ['accept']),
    bodyRules: rules(policy?.body === undefined ? {} : policy.body, BODY_RULES, MESSAGE_FIELDS),
  };
}

/** @param {any} raw */
export function compileIdentity(raw) {
  if (!record(raw) || !record(raw.platform) ||
      !/^\d+\.\d+\.\d+$/.test(raw.cliVersion) ||
      typeof raw.ua !== 'string' || raw.ua !== `claude-cli/${raw.cliVersion} (external, cli)` ||
      raw.anthropicVersion !== '2023-06-01' || raw.xApp !== 'cli' ||
      !Array.isArray(raw.anthropicBetas) || new Set(raw.anthropicBetas).size !== raw.anthropicBetas.length ||
      raw.anthropicBetas.some(beta => !BETAS.has(beta)) ||
      typeof raw.platform.os !== 'string' || typeof raw.platform.arch !== 'string') {
    throw invalid('Incomplete or inconsistent identity profile');
  }
  const session = raw.session ?? { mode: 'omit' };
  if (!record(session) || !['omit', 'derived'].includes(session.mode) ||
      (session.mode === 'derived' && (typeof session.secret !== 'string' || Buffer.byteLength(session.secret) < 32))) {
    throw invalid('Invalid identity session mode or secret');
  }
  /** @type {Record<string, string>} */
  const headers = {};
  for (const [name, field] of Object.entries(IDENTITY_HEADERS)) {
    const value = field.startsWith('platform.') ? raw.platform[field.slice(9)] : raw[field];
    if (value === undefined) continue;
    if (name === 'anthropic-beta') {
      if (value.length) headers[name] = value.join(',');
    } else {
      if (typeof value !== 'string' || !value.trim() || value.length > 256) throw invalid('Invalid profile header');
      validateHeaderValue(name, value);
      headers[name] = value;
    }
  }
  const { headerRules, bodyRules } = compileIdentityPolicy(raw.policy);
  if ((bodyRules.metadata === 'profile' || bodyRules['metadata.user_id'] === 'profile') &&
      (!raw.deviceId || session.mode !== 'derived')) throw invalid('Profile metadata requires a device ID and derived session');
  const compiled = {
    headers: Object.freeze(headers), headerRules, bodyRules,
    sessionSecret: session.mode === 'derived' ? session.secret : null,
    beta: !!headers['anthropic-beta'] && headerRules['anthropic-beta'] !== 'drop',
  };
  return Object.freeze({ ...compiled, version: createHash('sha256').update(JSON.stringify(compiled)).digest('hex') });
}

/** @param {string|undefined} target */
export function canonicalOriginForm(target) {
  return typeof target === 'string' && /^\/(?!\/)[\x21-\x7e]*$/.test(target) &&
    !/[%#\\]/.test(target) && !target.split('?')[0].split('/').some(part => part === '.' || part === '..');
}

/** @param {string|undefined} method @param {string|undefined} path */
export function inferenceEndpoint(method, path) {
  if (method !== 'POST' || !canonicalOriginForm(path)) return null;
  if (path === '/v1/messages' || path === '/v1/messages?beta=true') return /** @type {const} */ ('/v1/messages');
  if (path === '/v1/messages/count_tokens' || path === '/v1/messages/count_tokens?beta=true') return /** @type {const} */ ('/v1/messages/count_tokens');
  return null;
}

/** Detect duplicates before any legacy rewrite parses and reserializes the body. @param {Buffer} body */
export function parseInferenceBody(body) {
  try {
    const source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
    const parsed = JSON.parse(source);
    if (!record(parsed)) throw invalid('Expected a JSON object');
    const tokens = /"(?:[^"\\]|\\.)*"|[{}\[\]:,]|[^\s{}\[\]:,"]+/g;
    /** @type {(Set<string>|null)[]} */
    const stack = [];
    let prior = '';
    for (const [token] of source.matchAll(tokens)) {
      if (token === '{' || token === '[') {
        if (stack.length >= 100) throw invalid('Request JSON is too deeply nested');
        stack.push(token === '{' ? new Set() : null);
      } else if (token === '}' || token === ']') {
        stack.pop();
      } else if (token === ':') {
        const keys = stack.at(-1);
        const key = JSON.parse(prior);
        if (!keys || keys.has(key)) throw invalid('Duplicate JSON object key');
        keys.add(key);
      }
      prior = token;
    }
    return parsed;
  } catch {
    throw invalid('Malformed or ambiguous inference JSON');
  }
}

const SINGLE_HEADERS = new Set(['host', 'content-type', 'content-encoding', 'content-length', 'accept', ...SESSION_HEADERS]);
/** @param {Record<string, any>} headers @param {string[]} [rawHeaders] */
export function validateInferenceHeaders(headers, rawHeaders = []) {
  const seen = new Set();
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i].toLowerCase();
    if (SINGLE_HEADERS.has(name) && seen.has(name)) throw invalid('Duplicate inference header');
    seen.add(name);
  }
  const encoding = headers['content-encoding'];
  const type = headers['content-type'];
  if (encoding !== undefined && encoding !== 'identity') throw invalid('Unsupported request compression');
  if (type !== undefined && (typeof type !== 'string' || !/^application\/json(?:;\s*charset=utf-8)?$/i.test(type))) {
    throw invalid('Unsupported inference content type');
  }
  if (headers[':protocol'] || headers.upgrade) throw invalid('Unsupported inference protocol');
  if (headers.host && headers[':authority'] && headers.host !== headers[':authority']) throw invalid('Ambiguous authority');
}

/** @param {unknown} value @param {readonly string[]} fields @returns {Record<string, any>} */
function pick(value, fields) {
  if (!record(value)) throw invalid('Expected a structured inference field');
  return Object.fromEntries(fields.filter(key => Object.hasOwn(value, key)).map(key => [key, value[key]]));
}

/** @param {unknown} value */
function cacheControl(value) {
  if (value === undefined) return undefined;
  const cache = pick(value, ['type', 'ttl', 'scope']);
  if (cache.type !== 'ephemeral' || (cache.ttl !== undefined && !['5m', '1h'].includes(cache.ttl)) ||
      (cache.scope !== undefined && !['global', 'org'].includes(cache.scope))) throw invalid('Unsupported cache control');
  return cache;
}

/** @param {unknown} value */
function source(value) {
  const out = pick(value, ['type', 'media_type', 'data']);
  if (out.type === 'base64' && typeof out.data === 'string' && /^(image\/[-+.\w]+|application\/pdf)$/.test(out.media_type)) {
    return out;
  }
  if (out.type === 'text' && out.media_type === 'text/plain' && typeof out.data === 'string') return out;
  // URL and file sources can cause the provider to reach another system with a
  // client-supplied reference. Inline sources have the same boundary as text.
  throw invalid('Unsupported client-bound content source');
}

/** @param {unknown} value @returns {string|Record<string, any>[]} */
function blocks(value, system = false) {
  if (typeof value === 'string') return system && billingText(value) ? '' : value;
  if (!Array.isArray(value)) throw invalid('Unsupported inference content');
  return value.flatMap((/** @returns {Record<string, any>[]} */ block => {
    if (!record(block)) throw invalid('Unsupported content block');
    const common = { type: block.type, cache_control: cacheControl(block.cache_control) };
    switch (block.type) {
      case 'text':
        if (typeof block.text !== 'string') throw invalid('Invalid text block');
        return system && billingText(block.text) ? [] : [{ ...common, text: block.text }];
      default:
        if (system) throw invalid('Unsupported system block');
    }
    switch (block.type) {
      case 'tool_use':
        if (typeof block.id !== 'string' || typeof block.name !== 'string' || !record(block.input)) throw invalid('Invalid tool use');
        return [{ ...common, id: block.id, name: block.name, input: block.input }];
      case 'tool_result':
        if (typeof block.tool_use_id !== 'string' || (block.is_error !== undefined && typeof block.is_error !== 'boolean')) throw invalid('Invalid tool result');
        return [{ ...common, tool_use_id: block.tool_use_id, is_error: block.is_error, content: block.content === undefined ? undefined : blocks(block.content) }];
      case 'image':
      case 'document':
        return [{ ...common, source: source(block.source) }];
      case 'thinking':
        if (typeof block.thinking !== 'string' || typeof block.signature !== 'string') throw invalid('Invalid thinking block');
        return [{ ...common, thinking: block.thinking, signature: block.signature }];
      case 'redacted_thinking':
        if (typeof block.data !== 'string') throw invalid('Invalid redacted thinking block');
        return [{ ...common, data: block.data }];
      default:
        throw invalid('Unsupported content block');
    }
  }));
}

/** @param {string} text */
function billingText(text) {
  return /^\s*x-anthropic-billing-header\s*:/im.test(text);
}

/** @param {unknown} value */
function tools(value) {
  if (!Array.isArray(value)) throw invalid('Invalid tools');
  return value.map(tool => {
    const out = pick(tool, ['type', 'name', 'description', 'input_schema', 'strict', 'cache_control', 'model']);
    if (typeof out.name !== 'string' || (out.description !== undefined && typeof out.description !== 'string') ||
        (out.strict !== undefined && typeof out.strict !== 'boolean')) throw invalid('Invalid tool definition');
    if (out.type === 'advisor_20260301' && typeof out.model === 'string') {
      return { type: out.type, name: out.name, model: out.model, cache_control: cacheControl(out.cache_control) };
    }
    if ((out.type !== undefined && out.type !== 'custom') || !record(out.input_schema)) throw invalid('Unsupported tool type');
    delete out.model;
    out.cache_control = cacheControl(out.cache_control);
    return out;
  });
}

/** @param {string} key @param {any} value @returns {any} */
function option(key, value) {
  switch (key) {
    case 'model':
    case 'service_tier':
      if (typeof value === 'string' && value) return value;
      break;
    case 'stream':
      if (typeof value === 'boolean') return value;
      break;
    case 'max_tokens':
    case 'top_k':
      if (Number.isSafeInteger(value) && value >= 0) return value;
      break;
    case 'temperature':
    case 'top_p':
      if (Number.isFinite(value) && value >= 0 && value <= 1) return value;
      break;
    case 'stop_sequences':
      if (Array.isArray(value) && value.every(item => typeof item === 'string')) return value;
      break;
    case 'messages':
      if (Array.isArray(value)) return value.map(message => {
        if (!record(message) || !['user', 'assistant'].includes(message.role)) throw invalid('Invalid message role');
        return { role: message.role, content: blocks(message.content) };
      });
      break;
    case 'system': return blocks(value, true);
    case 'tools': return tools(value);
    case 'tool_choice': {
      const out = pick(value, ['type', 'name', 'disable_parallel_tool_use']);
      if (['auto', 'any', 'none', 'tool'].includes(out.type) &&
          (out.name === undefined || typeof out.name === 'string') &&
          (out.type !== 'tool' || typeof out.name === 'string') &&
          (out.disable_parallel_tool_use === undefined || typeof out.disable_parallel_tool_use === 'boolean')) return out;
      break;
    }
    case 'thinking': {
      const out = pick(value, ['type', 'budget_tokens', 'display']);
      if (['enabled', 'disabled', 'adaptive'].includes(out.type) &&
          (out.budget_tokens === undefined || (Number.isSafeInteger(out.budget_tokens) && out.budget_tokens > 0)) &&
          (out.display === undefined || ['summarized', 'omitted'].includes(out.display))) return out;
      break;
    }
    case 'cache_control': return cacheControl(value);
    case 'output_config': {
      const out = pick(value, ['effort', 'format']);
      if (out.effort !== undefined && !['low', 'medium', 'high', 'xhigh', 'max'].includes(out.effort)) break;
      if (out.format !== undefined) out.format = option('output_format', out.format);
      return out;
    }
    case 'output_format': {
      const out = pick(value, ['type', 'schema']);
      if (out.type === 'json_schema' && record(out.schema)) return out;
      break;
    }
  }
  throw invalid('Unsupported inference field value');
}

/**
 * @param {{profile: ReturnType<typeof compileIdentity>, account: any, path: string, headers: Record<string, any>, body: Buffer, sessionKey?: string|null}} input
 */
export function normalizeInference({ profile, account, path, headers, body, sessionKey = null }) {
  const endpoint = inferenceEndpoint('POST', path);
  if (!endpoint || (path !== endpoint && !profile.beta)) throw invalid('Unsupported inference endpoint or beta');
  validateInferenceHeaders(headers);
  const input = parseInferenceBody(body);
  for (const field of ['thread', 'thread_id', 'previous_response_id', 'mcp_servers', 'container', 'context_management']) {
    if (Object.hasOwn(input, field)) throw invalid('Unsupported inference extension');
  }
  /** @type {Record<string, any>} */
  const output = {};
  const stripped = new Set(account.stripRequestFields ?? []);
  const fields = endpoint === '/v1/messages' ? MESSAGE_FIELDS : INPUT_FIELDS;
  for (const key of fields) {
    if (Object.hasOwn(input, key) && profile.bodyRules[key] !== 'drop' && !stripped.has(key)) output[key] = option(key, input[key]);
  }
  if (typeof output.model !== 'string' || !Array.isArray(output.messages)) throw invalid('Inference requires model and messages');
  /** @type {Record<string, string>} */
  const outHeaders = { 'content-type': 'application/json' };
  for (const [key, value] of Object.entries(profile.headers)) {
    if (profile.headerRules[key] !== 'drop') outHeaders[key] = value;
  }
  const connectionFields = typeof headers.connection === 'string' ? headers.connection.toLowerCase().split(',').map(field => field.trim()) : [];
  if (!connectionFields.includes('accept') && profile.headerRules.accept !== 'drop' && typeof headers.accept === 'string' &&
      ['application/json', 'text/event-stream', '*/*'].includes(headers.accept)) outHeaders.accept = headers.accept;
  if (profile.sessionSecret && sessionKey) {
    const instance = account.providerBinding ?? account;
    const key = JSON.stringify([instance.accountUuid, instance.orgUuid, account.id ?? account.name, sessionKey]);
    const digest = createHmac('sha256', profile.sessionSecret).update(key).digest('hex');
    const session = `${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(13, 16)}-8${digest.slice(17, 20)}-${digest.slice(20, 32)}`;
    for (const header of SESSION_HEADERS) {
      if (profile.headerRules[header] !== 'drop') outHeaders[header] = session;
    }
    if (profile.bodyRules.session_id === 'profile' && !stripped.has('session_id')) output.session_id = session;
    if (profile.bodyRules.metadata !== 'drop' && profile.bodyRules['metadata.user_id'] !== 'drop' &&
        (profile.bodyRules.metadata === 'profile' || profile.bodyRules['metadata.user_id'] === 'profile') &&
        !stripped.has('metadata') && !stripped.has('metadata.user_id') && account.providerBinding?.accountUuid && account.providerBinding?.orgUuid) {
      output.metadata = { user_id: JSON.stringify({ device_id: profile.headers['x-claude-code-device-id'], account_uuid: account.providerBinding.accountUuid, session_id: session }) };
    }
  }
  const bytes = Buffer.from(JSON.stringify(output));
  outHeaders['content-length'] = String(bytes.length);
  return { endpoint, path, headers: outHeaders, bytes, model: output.model, advisor: output.tools?.find((/** @type {Record<string, any>} */ tool) => tool.type === 'advisor_20260301')?.model ?? null };
}
