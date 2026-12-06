import http from 'node:http';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { gate } from '../test-helpers/gate.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalOriginForm, compileIdentity, inferenceEndpoint, normalizeInference, parseInferenceBody, validateInferenceHeaders,
} from '../src/account-profile.js';
import { createAttemptLifecycle } from '../src/upstream-fetch.js';
import { EgressGuard } from '../src/egress-guard.js';
import { requireAccountRoute, serverOperationFetch, strictCliRead, strictInferenceFetch } from '../src/account-egress.js';
import { AccountManager } from '../src/account-manager.js';
import { ROUTING_FAILED } from '../src/account-routing.js';
import { forwardRequest } from '../src/server.js';

const raw = {
  ua: 'claude-cli/2.1.335 (external, cli)', cliVersion: '2.1.335',
  anthropicVersion: '2023-06-01', anthropicBetas: ['oauth-2025-04-20'], xApp: 'cli',
  platform: { os: 'Linux', arch: 'x64' }, deviceId: 'configured-device',
  session: { mode: 'derived', secret: 'mock profile secret with sufficient length' },
  policy: { headers: { accept: 'keep' }, body: { 'metadata.user_id': 'profile', session_id: 'profile' } },
};
const account = { id: 'one', providerBinding: { accountUuid: 'one', orgUuid: 'org' } };
const headers = {
  'user-agent': 'client-marker', 'anthropic-version': 'client-marker',
  'anthropic-beta': 'client-marker', 'x-stainless-os': 'client-marker',
  'x-stainless-extra': 'client-marker', 'x-claude-code-session-id': 'client-marker',
  'x-request-id': 'client-marker', 'content-length': '1', 'x-api-key': 'client-marker',
  'authorization': 'Bearer client-marker', cookie: 'client-marker', 'proxy-authorization': 'client-marker',
  accept: 'application/json',
};
const body = Buffer.from(JSON.stringify({
  model: 'claude-sonnet-4-6', max_tokens: 16, stream: false, extra: 'client-marker',
  messages: [
    { role: 'assistant', content: [{ type: 'tool_use', id: 'toolu_shared', name: 'calc', input: { value: 7 }, extra: 'client-marker' }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'toolu_shared', content: '7' }], device_id: 'client-marker' },
  ],
  metadata: { user_id: 'client-marker', unknown: 'client-marker' },
  session_id: 'client-marker',
  system: [{ type: 'text', text: 'x-anthropic-billing-header: client-marker' }, { type: 'text', text: 'retain prompt' }],
}));
const profile = compileIdentity(raw);
const input = { profile, account, path: '/v1/messages?beta=true', headers, body, sessionKey: 'conversation' };

test('normalizer constructs the wire request and keeps tool pairs', () => {
  const output = normalizeInference(input);
  const bytes = JSON.parse(output.bytes);
  assert.equal(output.headers['content-length'], String(output.bytes.length));
  assert.equal(output.headers['user-agent'], raw.ua);
  assert.equal(output.headers['x-stainless-os'], 'Linux');
  assert.equal(output.headers['anthropic-beta'], 'oauth-2025-04-20');
  assert.equal(output.headers.accept, 'application/json');
  assert.doesNotMatch(JSON.stringify(output.headers) + output.bytes, /client-marker/);
  assert.deepEqual(bytes.system, [{ type: 'text', text: 'retain prompt' }]);
  assert.equal(bytes.messages[0].content[0].id, bytes.messages[1].content[0].tool_use_id);
  const id = bytes.session_id;
  assert.equal(output.headers['x-claude-code-session-id'], id);
  assert.equal(JSON.parse(normalizeInference(input).bytes).session_id, id);
  assert.notEqual(JSON.parse(normalizeInference({ ...input, account: { ...account, id: 'two' } }).bytes).session_id, id);
  assert.notEqual(JSON.parse(normalizeInference({ ...input, sessionKey: 'other namespace' }).bytes).session_id, id);
  assert.deepEqual(JSON.parse(bytes.metadata.user_id), { device_id: 'configured-device', account_uuid: 'one', session_id: id });
  assert.equal(JSON.parse(normalizeInference({ ...input, sessionKey: null }).bytes).metadata, undefined);
});

test('policy, endpoint fields, and explicit strip control the final bytes', () => {
  const output = normalizeInference({
    ...input, path: '/v1/messages/count_tokens',
    profile: compileIdentity({ ...raw, policy: { headers: { accept: 'drop', 'user-agent': 'drop' }, body: raw.policy.body } }),
    account: { ...account, stripRequestFields: ['metadata.user_id', 'session_id'] },
  });
  const result = JSON.parse(output.bytes);
  assert.equal(output.headers.accept, undefined);
  assert.equal(output.headers['user-agent'], undefined);
  for (const key of ['max_tokens', 'stream', 'metadata', 'session_id']) assert.equal(result[key], undefined);
  const omitted = normalizeInference({ ...input, profile: compileIdentity({ ...raw, session: { mode: 'omit' }, policy: undefined }) });
  assert.equal(omitted.headers['x-claude-code-session-id'], undefined);
  assert.equal(JSON.parse(omitted.bytes).metadata, undefined);
});

test('ambiguous targets, malformed payloads, and unsupported extensions fail locally', () => {
  for (const path of ['//host/v1/messages', 'https://host/v1/messages', '/v1/./messages', '/v1/%6dessages', '/v1\\messages']) {
    assert.equal(canonicalOriginForm(path), false);
  }
  for (const path of ['/v1/messages?beta=true&beta=true', '/v1/messages?origin=elsewhere', '/v1/messages?beta=false']) {
    assert.equal(inferenceEndpoint('POST', path), null);
  }
  for (const source of ['{', '{"model":"a","mo\\u0064el":"b"}', '{"x":[{"k":1,"k":2}]}']) {
    assert.throws(() => parseInferenceBody(Buffer.from(source)), /ambiguous inference JSON/);
  }
  assert.throws(() => validateInferenceHeaders({ 'content-encoding': 'gzip' }), /compression/);
  assert.throws(() => validateInferenceHeaders({}, ['Accept', '*/*', 'accept', 'application/json']), /Duplicate/);
  assert.throws(() => validateInferenceHeaders({ host: 'a', ':authority': 'b' }), /authority/);
  for (const fields of [
    { mcp_servers: [] }, { thread: { type: 'continue' } },
    { messages: [{ role: 'user', content: [{ type: 'image', source: { type: 'file', file_id: 'file_client' } }] }] },
  ]) {
    assert.throws(() => normalizeInference({ ...input, body: Buffer.from(JSON.stringify({ ...JSON.parse(body), ...fields })) }), /Unsupported/);
  }
  for (const patch of [
    { ua: 'unmatched' }, { anthropicBetas: ['unknown-2025-01-01'] }, { platform: {} },
    { policy: { headers: { 'user-agent': 'keep' } } }, { policy: { body: { unfamiliar: 'drop' } } },
  ]) assert.throws(() => compileIdentity({ ...raw, ...patch }));
});

test('attempt lifecycle classifies and reports each terminal result once', async () => {
  const results = [];
  for (const expected of ['unsent', 'maybe_sent', 'finished']) {
    const parent = new AbortController();
    const lifecycle = createAttemptLifecycle({ id: expected }, { signal: parent.signal, finish: result => results.push(result) });
    if (expected !== 'unsent') lifecycle.sent();
    if (expected === 'finished') {
      lifecycle.response(200);
      lifecycle.complete(true);
    }
    await Promise.all([lifecycle.close(), lifecycle.close()]);
    assert.equal(lifecycle.signal.aborted, true);
  }
  assert.deepEqual(results.map(r => [r.outcome, r.status, r.successful]), [
    ['unsent', null, false], ['maybe_sent', null, false], ['finished', 200, true],
  ]);
});

test('strict control operations reject an unregistered destination before touching the network', async () => {
  const route = requireAccountRoute(null, { policy: 'inference-only' });
  assert.equal(strictCliRead('/api/oauth/usage').url, 'https://api.anthropic.com/api/oauth/usage?cedar_ember=1');
  assert.throws(() => strictCliRead('/api/oauth/usage?extra=client-marker'));
  await assert.rejects(serverOperationFetch('profile', 'http://127.0.0.1:1/api/oauth/profile', {}, route), /Unsupported strict server operation/);
  await assert.rejects(serverOperationFetch('usage', 'https://api.anthropic.com/api/oauth/usage?cedar_ember=2', {}, route), /Unsupported strict server operation/);
  const guard = new EgressGuard({ pin: '192.0.2.1', checkUrl: 'http://user:password@localhost' });
  assert.equal(await guard.checkRoute(route, 'a'), false);
  assert.equal(guard.routeIsPinned('a'), false);
});

test('strict wire holds the first write through socket readiness and reservation', async t => {
  const constructed = gate(t.signal);
  const reserving = gate(t.signal);
  const committed = gate(t.signal);
  const writes = [];
  let request;
  t.mock.method(http, 'request', (_url, options, callback) => {
    assert.equal(options.agent, false, 'no Agent queue after the send boundary');
    request = new EventEmitter();
    request.end = bytes => {
      writes.push(bytes);
      const response = Readable.from([Buffer.from('{}')]);
      response.statusCode = 200;
      response.complete = true;
      response.headers = { 'content-type': 'application/json' };
      callback(response);
    };
    request.destroy = error => {
      request.destroyed = true;
      if (error) request.emit('error', error);
    };
    constructed.open();
    return request;
  });
  const result = normalizeInference(input);
  const attempt = { endpoint: result.endpoint, url: `http://localhost:9000${result.path}`, bytes: result.bytes };
  const outcomes = [];
  const lifecycle = createAttemptLifecycle(attempt, {
    async prepare() {
      reserving.open();
      await committed.opened;
      return () => assert.equal(writes.length, 0, 'recheck still precedes the first write');
    },
    finish: value => outcomes.push(value),
  });
  const response = strictInferenceFetch('http://localhost:9000', requireAccountRoute(null, { policy: 'inference-only' }), lifecycle, {
    headers: result.headers, body: result.bytes,
  });
  await constructed.opened;
  const socket = Object.assign(new EventEmitter(), { connecting: true });
  request.emit('socket', socket);
  assert.equal(reserving.isOpen(), false);
  assert.equal(writes.length, 0);
  socket.connecting = false;
  socket.emit('connect');
  await reserving.opened;
  assert.equal(writes.length, 0);
  committed.open();
  assert.equal(await (await response).text(), '{}');
  await lifecycle.close();
  assert.deepEqual(writes, [attempt.bytes]);
  assert.equal(outcomes[0].outcome, 'finished');
});

test('a pinned route failure returns 503 and finalizes an unsent route failure', async t => {
  const am = new AccountManager([{
    id: 'one', name: 'one', type: 'oauth', accessToken: 'test-token', identity: raw,
    routing: 'http://127.0.0.1:6789',
  }], 0.98, { egressPolicy: 'inference-only' });
  t.mock.method(http, 'request', () => {
    const request = new EventEmitter();
    request.end = () => assert.fail('request reached the first write');
    globalThis.queueMicrotask(() => request.emit('error', Object.assign(new Error('test route refusal'), { code: ROUTING_FAILED })));
    return request;
  });
  const req = { method: 'POST', url: '/v1/messages', headers: {}, httpVersionMajor: 1 };
  const res = new http.ServerResponse(req);
  const ctx = { tried: new Set(), model: 'test-model', pinnedIndex: 0, pinnedAccount: am.accounts[0], logLevel: 'off' };
  const outcomes = [];
  await forwardRequest(req, res, Buffer.from(JSON.stringify({ model: ctx.model, messages: [] })),
    am, 'http://example.test', 0, { finishInferenceAttempt: (_attempt, result) => outcomes.push(result) },
    'test-request', ctx, null, null);
  assert.equal(res.statusCode, 503);
  assert.deepEqual(outcomes.map(({ outcome, failure }) => ({ outcome, failure })), [{ outcome: 'unsent', failure: 'route' }]);
});
