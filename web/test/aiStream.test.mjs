import assert from 'node:assert/strict';
import test from 'node:test';

import {
  ApiError,
  CHAT_STREAM_PATH,
  getCsrfToken,
  onUnauthorized,
  setCsrfToken,
  streamChat,
} from '../src/api.js';
import {
  CHAT_STORAGE_KEY,
  HISTORY_MAX_BYTES,
  HISTORY_MAX_MESSAGES,
  MAX_CHAT_MESSAGE_BYTES,
  applyStreamEvent,
  buildChatRequest,
  chatReducer,
  createChatState,
  createSSEParser,
  decodeAIStreamEvent,
  deserializeChatState,
  loadChatState,
  parseAIStream,
  saveChatState,
  serializeChatState,
  takeDraftEvents,
  trimHistory,
  validateChatMessage,
} from '../src/lib/aiStream.js';

const encoder = new TextEncoder();

function sse(event, data, eol = '\n') {
  return `event: ${event}${eol}data: ${JSON.stringify(data)}${eol}${eol}`;
}

function utf8Bytes(text) {
  return encoder.encode(text).length;
}

async function collect(iterable) {
  const items = [];
  for await (const item of iterable) items.push(item);
  return items;
}

const STREAM_SEQUENCE = [
  ': keep-alive comment\r\n',
  'event: delta\r\n',
  'data: {"text":"你好，世界 🚀"}\r\n',
  '\r\n',
  'event: heartbeat\n',
  'data: {"ignored":true}\n',
  '\n',
  'event: action\n',
  'data: {"id":"act_1",\n',
  'data: "action":"navigate","params":{"page":"decisions"},"description":"打开封禁页"}\n',
  '\n',
  'event: tool\n',
  'data: {"name":"draft_rule","arguments":"{\\"rule\\":1}","result_summary":"已创建草案","draft_id":"draft_1"}\n',
  '\n',
  'event: delta\n',
  'data: {"text":"完成"}\n',
  '\n',
  // Last event intentionally has no trailing blank line: finish() flushes it.
  'event: done\n',
  'data: {"draft_id":"draft_1"}',
].join('');

const EXPECTED_EVENTS = [
  { event: 'delta', data: { text: '你好，世界 🚀' } },
  {
    event: 'action',
    data: {
      id: 'act_1',
      action: 'navigate',
      params: { page: 'decisions' },
      description: '打开封禁页',
    },
  },
  {
    event: 'tool',
    data: {
      name: 'draft_rule',
      arguments: '{"rule":1}',
      result_summary: '已创建草案',
      draft_id: 'draft_1',
    },
  },
  { event: 'delta', data: { text: '完成' } },
  { event: 'done', data: { draft_id: 'draft_1' } },
];

test('SSE parser handles CRLF, comments, multiple data lines and multi-byte UTF-8', () => {
  const parser = createSSEParser();
  const frames = [...parser.push(STREAM_SEQUENCE), ...parser.finish()];
  assert.equal(frames.length, 6); // includes the unknown heartbeat frame
  assert.equal(frames[0].event, 'delta');
  assert.equal(frames[0].data, '{"text":"你好，世界 🚀"}');
  const action = frames.find((frame) => frame.event === 'action');
  assert.ok(action);
  assert.match(action.data, /\n/); // two data lines joined with newline
  assert.equal(decodeAIStreamEvent(action).data.action, 'navigate');
  assert.equal(decodeAIStreamEvent({ event: 'heartbeat', data: '{}' }), null);
  assert.equal(decodeAIStreamEvent({ event: 'delta', data: '{bad json' }), null);
  assert.equal(decodeAIStreamEvent(null), null);
});

test('parseAIStream survives every chunk split and one-byte UTF-8 chunks', async () => {
  const bytes = encoder.encode(STREAM_SEQUENCE);
  assert.deepEqual(await collect(parseAIStream(bytes)), EXPECTED_EVENTS);

  for (let split = 0; split <= bytes.length; split += 1) {
    async function* twoChunks() {
      yield bytes.slice(0, split);
      yield bytes.slice(split);
    }
    assert.deepEqual(await collect(parseAIStream(twoChunks())), EXPECTED_EVENTS, `split at ${split}`);
  }

  function* oneByteChunks() {
    for (const byte of bytes) yield Uint8Array.of(byte);
  }
  assert.deepEqual(await collect(parseAIStream(oneByteChunks())), EXPECTED_EVENTS);
});

test('parseAIStream ignores unknown events and malformed payloads without throwing', async () => {
  const text = [
    'event: mystery\n',
    'data: {"x":1}\n',
    '\n',
    'event: delta\n',
    'data: not-json\n',
    '\n',
    'event: delta\n',
    'data: {"text":"ok"}\n',
    '\n',
  ].join('');
  const events = await collect(parseAIStream(encoder.encode(text)));
  assert.deepEqual(events, [{ event: 'delta', data: { text: 'ok' } }]);
});

test('parseAIStream cancellation aborts a pending read and cancels the stream', async () => {
  let cancelReason = null;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(sse('delta', { text: '部分' })));
    },
    cancel(reason) {
      cancelReason = reason;
    },
  });
  const controller = new AbortController();
  const iterator = parseAIStream(stream, { signal: controller.signal })[Symbol.asyncIterator]();
  const first = await iterator.next();
  assert.deepEqual(first.value, { event: 'delta', data: { text: '部分' } });
  controller.abort();
  await assert.rejects(() => iterator.next(), (err) => err.name === 'AbortError');
  assert.ok(cancelReason, 'stream should be cancelled');
  assert.equal(cancelReason.name, 'AbortError');

  // Abort while a read is blocked on an idle stream.
  let pendingCancelled = false;
  const idle = new ReadableStream({
    cancel() {
      pendingCancelled = true;
    },
  });
  const idleController = new AbortController();
  const pending = collect(parseAIStream(idle, { signal: idleController.signal }));
  idleController.abort();
  await assert.rejects(() => pending, (err) => err.name === 'AbortError');
  assert.equal(pendingCancelled, true);
});

test('streamChat sends POST SSE headers/body with CSRF and parses the stream', async () => {
  const originalFetch = globalThis.fetch;
  const calls = [];
  try {
    globalThis.fetch = async (url, init) => {
      calls.push({ url, init });
      return new Response(STREAM_SEQUENCE, {
        status: 200,
        headers: { 'Content-Type': 'text/event-stream' },
      });
    };
    setCsrfToken('csrf-token-123');
    const controller = new AbortController();
    const response = await streamChat(
      { message: '你好', page: { key: 'decisions' } },
      { signal: controller.signal },
    );
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, CHAT_STREAM_PATH);
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.credentials, 'same-origin');
    assert.equal(calls[0].init.signal, controller.signal);
    assert.equal(calls[0].init.headers.Accept, 'text/event-stream');
    assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
    assert.equal(calls[0].init.headers['X-CSRF-Token'], 'csrf-token-123');
    assert.deepEqual(JSON.parse(calls[0].init.body), {
      message: '你好',
      page: { key: 'decisions' },
    });
    const events = await collect(parseAIStream(response.body));
    assert.deepEqual(events, EXPECTED_EVENTS);
  } finally {
    globalThis.fetch = originalFetch;
    setCsrfToken('');
  }
});

test('streamChat clears CSRF and calls unauthorized handler on 401', async () => {
  const originalFetch = globalThis.fetch;
  let unauthorizedCalls = 0;
  try {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: '重新登录' } }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    setCsrfToken('csrf-old');
    onUnauthorized(() => {
      unauthorizedCalls += 1;
    });
    await assert.rejects(
      () => streamChat({ message: 'hi' }),
      (err) =>
        err instanceof ApiError &&
        err.code === 'UNAUTHENTICATED' &&
        err.status === 401 &&
        err.message === '重新登录',
    );
    assert.equal(getCsrfToken(), '');
    assert.equal(unauthorizedCalls, 1);
  } finally {
    onUnauthorized(null);
    globalThis.fetch = originalFetch;
    setCsrfToken('');
  }
});

test('streamChat parses pre-stream JSON error envelopes and rejects non-SSE responses', async () => {
  const originalFetch = globalThis.fetch;
  try {
    const cases = [
      { status: 400, code: 'VALIDATION_ERROR', message: 'invalid body' },
      { status: 403, code: 'CSRF_INVALID', message: 'bad csrf' },
      { status: 503, code: 'LLM_NOT_CONFIGURED', message: 'not configured' },
    ];
    for (const entry of cases) {
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ error: { code: entry.code, message: entry.message } }), {
          status: entry.status,
          headers: { 'Content-Type': 'application/json' },
        });
      setCsrfToken('csrf-keep');
      await assert.rejects(
        () => streamChat({ message: 'hi' }),
        (err) =>
          err instanceof ApiError &&
          err.code === entry.code &&
          err.status === entry.status &&
          err.message === entry.message,
      );
      assert.equal(getCsrfToken(), 'csrf-keep');
    }

    globalThis.fetch = async () =>
      new Response('<html>not sse</html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html' },
      });
    await assert.rejects(
      () => streamChat({ message: 'hi' }),
      (err) => err instanceof ApiError && err.code === 'INVALID_RESPONSE',
    );

    globalThis.fetch = async () => {
      throw new TypeError('network down');
    };
    await assert.rejects(
      () => streamChat({ message: 'hi' }),
      (err) => err instanceof ApiError && err.code === 'NETWORK_ERROR' && err.status === 0,
    );
  } finally {
    globalThis.fetch = originalFetch;
    setCsrfToken('');
  }
});

test('streamChat cancellation aborts the fetch AbortSignal', async () => {
  const originalFetch = globalThis.fetch;
  let seenSignal = null;
  try {
    globalThis.fetch = (url, init) =>
      new Promise((resolve, reject) => {
        seenSignal = init.signal;
        init.signal.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      });
    const controller = new AbortController();
    const pending = streamChat({ message: 'cancel me' }, { signal: controller.signal });
    controller.abort();
    await assert.rejects(() => pending, (err) => err.name === 'AbortError');
    assert.equal(seenSignal, controller.signal);
    assert.equal(seenSignal.aborted, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('chat reducer streams deltas, tool/action cards, draft ids and done state', () => {
  let state = createChatState();
  const empty = chatReducer(state, { type: 'submit', text: '   ' });
  assert.equal(empty.messages.length, 0);

  state = chatReducer(state, { type: 'submit', text: '帮我看看' });
  assert.equal(state.streaming, true);
  assert.equal(state.messages.length, 2);
  assert.equal(state.messages[0].role, 'user');
  assert.equal(state.messages[0].text, '帮我看看');
  assert.equal(state.messages[1].role, 'assistant');
  assert.equal(state.messages[1].status, 'streaming');

  const duplicate = chatReducer(state, { type: 'submit', text: '重复' });
  assert.equal(duplicate, state);

  state = chatReducer(state, { type: 'stream-event', event: { event: 'delta', data: { text: '你好' } } });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '，世界' } });
  state = applyStreamEvent(state, {
    event: 'tool',
    data: {
      name: 'draft_rule',
      arguments: '{"rule":{"id":"r1"}}',
      result_summary: '已创建待审批草案 draft_1',
      draft_id: 'draft_1',
    },
  });
  state = applyStreamEvent(state, {
    event: 'action',
    data: {
      id: 'act_1',
      action: 'navigate',
      params: { page: 'decisions', query: { status: 'pending' } },
      description: '打开封禁页',
    },
  });
  state = applyStreamEvent(state, {
    event: 'action',
    data: {
      id: 'act_2',
      action: 'set_filter',
      params: { fields: { status: 'pending' } },
      description: '筛选待处理',
    },
  });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '！' } });
  state = applyStreamEvent(state, { event: 'done', data: { draft_id: 'draft_1' } });

  const assistant = state.messages[1];
  assert.equal(assistant.text, '你好，世界！');
  assert.equal(assistant.status, 'done');
  assert.equal(assistant.interrupted, false);
  assert.equal(state.streaming, false);
  assert.equal(state.activeAssistantId, null);
  assert.equal(assistant.tools.length, 1);
  assert.equal(assistant.tools[0].name, 'draft_rule');
  assert.match(assistant.tools[0].label, /draft_rule/);
  assert.match(assistant.tools[0].argumentsText, /"id": "r1"/);
  assert.equal(assistant.tools[0].resultSummary, '已创建待审批草案 draft_1');
  assert.equal(assistant.tools[0].draftId, 'draft_1');
  assert.equal(assistant.actions.length, 2);
  assert.deepEqual(assistant.actions[0].params, { page: 'decisions', query: { status: 'pending' } });
  assert.equal(assistant.actions[0].status, 'pending');
  assert.equal(assistant.actions[1].action, 'set_filter');
  assert.equal(assistant.draftId, 'draft_1');
  assert.deepEqual(assistant.draftIds, ['draft_1']);
  assert.deepEqual(state.knownDraftIds, ['draft_1']);
  assert.deepEqual(state.pendingDraftEvents, ['draft_1']);

  const drained = takeDraftEvents(state);
  assert.deepEqual(drained.events, ['draft_1']);
  assert.deepEqual(drained.state.pendingDraftEvents, []);
  const again = takeDraftEvents(drained.state);
  assert.deepEqual(again.events, []);
  assert.equal(again.state, drained.state);
});

test('error retains streamed text, marks interruption and dedupes draft notifications', () => {
  let state = createChatState();
  state = chatReducer(state, { type: 'submit', text: '第一轮' });
  state = applyStreamEvent(state, { event: 'tool', data: { name: 'draft_rule', draft_id: 'draft_first' } });
  state = applyStreamEvent(state, { event: 'done', data: { draft_id: 'draft_first' } });
  const firstDrain = takeDraftEvents(state);
  assert.deepEqual(firstDrain.events, ['draft_first']);
  state = firstDrain.state;

  // Same draft_id in a later error event must not re-notify.
  state = chatReducer(state, { type: 'submit', text: '第二轮' });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '已收到部分' } });
  state = applyStreamEvent(state, {
    event: 'error',
    data: { error: { code: 'LLM_ERROR', message: 'upstream failed' }, draft_id: 'draft_first' },
  });
  let assistant = state.messages[state.messages.length - 1];
  assert.equal(assistant.text, '已收到部分');
  assert.equal(assistant.status, 'error');
  assert.equal(assistant.interrupted, true);
  assert.deepEqual(assistant.error, { code: 'LLM_ERROR', message: 'upstream failed' });
  assert.equal(state.streaming, false);
  assert.equal(state.activeAssistantId, null);
  assert.deepEqual(state.pendingDraftEvents, []);
  assert.deepEqual(state.knownDraftIds, ['draft_first']);
  assert.deepEqual(assistant.draftIds, ['draft_first']);

  // First-time draft_id carried only by an error event still notifies once.
  state = chatReducer(state, { type: 'submit', text: '第三轮' });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '半截回答' } });
  state = applyStreamEvent(state, {
    event: 'error',
    data: { error: { code: 'LLM_ERROR', message: 'failed' }, draft_id: 'draft_error' },
  });
  assistant = state.messages[state.messages.length - 1];
  assert.equal(assistant.text, '半截回答');
  assert.deepEqual(state.pendingDraftEvents, ['draft_error']);
  assert.equal(assistant.draftId, 'draft_error');
  const errorDrain = takeDraftEvents(state);
  assert.deepEqual(errorDrain.events, ['draft_error']);
  state = errorDrain.state;

  // First-time draft_id carried only by done event notifies once.
  state = chatReducer(state, { type: 'submit', text: '第四轮' });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '正常回答' } });
  state = applyStreamEvent(state, { event: 'done', data: { draft_id: 'draft_done' } });
  assistant = state.messages[state.messages.length - 1];
  assert.equal(assistant.text, '正常回答');
  assert.equal(assistant.status, 'done');
  assert.equal(assistant.draftId, 'draft_done');
  assert.deepEqual(takeDraftEvents(state).events, ['draft_done']);

  // Done without draft_id leaves draft state untouched.
  state = chatReducer(state, { type: 'submit', text: '第五轮' });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '无草案' } });
  state = applyStreamEvent(state, { event: 'done', data: {} });
  assistant = state.messages[state.messages.length - 1];
  assert.equal(assistant.text, '无草案');
  assert.equal(assistant.status, 'done');
  assert.equal(assistant.draftId, '');
  assert.deepEqual(assistant.draftIds, []);
});

test('cancel keeps received text, ignores late stream events and reset clears state', () => {
  let state = chatReducer(createChatState(), { type: 'submit', text: '生成中' });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '部分内容' } });
  state = chatReducer(state, { type: 'cancel' });
  const assistant = state.messages[1];
  assert.equal(assistant.text, '部分内容');
  assert.equal(assistant.status, 'cancelled');
  assert.equal(assistant.interrupted, true);
  assert.equal(state.streaming, false);
  assert.equal(state.activeAssistantId, null);

  const late = applyStreamEvent(state, { event: 'delta', data: { text: '不应出现' } });
  assert.equal(late, state);
  const cancelAgain = chatReducer(state, { type: 'cancel' });
  assert.equal(cancelAgain, state);
  const unknown = applyStreamEvent(state, { event: 'unknown', data: { text: 'x' } });
  assert.equal(unknown, state);

  const reset = chatReducer(state, { type: 'reset' });
  assert.deepEqual(reset, createChatState());
});

test('buildChatRequest trims prior history to 12 messages / 16 KiB without current message', () => {
  const history = [];
  for (let i = 1; i <= 20; i += 1) {
    history.push({ role: i % 2 === 1 ? 'user' : 'assistant', text: `历史消息 ${i}` });
  }
  // State-like extras such as ids/status must not leak into history entries.
  history[19] = { ...history[19], id: 'msg-20', status: 'done', tools: [] };

  let state = createChatState();
  state = { ...state, messages: history };
  const page = {
    key: 'decisions',
    title: '封禁',
    route: { segments: ['decisions'], query: { status: 'pending' } },
    state: { filter: 'pending' },
    capabilities: [{ action: 'set_filter', fields: ['status'] }],
  };
  const currentMessage = '当前用户消息不能出现在历史中';
  const body = buildChatRequest({ message: currentMessage, history: state.messages, page });

  assert.equal(body.message, currentMessage);
  assert.equal(body.history.length, HISTORY_MAX_MESSAGES);
  assert.deepEqual(body.history, history.slice(-12).map(({ role, text }) => ({ role, text })));
  assert.ok(!body.history.some((entry) => entry.text === currentMessage));
  assert.equal(body.message, currentMessage);
  assert.deepEqual(body.page, page);

  // Simulate the actual order: build request before submit appends the user message.
  const submitted = chatReducer(state, { type: 'submit', text: currentMessage });
  assert.equal(submitted.messages.length, history.length + 2);
  assert.ok(!body.history.some((entry) => entry.text === currentMessage));
  assert.equal(body.message, currentMessage);

  // Passing the post-submit conversation still excludes the current message
  // and avoids duplicating it in `message` and `history`.
  const postSubmitBody = buildChatRequest({
    message: currentMessage,
    history: submitted.messages,
    page,
  });
  assert.equal(postSubmitBody.message, currentMessage);
  assert.deepEqual(postSubmitBody.history, body.history);
  assert.ok(!postSubmitBody.history.some((entry) => entry.text === currentMessage));

  // Invalid entries and empty history are dropped/omitted.
  const cleaned = trimHistory([
    { role: 'system', text: 'nope' },
    { role: 'user', text: '' },
    { role: 'user', text: '保留' },
    { role: 'assistant', text: 42 },
    null,
  ]);
  assert.deepEqual(cleaned, [{ role: 'user', text: '保留' }]);
  assert.equal(buildChatRequest({ message: 'hi', history: [] }).history, undefined);
  assert.equal(trimHistory(history, { maxMessages: 0 }).length, 0);
});

test('trimHistory and buildChatRequest drop whitespace-only history entries', () => {
  const history = [
    { role: 'user', text: '帮我看看' },
    { role: 'assistant', text: '   ' },
    { role: 'user', text: '\n\t ' },
    { role: 'assistant', text: '正常回答' },
  ];
  assert.deepEqual(trimHistory(history), [
    { role: 'user', text: '帮我看看' },
    { role: 'assistant', text: '正常回答' },
  ]);

  const body = buildChatRequest({ message: '继续', history });
  assert.deepEqual(body.history, [
    { role: 'user', text: '帮我看看' },
    { role: 'assistant', text: '正常回答' },
  ]);

  // Only whitespace history yields no history field at all.
  const onlyBlank = buildChatRequest({
    message: '再试一次',
    history: [{ role: 'assistant', text: '   ' }],
  });
  assert.equal(onlyBlank.history, undefined);
});

test('history byte limit counts UTF-8 bytes and keeps a recent suffix', () => {
  const bigHistory = [];
  for (let i = 0; i < 8; i += 1) {
    // 1000 Chinese characters = 3000 UTF-8 bytes per message.
    bigHistory.push({ role: i % 2 === 0 ? 'user' : 'assistant', text: `${i}${'汉'.repeat(999)}` });
  }
  const trimmed = trimHistory(bigHistory);
  assert.ok(trimmed.length > 0 && trimmed.length < 8);
  assert.ok(utf8Bytes(JSON.stringify(trimmed)) <= HISTORY_MAX_BYTES);
  const expectedCount = trimmed.length;
  assert.deepEqual(trimmed, bigHistory.slice(-expectedCount));
  assert.ok(utf8Bytes(JSON.stringify([...trimmed, bigHistory[bigHistory.length - expectedCount - 1]])) > HISTORY_MAX_BYTES);

  // A newest message larger than the whole budget yields no history.
  const tooBig = [{ role: 'user', text: '旧消息' }, { role: 'assistant', text: '汉'.repeat(6000) }];
  const body = buildChatRequest({ message: 'hi', history: tooBig });
  assert.equal(body.history, undefined);

  // Custom limits can be lowered for tests/callers.
  assert.deepEqual(trimHistory([{ role: 'user', text: 'a' }, { role: 'assistant', text: 'b' }], { maxMessages: 1 }), [
    { role: 'assistant', text: 'b' },
  ]);
  assert.deepEqual(trimHistory([{ role: 'user', text: 'a' }], { maxBytes: 10 }), []);
});

test('message validation enforces non-empty and 64 KiB UTF-8 limits', () => {
  assert.equal(validateChatMessage('').ok, false);
  assert.equal(validateChatMessage('   ').code, 'EMPTY_MESSAGE');
  assert.equal(validateChatMessage(null).ok, false);
  assert.equal(validateChatMessage('a'.repeat(MAX_CHAT_MESSAGE_BYTES)).ok, true);
  assert.equal(validateChatMessage('a'.repeat(MAX_CHAT_MESSAGE_BYTES + 1)).code, 'MESSAGE_TOO_LONG');
  assert.equal(validateChatMessage('汉'.repeat(21845)).ok, true); // 65535 bytes
  assert.equal(validateChatMessage('汉'.repeat(21846)).code, 'MESSAGE_TOO_LONG'); // 65538 bytes

  assert.throws(() => buildChatRequest({ message: '   ' }), (err) => err.code === 'EMPTY_MESSAGE');
  assert.throws(
    () => buildChatRequest({ message: 'a'.repeat(MAX_CHAT_MESSAGE_BYTES + 1) }),
    (err) => err.code === 'MESSAGE_TOO_LONG',
  );
  assert.deepEqual(buildChatRequest({ message: 'ok' }), { message: 'ok' });
});

test('conversation state serializes and restores through sessionStorage helpers', () => {
  let state = createChatState();
  state = chatReducer(state, { type: 'submit', text: '查一下规则' });
  state = applyStreamEvent(state, {
    event: 'tool',
    data: { name: 'list_decisions', arguments: '{}', result_summary: '共 2 条', draft_id: 'draft_a' },
  });
  state = applyStreamEvent(state, {
    event: 'action',
    data: { id: 'act_9', action: 'set_filter', params: { fields: { status: 'pending' } }, description: '筛选' },
  });
  state = applyStreamEvent(state, { event: 'delta', data: { text: '结果如下' } });
  state = applyStreamEvent(state, { event: 'done', data: { draft_id: 'draft_a' } });
  const drained = takeDraftEvents(state);
  state = drained.state;

  const serialized = serializeChatState(state);
  const payload = JSON.parse(serialized);
  assert.equal(payload.version, 1);
  assert.equal('pendingDraftEvents' in payload, false);
  const restored = deserializeChatState(serialized);
  assert.deepEqual(restored.messages, state.messages);
  assert.deepEqual(restored.knownDraftIds, ['draft_a']);
  assert.deepEqual(restored.pendingDraftEvents, []);
  assert.equal(restored.streaming, false);
  assert.equal(restored.activeAssistantId, null);
  assert.equal(restored.nextId, state.nextId);

  // Restored state continues ids without collisions and still dedupes drafts.
  const continued = chatReducer(restored, { type: 'submit', text: '继续' });
  const newUser = continued.messages[continued.messages.length - 2];
  assert.equal(continued.messages.some((msg) => msg.id === newUser.id && msg !== newUser), false);
  const duplicateDraft = applyStreamEvent(continued, { event: 'done', data: { draft_id: 'draft_a' } });
  assert.deepEqual(duplicateDraft.pendingDraftEvents, []);

  // Mid-stream state persists partial text as interrupted, not streaming.
  let streaming = chatReducer(createChatState(), { type: 'submit', text: '流式中' });
  streaming = applyStreamEvent(streaming, { event: 'delta', data: { text: '还没说完' } });
  const streamingRestored = deserializeChatState(serializeChatState(streaming));
  const partial = streamingRestored.messages[1];
  assert.equal(partial.text, '还没说完');
  assert.equal(partial.status, 'interrupted');
  assert.equal(partial.interrupted, true);
  assert.equal(streamingRestored.streaming, false);
  assert.equal(streamingRestored.activeAssistantId, null);

  // Undrained draft notifications are not replayed after restore, but drafts stay known.
  const pendingRestored = deserializeChatState(serializeChatState(restored));
  assert.deepEqual(pendingRestored.pendingDraftEvents, []);
  assert.ok(pendingRestored.knownDraftIds.includes('draft_a'));

  // Malformed or partial payloads fall back to a fresh state and drop bad entries.
  assert.deepEqual(deserializeChatState('not json'), createChatState());
  assert.deepEqual(deserializeChatState(''), createChatState());
  assert.deepEqual(deserializeChatState('[]'), createChatState());
  const messy = deserializeChatState(
    JSON.stringify({
      messages: [
        null,
        { role: 'system', text: 'bad' },
        { id: 'u1', role: 'user', text: 'ok' },
        { id: 'a1', role: 'assistant', text: 'part', status: 'streaming', draftIds: ['d1'], tools: [null, { name: 't' }] },
      ],
      knownDraftIds: ['d1', '', 3],
      nextId: 'nope',
    }),
  );
  assert.equal(messy.messages.length, 2);
  assert.equal(messy.messages[1].status, 'interrupted');
  assert.equal(messy.messages[1].interrupted, true);
  assert.equal(messy.messages[1].tools.length, 1);
  assert.deepEqual(messy.knownDraftIds, ['d1']);
  assert.equal(messy.nextId, 1);

  // sessionStorage-like facade.
  const store = new Map();
  const storage = {
    getItem(key) {
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      store.set(key, value);
    },
  };
  assert.equal(saveChatState(storage, state), serialized);
  assert.ok(store.has(CHAT_STORAGE_KEY));
  assert.deepEqual(loadChatState(storage), restored);
  assert.deepEqual(loadChatState(null), createChatState());
  const brokenStorage = {
    getItem() {
      throw new Error('quota');
    },
    setItem() {
      throw new Error('quota');
    },
  };
  assert.deepEqual(loadChatState(brokenStorage), createChatState());
});
