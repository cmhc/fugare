import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { ApiError } from '../src/api.js';
import {
  ASSISTANT_DRAFT_CREATED_EVENT,
  dispatchDraftCreated,
} from '../src/components/assistant.js';
import { aiErrorText } from '../src/lib/ai.js';
import {
  CHAT_STORAGE_KEY,
  MAX_CHAT_MESSAGE_BYTES,
  applyStreamEvent,
  chatReducer,
  createChatState,
  deserializeChatState,
  loadChatState,
} from '../src/lib/aiStream.js';
import {
  ASSISTANT_CHAT_STORAGE_KEY,
  ASSISTANT_STORAGE_KEYS,
  ASSISTANT_UI_STORAGE_KEY,
  assistantActivity,
  assistantDraftHref,
  assistantDraftLinks,
  assistantMessageDraftLinks,
  assistantOwner,
  assistantOwnerTransition,
  clearAssistantStorage,
  createAssistantController,
  persistAssistantSession,
  readAssistantUI,
  restoreAssistantSession,
  writeAssistantUI,
} from '../src/lib/assistantState.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const webSrc = path.resolve(testDir, '..', 'src');

function createMemoryStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    map,
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
  };
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function scriptedStream(events) {
  const calls = [];
  return {
    calls,
    streamChat: async (body, init = {}) => {
      calls.push({ body, signal: init.signal });
      return { body: { events } };
    },
    parseStream: async function* parse(source, init) {
      for (const event of source.events) {
        if (event && typeof event.wait === 'function') await event.wait();
        if (init && init.signal && init.signal.aborted) {
          const err = new Error('aborted');
          err.name = 'AbortError';
          throw err;
        }
        yield event;
      }
    },
  };
}

function makeController(overrides = {}) {
  const storage = overrides.storage || createMemoryStorage();
  const draftEvents = [];
  const controller = createAssistantController({
    storage,
    streamChat: overrides.streamChat,
    parseStream: overrides.parseStream,
    onDraftCreated: (id) => {
      draftEvents.push(id);
      if (typeof overrides.onDraftCreated === 'function') overrides.onDraftCreated(id);
    },
  });
  return { controller, storage, draftEvents };
}

function mediaBlock(css, query) {
  const match = query.exec(css);
  assert.ok(match, `expected media query ${query}`);
  let depth = 0;
  const openIndex = css.indexOf('{', match.index);
  for (let i = openIndex; i < css.length; i += 1) {
    if (css[i] === '{') depth += 1;
    else if (css[i] === '}') {
      depth -= 1;
      if (depth === 0) return css.slice(openIndex + 1, i);
    }
  }
  throw new Error('unbalanced braces');
}

test('assistant storage keys persist expanded state and conversation per owner', () => {
  assert.equal(ASSISTANT_UI_STORAGE_KEY, 'fugare.ai.assistant.ui.v1');
  assert.equal(ASSISTANT_CHAT_STORAGE_KEY, CHAT_STORAGE_KEY);
  assert.deepEqual(ASSISTANT_STORAGE_KEYS, [ASSISTANT_UI_STORAGE_KEY, CHAT_STORAGE_KEY]);

  const storage = createMemoryStorage();
  assert.deepEqual(readAssistantUI(storage), { expanded: false, owner: '' });
  assert.equal(readAssistantUI(null).expanded, false);

  const raw = writeAssistantUI(storage, { expanded: true, owner: ' admin ' });
  assert.equal(
    raw,
    JSON.stringify({ version: 1, expanded: true, owner: 'admin' }),
  );
  assert.deepEqual(readAssistantUI(storage), { expanded: true, owner: 'admin' });
  assert.deepEqual(JSON.parse(storage.getItem(ASSISTANT_UI_STORAGE_KEY)).expanded, true);

  // Malformed or foreign payloads fall back to collapsed/unowned.
  storage.setItem(ASSISTANT_UI_STORAGE_KEY, '{bad json');
  assert.deepEqual(readAssistantUI(storage), { expanded: false, owner: '' });
  storage.setItem(ASSISTANT_UI_STORAGE_KEY, '[]');
  assert.deepEqual(readAssistantUI(storage), { expanded: false, owner: '' });
  storage.setItem(ASSISTANT_UI_STORAGE_KEY, JSON.stringify({ expanded: 'yes', owner: 42 }));
  assert.deepEqual(readAssistantUI(storage), { expanded: false, owner: '' });

  // Persisting writes both UI and chat keys.
  let chat = chatReducer(createChatState(), { type: 'submit', text: '你好' });
  chat = applyStreamEvent(chat, { event: 'delta', data: { text: '在的' } });
  chat = applyStreamEvent(chat, { event: 'done', data: {} });
  const persisted = persistAssistantSession(storage, {
    owner: { username: 'admin' },
    expanded: true,
    chat,
  });
  assert.ok(persisted);
  assert.ok(storage.getItem(ASSISTANT_UI_STORAGE_KEY));
  assert.ok(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY));
  const restored = restoreAssistantSession(storage, { username: 'admin' });
  assert.equal(restored.status, 'restored');
  assert.equal(restored.expanded, true);
  assert.equal(restored.cleared, false);
  assert.deepEqual(restored.chat.messages, chat.messages);

  // A different owner cannot restore the previous user's conversation.
  const mismatch = restoreAssistantSession(storage, { username: 'other' });
  assert.equal(mismatch.status, 'cleared');
  assert.equal(mismatch.cleared, true);
  assert.equal(mismatch.expanded, false);
  assert.equal(mismatch.chat.messages.length, 0);
  assert.equal(storage.getItem(ASSISTANT_UI_STORAGE_KEY), null);
  assert.equal(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY), null);

  // Chat data without a matching owner record is also treated as stale.
  storage.setItem(ASSISTANT_CHAT_STORAGE_KEY, JSON.stringify({ version: 1, messages: [{ role: 'user', text: '旧' }] }));
  const orphan = restoreAssistantSession(storage, { username: 'admin' });
  assert.equal(orphan.status, 'cleared');
  assert.equal(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY), null);

  // No stored record restores an empty session.
  const fresh = restoreAssistantSession(storage, { username: 'admin' });
  assert.equal(fresh.status, 'empty');
  assert.equal(fresh.expanded, false);
  assert.equal(fresh.chat.messages.length, 0);

  assert.equal(clearAssistantStorage(storage), true);
  const broken = {
    getItem() {
      throw new Error('blocked');
    },
    setItem() {
      throw new Error('blocked');
    },
    removeItem() {
      throw new Error('blocked');
    },
  };
  assert.deepEqual(readAssistantUI(broken), { expanded: false, owner: '' });
  assert.doesNotThrow(() => writeAssistantUI(broken, { expanded: true, owner: 'admin' }));
  assert.equal(clearAssistantStorage(broken), false);
  assert.equal(persistAssistantSession(storage, { owner: '', chat }), null);
});

test('owner transition resolves logout, user switch and boot restore', () => {
  assert.equal(assistantOwner({ username: ' admin ' }), 'admin');
  assert.equal(assistantOwner('admin'), 'admin');
  assert.equal(assistantOwner(null), '');

  assert.equal(assistantOwnerTransition(null, ''), 'unknown');
  assert.equal(assistantOwnerTransition(null, 'admin'), 'restore');
  assert.equal(assistantOwnerTransition('', 'admin'), 'clear');
  assert.equal(assistantOwnerTransition('admin', 'admin'), 'none');
  assert.equal(assistantOwnerTransition('admin', ''), 'clear');
  assert.equal(assistantOwnerTransition('admin', 'other'), 'clear');
  assert.equal(assistantOwnerTransition('', ''), 'none');
});

test('controller restores conversation/expanded state, clears on logout and user change', async () => {
  const storage = createMemoryStorage();
  const stream = scriptedStream([
    { event: 'delta', data: { text: '已收到' } },
    {
      event: 'tool',
      data: { name: 'draft_rule', arguments: '{}', result_summary: '创建草案', draft_id: 'draft_1' },
    },
    { event: 'done', data: { draft_id: 'draft_1' } },
  ]);
  const { controller, draftEvents } = makeController({
    storage,
    streamChat: stream.streamChat,
    parseStream: stream.parseStream,
  });

  controller.syncUser({ username: 'admin' });
  controller.open();
  await controller.send('帮我建规则');
  assert.equal(controller.getSnapshot().expanded, true);
  assert.ok(storage.getItem(ASSISTANT_UI_STORAGE_KEY));
  assert.ok(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY));
  assert.deepEqual(draftEvents, ['draft_1']);

  // Simulate a page refresh: a fresh controller on the same tab storage.
  const restoredDrafts = [];
  const restored = createAssistantController({
    storage,
    onDraftCreated: (id) => restoredDrafts.push(id),
  });
  const restoredSnap = restored.syncUser({ username: 'admin' });
  assert.equal(restoredSnap.visible, true);
  assert.equal(restoredSnap.expanded, true);
  assert.equal(restoredSnap.streaming, false);
  assert.equal(restoredSnap.chat.messages.length, 2);
  assert.equal(restoredSnap.chat.messages[1].text, '已收到');
  assert.deepEqual(restoredSnap.draftLinks.map((link) => link.draftId), ['draft_1']);
  assert.deepEqual(restoredDrafts, []); // restored drafts are not re-notified

  // Logging out (owner becomes null) clears UI and chat storage.
  const clearedSnap = restored.syncUser(null);
  assert.equal(clearedSnap.visible, false);
  assert.equal(clearedSnap.expanded, false);
  assert.equal(clearedSnap.chat.messages.length, 0);
  assert.equal(storage.getItem(ASSISTANT_UI_STORAGE_KEY), null);
  assert.equal(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY), null);

  // Logging in again starts from a clean conversation.
  restored.syncUser({ username: 'admin' });
  restored.open();
  assert.equal(restored.getSnapshot().chat.messages.length, 0);

  // A direct user switch also clears state and storage.
  const beforeSwitch = restored.getSnapshot();
  assert.equal(beforeSwitch.owner, 'admin');
  const switched = restored.syncUser({ username: 'other' });
  assert.equal(switched.owner, 'other');
  assert.equal(switched.expanded, false);
  assert.equal(switched.chat.messages.length, 0);
  assert.equal(storage.getItem(ASSISTANT_UI_STORAGE_KEY), null);
  assert.equal(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY), null);
});

test('logout, clearForLogout and user switch abort an active stream and clear storage', async () => {
  function hangingStream() {
    const signals = [];
    return {
      signals,
      streamChat(body, { signal }) {
        signals.push(signal);
        return new Promise((resolve, reject) => {
          signal.addEventListener(
            'abort',
            () => {
              const err = new Error('aborted');
              err.name = 'AbortError';
              reject(err);
            },
            { once: true },
          );
        });
      },
      parseStream: async function* parse() {},
    };
  }

  for (const action of ['logout', 'clear', 'switch']) {
    const storage = createMemoryStorage();
    const stream = hangingStream();
    const { controller } = makeController({
      storage,
      streamChat: stream.streamChat,
      parseStream: stream.parseStream,
    });
    controller.syncUser({ username: 'admin' });
    controller.open();
    const pending = controller.send('进行中的请求');
    assert.equal(stream.signals.length, 1);
    assert.equal(stream.signals[0].aborted, false);
    assert.equal(controller.getSnapshot().streaming, true);

    if (action === 'logout') controller.syncUser(null);
    else if (action === 'clear') controller.clearForLogout();
    else controller.syncUser({ username: 'other' });

    assert.equal(stream.signals[0].aborted, true, `${action} must abort active stream`);
    await pending;
    const snapshot = controller.getSnapshot();
    assert.equal(snapshot.streaming, false);
    assert.equal(snapshot.expanded, false);
    assert.equal(snapshot.chat.messages.length, 0);
    assert.equal(storage.getItem(ASSISTANT_UI_STORAGE_KEY), null);
    assert.equal(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY), null);
    if (action === 'switch') assert.equal(snapshot.visible, true);
    else assert.equal(snapshot.visible, false);
  }
});

test('stop aborts the current stream and keeps received content marked cancelled', async () => {
  const storage = createMemoryStorage();
  let capturedSignal = null;
  const streamChat = (body, { signal }) => {
    capturedSignal = signal;
    return new Promise((resolve, reject) => {
      signal.addEventListener(
        'abort',
        () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        },
        { once: true },
      );
    });
  };
  const { controller } = makeController({
    storage,
    streamChat,
    parseStream: async function* parse() {},
  });
  controller.syncUser({ username: 'admin' });
  assert.equal(controller.stop(), false);

  const pending = controller.send('停止这个请求');
  assert.ok(capturedSignal);
  assert.equal(controller.getSnapshot().streaming, true);
  assert.equal(await controller.send('重复提交'), false);

  assert.equal(controller.stop(), true);
  assert.equal(capturedSignal.aborted, true);
  await pending;

  const snapshot = controller.getSnapshot();
  assert.equal(snapshot.streaming, false);
  assert.equal(snapshot.activity.active, false);
  const assistant = snapshot.chat.messages[snapshot.chat.messages.length - 1];
  assert.equal(assistant.role, 'assistant');
  assert.equal(assistant.status, 'cancelled');
  assert.equal(assistant.interrupted, true);
  assert.equal(assistant.error, null);
  const saved = deserializeChatState(storage.getItem(ASSISTANT_CHAT_STORAGE_KEY));
  assert.equal(saved.messages[saved.messages.length - 1].status, 'cancelled');
});

test('stop during stream parsing aborts the parse signal and ignores late events', async () => {
  const storage = createMemoryStorage();
  let parseSignal = null;
  let yieldedDelta;
  const sawDelta = new Promise((resolve) => {
    yieldedDelta = resolve;
  });
  let releaseParsing;
  const parsingGate = new Promise((resolve) => {
    releaseParsing = resolve;
  });
  const { controller } = makeController({
    storage,
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse(source, { signal }) {
      parseSignal = signal;
      yield { event: 'delta', data: { text: '部分' } };
      yieldedDelta();
      await parsingGate;
      if (signal.aborted) {
        const err = new Error('aborted');
        err.name = 'AbortError';
        throw err;
      }
      yield { event: 'done', data: {} };
    },
  });
  controller.syncUser({ username: 'admin' });
  const pending = controller.send('解析中停止');
  await sawDelta;
  assert.ok(parseSignal);
  assert.equal(controller.stop(), true);
  assert.equal(parseSignal.aborted, true);
  releaseParsing();
  await pending;
  const assistant = controller.getSnapshot().chat.messages[1];
  assert.equal(assistant.text, '部分');
  assert.equal(assistant.status, 'cancelled');
  assert.equal(controller.getSnapshot().streaming, false);
});

test('draft links appear as soon as tool or error events carry a draft_id', () => {
  let state = chatReducer(createChatState(), { type: 'submit', text: '起草' });
  state = applyStreamEvent(state, {
    event: 'tool',
    data: {
      name: 'draft_rule',
      arguments: '{"rule":{"id":"r1"}}',
      result_summary: '已创建待审批草案',
      draft_id: 'draft_tool',
    },
  });
  // Still streaming: link must be visible before `done`.
  assert.equal(state.streaming, true);
  let links = assistantDraftLinks(state);
  assert.equal(links.length, 1);
  assert.equal(links[0].draftId, 'draft_tool');
  assert.equal(links[0].href, '#/ai?draft=draft_tool');
  assert.match(links[0].label, /draft_tool/);
  assert.deepEqual(links, assistantMessageDraftLinks(state.messages[1]));

  // A new draft id surfaced only by an error event is linked too.
  state = applyStreamEvent(state, {
    event: 'error',
    data: { error: { code: 'LLM_ERROR', message: '失败' }, draft_id: 'draft_error' },
  });
  links = assistantDraftLinks(state);
  assert.deepEqual(links.map((link) => link.draftId), ['draft_tool', 'draft_error']);
  assert.equal(links[1].href, assistantDraftHref('draft_error'));
  assert.match(links[1].href, /^#\/ai\?draft=/);

  // Duplicate ids from done/tool/error never produce duplicate links.
  let doneState = chatReducer(createChatState(), { type: 'submit', text: '完成' });
  doneState = applyStreamEvent(doneState, { event: 'done', data: { draft_id: 'draft_done' } });
  assert.deepEqual(assistantDraftLinks(doneState).map((link) => link.draftId), ['draft_done']);
  doneState = applyStreamEvent(doneState, { event: 'done', data: { draft_id: 'draft_done' } });
  assert.equal(assistantDraftLinks(doneState).length, 1);

  assert.equal(assistantDraftHref(''), '#/ai');
  assert.equal(assistantDraftHref('  '), '#/ai');
  assert.deepEqual(assistantMessageDraftLinks({ role: 'user', text: 'hi', draftId: 'x' }), []);
  assert.deepEqual(assistantDraftLinks(null), []);
});

test('controller notifies each new draft_id once and shows the link before done', async () => {
  const storage = createMemoryStorage();
  let reachedGate;
  const reached = new Promise((resolve) => {
    reachedGate = resolve;
  });
  let releaseGate;
  const gate = new Promise((resolve) => {
    releaseGate = resolve;
  });
  const { controller, draftEvents } = makeController({
    storage,
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield {
        event: 'tool',
        data: { name: 'draft_rule', arguments: '{}', result_summary: 'ok', draft_id: 'draft_early' },
      };
      reachedGate();
      await gate;
      yield { event: 'done', data: { draft_id: 'draft_early' } };
    },
  });
  controller.syncUser({ username: 'admin' });
  const pending = controller.send('提前通知');
  await reached;

  let snapshot = controller.getSnapshot();
  assert.equal(snapshot.streaming, true);
  assert.deepEqual(snapshot.draftLinks.map((link) => link.draftId), ['draft_early']);
  assert.deepEqual(draftEvents, ['draft_early']);

  releaseGate();
  await pending;
  snapshot = controller.getSnapshot();
  assert.equal(snapshot.streaming, false);
  assert.deepEqual(snapshot.draftLinks.map((link) => link.draftId), ['draft_early']);
  assert.deepEqual(draftEvents, ['draft_early']);

  // A later error event delivered only through `error` notifies once as well.
  const errorStream = makeController({
    storage: createMemoryStorage(),
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield { event: 'delta', data: { text: '半截' } };
      yield {
        event: 'error',
        data: { error: { code: 'LLM_ERROR', message: '挂了' }, draft_id: 'draft_err_only' },
      };
    },
  });
  errorStream.controller.syncUser({ username: 'admin' });
  await errorStream.controller.send('错误草案');
  assert.deepEqual(errorStream.draftEvents, ['draft_err_only']);
  assert.deepEqual(
    errorStream.controller.getSnapshot().draftLinks.map((link) => link.draftId),
    ['draft_err_only'],
  );
});

test('activity pure function marks the toggle only while closed and streaming', () => {
  const idle = assistantActivity({ streaming: false, expanded: false });
  assert.equal(idle.active, false);
  assert.equal(idle.showToggleActivity, false);
  assert.equal(idle.toggleLabel, 'AI 助手');
  assert.equal(idle.panelStatus, '');
  assert.equal(idle.showStop, false);
  assert.equal(idle.canSend, true);

  const closedStreaming = assistantActivity({ streaming: true, expanded: false });
  assert.equal(closedStreaming.active, true);
  assert.equal(closedStreaming.showToggleActivity, true);
  assert.match(closedStreaming.toggleLabel, /正在回复/);
  assert.equal(closedStreaming.toggleActivityText, '生成中');
  assert.equal(closedStreaming.showStop, true);
  assert.equal(closedStreaming.canSend, false);
  assert.ok(closedStreaming.panelStatus);

  const openStreaming = assistantActivity({ streaming: true, expanded: true });
  assert.equal(openStreaming.active, true);
  assert.equal(openStreaming.showToggleActivity, false);
  assert.equal(openStreaming.showStop, true);
  assert.ok(openStreaming.panelStatus);
});

test('stream continues while panel is closed and toggle activity tracks streaming', async () => {
  let reachedGate;
  const reached = new Promise((resolve) => {
    reachedGate = resolve;
  });
  let releaseGate;
  const gate = new Promise((resolve) => {
    releaseGate = resolve;
  });
  const { controller, storage } = makeController({
    storage: createMemoryStorage(),
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield { event: 'delta', data: { text: '闭包中继续' } };
      reachedGate();
      await gate;
      yield { event: 'done', data: {} };
    },
  });
  controller.syncUser({ username: 'admin' });
  const pending = controller.send('后台流');
  await reached;

  let snapshot = controller.getSnapshot();
  assert.equal(snapshot.expanded, false);
  assert.equal(snapshot.streaming, true);
  assert.equal(snapshot.activity.showToggleActivity, true);
  assert.equal(snapshot.chat.messages[1].text, '闭包中继续');

  // Opening the panel mid-stream keeps the stream alive and moves activity
  // from the toggle to the panel header/stop button.
  controller.open();
  snapshot = controller.getSnapshot();
  assert.equal(snapshot.expanded, true);
  assert.equal(snapshot.streaming, true);
  assert.equal(snapshot.activity.showToggleActivity, false);
  assert.equal(snapshot.activity.showStop, true);
  assert.ok(storage.getItem(ASSISTANT_UI_STORAGE_KEY));

  controller.close();
  snapshot = controller.getSnapshot();
  assert.equal(snapshot.expanded, false);
  assert.equal(snapshot.activity.showToggleActivity, true);

  releaseGate();
  await pending;
  snapshot = controller.getSnapshot();
  assert.equal(snapshot.streaming, false);
  assert.equal(snapshot.activity.showToggleActivity, false);
  assert.equal(snapshot.chat.messages[1].text, '闭包中继续');
  assert.equal(snapshot.chat.messages[1].status, 'done');
});

test('streaming deltas are throttled to sessionStorage and final state is flushed', async () => {
  const backing = createMemoryStorage();
  let chatWrites = 0;
  const storage = {
    getItem: (key) => backing.getItem(key),
    setItem: (key, value) => {
      if (key === ASSISTANT_CHAT_STORAGE_KEY) chatWrites += 1;
      backing.setItem(key, value);
    },
    removeItem: (key) => backing.removeItem(key),
  };
  const deltas = Array.from({ length: 60 }, (_, index) => ({
    event: 'delta',
    data: { text: `d${index} ` },
  }));
  const stream = scriptedStream([...deltas, { event: 'done', data: {} }]);
  const { controller } = makeController({
    storage,
    streamChat: stream.streamChat,
    parseStream: stream.parseStream,
  });
  controller.syncUser({ username: 'admin' });
  await controller.send('many deltas');
  assert.ok(
    chatWrites <= 4,
    `expected throttled chat persistence for streaming deltas, got ${chatWrites} writes`,
  );
  const saved = deserializeChatState(backing.getItem(ASSISTANT_CHAT_STORAGE_KEY));
  assert.equal(saved.messages.length, 2);
  assert.equal(saved.messages[1].text.endsWith('d59 '), true);
  assert.equal(saved.messages[1].status, 'done');
});

test('send omits page, trims prior history, validates input and rejects concurrent sends', async () => {
  const stream = scriptedStream([
    { event: 'delta', data: { text: '第一答' } },
    { event: 'done', data: {} },
  ]);
  const { controller } = makeController({
    storage: createMemoryStorage(),
    streamChat: stream.streamChat,
    parseStream: stream.parseStream,
  });
  controller.syncUser({ username: 'admin' });

  // Empty / overlong input produces a visible notice and never hits the API.
  assert.equal(await controller.send('   '), false);
  assert.equal(controller.getSnapshot().notice.code, 'EMPTY_MESSAGE');
  assert.equal(stream.calls.length, 0);
  assert.equal(
    await controller.send('a'.repeat(MAX_CHAT_MESSAGE_BYTES + 1)),
    false,
  );
  assert.equal(controller.getSnapshot().notice.code, 'MESSAGE_TOO_LONG');
  assert.equal(stream.calls.length, 0);
  controller.clearNotice();
  assert.equal(controller.getSnapshot().notice, null);

  assert.equal(await controller.send('第一问'), true);
  assert.equal(stream.calls.length, 1);
  assert.deepEqual(stream.calls[0].body, { message: '第一问' });
  assert.equal(Object.prototype.hasOwnProperty.call(stream.calls[0].body, 'page'), false);

  assert.equal(await controller.send('第二问'), true);
  assert.equal(stream.calls.length, 2);
  assert.equal(stream.calls[1].body.message, '第二问');
  assert.equal(Object.prototype.hasOwnProperty.call(stream.calls[1].body, 'page'), false);
  assert.deepEqual(stream.calls[1].body.history, [
    { role: 'user', text: '第一问' },
    { role: 'assistant', text: '第一答' },
  ]);

  // Concurrent submit while a stream is active returns false without sending.
  const hanging = makeController({
    storage: createMemoryStorage(),
    streamChat: (body, { signal }) =>
      new Promise((resolve, reject) => {
        signal.addEventListener(
          'abort',
          () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          },
          { once: true },
        );
      }),
    parseStream: async function* parse() {},
  });
  hanging.controller.syncUser({ username: 'admin' });
  const pending = hanging.controller.send('进行中');
  assert.equal(await hanging.controller.send('并发'), false);
  hanging.controller.stop();
  await pending;
});

test('LLM_NOT_CONFIGURED, in-stream errors and unexpected EOF are visible', async () => {
  const notConfigured = makeController({
    storage: createMemoryStorage(),
    streamChat: async () => {
      throw new ApiError('LLM_NOT_CONFIGURED', '尚未配置 LLM');
    },
    parseStream: async function* parse() {},
  });
  notConfigured.controller.syncUser({ username: 'admin' });
  await notConfigured.controller.send('你好');
  let snapshot = notConfigured.controller.getSnapshot();
  assert.equal(snapshot.streaming, false);
  let assistant = snapshot.chat.messages[snapshot.chat.messages.length - 1];
  assert.equal(assistant.status, 'error');
  assert.equal(assistant.error.code, 'LLM_NOT_CONFIGURED');
  assert.match(aiErrorText(assistant.error), /LLM_NOT_CONFIGURED/);
  assert.match(aiErrorText(assistant.error), /尚未配置 LLM/);

  const inStream = makeController({
    storage: createMemoryStorage(),
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield { event: 'delta', data: { text: '已回复一半' } };
      yield {
        event: 'error',
        data: { error: { code: 'LLM_ERROR', message: '上游超时' }, draft_id: 'draft_in_error' },
      };
    },
  });
  inStream.controller.syncUser({ username: 'admin' });
  await inStream.controller.send('流内错误');
  snapshot = inStream.controller.getSnapshot();
  assistant = snapshot.chat.messages[snapshot.chat.messages.length - 1];
  assert.equal(assistant.text, '已回复一半');
  assert.equal(assistant.status, 'error');
  assert.equal(assistant.error.code, 'LLM_ERROR');
  assert.equal(assistant.error.message, '上游超时');
  assert.match(aiErrorText(assistant.error), /LLM_ERROR/);
  assert.deepEqual(snapshot.draftLinks.map((link) => link.draftId), ['draft_in_error']);

  const truncated = makeController({
    storage: createMemoryStorage(),
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield { event: 'delta', data: { text: '没有结束事件' } };
    },
  });
  truncated.controller.syncUser({ username: 'admin' });
  await truncated.controller.send('流中断');
  snapshot = truncated.controller.getSnapshot();
  assistant = snapshot.chat.messages[snapshot.chat.messages.length - 1];
  assert.equal(assistant.text, '没有结束事件');
  assert.equal(assistant.status, 'error');
  assert.equal(assistant.error.code, 'INTERNAL');
  assert.equal(snapshot.streaming, false);
});

test('draft-created event helper dispatches fugare:ai-draft-created once', () => {
  const target = new EventTarget();
  const details = [];
  target.addEventListener(ASSISTANT_DRAFT_CREATED_EVENT, (event) => {
    details.push(event.detail);
  });
  assert.equal(dispatchDraftCreated(' draft_42 ', target), true);
  assert.equal(dispatchDraftCreated('', target), false);
  assert.equal(dispatchDraftCreated('draft_42', null), false);
  assert.deepEqual(details, [{ draft_id: 'draft_42' }]);
  assert.equal(ASSISTANT_DRAFT_CREATED_EVENT, 'fugare:ai-draft-created');
});

test('app shell mounts assistant once outside main and wires logout/401/openAssistant', async () => {
  const appSource = await readFile(path.join(webSrc, 'app.js'), 'utf8');
  const assistantSource = await readFile(
    path.join(webSrc, 'components', 'assistant.js'),
    'utf8',
  );

  assert.match(appSource, /import \{ createAssistant \} from '\.\/components\/assistant\.js'/);
  assert.equal((appSource.match(/\bcreateAssistant\(\)/g) || []).length, 1);
  assert.match(
    appSource,
    /const layout = h\('div', \{ class: 'layout' \}, sidebar, main, assistant\.elements\);/,
  );
  assert.match(appSource, /root\.replaceChildren\(layout\);/);
  assert.match(appSource, /shell\.main\.replaceChildren\(view\);/);
  assert.doesNotMatch(appSource, /main\.append\([^)]*assistant/i);

  // Route rendering only replaces `main` and never touches the assistant.
  const renderRouteStart = appSource.indexOf('async function renderRoute');
  const renderRouteEnd = appSource.indexOf('async function start');
  assert.ok(renderRouteStart > 0 && renderRouteEnd > renderRouteStart);
  const renderRouteSource = appSource.slice(renderRouteStart, renderRouteEnd);
  assert.match(renderRouteSource, /shell\.main\.replaceChildren\(view\);/);
  assert.doesNotMatch(renderRouteSource, /shell\.assistant/);
  assert.doesNotMatch(renderRouteSource, /createAssistant|clearForLogout|assistant\.elements/);

  assert.match(appSource, /function openAssistant\(\)[\s\S]*?shell\.assistant\.open\(\)/);
  assert.match(appSource, /openAssistant,\n\s+setSession/);

  assert.match(appSource, /function refreshChrome\(\) \{[\s\S]*?shell\.assistant\.setUser\(/);
  assert.match(
    appSource,
    /logoutButton\.addEventListener\('click', async \(\) => \{[\s\S]*?shell\.assistant\.clearForLogout\(\)/,
  );
  assert.match(
    appSource,
    /onUnauthorized\(\(\) => \{[\s\S]*?shell\.assistant\.clearForLogout\(\)/,
  );

  assert.match(assistantSource, /controller\.stop\(\)/);
  assert.match(assistantSource, /assistantMessageDraftLinks\(message\)/);
  assert.match(assistantSource, /aiErrorText\(message\.error\)/);
  assert.match(assistantSource, /dispatchDraftCreated\(draftId/);
  assert.match(assistantSource, /controller\.open\(\)/);
  assert.match(assistantSource, /controller\.close\(\)/);
  assert.match(assistantSource, /elements: \[panel, toggle, backdrop\]/);
});

test('styles include narrow-screen overlay drawer rules for the assistant', async () => {
  const css = await readFile(path.join(webSrc, 'styles.css'), 'utf8');
  const stripped = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const media980 = mediaBlock(stripped, /@media\s*\(max-width:\s*980px\)/);
  assert.match(media980, /\.assistant-panel\s*\{[^}]*position:\s*fixed/);
  assert.match(media980, /\.assistant-panel\s*\{[^}]*z-index:\s*60/);
  assert.match(media980, /\.assistant-panel\s*\{[^}]*width:\s*min\(420px,\s*100vw\)/);
  assert.match(media980, /\.assistant-backdrop\s*\{[^}]*position:\s*fixed/);
  assert.match(media980, /\.assistant-backdrop\s*\{[^}]*background:\s*var\(--scrim\)/);

  const media760 = mediaBlock(stripped, /@media\s*\(max-width:\s*760px\)/);
  assert.match(media760, /\.assistant-panel\s*\{[^}]*width:\s*100vw/);

  const coarse = mediaBlock(stripped, /@media\s*\(pointer:\s*coarse\)/);
  assert.match(coarse, /\.assistant-toggle[^{}]*\{[^}]*min-height:\s*44px/);
});

test('draft-created browser event fires once from tool, error and done draft_ids', async () => {
  async function runEvents(perTurn, turns = 1) {
    const target = new EventTarget();
    const details = [];
    target.addEventListener(ASSISTANT_DRAFT_CREATED_EVENT, (event) => details.push(event.detail));
    let turn = 0;
    const controller = createAssistantController({
      storage: createMemoryStorage(),
      streamChat: async () => ({ body: {} }),
      parseStream: async function* parse() {
        const events = typeof perTurn === 'function' ? perTurn(turn) : perTurn;
        turn += 1;
        for (const event of events) yield event;
      },
      onDraftCreated: (draftId) => dispatchDraftCreated(draftId, target),
    });
    controller.syncUser({ username: 'admin' });
    for (let i = 0; i < turns; i += 1) await controller.send(`第 ${i + 1} 问`);
    return { details, controller };
  }

  // tool path: the first sighting fires immediately, done with the same id does not repeat.
  const tool = await runEvents([
    {
      event: 'tool',
      data: { name: 'draft_rule', arguments: '{}', result_summary: 'ok', draft_id: 'draft_tool' },
    },
    { event: 'done', data: { draft_id: 'draft_tool' } },
  ]);
  assert.deepEqual(tool.details, [{ draft_id: 'draft_tool' }]);

  // tool then error for the same draft also notifies only once.
  const toolThenError = await runEvents([
    {
      event: 'tool',
      data: { name: 'draft_rule', arguments: '{}', result_summary: 'ok', draft_id: 'draft_same' },
    },
    {
      event: 'error',
      data: { error: { code: 'LLM_ERROR', message: '失败' }, draft_id: 'draft_same' },
    },
  ]);
  assert.deepEqual(toolThenError.details, [{ draft_id: 'draft_same' }]);

  // error path without any prior tool event still notifies once.
  const errorOnly = await runEvents([
    { event: 'delta', data: { text: '半截' } },
    {
      event: 'error',
      data: { error: { code: 'LLM_ERROR', message: '失败' }, draft_id: 'draft_error' },
    },
  ]);
  assert.deepEqual(errorOnly.details, [{ draft_id: 'draft_error' }]);
  assert.deepEqual(
    errorOnly.controller.getSnapshot().draftLinks.map((link) => link.draftId),
    ['draft_error'],
  );

  // done path without tool/error draft_id still notifies once.
  const doneOnly = await runEvents([
    { event: 'delta', data: { text: '完成' } },
    { event: 'done', data: { draft_id: 'draft_done' } },
  ]);
  assert.deepEqual(doneOnly.details, [{ draft_id: 'draft_done' }]);

  // Re-seeing the same draft_id in a later turn never dispatches again.
  const repeated = await runEvents(
    [{ event: 'done', data: { draft_id: 'draft_repeat' } }],
    2,
  );
  assert.deepEqual(repeated.details, [{ draft_id: 'draft_repeat' }]);
});

class ListenerFakeNode {
  constructor() {
    this.parentNode = null;
    this.childNodes = [];
  }
}

class ListenerFakeText extends ListenerFakeNode {
  constructor(text) {
    super();
    this._text = String(text);
  }

  get textContent() {
    return this._text;
  }

  set textContent(value) {
    this._text = String(value);
  }
}

class ListenerFakeElement extends ListenerFakeNode {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.attributes = {};
    this.listeners = new Map();
    this.style = {};
    this.dataset = {};
    this.className = '';
    this.value = '';
    this.disabled = false;
    this.selected = false;
    this.hidden = false;
  }

  get textContent() {
    return this.childNodes.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.childNodes = [];
    const text = String(value ?? '');
    if (text !== '') this.appendChild(new ListenerFakeText(text));
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }

  addEventListener(type, handler) {
    const list = this.listeners.get(type) || [];
    list.push(handler);
    this.listeners.set(type, list);
  }

  removeEventListener(type, handler) {
    const list = this.listeners.get(type) || [];
    this.listeners.set(type, list.filter((item) => item !== handler));
  }

  appendChild(child) {
    if (child.parentNode) {
      const index = child.parentNode.childNodes.indexOf(child);
      if (index >= 0) child.parentNode.childNodes.splice(index, 1);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    if (this.tagName === 'SELECT' && child.tagName === 'OPTION') {
      if (child.selected) this.value = child.value;
      else if (this.childNodes.length === 1) this.value = child.value;
    }
    return child;
  }

  replaceChildren(...children) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    for (const child of children) this.appendChild(child);
  }
}

async function flushListenerPromises() {
  for (let i = 0; i < 12; i += 1) await new Promise((resolve) => setImmediate(resolve));
}

test('AI drafts page refreshes on draft-created events only while current and replaces old listeners', async () => {
  const draftRequests = [];
  const fakeWindow = new EventTarget();
  const fakeDocument = {
    body: new ListenerFakeElement('body'),
    createElement(tag) {
      return new ListenerFakeElement(tag);
    },
    createTextNode(text) {
      return new ListenerFakeText(text);
    },
  };
  async function fetchImpl(url, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    if (method === 'GET' && url === '/api/servers') return { ok: true, status: 200, statusText: '200', async text() { return JSON.stringify({ servers: [] }); } };
    if (method === 'GET' && url === '/api/rules') return { ok: true, status: 200, statusText: '200', async text() { return JSON.stringify({ rules: [] }); } };
    if (method === 'GET' && url.startsWith('/api/ai/drafts')) {
      draftRequests.push(url);
      return { ok: true, status: 200, statusText: '200', async text() { return JSON.stringify({ drafts: [] }); } };
    }
    return { ok: false, status: 404, statusText: '404', async text() { return JSON.stringify({ error: { code: 'NOT_FOUND', message: 'not found' } }); } };
  }

  const saved = {
    window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
    Node: Object.getOwnPropertyDescriptor(globalThis, 'Node'),
    fetch: Object.getOwnPropertyDescriptor(globalThis, 'fetch'),
  };
  const define = (key, value) =>
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  define('window', fakeWindow);
  define('document', fakeDocument);
  define('Node', ListenerFakeNode);
  define('fetch', fetchImpl);

  try {
    const page = await import('../src/pages/ai.js');
    const containerA = new ListenerFakeElement('div');
    const containerB = new ListenerFakeElement('div');
    let currentA = false;
    let currentB = false;
    page.render(containerA, {
      isCurrent: () => currentA,
      openAssistant: () => true,
    });
    await flushListenerPromises();
    const initial = draftRequests.length;
    assert.ok(initial >= 1, 'initial render loads drafts');

    // Stale context: event is ignored.
    fakeWindow.dispatchEvent(new CustomEvent(ASSISTANT_DRAFT_CREATED_EVENT, { detail: { draft_id: 'draft_a' } }));
    await flushListenerPromises();
    assert.equal(draftRequests.length, initial);

    // Current page: the first draft-created event refreshes the list once.
    currentA = true;
    fakeWindow.dispatchEvent(new CustomEvent(ASSISTANT_DRAFT_CREATED_EVENT, { detail: { draft_id: 'draft_a' } }));
    await flushListenerPromises();
    assert.equal(draftRequests.length, initial + 1);

    // Re-rendering replaces the old listener instead of stacking a second one.
    currentA = false;
    page.render(containerB, {
      isCurrent: () => currentB,
      openAssistant: () => true,
    });
    await flushListenerPromises();
    const afterRerender = draftRequests.length;
    currentB = true;
    fakeWindow.dispatchEvent(new CustomEvent(ASSISTANT_DRAFT_CREATED_EVENT, { detail: { draft_id: 'draft_b' } }));
    await flushListenerPromises();
    assert.equal(draftRequests.length, afterRerender + 1, 'only the new page listener refreshes');

    // Old context (now stale) still never fires after the page has moved on.
    currentB = false;
    currentA = true;
    fakeWindow.dispatchEvent(new CustomEvent(ASSISTANT_DRAFT_CREATED_EVENT, { detail: { draft_id: 'draft_c' } }));
    await flushListenerPromises();
    assert.equal(draftRequests.length, afterRerender + 1);
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});
