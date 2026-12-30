import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createAssistantController } from '../src/lib/assistantState.js';
import {
  FILTER_WHITELISTS,
  createPageBridge,
  validatePageAction,
} from '../src/lib/pageBridge.js';
import {
  PAGE_ACTION_CAPABILITIES,
  PREFILL_BAN_NOTICE,
  createAuditActions,
  createDecisionsActions,
  createEventsActions,
} from '../src/lib/pageActions.js';
import * as auditPage from '../src/pages/audit.js';
import * as decisionsPage from '../src/pages/decisions.js';
import * as eventsPage from '../src/pages/events.js';

// ---------------------------------------------------------------------------
// Minimal DOM / network test doubles for rendering the real page modules.
// ---------------------------------------------------------------------------

class FakeNode {
  constructor() {
    this.parentNode = null;
    this.childNodes = [];
  }
}

class FakeText extends FakeNode {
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

class FakeClassList {
  constructor(element) {
    this.element = element;
  }

  _names() {
    return new Set(String(this.element.className || '').split(/\s+/).filter(Boolean));
  }

  contains(name) {
    return this._names().has(name);
  }

  add(...names) {
    const set = this._names();
    for (const name of names) set.add(name);
    this.element.className = [...set].join(' ');
  }

  remove(...names) {
    const set = this._names();
    for (const name of names) set.delete(name);
    this.element.className = [...set].join(' ');
  }

  toggle(name, force) {
    const set = this._names();
    const shouldAdd = force === undefined ? !set.has(name) : Boolean(force);
    if (shouldAdd) set.add(name);
    else set.delete(name);
    this.element.className = [...set].join(' ');
    return shouldAdd;
  }
}

class FakeElement extends FakeNode {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.attributes = {};
    this.listeners = new Map();
    this.style = {};
    this.dataset = {};
    this.className = '';
    this.classList = new FakeClassList(this);
    this.value = '';
    this.disabled = false;
    this.selected = false;
    this.hidden = false;
    this.checked = false;
    this.isConnected = true;
    this.scrollTop = 0;
    this.scrollHeight = 0;
  }

  get textContent() {
    return this.childNodes.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.childNodes = [];
    const text = String(value ?? '');
    if (text !== '') this.appendChild(new FakeText(text));
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }

  removeAttribute(name) {
    delete this.attributes[name];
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

  remove() {
    if (!this.parentNode) return;
    const index = this.parentNode.childNodes.indexOf(this);
    if (index >= 0) this.parentNode.childNodes.splice(index, 1);
    this.parentNode = null;
  }

  async dispatch(type, extra = {}) {
    const event = {
      type,
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      ...extra,
    };
    for (const handler of this.listeners.get(type) || []) await handler(event);
    return event;
  }

  async click() {
    return this.dispatch('click');
  }

  focus() {}
}

function findAll(root, predicate) {
  const out = [];
  const visit = (node) => {
    if (node instanceof FakeElement) {
      if (predicate(node)) out.push(node);
      for (const child of node.childNodes) visit(child);
    }
  };
  visit(root);
  return out;
}

function hasClass(el, name) {
  return String(el.className || '').split(/\s+/).includes(name);
}

async function flushPromises() {
  for (let i = 0; i < 12; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function fakeResponse(status, body) {
  const text = body === undefined ? '' : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    headers: { get: () => 'application/json' },
    async text() {
      return text;
    },
    async json() {
      return body;
    },
  };
}

async function withFakeDom(fetchImpl, fn) {
  const docListeners = new Map();
  const fakeWindow = new EventTarget();
  fakeWindow.confirm = () => true;
  const fakeDocument = {
    body: new FakeElement('body'),
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeText(text);
    },
    addEventListener(type, handler) {
      const list = docListeners.get(type) || [];
      list.push(handler);
      docListeners.set(type, list);
    },
    removeEventListener(type, handler) {
      const list = docListeners.get(type) || [];
      docListeners.set(type, list.filter((item) => item !== handler));
    },
  };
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
  define('Node', FakeNode);
  define('fetch', fetchImpl);
  try {
    return await fn({ document: fakeDocument, window: fakeWindow });
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

function capturePageContext(segments, query = {}) {
  const state = { provider: null, calls: 0 };
  const ctx = {
    route: { segments, query, name: segments[0] || '' },
    query,
    session: { user: { username: 'admin' } },
    navigate() {},
    openAssistant() {},
    setSession() {},
    clearSession() {},
    isCurrent: () => true,
    registerAssistantPage(provider) {
      state.calls += 1;
      state.provider = provider;
      return true;
    },
  };
  return { ctx, state };
}

function bridgeForPage(provider, { key, title, segments, query = {} }) {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key, title, route: { segments, query } });
  assert.equal(bridge.registerPage(1, provider), true);
  assert.equal(bridge.completeRoute(1), true);
  return bridge;
}

function makeMemoryStorage() {
  const map = new Map();
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
    removeItem: (key) => map.delete(key),
  };
}

const SAMPLE_EVENT_1 = Object.freeze({
  id: 'evt-1',
  ts: Date.UTC(2026, 11, 21, 2, 0, 0),
  kind: 'rule_match',
  server_id: 'srv-1',
  ip: '203.0.113.5',
  scope: 'global',
  action: 'ban',
  reason: '多次失败',
  evidence: [{ ts: Date.UTC(2026, 11, 21, 2, 0, 0), line: 'failed password for root', fields: { user: 'root' } }],
});

const SAMPLE_EVENT_2 = Object.freeze({
  id: 'evt-2',
  ts: Date.UTC(2026, 11, 21, 3, 0, 0),
  kind: 'ban_applied',
  server_id: 'srv-1',
  ip: '198.51.100.7',
  scope: 'local',
  action: 'ban',
  reason: '远程事件证据',
  evidence: [],
});

// ---------------------------------------------------------------------------
// Injected page callbacks: validation, capability gating and call contracts
// ---------------------------------------------------------------------------

test('each page declares only its supported capabilities and cross-page actions are rejected', async () => {
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.decisions, [
    { action: 'set_filter', fields: FILTER_WHITELISTS.decisions },
    { action: 'prefill_ban' },
  ]);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.events, [
    { action: 'set_filter', fields: FILTER_WHITELISTS.events },
    { action: 'open_event' },
  ]);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.audit, [
    { action: 'set_filter', fields: FILTER_WHITELISTS.audit },
  ]);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.rules, [
    { action: 'open_rule_editor' },
    { action: 'prefill_rule' },
  ]);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.settings, [{ action: 'prefill_llm' }]);

  const decisionsSnapshot = { key: 'decisions', capabilities: PAGE_ACTION_CAPABILITIES.decisions };
  const eventsSnapshot = { key: 'events', capabilities: PAGE_ACTION_CAPABILITIES.events };
  const auditSnapshot = { key: 'audit', capabilities: PAGE_ACTION_CAPABILITIES.audit };

  assert.equal(validatePageAction('set_filter', { fields: { status: 'active' } }, decisionsSnapshot).ok, true);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' }, decisionsSnapshot).ok, true);
  assert.equal(validatePageAction('open_event', { event_id: 'evt-1' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { kind: 'rule_match' } }, decisionsSnapshot).ok, false);

  assert.equal(validatePageAction('open_event', { event_id: 'evt-1' }, eventsSnapshot).ok, true);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' }, eventsSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { status: 'active' } }, eventsSnapshot).ok, false);

  assert.equal(validatePageAction('set_filter', { fields: { actor: 'admin' } }, auditSnapshot).ok, true);
  assert.equal(validatePageAction('open_event', { event_id: 'evt-1' }, auditSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' }, auditSnapshot).ok, false);
});

test('page capability declarations reuse the single PAGE_ACTION_CAPABILITIES source', () => {
  assert.equal(decisionsPage.ASSISTANT_CAPABILITIES, PAGE_ACTION_CAPABILITIES.decisions);
  assert.equal(eventsPage.ASSISTANT_CAPABILITIES, PAGE_ACTION_CAPABILITIES.events);
  assert.equal(auditPage.ASSISTANT_CAPABILITIES, PAGE_ACTION_CAPABILITIES.audit);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.decisions[0].fields, FILTER_WHITELISTS.decisions);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.events[0].fields, FILTER_WHITELISTS.events);
  assert.deepEqual(PAGE_ACTION_CAPABILITIES.audit[0].fields, FILTER_WHITELISTS.audit);
});

test('bridge passes validated normalized params and handlers reject unvalidated invalid input', async () => {
  const filterCalls = [];
  const formCalls = [];
  const execute = createDecisionsActions({
    getFilters: () => ({ status: '' }),
    applyFilters: async (next) => filterCalls.push(next),
    fillBanForm: (payload) => formCalls.push(payload),
    showBanNotice: () => {},
  });
  const bridge = bridgeForPage(
    { key: 'decisions', getState: () => ({}), capabilities: PAGE_ACTION_CAPABILITIES.decisions, executeAction: execute },
    { key: 'decisions', title: '封禁', segments: ['decisions'] },
  );

  const filtered = await bridge.executeActions([
    { id: 'act_filter', action: 'set_filter', params: { fields: { ip: ' 203.0.113.5 ' } } },
  ]);
  assert.deepEqual(filtered.map((entry) => entry.status), ['success']);
  assert.deepEqual(filterCalls, [{ status: '', ip: '203.0.113.5' }]);

  // The bridge rejects invalid params before the page handler or callbacks run.
  const invalid = await bridge.executeActions([
    {
      id: 'act_bad_prefill',
      action: 'prefill_ban',
      params: { ip: '203.0.113.5', scope: 'local', server_id: 'srv-1', duration_seconds: 10, reason: 'x' },
    },
  ]);
  assert.equal(invalid[0].status, 'failed');
  assert.match(invalid[0].error, /时长/);
  assert.equal(formCalls.length, 0);

  // Handlers called directly without the bridge's validated marker still
  // validate once against the declared snapshot capabilities.
  const direct = await execute(
    'prefill_ban',
    { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' },
    { snapshot: { key: 'decisions', capabilities: [] } },
  );
  assert.equal(direct.ok, false);
  assert.match(direct.error, /不支持动作 prefill_ban/);
  assert.equal(formCalls.length, 0);
});

test('decisions action callbacks validate set_filter/prefill_ban and only fill the form on valid input', async () => {
  const filterCalls = [];
  const formCalls = [];
  const noticeCalls = [];
  const execute = createDecisionsActions({
    getFilters: () => ({ status: 'active', ip: '' }),
    applyFilters: async (next) => {
      filterCalls.push(next);
    },
    fillBanForm: (payload) => formCalls.push(payload),
    showBanNotice: (message) => noticeCalls.push(message),
  });

  const filtered = await execute('set_filter', { fields: { ip: ' 203.0.113.5 ' } });
  assert.deepEqual(filtered, { ok: true });
  assert.deepEqual(filterCalls, [{ status: 'active', ip: '203.0.113.5' }]);

  const badFilter = await execute('set_filter', { fields: { kind: 'rule_match' } });
  assert.equal(badFilter.ok, false);
  assert.match(badFilter.error, /不在本页白名单/);
  for (const fields of [{ status: 'banned' }, { scope: 'wall' }]) {
    const invalidEnum = await execute('set_filter', { fields });
    assert.equal(invalidEnum.ok, false, `expected invalid enum ${JSON.stringify(fields)} to fail`);
    assert.match(invalidEnum.error, /取值/);
  }
  const emptyFilter = await execute('set_filter', { fields: {} });
  assert.equal(emptyFilter.ok, false);
  assert.match(emptyFilter.error, /不能为空/);
  assert.equal(filterCalls.length, 1);

  // Capability not declared by the current snapshot is rejected before callbacks.
  const notDeclared = await execute(
    'set_filter',
    { fields: { status: 'active' } },
    { snapshot: { key: 'decisions', capabilities: [] } },
  );
  assert.equal(notDeclared.ok, false);
  assert.match(notDeclared.error, /不支持动作 set_filter/);
  assert.equal(filterCalls.length, 1);

  // Unsupported actions on this page are rejected with a readable reason.
  const unsupported = await execute('open_event', { event_id: 'evt-1' });
  assert.equal(unsupported.ok, false);
  assert.match(unsupported.error, /decisions 不支持动作 open_event/);

  const invalidPrefills = [
    { ip: '203.0.113.5', scope: 'bogus', duration_seconds: 3600, reason: 'x' },
    { ip: '203.0.113.5', scope: 'global', duration_seconds: 10, reason: 'x' },
    { ip: '203.0.113.5', scope: 'local', duration_seconds: 3600, reason: 'x' },
    { ip: '203.0.113.5', scope: 'global', duration_seconds: 3600, reason: '' },
    { ip: '203.0.113.5', scope: 'global', duration_seconds: 3600, reason: 'x', extra: 'no' },
  ];
  for (const params of invalidPrefills) {
    const result = await execute('prefill_ban', params);
    assert.equal(result.ok, false, `expected invalid prefill to fail: ${JSON.stringify(params)}`);
    assert.equal(typeof result.error, 'string');
    assert.ok(result.error.length > 0);
  }
  assert.equal(formCalls.length, 0, 'invalid ban params must not touch the form');
  assert.equal(noticeCalls.length, 0, 'invalid ban params must not show the AI notice');

  const local = await execute('prefill_ban', {
    ip: '203.0.113.5',
    scope: 'local',
    server_id: ' srv-1 ',
    duration_seconds: 900,
    reason: ' 多次登录失败 ',
  });
  assert.deepEqual(local, { ok: true });
  assert.deepEqual(formCalls[0], {
    ip: '203.0.113.5',
    scope: 'local',
    server_id: 'srv-1',
    duration_seconds: 900,
    reason: '多次登录失败',
  });
  assert.deepEqual(noticeCalls, [PREFILL_BAN_NOTICE]);
  assert.equal(PREFILL_BAN_NOTICE, 'AI 已填充，请核对后手动提交');

  // Global scope ignores server_id entirely (validateManualBan omits it).
  const global = await execute('prefill_ban', {
    ip: '203.0.113.6',
    scope: 'global',
    server_id: 'srv-1',
    duration_seconds: 3600,
    reason: '全局封禁',
  });
  assert.deepEqual(global, { ok: true });
  assert.equal(formCalls.length, 2);
  assert.equal(Object.prototype.hasOwnProperty.call(formCalls[1], 'server_id'), false);
  assert.deepEqual(formCalls[1], {
    ip: '203.0.113.6',
    scope: 'global',
    duration_seconds: 3600,
    reason: '全局封禁',
  });
});

test('events action callbacks prefer the current list event and fall back to GET detail', async () => {
  const filterCalls = [];
  const opened = [];
  const fetched = [];
  let localEvent = SAMPLE_EVENT_1;
  let remoteResult = SAMPLE_EVENT_2;
  let remoteError = null;

  const execute = createEventsActions({
    getFilters: () => ({ server_id: 'srv-1', kind: '', ip: '' }),
    applyFilters: async (next) => filterCalls.push(next),
    findEvent: (eventId) => (localEvent && localEvent.id === eventId ? localEvent : null),
    fetchEvent: async (eventId) => {
      fetched.push(eventId);
      if (remoteError) throw remoteError;
      return remoteResult;
    },
    openEvent: (event, meta) => opened.push({ event, meta }),
  });

  const filtered = await execute('set_filter', { fields: { kind: 'rule_match', ip: ' 203.0.113.5 ' } });
  assert.deepEqual(filtered, { ok: true });
  assert.deepEqual(filterCalls, [{ server_id: 'srv-1', kind: 'rule_match', ip: '203.0.113.5' }]);
  const badFilter = await execute('set_filter', { fields: { actor: 'admin' } });
  assert.equal(badFilter.ok, false);
  assert.match(badFilter.error, /不在本页白名单/);
  const badKind = await execute('set_filter', { fields: { kind: 'bogus_kind' } });
  assert.equal(badKind.ok, false);
  assert.match(badKind.error, /取值/);
  assert.equal(filterCalls.length, 1);

  const local = await execute('open_event', { event_id: 'evt-1' });
  assert.deepEqual(local, { ok: true });
  assert.equal(fetched.length, 0, 'a current-list event must not trigger a detail fetch');
  assert.equal(opened.length, 1);
  assert.equal(opened[0].event.id, 'evt-1');
  assert.deepEqual(opened[0].meta, { source: 'list', preloaded: false });

  localEvent = null;
  const remote = await execute('open_event', { event_id: 'evt-2' });
  assert.deepEqual(remote, { ok: true });
  assert.deepEqual(fetched, ['evt-2']);
  assert.equal(opened.length, 2);
  assert.equal(opened[1].event.id, 'evt-2');
  assert.deepEqual(opened[1].meta, { source: 'detail', preloaded: true });

  // API 404 or empty payload fails with a readable reason and never opens the drawer.
  remoteError = Object.assign(new Error('no such event'), { code: 'NOT_FOUND', status: 404 });
  const missing = await execute('open_event', { event_id: 'evt-404' });
  assert.equal(missing.ok, false);
  assert.match(missing.error, /未找到事件 evt-404/);
  assert.match(missing.error, /NOT_FOUND/);
  assert.equal(opened.length, 2);

  remoteError = null;
  remoteResult = null;
  const empty = await execute('open_event', { event_id: 'evt-empty' });
  assert.equal(empty.ok, false);
  assert.match(empty.error, /未找到事件 evt-empty/);
  assert.equal(opened.length, 2);

  remoteResult = {};
  const noId = await execute('open_event', { event_id: 'evt-noid' });
  assert.equal(noId.ok, false);
  assert.match(noId.error, /未找到事件 evt-noid/);
  assert.equal(opened.length, 2);

  const badId = await execute('open_event', { event_id: 'bad\nid' });
  assert.equal(badId.ok, false);
  assert.match(badId.error, /event_id/);
  const badField = await execute('open_event', { event_id: 'evt-1', extra: true });
  assert.equal(badField.ok, false);
  assert.match(badField.error, /不支持字段 extra/);

  const notDeclared = await execute(
    'open_event',
    { event_id: 'evt-1' },
    { snapshot: { key: 'events', capabilities: [] } },
  );
  assert.equal(notDeclared.ok, false);
  assert.match(notDeclared.error, /不支持动作 open_event/);
  const unsupported = await execute('prefill_ban', {
    ip: '203.0.113.5',
    scope: 'global',
    duration_seconds: 60,
    reason: 'x',
  });
  assert.equal(unsupported.ok, false);
  assert.match(unsupported.error, /events 不支持动作 prefill_ban/);
});

test('audit action callbacks only support set_filter with actor/action whitelist', async () => {
  const filterCalls = [];
  const execute = createAuditActions({
    getFilters: () => ({ actor: 'admin', action: '' }),
    applyFilters: async (next) => filterCalls.push(next),
  });

  const filtered = await execute('set_filter', { fields: { action: 'ban.create' } });
  assert.deepEqual(filtered, { ok: true });
  assert.deepEqual(filterCalls, [{ actor: 'admin', action: 'ban.create' }]);

  const badField = await execute('set_filter', { fields: { ip: '203.0.113.5' } });
  assert.equal(badField.ok, false);
  assert.match(badField.error, /不在本页白名单/);
  const badAction = await execute('set_filter', { fields: { action: 'not.an.action' } });
  assert.equal(badAction.ok, false);
  assert.match(badAction.error, /取值/);
  const badShape = await execute('set_filter', { fields: 'actor=admin' });
  assert.equal(badShape.ok, false);
  assert.equal(filterCalls.length, 1);

  const openEvent = await execute('open_event', { event_id: 'evt-1' });
  assert.equal(openEvent.ok, false);
  assert.match(openEvent.error, /audit 不支持动作 open_event/);
  const prefill = await execute('prefill_ban', {
    ip: '203.0.113.5',
    scope: 'global',
    duration_seconds: 60,
    reason: 'x',
  });
  assert.equal(prefill.ok, false);
  assert.match(prefill.error, /audit 不支持动作 prefill_ban/);
});

// ---------------------------------------------------------------------------
// Real pages wired to the bridge: DOM controls, list reloads, no write calls
// ---------------------------------------------------------------------------

test('decisions page set_filter syncs controls and reloads; prefill_ban fills only and never writes', async () => {
  const calls = [];
  const servers = [{ id: 'srv-1', hostname: 'host-1' }];
  const decision = {
    id: 'dec-1',
    ip: '203.0.113.5',
    scope: 'global',
    status: 'active',
    source: 'center',
    created_by: 'admin',
    created_at: Date.UTC(2026, 11, 21, 1, 0, 0),
    expires_at: Date.UTC(2026, 11, 21, 4, 0, 0),
    server_id: '',
  };
  const fetchImpl = async (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({ method, url });
    if (url === '/api/servers') return fakeResponse(200, { servers });
    if (url === '/api/decisions' && method === 'POST') {
      return fakeResponse(400, { error: { code: 'VALIDATION_ERROR', message: 'must not submit' } });
    }
    if (url.startsWith('/api/decisions')) {
      const params = new URL(`http://local${url}`).searchParams;
      return fakeResponse(200, {
        decisions: [decision],
        total: 120,
        limit: Number(params.get('limit') || 50),
        offset: Number(params.get('offset') || 0),
      });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    const container = new FakeElement('div');
    const capture = capturePageContext(['decisions']);
    decisionsPage.render(container, capture.ctx);
    await flushPromises();

    const provider = capture.state.provider;
    assert.equal(provider.key, 'decisions');
    assert.deepEqual(provider.capabilities, [
      { action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] },
      { action: 'prefill_ban' },
    ]);
    const bridge = bridgeForPage(provider, { key: 'decisions', title: '封禁', segments: ['decisions'] });
    assert.deepEqual(bridge.getSnapshot().capabilities, [
      { action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] },
      { action: 'prefill_ban' },
    ]);

    const filterBar = findAll(container, (el) => hasClass(el, 'filter-bar'))[0];
    const filterStatus = findAll(filterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'status')[0];
    const filterIP = findAll(filterBar, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'ip')[0];
    const nextButton = findAll(container, (el) => el.tagName === 'BUTTON' && el.textContent === '下一页')[0];
    assert.ok(filterStatus && filterIP && nextButton);

    // Move to page 2 first so the action's pagination reset is observable.
    await nextButton.click();
    await flushPromises();
    assert.ok(calls.some((call) => call.url.includes('/api/decisions') && call.url.includes('offset=50')));

    const filtered = await bridge.executeActions([
      {
        id: 'act_filter',
        action: 'set_filter',
        params: { fields: { status: 'active', ip: ' 203.0.113.5 ' } },
      },
    ]);
    assert.deepEqual(filtered.map((entry) => entry.status), ['success']);
    assert.equal(filterStatus.value, 'active');
    assert.equal(filterIP.value, '203.0.113.5');
    const snapshotAfterFilter = bridge.getSnapshot();
    assert.deepEqual(snapshotAfterFilter.state.filters, {
      server_id: '',
      scope: '',
      status: 'active',
      ip: '203.0.113.5',
    });
    assert.deepEqual(snapshotAfterFilter.state.pagination, { offset: 0, limit: 50 });
    const lastListCall = calls.filter((call) => call.url.startsWith('/api/decisions?')).at(-1);
    const lastQuery = new URL(`http://local${lastListCall.url}`).searchParams;
    assert.equal(lastQuery.get('status'), 'active');
    assert.equal(lastQuery.get('ip'), '203.0.113.5');
    assert.equal(lastQuery.get('offset'), '0');

    // Unsupported action through the bridge is rejected by capability validation.
    const unsupported = await bridge.executeActions([
      { id: 'act_bad', action: 'open_event', params: { event_id: 'evt-1' } },
    ]);
    assert.equal(unsupported[0].status, 'failed');
    assert.match(unsupported[0].error, /不支持动作 open_event/);

    const banIP = findAll(container, (el) => el.getAttribute('id') === 'ban-ip')[0];
    const banScope = findAll(container, (el) => el.getAttribute('id') === 'ban-scope')[0];
    const banServer = findAll(container, (el) => el.getAttribute('id') === 'ban-server')[0];
    const banDuration = findAll(container, (el) => el.getAttribute('id') === 'ban-duration')[0];
    const banReason = findAll(container, (el) => el.getAttribute('id') === 'ban-reason')[0];
    const noticeSlot = findAll(container, (el) =>
      Object.prototype.hasOwnProperty.call(el.dataset, 'banNotice'),
    )[0];
    assert.ok(banIP && banScope && banServer && banDuration && banReason && noticeSlot);
    assert.equal(noticeSlot.textContent, '');

    // Invalid params are rejected by the page handler itself before touching controls.
    const callsBeforeInvalid = calls.length;
    const invalid = await provider.executeAction(
      'prefill_ban',
      { ip: '203.0.113.9', scope: 'local', server_id: 'srv-1', duration_seconds: 10, reason: 'x' },
      { snapshot: bridge.getSnapshot() },
    );
    assert.equal(invalid.ok, false);
    assert.match(invalid.error, /时长/);
    assert.equal(banIP.value, '');
    assert.equal(banScope.value, 'local');
    assert.equal(banServer.value, '');
    assert.equal(banDuration.value, '3600');
    assert.equal(banReason.value, '');
    assert.equal(noticeSlot.textContent, '');
    assert.equal(calls.length, callsBeforeInvalid);

    const prefilled = await bridge.executeActions([
      {
        id: 'act_prefill',
        action: 'prefill_ban',
        params: {
          ip: '203.0.113.5',
          scope: 'local',
          server_id: 'srv-1',
          duration_seconds: 900,
          reason: 'AI 预填核对',
        },
      },
    ]);
    assert.deepEqual(prefilled.map((entry) => entry.status), ['success']);
    assert.equal(banIP.value, '203.0.113.5');
    assert.equal(banScope.value, 'local');
    assert.equal(banServer.value, 'srv-1');
    assert.equal(banServer.disabled, false);
    assert.equal(banDuration.value, '900');
    assert.equal(banReason.value, 'AI 预填核对');
    assert.equal(noticeSlot.textContent, PREFILL_BAN_NOTICE);
    assert.match(container.textContent, /AI 已填充，请核对后手动提交/);

    const snapshotAfterLocal = bridge.getSnapshot();
    assert.deepEqual(snapshotAfterLocal.state.form, {
      ip: '203.0.113.5',
      scope: 'local',
      server_id: 'srv-1',
      duration_seconds: '900',
      reason: 'AI 预填核对',
    });

    // Global scope ignores server_id and switches the form to its global state.
    const globalPrefill = await bridge.executeActions([
      {
        id: 'act_prefill_global',
        action: 'prefill_ban',
        params: {
          ip: '198.51.100.8',
          scope: 'global',
          server_id: 'srv-1',
          duration_seconds: 3600,
          reason: '全局 AI 预填',
        },
      },
    ]);
    assert.deepEqual(globalPrefill.map((entry) => entry.status), ['success']);
    assert.equal(banIP.value, '198.51.100.8');
    assert.equal(banScope.value, 'global');
    assert.equal(banServer.value, '');
    assert.equal(banServer.disabled, true);
    assert.equal(banDuration.value, '3600');
    assert.equal(banReason.value, '全局 AI 预填');
    assert.equal(noticeSlot.textContent, PREFILL_BAN_NOTICE);
    assert.deepEqual(bridge.getSnapshot().state.form, {
      ip: '198.51.100.8',
      scope: 'global',
      server_id: '',
      duration_seconds: '3600',
      reason: '全局 AI 预填',
    });

    // Read-only boundary: no POST/decision write requests happened at any point.
    assert.deepEqual(
      calls.filter((call) => call.method !== 'GET'),
      [],
      'page actions must never send non-GET requests',
    );
    assert.equal(
      calls.some((call) => call.url === '/api/decisions' && call.method === 'POST'),
      false,
    );
  });
});

test('events page open_event uses the current list first, fetches detail when missing, and fails readably', async () => {
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({ method, url });
    if (url === '/api/servers') return fakeResponse(200, { servers: [{ id: 'srv-1', hostname: 'host-1' }] });
    if (url.startsWith('/api/events?')) {
      const params = new URL(`http://local${url}`).searchParams;
      return fakeResponse(200, {
        events: [SAMPLE_EVENT_1],
        total: 120,
        limit: Number(params.get('limit') || 50),
        offset: Number(params.get('offset') || 0),
      });
    }
    if (url === '/api/events/evt-1') return fakeResponse(200, SAMPLE_EVENT_1);
    if (url === '/api/events/evt-2') return fakeResponse(200, SAMPLE_EVENT_2);
    if (url === '/api/events/missing') {
      return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'event not found' } });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    const container = new FakeElement('div');
    const capture = capturePageContext(['events']);
    eventsPage.render(container, capture.ctx);
    await flushPromises();

    const provider = capture.state.provider;
    assert.equal(provider.key, 'events');
    assert.deepEqual(provider.capabilities, [
      { action: 'set_filter', fields: ['server_id', 'kind', 'ip'] },
      { action: 'open_event' },
    ]);
    const bridge = bridgeForPage(provider, { key: 'events', title: '事件', segments: ['events'] });
    assert.deepEqual(bridge.getSnapshot().capabilities, [
      { action: 'set_filter', fields: ['server_id', 'kind', 'ip'] },
      { action: 'open_event' },
    ]);
    assert.deepEqual(bridge.getSnapshot().state.detail, { open: false, event_id: '' });

    const filterBar = findAll(container, (el) => hasClass(el, 'filter-bar'))[0];
    const filterKind = findAll(filterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'kind')[0];
    const filterIP = findAll(filterBar, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'ip')[0];
    const nextButton = findAll(container, (el) => el.tagName === 'BUTTON' && el.textContent === '下一页')[0];
    assert.ok(filterKind && filterIP && nextButton);

    await nextButton.click();
    await flushPromises();
    assert.ok(calls.some((call) => call.url.startsWith('/api/events?') && call.url.includes('offset=50')));

    const filtered = await bridge.executeActions([
      {
        id: 'act_filter',
        action: 'set_filter',
        params: { fields: { kind: 'rule_match', ip: '203.0.113.5' } },
      },
    ]);
    assert.deepEqual(filtered.map((entry) => entry.status), ['success']);
    assert.equal(filterKind.value, 'rule_match');
    assert.equal(filterIP.value, '203.0.113.5');
    assert.deepEqual(bridge.getSnapshot().state.filters, {
      server_id: '',
      kind: 'rule_match',
      ip: '203.0.113.5',
    });
    assert.deepEqual(bridge.getSnapshot().state.pagination, { offset: 0, limit: 50 });
    const lastListCall = calls.filter((call) => call.url.startsWith('/api/events?')).at(-1);
    const lastQuery = new URL(`http://local${lastListCall.url}`).searchParams;
    assert.equal(lastQuery.get('kind'), 'rule_match');
    assert.equal(lastQuery.get('ip'), '203.0.113.5');
    assert.equal(lastQuery.get('offset'), '0');

    // A current-list event opens the existing drawer (which loads its detail).
    const localOpen = await bridge.executeActions([
      { id: 'act_open_local', action: 'open_event', params: { event_id: 'evt-1' } },
    ]);
    assert.deepEqual(localOpen.map((entry) => entry.status), ['success']);
    await flushPromises();
    assert.equal(calls.filter((call) => call.url === '/api/events/evt-1').length, 1);
    assert.deepEqual(bridge.getSnapshot().state.detail, { open: true, event_id: 'evt-1' });
    const drawer = findAll(container, (el) => hasClass(el, 'drawer'))[0];
    assert.ok(drawer, 'expected the existing evidence drawer to be open');
    assert.match(drawer.textContent, /evt-1/);

    // An event outside the current list is fetched via GET /api/events/{id} once and opens.
    const remoteOpen = await bridge.executeActions([
      { id: 'act_open_remote', action: 'open_event', params: { event_id: 'evt-2' } },
    ]);
    assert.deepEqual(remoteOpen.map((entry) => entry.status), ['success']);
    await flushPromises();
    assert.equal(calls.filter((call) => call.url === '/api/events/evt-2').length, 1);
    assert.deepEqual(bridge.getSnapshot().state.detail, { open: true, event_id: 'evt-2' });
    const drawer2 = findAll(container, (el) => hasClass(el, 'drawer'))[0];
    assert.match(drawer2.textContent, /evt-2/);
    assert.match(drawer2.textContent, /远程事件证据/);

    // Missing event: action fails with a readable reason and does not replace the drawer.
    const missing = await bridge.executeActions([
      { id: 'act_open_missing', action: 'open_event', params: { event_id: 'missing' } },
    ]);
    assert.equal(missing[0].status, 'failed');
    assert.match(missing[0].error, /未找到事件 missing/);
    assert.match(missing[0].error, /NOT_FOUND/);
    assert.equal(calls.filter((call) => call.url === '/api/events/missing').length, 1);
    assert.deepEqual(bridge.getSnapshot().state.detail, { open: true, event_id: 'evt-2' });

    const unsupported = await bridge.executeActions([
      {
        id: 'act_prefill',
        action: 'prefill_ban',
        params: { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' },
      },
    ]);
    assert.equal(unsupported[0].status, 'failed');
    assert.match(unsupported[0].error, /不支持动作 prefill_ban/);

    assert.deepEqual(
      calls.filter((call) => call.method !== 'GET'),
      [],
      'events page actions must never send non-GET requests',
    );
  });
});

test('audit page set_filter syncs controls and reloads; unsupported actions are rejected', async () => {
  const calls = [];
  const entry = {
    ts: Date.UTC(2026, 11, 21, 4, 0, 0),
    actor: 'admin',
    action: 'login',
    target_type: '',
    target_id: '',
    detail: '登录成功',
    remote_ip: '127.0.0.1',
  };
  const fetchImpl = async (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({ method, url });
    if (url.startsWith('/api/audit')) {
      const params = new URL(`http://local${url}`).searchParams;
      return fakeResponse(200, {
        entries: [entry],
        total: 100,
        limit: Number(params.get('limit') || 20),
        offset: Number(params.get('offset') || 0),
      });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    const container = new FakeElement('div');
    const capture = capturePageContext(['audit'], { actor: 'admin', action: 'login' });
    auditPage.render(container, capture.ctx);
    await flushPromises();

    const provider = capture.state.provider;
    assert.equal(provider.key, 'audit');
    assert.deepEqual(provider.capabilities, [
      { action: 'set_filter', fields: ['actor', 'action'] },
    ]);
    const bridge = bridgeForPage(provider, { key: 'audit', title: '审计', segments: ['audit'] });
    assert.deepEqual(bridge.getSnapshot().capabilities, [
      { action: 'set_filter', fields: ['actor', 'action'] },
    ]);

    const filterBar = findAll(container, (el) => hasClass(el, 'filter-bar'))[0];
    const filterActor = findAll(filterBar, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'actor')[0];
    const filterAction = findAll(filterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'action')[0];
    const nextButton = findAll(container, (el) => el.tagName === 'BUTTON' && el.textContent === '下一页')[0];
    assert.ok(filterActor && filterAction && nextButton);

    await nextButton.click();
    await flushPromises();
    assert.ok(calls.some((call) => call.url.startsWith('/api/audit?') && call.url.includes('offset=20')));

    const filtered = await bridge.executeActions([
      { id: 'act_filter', action: 'set_filter', params: { fields: { actor: '  root  ' } } },
    ]);
    assert.deepEqual(filtered.map((entryResult) => entryResult.status), ['success']);
    assert.equal(filterActor.value, 'root');
    assert.equal(filterAction.value, 'login');
    assert.deepEqual(bridge.getSnapshot().state.filters, { actor: 'root', action: 'login' });
    assert.deepEqual(bridge.getSnapshot().state.pagination, { offset: 0, limit: 20 });
    const lastCall = calls.filter((call) => call.url.startsWith('/api/audit?')).at(-1);
    const lastQuery = new URL(`http://local${lastCall.url}`).searchParams;
    assert.equal(lastQuery.get('actor'), 'root');
    assert.equal(lastQuery.get('action'), 'login');
    assert.equal(lastQuery.get('offset'), '0');

    const unsupported = await bridge.executeActions([
      { id: 'act_open', action: 'open_event', params: { event_id: 'evt-1' } },
    ]);
    assert.equal(unsupported[0].status, 'failed');
    assert.match(unsupported[0].error, /不支持动作 open_event/);

    const direct = await provider.executeAction(
      'prefill_ban',
      { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' },
      { snapshot: bridge.getSnapshot() },
    );
    assert.equal(direct.ok, false);
    assert.match(direct.error, /audit 不支持动作 prefill_ban/);

    assert.deepEqual(calls.filter((call) => call.method !== 'GET'), []);
  });
});

test('set_filter rejects invalid enums and rolls back controls when reload fails', async () => {
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({ method, url });
    if (url === '/api/servers') return fakeResponse(200, { servers: [{ id: 'srv-1', hostname: 'host-1' }] });
    if (url.startsWith('/api/decisions?')) {
      const params = new URL(`http://local${url}`).searchParams;
      if (params.get('status') === 'active') {
        return fakeResponse(400, { error: { code: 'VALIDATION_ERROR', message: 'status rejected by server' } });
      }
      return fakeResponse(200, { decisions: [], total: 0, limit: 50, offset: 0 });
    }
    if (url.startsWith('/api/events?')) {
      const params = new URL(`http://local${url}`).searchParams;
      if (params.get('kind') === 'ban_applied') {
        return fakeResponse(500, { error: { code: 'INTERNAL', message: 'events service down' } });
      }
      return fakeResponse(200, { events: [], total: 0, limit: 50, offset: 0 });
    }
    if (url.startsWith('/api/audit?')) {
      const params = new URL(`http://local${url}`).searchParams;
      if (params.get('action') === 'login') {
        return fakeResponse(400, { error: { code: 'VALIDATION_ERROR', message: 'audit rejected' } });
      }
      return fakeResponse(200, { entries: [], total: 0, limit: 20, offset: 0 });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    // decisions: valid enum but API 400 -> action fails, controls/state roll back.
    const decisionsContainer = new FakeElement('div');
    const decisionsCapture = capturePageContext(['decisions'], { status: 'expired', ip: '198.51.100.7' });
    decisionsPage.render(decisionsContainer, decisionsCapture.ctx);
    await flushPromises();
    const decisionsBridge = bridgeForPage(decisionsCapture.state.provider, {
      key: 'decisions',
      title: '封禁',
      segments: ['decisions'],
    });
    const decisionsFilterBar = findAll(decisionsContainer, (el) => hasClass(el, 'filter-bar'))[0];
    const statusSelect = findAll(decisionsFilterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'status')[0];
    const ipInput = findAll(decisionsFilterBar, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'ip')[0];
    assert.equal(statusSelect.value, 'expired');
    assert.equal(ipInput.value, '198.51.100.7');

    const listCallsBeforeInvalid = calls.filter((call) => call.url.startsWith('/api/decisions?')).length;
    const invalidEnum = await decisionsBridge.executeActions([
      { id: 'act_bad_enum', action: 'set_filter', params: { fields: { status: 'banned' } } },
    ]);
    assert.equal(invalidEnum[0].status, 'failed');
    assert.match(invalidEnum[0].error, /取值/);
    assert.equal(statusSelect.value, 'expired');
    assert.equal(ipInput.value, '198.51.100.7');
    assert.equal(decisionsBridge.getSnapshot().state.filters.status, 'expired');
    assert.equal(
      calls.filter((call) => call.url.startsWith('/api/decisions?')).length,
      listCallsBeforeInvalid,
      'invalid enum must not trigger a reload',
    );

    const failedReload = await decisionsBridge.executeActions([
      { id: 'act_reload_fail', action: 'set_filter', params: { fields: { status: 'active' } } },
    ]);
    assert.equal(failedReload[0].status, 'failed');
    assert.match(failedReload[0].error, /status rejected by server|VALIDATION_ERROR|设置筛选失败/);
    assert.equal(statusSelect.value, 'expired', 'controls must roll back after reload failure');
    assert.equal(ipInput.value, '198.51.100.7');
    const decisionsAfterFail = decisionsBridge.getSnapshot();
    assert.equal(decisionsAfterFail.state.filters.status, 'expired');
    assert.equal(decisionsAfterFail.state.filters.ip, '198.51.100.7');
    assert.deepEqual(decisionsAfterFail.state.pagination, { offset: 0, limit: 50 });

    // events: API 500 -> action fails and controls/state roll back.
    const eventsContainer = new FakeElement('div');
    const eventsCapture = capturePageContext(['events'], { kind: 'rule_match' });
    eventsPage.render(eventsContainer, eventsCapture.ctx);
    await flushPromises();
    const eventsBridge = bridgeForPage(eventsCapture.state.provider, {
      key: 'events',
      title: '事件',
      segments: ['events'],
    });
    const eventsFilterBar = findAll(eventsContainer, (el) => hasClass(el, 'filter-bar'))[0];
    const kindSelect = findAll(eventsFilterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'kind')[0];
    assert.equal(kindSelect.value, 'rule_match');
    const invalidKind = await eventsBridge.executeActions([
      { id: 'act_bad_kind', action: 'set_filter', params: { fields: { kind: 'bogus_kind' } } },
    ]);
    assert.equal(invalidKind[0].status, 'failed');
    assert.match(invalidKind[0].error, /取值/);
    const failedEvents = await eventsBridge.executeActions([
      { id: 'act_events_fail', action: 'set_filter', params: { fields: { kind: 'ban_applied' } } },
    ]);
    assert.equal(failedEvents[0].status, 'failed');
    assert.match(failedEvents[0].error, /events service down|INTERNAL|设置筛选失败/);
    assert.equal(kindSelect.value, 'rule_match');
    assert.equal(eventsBridge.getSnapshot().state.filters.kind, 'rule_match');

    // audit: API 400 -> action fails and controls/state roll back.
    const auditContainer = new FakeElement('div');
    const auditCapture = capturePageContext(['audit'], { actor: 'root', action: 'logout' });
    auditPage.render(auditContainer, auditCapture.ctx);
    await flushPromises();
    const auditBridge = bridgeForPage(auditCapture.state.provider, {
      key: 'audit',
      title: '审计',
      segments: ['audit'],
    });
    const auditFilterBar = findAll(auditContainer, (el) => hasClass(el, 'filter-bar'))[0];
    const actionSelect = findAll(auditFilterBar, (el) => el.tagName === 'SELECT' && el.getAttribute('name') === 'action')[0];
    const actorInput = findAll(auditFilterBar, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'actor')[0];
    assert.equal(actionSelect.value, 'logout');
    assert.equal(actorInput.value, 'root');
    const invalidAction = await auditBridge.executeActions([
      { id: 'act_bad_action', action: 'set_filter', params: { fields: { action: 'not.an.action' } } },
    ]);
    assert.equal(invalidAction[0].status, 'failed');
    assert.match(invalidAction[0].error, /取值/);
    const failedAudit = await auditBridge.executeActions([
      { id: 'act_audit_fail', action: 'set_filter', params: { fields: { action: 'login' } } },
    ]);
    assert.equal(failedAudit[0].status, 'failed');
    assert.match(failedAudit[0].error, /audit rejected|VALIDATION_ERROR|设置筛选失败/);
    assert.equal(actionSelect.value, 'logout');
    assert.equal(actorInput.value, 'root');
    assert.deepEqual(auditBridge.getSnapshot().state.filters, { actor: 'root', action: 'logout' });

    assert.deepEqual(calls.filter((call) => call.method !== 'GET'), []);
  });
});

test('invalid enum query parameters are sanitized to match page select controls', async () => {
  const fetchImpl = async (url) => {
    if (url === '/api/servers') return fakeResponse(200, { servers: [] });
    if (url.startsWith('/api/decisions')) return fakeResponse(200, { decisions: [], total: 0, limit: 50, offset: 0 });
    if (url.startsWith('/api/events')) return fakeResponse(200, { events: [], total: 0, limit: 50, offset: 0 });
    if (url.startsWith('/api/audit')) return fakeResponse(200, { entries: [], total: 0, limit: 20, offset: 0 });
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };
  await withFakeDom(fetchImpl, async () => {
    const decisionsCapture = capturePageContext(['decisions'], { status: 'banned', scope: 'everywhere', ip: '203.0.113.5' });
    decisionsPage.render(new FakeElement('div'), decisionsCapture.ctx);
    await flushPromises();
    assert.deepEqual(decisionsCapture.state.provider.getState().filters, {
      server_id: '',
      scope: '',
      status: '',
      ip: '203.0.113.5',
    });

    const eventsCapture = capturePageContext(['events'], { kind: 'not_a_kind', ip: '203.0.113.6' });
    eventsPage.render(new FakeElement('div'), eventsCapture.ctx);
    await flushPromises();
    assert.deepEqual(eventsCapture.state.provider.getState().filters, {
      server_id: '',
      kind: '',
      ip: '203.0.113.6',
    });

    const auditCapture = capturePageContext(['audit'], { actor: 'admin', action: 'not_an_action' });
    auditPage.render(new FakeElement('div'), auditCapture.ctx);
    await flushPromises();
    assert.deepEqual(auditCapture.state.provider.getState().filters, {
      actor: 'admin',
      action: '',
    });
  });
});

test('prefill_ban keeps the selected server before /api/servers resolves or when missing', async () => {
  let releaseServers;
  const serversGate = new Promise((resolve) => {
    releaseServers = resolve;
  });
  const calls = [];
  const fetchImpl = async (url, options = {}) => {
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({ method, url });
    if (url === '/api/servers') {
      await serversGate;
      return fakeResponse(200, { servers: [{ id: 'srv-other', hostname: 'other' }] });
    }
    if (url.startsWith('/api/decisions')) {
      return fakeResponse(200, { decisions: [], total: 0, limit: 50, offset: 0 });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    const container = new FakeElement('div');
    const capture = capturePageContext(['decisions']);
    decisionsPage.render(container, capture.ctx);
    const provider = capture.state.provider;
    const bridge = bridgeForPage(provider, {
      key: 'decisions',
      title: '封禁',
      segments: ['decisions'],
    });
    const banServer = findAll(container, (el) => el.getAttribute('id') === 'ban-server')[0];
    assert.ok(banServer);

    // /api/servers has not resolved yet, so no option for srv-pending exists.
    const prefilled = await bridge.executeActions([
      {
        id: 'act_prefill_early',
        action: 'prefill_ban',
        params: {
          ip: '203.0.113.5',
          scope: 'local',
          server_id: 'srv-pending',
          duration_seconds: 900,
          reason: 'waiting for servers',
        },
      },
    ]);
    assert.deepEqual(prefilled.map((entry) => entry.status), ['success']);
    assert.equal(banServer.value, 'srv-pending');
    assert.equal(bridge.getSnapshot().state.form.server_id, 'srv-pending');
    assert.equal(
      findAll(banServer, (el) => el.tagName === 'OPTION' && el.value === 'srv-pending').length,
      1,
      'a placeholder option must preserve the pre-selected server id',
    );

    releaseServers();
    await flushPromises();
    // The loaded list does not include srv-pending; the selection must survive.
    assert.equal(banServer.value, 'srv-pending');
    assert.equal(bridge.getSnapshot().state.form.server_id, 'srv-pending');
    assert.ok(
      findAll(banServer, (el) => el.tagName === 'OPTION' && el.value === 'srv-pending').length >= 1,
      'server option must still exist after the server list reloads',
    );
    assert.deepEqual(calls.filter((call) => call.method !== 'GET'), []);
  });
});

test('assistant action cards reflect real page handler success and readable failures', async () => {
  const filterCalls = [];
  const execute = createDecisionsActions({
    getFilters: () => ({ status: '' }),
    applyFilters: async (next) => filterCalls.push(next),
    fillBanForm: () => {
      throw new Error('fill failed');
    },
    showBanNotice: () => {},
  });
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key: 'decisions', title: '封禁', route: { segments: ['decisions'], query: {} } });
  assert.equal(
    bridge.registerPage(1, {
      key: 'decisions',
      getState: () => ({ filters: { status: '' } }),
      capabilities: PAGE_ACTION_CAPABILITIES.decisions,
      executeAction: execute,
    }),
    true,
  );
  bridge.completeRoute(1);

  const controller = createAssistantController({
    storage: makeMemoryStorage(),
    pageBridge: bridge,
    streamChat: async () => ({ body: {} }),
    parseStream: async function* parse() {
      yield { event: 'action', data: { id: 'act_1', action: 'set_filter', params: { fields: { status: 'active' } }, description: '筛选生效中' } };
      yield {
        event: 'action',
        data: {
          id: 'act_2',
          action: 'prefill_ban',
          params: { ip: '203.0.113.5', scope: 'global', duration_seconds: 60, reason: 'x' },
          description: '预填封禁表单',
        },
      };
      yield { event: 'action', data: { id: 'act_3', action: 'navigate', params: { page: 'overview' }, description: '跳转总览' } };
      yield { event: 'done', data: {} };
    },
  });
  controller.syncUser({ username: 'admin' });
  assert.equal(await controller.send('筛选并预填'), true);
  assert.deepEqual(filterCalls, [{ status: 'active' }]);
  const message = controller.getSnapshot().chat.messages[1];
  assert.deepEqual(
    message.actions.map((card) => [card.id, card.status]),
    [
      ['act_1', 'success'],
      ['act_2', 'failed'],
      ['act_3', 'skipped'],
    ],
  );
  assert.match(message.actions[1].error, /fill failed/);
  assert.match(message.actions[2].error, /前一个动作失败/);
});


test('page action capabilities match the shared contract vocabulary and whitelists', async () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const contractPath = path.resolve(testDir, '..', '..', 'contracts', 'go-js-contract.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  const pageActions = contract.pageActions;

  assert.deepEqual(
    Object.keys(PAGE_ACTION_CAPABILITIES).sort(),
    ['audit', 'decisions', 'events', 'rules', 'settings'],
  );
  for (const [page, capabilities] of Object.entries(PAGE_ACTION_CAPABILITIES)) {
    for (const capability of capabilities) {
      assert.ok(
        pageActions.vocabulary.includes(capability.action),
        `${page} capability action ${capability.action} is in the shared vocabulary`,
      );
      if (capability.action === 'set_filter') {
        assert.deepEqual(capability.fields, pageActions.filterWhitelists[page], `${page} filter fields`);
      }
    }
  }
});

test('page action validation matches server strict shapes, limits, and enum/URL checks', () => {
  const decisionsSnapshot = { key: 'decisions', capabilities: PAGE_ACTION_CAPABILITIES.decisions };
  const eventsSnapshot = { key: 'events', capabilities: PAGE_ACTION_CAPABILITIES.events };
  const rulesSnapshot = { key: 'rules', capabilities: PAGE_ACTION_CAPABILITIES.rules };
  const settingsSnapshot = { key: 'settings', capabilities: PAGE_ACTION_CAPABILITIES.settings };

  assert.equal(validatePageAction('prefill_ban', { ip: 'not-an-ip', scope: 'global', duration_seconds: 600, reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.7', scope: 'global', duration_seconds: '600', reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.7', scope: 'global', reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.7', scope: 'global', duration_seconds: 0, reason: 'x' }, decisionsSnapshot).ok, true);

  const conditions = Array.from({ length: 33 }, () => ({ field: 'result', operator: 'eq', value: 'failed' }));
  assert.equal(
    validatePageAction('prefill_rule', {
      name: 'x', parser: 'sshd', conditions, threshold: 5, window_seconds: 60, ban_seconds: 3600, scope: 'local', max_bans_per_minute: 30,
    }, rulesSnapshot).ok,
    false,
  );
  assert.equal(
    validatePageAction('prefill_rule', {
      name: 'x'.repeat(201), parser: 'sshd', conditions: [{ field: 'result', operator: 'eq', value: 'failed' }], threshold: 5, window_seconds: 60, ban_seconds: 3600, scope: 'local', max_bans_per_minute: 30,
    }, rulesSnapshot).ok,
    false,
  );
  assert.equal(
    validatePageAction('prefill_rule', {
      name: 'x', parser: 'sshd', conditions: [{ field: 'result', operator: 'eq', value: 'failed' }], threshold: '5', window_seconds: 60, ban_seconds: 3600, scope: 'local', max_bans_per_minute: 30,
    }, rulesSnapshot).ok,
    false,
  );

  assert.equal(validatePageAction('prefill_llm', { provider: 'custom', model: 'm', timeout_seconds: 10 }, settingsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_llm', { provider: 'custom', base_url: 'https:///', model: 'm', timeout_seconds: 10 }, settingsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_llm', { provider: 'openai', model: 'm', timeout_seconds: '10' }, settingsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_llm', { provider: 'openai', model: 'm\nx', timeout_seconds: 10 }, settingsSnapshot).ok, false);

  assert.equal(validatePageAction('open_event', { event_id: '事'.repeat(43) }, eventsSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { status: 'banned' } }, decisionsSnapshot).ok, false);
});

test('page action validation rejects null optional fields and control chars before trim', () => {
  const decisionsSnapshot = { key: 'decisions', capabilities: PAGE_ACTION_CAPABILITIES.decisions };
  const settingsSnapshot = { key: 'settings', capabilities: PAGE_ACTION_CAPABILITIES.settings };
  const eventsSnapshot = { key: 'events', capabilities: PAGE_ACTION_CAPABILITIES.events };
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.7', scope: 'global', server_id: null, duration_seconds: 60, reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_llm', { provider: 'openai', base_url: null, model: 'm', timeout_seconds: 30 }, settingsSnapshot).ok, false);
  assert.equal(validatePageAction('open_event', { event_id: 'ev-1\t' }, eventsSnapshot).ok, false);
});
