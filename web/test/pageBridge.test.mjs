import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createAssistantController } from '../src/lib/assistantState.js';
import { loadChatState } from '../src/lib/aiStream.js';
import {
  FILTER_WHITELISTS,
  MAX_ACTION_ARGUMENTS_BYTES,
  MAX_ACTION_ID_BYTES,
  MAX_ACTION_KEY_BYTES,
  MAX_ACTION_QUERY_KEYS,
  MAX_ACTION_REASON_BYTES,
  MAX_ACTION_VALUE_BYTES,
  MAX_PAGE_ACTIONS_PER_REPLY,
  MAX_PAGE_SNAPSHOT_BYTES,
  PAGE_ACTION_TYPES,
  PAGE_KEYS,
  PROVIDER_PAGE_KEYS,
  buildDefaultSnapshot,
  buildNavigateHash,
  createPageBridge,
  truncateUtf8,
  validateNavigateParams,
  validatePageAction,
} from '../src/lib/pageBridge.js';
import * as aiPage from '../src/pages/ai.js';
import * as auditPage from '../src/pages/audit.js';
import * as decisionsPage from '../src/pages/decisions.js';
import * as eventsPage from '../src/pages/events.js';
import * as overviewPage from '../src/pages/overview.js';
import * as rulesPage from '../src/pages/rules.js';
import * as serversPage from '../src/pages/servers.js';
import * as settingsPage from '../src/pages/settings.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const webSrc = path.resolve(testDir, '..', 'src');

function createMemoryStorage() {
  const map = new Map();
  return {
    map,
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
    removeItem: (key) => map.delete(key),
  };
}

function fakeResponse(status, body) {
  const text = body === undefined ? '' : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    async text() {
      return text;
    },
    async json() {
      return body;
    },
  };
}

function bytesOf(value) {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

// ---------------------------------------------------------------------------
// Minimal DOM test doubles for rendering the real page modules.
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

async function flushPromises() {
  for (let i = 0; i < 12; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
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

// ---------------------------------------------------------------------------
// Snapshot + registry tests
// ---------------------------------------------------------------------------

test('default snapshot is route-only when a page registers no provider', () => {
  const bridge = createPageBridge();
  assert.equal(bridge.startRoute({ generation: 1, key: 'settings', title: '设置', route: { segments: ['settings'], query: { tab: 'llm' } } }), 1);
  assert.equal(bridge.completeRoute(1), true);
  const snapshot = bridge.getSnapshot();
  assert.deepEqual(snapshot, {
    key: 'settings',
    title: '设置',
    route: { segments: ['settings'], query: { tab: 'llm' } },
    capabilities: [],
  });
  assert.equal(Object.prototype.hasOwnProperty.call(snapshot, 'state'), false);
  const text = JSON.stringify(snapshot);
  assert.doesNotMatch(text, /api_key|password|secret|csrf|cookie|token/i);
  assert.ok(bytesOf(snapshot) <= MAX_PAGE_SNAPSHOT_BYTES);

  assert.deepEqual(buildDefaultSnapshot({ key: 'overview', route: { segments: ['overview'], query: {} } }), {
    key: 'overview',
    title: '总览',
    route: { segments: ['overview'], query: {} },
    capabilities: [],
  });
  assert.equal(buildDefaultSnapshot({ key: 'login' }), null);
  assert.equal(truncateUtf8('汉'.repeat(100), 10).length > 0, true);
  assert.ok(new TextEncoder().encode(truncateUtf8('汉'.repeat(100), 10)).length <= 10);
});

test('default snapshot trims oversized route query to 8 KiB', () => {
  const query = {};
  for (let i = 0; i < 16; i += 1) {
    query[`k${i}`] = `${i}`.padEnd(512, 'x');
  }
  const bridge = createPageBridge();
  assert.equal(
    bridge.startRoute({ generation: 1, key: 'settings', title: '设置', route: { segments: ['settings'], query } }),
    1,
  );
  assert.equal(bridge.completeRoute(1), true);
  const snapshot = bridge.getSnapshot();
  assert.ok(bytesOf(snapshot) <= MAX_PAGE_SNAPSHOT_BYTES, `snapshot is ${bytesOf(snapshot)} bytes`);
  assert.equal(snapshot.key, 'settings');
  assert.equal(snapshot.title, '设置');
  assert.deepEqual(snapshot.route.segments, ['settings']);
  assert.ok(Object.keys(snapshot.route.query).length > 0);
  assert.ok(Object.keys(snapshot.route.query).length < 16);
  for (const value of Object.values(snapshot.route.query)) {
    assert.ok(new TextEncoder().encode(value).length <= 512);
  }
  assert.equal(Object.prototype.hasOwnProperty.call(snapshot, 'state'), false);

  const direct = buildDefaultSnapshot({ key: 'overview', route: { segments: ['overview'], query } });
  assert.ok(bytesOf(direct) <= MAX_PAGE_SNAPSHOT_BYTES, `default snapshot is ${bytesOf(direct)} bytes`);
  assert.deepEqual(direct.capabilities, []);
});

test('snapshot trims oversized state to 8 KiB and drops secret/DOM/log-like state', () => {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key: 'decisions', title: '封禁', route: { segments: ['decisions'], query: {} } });
  const bigState = {
    filters: { status: 'active', ip: '203.0.113.5' },
    pagination: { offset: 0, limit: 50 },
  };
  for (let i = 0; i < 24; i += 1) bigState[`field_${i}`] = `${i}-` + 'x'.repeat(1000);
  bigState.password = 'plain-password';
  bigState.api_key = 'sk-secret';
  bigState.session_token = 'token-secret';
  bigState.csrf_token = 'csrf-secret';
  bigState.html = '<div class="dom">DOM</div>';
  bigState.raw_logs = ['raw log line'];
  assert.equal(
    bridge.registerPage(1, {
      key: 'decisions',
      getState: () => bigState,
      capabilities: [{ action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] }, { action: 'prefill_ban' }],
    }),
    true,
  );
  bridge.completeRoute(1);
  const snapshot = bridge.getSnapshot();
  assert.equal(snapshot.key, 'decisions');
  assert.equal(snapshot.title, '封禁');
  assert.deepEqual(snapshot.route, { segments: ['decisions'], query: {} });
  assert.deepEqual(snapshot.capabilities, [
    { action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] },
    { action: 'prefill_ban' },
  ]);
  assert.ok(bytesOf(snapshot) <= MAX_PAGE_SNAPSHOT_BYTES, `snapshot is ${bytesOf(snapshot)} bytes`);
  // Small useful filters survive; oversized trailing keys are dropped.
  assert.equal(snapshot.state.filters.status, 'active');
  assert.ok(Object.keys(snapshot.state).length < Object.keys(bigState).length);
  const serialized = JSON.stringify(snapshot);
  for (const secret of ['plain-password', 'sk-secret', 'token-secret', 'csrf-secret', 'DOM', 'raw log line', 'html', 'password', 'api_key', 'raw_logs']) {
    assert.equal(serialized.includes(secret), false, `snapshot must not contain ${secret}`);
  }

  // Truncating a single giant string keeps the state within the limit too.
  bridge.startRoute({ generation: 2, key: 'audit', title: '审计', route: { segments: ['audit'], query: {} } });
  bridge.registerPage(2, {
    key: 'audit',
    getState: () => ({ actor: 'admin', huge: 'z'.repeat(50000) }),
    capabilities: [{ action: 'set_filter', fields: ['actor', 'action'] }],
  });
  bridge.completeRoute(2);
  assert.ok(bytesOf(bridge.getSnapshot()) <= MAX_PAGE_SNAPSHOT_BYTES);

  // State deeper than the backend's 4-level limit is dropped while valid
  // nested values at depth 2-4 remain.
  bridge.startRoute({ generation: 3, key: 'audit', title: '审计', route: { segments: ['audit'], query: {} } });
  bridge.registerPage(3, {
    key: 'audit',
    getState: () => ({
      level1: {
        level2: {
          keep: 'yes',
          level3: { level4: { too_deep: 'nope' } },
        },
      },
    }),
    capabilities: [{ action: 'set_filter', fields: ['actor', 'action'] }],
  });
  bridge.completeRoute(3);
  const deepSnapshot = bridge.getSnapshot();
  assert.equal(deepSnapshot.state.level1.level2.keep, 'yes');
  assert.deepEqual(deepSnapshot.state.level1.level2.level3, {});
  assert.equal(JSON.stringify(deepSnapshot).includes('too_deep'), false);
});

test('provider registry is bound to the render generation and capabilities are declared', () => {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key: 'decisions', title: '封禁', route: { segments: ['decisions'], query: {} } });
  const oldProvider = {
    key: 'decisions',
    getState: () => ({ filters: { status: 'active' }, pagination: { offset: 0, limit: 50 } }),
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] }, { action: 'prefill_ban' }],
  };
  assert.equal(bridge.registerPage(1, oldProvider), true);
  bridge.completeRoute(1);
  assert.equal(bridge.getSnapshot().state.filters.status, 'active');
  assert.deepEqual(bridge.getSnapshot().capabilities[0], {
    action: 'set_filter',
    fields: ['server_id', 'scope', 'status', 'ip'],
  });

  // Route switch creates a new generation and clears the old provider.
  bridge.startRoute({ generation: 2, key: 'events', title: '事件', route: { segments: ['events'], query: {} } });
  assert.equal(bridge.getProvider(), null);
  assert.deepEqual(bridge.getSnapshot(), {
    key: 'events',
    title: '事件',
    route: { segments: ['events'], query: {} },
    capabilities: [],
  });

  // A late registration from the previous render generation is ignored.
  assert.equal(bridge.registerPage(1, oldProvider), false);
  assert.equal(bridge.getProvider(), null);

  // Wrong page key registration is also rejected.
  assert.equal(bridge.registerPage(2, { key: 'decisions', getState: () => ({}), capabilities: [] }), false);

  const eventsProvider = {
    key: 'events',
    getState: () => ({ filters: { kind: 'rule_match' }, pagination: { offset: 50, limit: 50 }, detail: { open: false, event_id: '' } }),
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'kind', 'ip'] }, { action: 'open_event' }],
  };
  assert.equal(bridge.registerPage(2, eventsProvider), true);
  bridge.completeRoute(2);
  assert.equal(bridge.getSnapshot().state.filters.kind, 'rule_match');
  assert.deepEqual(bridge.getSnapshot().capabilities.map((cap) => cap.action), ['set_filter', 'open_event']);

  // New render generation cleanup also prevents stale async registrations.
  bridge.startRoute({ generation: 3, key: 'audit', title: '审计', route: { segments: ['audit'], query: {} } });
  bridge.registerPage(3, {
    key: 'audit',
    getState: () => ({ filters: { actor: 'admin' }, pagination: { offset: 0, limit: 20 } }),
    capabilities: [{ action: 'set_filter', fields: ['actor', 'action'] }],
  });
  bridge.completeRoute(3);
  assert.equal(bridge.registerPage(2, eventsProvider), false);
  assert.equal(bridge.getSnapshot().key, 'audit');
  assert.equal(bridge.getSnapshot().state.filters.actor, 'admin');
});

test('navigate validates page/query/item_id whitelists and accepts servers item_id only', async () => {
  assert.deepEqual(FILTER_WHITELISTS.decisions, ['server_id', 'scope', 'status', 'ip']);
  assert.deepEqual(FILTER_WHITELISTS.events, ['server_id', 'kind', 'ip']);
  assert.deepEqual(FILTER_WHITELISTS.audit, ['actor', 'action']);

  assert.equal(validateNavigateParams({ page: 'login' }).ok, false);
  assert.equal(validateNavigateParams({ page: 'unknown' }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', query: { bad: '1' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'events', query: { actor: 'admin' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'audit', query: { ip: '1.2.3.4' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'servers', query: { status: 'active' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', item_id: 'srv-1' }).ok, false);
  assert.equal(validateNavigateParams({ page: 'servers', item_id: '' }).ok, false);
  assert.equal(validateNavigateParams({ page: 'servers', item_id: 'bad\nid' }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', query: { ip: 123 } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', query: { ip: 'x'.repeat(600) } }).ok, false);
  // Enum-backed query values must match the page select options; '' clears.
  assert.equal(validateNavigateParams({ page: 'decisions', query: { status: 'banned' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', query: { scope: 'everywhere' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'events', query: { kind: 'bogus_kind' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'audit', query: { action: 'not.an.action' } }).ok, false);
  assert.equal(validateNavigateParams({ page: 'decisions', query: { status: '' } }).ok, true);
  assert.equal(validateNavigateParams({ page: 'events', query: { kind: '' } }).ok, true);
  assert.equal(validateNavigateParams({ page: 'audit', query: { action: '' } }).ok, true);

  assert.deepEqual(validateNavigateParams({ page: 'decisions', query: { status: ' active ', ip: '203.0.113.5' } }), {
    ok: true,
    params: { page: 'decisions', query: { status: 'active', ip: '203.0.113.5' } },
  });
  assert.deepEqual(validateNavigateParams({ page: 'servers', item_id: ' srv-9 ' }), {
    ok: true,
    params: { page: 'servers', item_id: 'srv-9' },
  });
  assert.equal(
    buildNavigateHash({ page: 'decisions', query: { status: 'active', ip: '203.0.113.5' } }),
    '#/decisions?status=active&ip=203.0.113.5',
  );
  assert.equal(buildNavigateHash({ page: 'servers', item_id: 'srv-9' }), '#/servers/srv-9');
  assert.equal(buildNavigateHash({ page: 'overview' }), '#/overview');
  assert.equal(buildNavigateHash({ page: 'decisions', item_id: 'srv-1' }), null);

  const settingsSnapshot = { key: 'settings', title: '设置', route: { segments: ['settings'], query: {} }, capabilities: [] };
  // navigate is global: valid even on pages that declare no page actions.
  assert.equal(validatePageAction('navigate', { page: 'servers', item_id: 'srv-1' }, settingsSnapshot).ok, true);
  assert.equal(validatePageAction('set_filter', { fields: { status: 'active' } }, settingsSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { status: 'active' } }, { key: 'servers', capabilities: [] }).ok, false);

  const decisionsSnapshot = {
    key: 'decisions',
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] }, { action: 'prefill_ban' }],
  };
  const filter = validatePageAction('set_filter', { fields: { status: 'active' } }, decisionsSnapshot);
  assert.deepEqual(filter, { ok: true, action: 'set_filter', params: { fields: { status: 'active' } } });
  assert.equal(validatePageAction('set_filter', { fields: { kind: 'rule_match' } }, decisionsSnapshot).ok, false);
  // set_filter rejects invalid enum values rather than only checking field names.
  for (const fields of [
    { status: 'banned' },
    { scope: 'all' },
    { status: 'banned', scope: 'local' },
  ]) {
    const invalid = validatePageAction('set_filter', { fields }, decisionsSnapshot);
    assert.equal(invalid.ok, false, `expected invalid decisions filter ${JSON.stringify(fields)} to be rejected`);
    assert.match(invalid.error, /取值/);
  }
  assert.equal(validatePageAction('set_filter', { fields: { status: 'expired', scope: 'global' } }, decisionsSnapshot).ok, true);
  assert.equal(validatePageAction('set_filter', { fields: { status: '' } }, decisionsSnapshot).ok, true);
  const eventsSnapshot = {
    key: 'events',
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'kind', 'ip'] }],
  };
  assert.equal(validatePageAction('set_filter', { fields: { kind: 'bogus_kind' } }, eventsSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { kind: 'ban_applied', ip: '203.0.113.5' } }, eventsSnapshot).ok, true);
  const auditSnapshot = {
    key: 'audit',
    capabilities: [{ action: 'set_filter', fields: ['actor', 'action'] }],
  };
  assert.equal(validatePageAction('set_filter', { fields: { action: 'not.an.action' } }, auditSnapshot).ok, false);
  assert.equal(validatePageAction('set_filter', { fields: { action: 'ban.create', actor: 'admin' } }, auditSnapshot).ok, true);
  assert.equal(validatePageAction('open_event', { event_id: 'evt-1' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'bogus', duration_seconds: 3600, reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'global', duration_seconds: 10, reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'local', duration_seconds: 3600, reason: 'x' }, decisionsSnapshot).ok, false);
  assert.equal(validatePageAction('prefill_ban', { ip: '203.0.113.5', scope: 'global', duration_seconds: 3600, reason: 'x'.repeat(501) }, decisionsSnapshot).ok, false);
  assert.deepEqual(
    validatePageAction(
      'prefill_ban',
      { ip: '203.0.113.5', scope: 'global', server_id: 'srv-1', duration_seconds: 3600, reason: '多次失败' },
      decisionsSnapshot,
    ),
    {
      ok: true,
      action: 'prefill_ban',
      params: { ip: '203.0.113.5', scope: 'global', duration_seconds: 3600, reason: '多次失败' },
    },
  );

  const fakeNavigatorCalls = [];
  const bridge = createPageBridge({
    navigate(hash, info) {
      fakeNavigatorCalls.push({ hash, info });
      const gen = bridge.getGeneration() + 1;
      bridge.startRoute({ generation: gen, key: 'servers', title: '服务器详情', route: { segments: ['servers', 'srv-1'], query: {} } });
      bridge.registerPage(gen, { key: 'servers', getState: () => ({ view: 'detail', server_id: 'srv-1' }), capabilities: [] });
      bridge.completeRoute(gen);
    },
  });
  bridge.startRoute({ generation: 1, key: 'overview', title: '总览', route: { segments: ['overview'], query: {} } });
  bridge.completeRoute(1);
  const target = await bridge.navigate({ page: 'servers', item_id: 'srv-1' });
  assert.equal(target.key, 'servers');
  assert.deepEqual(fakeNavigatorCalls, [{ hash: '#/servers/srv-1', info: { page: 'servers' } }]);
  await assert.rejects(
    () => bridge.navigate({ page: 'decisions', item_id: 'srv-1' }),
    /item_id/,
  );
  await assert.rejects(() => bridge.navigate({ page: 'login' }), /未知页面/);
});

// ---------------------------------------------------------------------------
// Action execution tests
// ---------------------------------------------------------------------------

test('action batch waits for the new render generation provider before the next action', async () => {
  const events = [];
  let releaseNavigation;
  const bridge = createPageBridge({
    timeoutMs: 200,
    navigate(hash, info) {
      events.push(`navigate:${hash}:${info.page}`);
      releaseNavigation = () => {
        events.push('route:begin');
        const gen = bridge.getGeneration() + 1;
        bridge.startRoute({ generation: gen, key: 'decisions', title: '封禁', route: { segments: ['decisions'], query: { status: 'active' } } });
        events.push('route:register');
        bridge.registerPage(gen, {
          key: 'decisions',
          getState: () => ({ filters: { status: 'active' }, pagination: { offset: 0, limit: 50 } }),
          capabilities: [{ action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] }],
          executeAction(action, params) {
            events.push(`handler:${action}:${params.fields.status}`);
            return { ok: true };
          },
        });
        events.push('route:complete');
        bridge.completeRoute(gen);
      };
    },
  });
  bridge.startRoute({ generation: 1, key: 'events', title: '事件', route: { segments: ['events'], query: {} } });
  bridge.registerPage(1, {
    key: 'events',
    getState: () => ({ filters: { kind: '' } }),
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'kind', 'ip'] }],
  });
  bridge.completeRoute(1);

  const statuses = [];
  const pending = bridge.executeActions(
    [
      { id: 'act_1', action: 'navigate', params: { page: 'decisions', query: { status: 'active' } } },
      { id: 'act_2', action: 'set_filter', params: { fields: { status: 'active' } } },
    ],
    {
      onStatus(entry) {
        statuses.push(`${entry.id}:${entry.status}`);
      },
    },
  );
  await flushPromises();
  // The first action navigated, but the second must wait until the target
  // generation's provider is registered and the route is complete.
  assert.deepEqual(events, ['navigate:#/decisions?status=active:decisions']);
  assert.deepEqual(statuses, []);

  releaseNavigation();
  const results = await pending;
  assert.deepEqual(statuses, ['act_1:success', 'act_2:success']);
  assert.deepEqual(results.map((entry) => entry.status), ['success', 'success']);
  assert.deepEqual(events, [
    'navigate:#/decisions?status=active:decisions',
    'route:begin',
    'route:register',
    'route:complete',
    'handler:set_filter:active',
  ]);
});

test('PROVIDER_PAGE_KEYS covers every management page that registers a provider', () => {
  assert.deepEqual([...PROVIDER_PAGE_KEYS].sort(), [...PAGE_KEYS].sort());
  const bridge = createPageBridge();
  for (const key of PAGE_KEYS) {
    assert.equal(bridge.requiresProvider(key), true, `${key} should wait for its provider`);
  }
});

test('navigate keeps waiting when a provider page registers after route completion', async () => {
  const events = [];
  const executed = [];
  const bridge = createPageBridge({
    timeoutMs: 200,
    navigate(hash, info) {
      events.push(`navigate:${info.page}`);
    },
  });
  bridge.startRoute({ generation: 1, key: 'overview', title: '总览', route: { segments: ['overview'], query: {} } });
  bridge.completeRoute(1);
  const pending = bridge.executeActions([
    { id: 'act_1', action: 'navigate', params: { page: 'rules' } },
    {
      id: 'act_2',
      action: 'prefill_rule',
      params: {
        name: 'SSH brute force AI',
        enabled: true,
        parser: 'sshd',
        conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
        threshold: 5,
        window_seconds: 60,
        ban_seconds: 3600,
        scope: 'local',
        max_bans_per_minute: 30,
      },
    },
  ]);
  await flushPromises();
  assert.deepEqual(events, ['navigate:rules']);

  // Completing the route alone is not enough for a provider-backed page: the
  // next action waits until the provider is registered.
  bridge.startRoute({ generation: 2, key: 'rules', title: '规则', route: { segments: ['rules'], query: {} } });
  bridge.completeRoute(2);
  await flushPromises();
  assert.deepEqual(executed, []);

  assert.equal(
    bridge.registerPage(2, {
      key: 'rules',
      getState: () => ({}),
      capabilities: [{ action: 'prefill_rule' }],
      executeAction(action, params) {
        executed.push({ action, params });
        return { ok: true };
      },
    }),
    true,
  );
  const results = await pending;
  assert.deepEqual(results.map((entry) => entry.status), ['success', 'success']);
  assert.equal(executed.length, 1);
  assert.equal(executed[0].action, 'prefill_rule');
  assert.equal(executed[0].params.mode, 'create');
});

test('failed action stops the batch and skips remaining actions; max 5 enforced', async () => {
  let navigations = 0;
  const bridge = createPageBridge({
    timeoutMs: 25,
    navigate() {
      navigations += 1;
    },
  });
  bridge.startRoute({ generation: 1, key: 'rules', title: '规则', route: { segments: ['rules'], query: {} } });
  bridge.completeRoute(1);

  const results = await bridge.executeActions([
    { id: 'act_1', action: 'navigate', params: { page: 'overview' } },
    { id: 'act_2', action: 'navigate', params: { page: 'ai' } },
    { id: 'act_3', action: 'set_filter', params: { fields: { status: 'active' } } },
  ]);
  assert.equal(navigations, 1);
  assert.deepEqual(
    results.map((entry) => ({ id: entry.id, status: entry.status, hasError: Boolean(entry.error) })),
    [
      { id: 'act_1', status: 'failed', hasError: true },
      { id: 'act_2', status: 'skipped', hasError: true },
      { id: 'act_3', status: 'skipped', hasError: true },
    ],
  );
  assert.match(results[0].error, /超时/);
  assert.match(results[1].error, /前一个动作失败/);

  // A successful action followed by an unsupported page action fails and
  // skips the rest.
  const executed = [];
  const decisionsBridge = createPageBridge();
  decisionsBridge.startRoute({ generation: 1, key: 'decisions', title: '封禁', route: { segments: ['decisions'], query: {} } });
  decisionsBridge.registerPage(1, {
    key: 'decisions',
    getState: () => ({ filters: {} }),
    capabilities: [{ action: 'set_filter', fields: ['status'] }, { action: 'prefill_ban' }],
    executeAction(action, params) {
      executed.push({ action, params });
      if (action === 'prefill_ban') return { ok: false, error: '非法封禁参数' };
      return { ok: true };
    },
  });
  decisionsBridge.completeRoute(1);
  const mixed = await decisionsBridge.executeActions([
    { id: 'a1', action: 'set_filter', params: { fields: { status: 'active' } } },
    { id: 'a2', action: 'prefill_ban', params: { ip: '203.0.113.5', scope: 'local', server_id: 'srv-1', duration_seconds: 3600, reason: 'x' } },
    { id: 'a3', action: 'navigate', params: { page: 'overview' } },
  ]);
  assert.deepEqual(mixed.map((entry) => entry.status), ['success', 'failed', 'skipped']);
  assert.equal(executed.length, 2);
  assert.equal(executed[1].action, 'prefill_ban');
  assert.match(mixed[1].error, /非法封禁参数/);

  // At most 5 actions run per reply; extras are skipped.
  let limitNavigations = 0;
  const limitBridge = createPageBridge({
    navigate(hash) {
      limitNavigations += 1;
      const page = hash.replace(/^#\//, '').split('?')[0];
      const gen = limitBridge.getGeneration() + 1;
      limitBridge.startRoute({ generation: gen, key: page, title: page, route: { segments: [page], query: {} } });
      limitBridge.registerPage(gen, { key: page, getState: () => ({}), capabilities: [] });
      limitBridge.completeRoute(gen);
    },
  });
  limitBridge.startRoute({ generation: 1, key: 'overview', title: '总览', route: { segments: ['overview'], query: {} } });
  limitBridge.completeRoute(1);
  const many = Array.from({ length: MAX_PAGE_ACTIONS_PER_REPLY + 1 }, (_, index) => ({
    id: `act_${index + 1}`,
    action: 'navigate',
    params: { page: 'rules' },
  }));
  const limited = await limitBridge.executeActions(many);
  assert.equal(limitNavigations, 5);
  assert.deepEqual(limited.map((entry) => entry.status), ['success', 'success', 'success', 'success', 'success', 'skipped']);
  assert.match(limited[5].error, /最多/);
});

// ---------------------------------------------------------------------------
// Page registration + snapshots from real page render()
// ---------------------------------------------------------------------------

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

function snapshotFromPage(provider, { key, title, segments, query = {} }) {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key, title, route: { segments, query } });
  assert.equal(bridge.registerPage(1, provider), true);
  bridge.completeRoute(1);
  return bridge.getSnapshot();
}

function bridgeForPage(provider, { key, title, segments, query = {} }) {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key, title, route: { segments, query } });
  assert.equal(bridge.registerPage(1, provider), true);
  bridge.completeRoute(1);
  return bridge;
}

test('pages register providers during render with declared capabilities and explicit snapshots', async () => {
  const sensitive = 'SECRET-TOKEN-should-never-appear';
  const rawLog = 'RAW_LOG_SECRET_LINE failed password for root';
  const serverDetail = {
    id: 'srv-1',
    hostname: 'host-1',
    online: true,
    active_bans: [],
    paused_rules: [],
    agent_update_supported: true,
    agent_version: 'v2.0.0',
  };
  const eventRow = {
    id: 'evt-1',
    ts: Date.UTC(2026, 11, 21, 2, 0, 0),
    kind: 'rule_match',
    server_id: 'srv-1',
    ip: '203.0.113.5',
    scope: 'global',
    action: 'ban',
    reason: '多次失败',
    evidence: [{ ts: Date.UTC(2026, 11, 21, 2, 0, 0), line: rawLog, fields: { user: 'root' } }],
  };
  const fetchImpl = async (url) => {
    if (url === '/api/servers') return fakeResponse(200, { servers: [], agent_version: 'v2.0.0' });
    if (url === '/api/servers/srv-1') return fakeResponse(200, serverDetail);
    if (url === '/api/servers/srv-1/update-agent') {
      return fakeResponse(200, { request_id: 'req-update', status: 'updated', message: 'updated aaaaaaaaaaaa -> bbbbbbbbbbbb' });
    }
    if (url.startsWith('/api/decisions')) {
      return fakeResponse(200, { decisions: [], total: 0, limit: 50, offset: 0 });
    }
    if (url === '/api/events/evt-1') return fakeResponse(200, eventRow);
    if (url.startsWith('/api/events')) {
      return fakeResponse(200, { events: [eventRow], total: 1, limit: 50, offset: 0 });
    }
    if (url.startsWith('/api/audit')) {
      return fakeResponse(200, { entries: [], total: 0, limit: 20, offset: 0 });
    }
    return fakeResponse(200, { tokens: [] });
  };

  await withFakeDom(fetchImpl, async () => {
    // decisions: filters, pagination and manual-ban form values.
    const decisionsContainer = new FakeElement('div');
    const decisionsCapture = capturePageContext(['decisions'], { status: 'active', ip: '203.0.113.5' });
    decisionsPage.render(decisionsContainer, decisionsCapture.ctx);
    await flushPromises();
    assert.equal(decisionsCapture.state.calls, 1);
    const decisionsProvider = decisionsCapture.state.provider;
    assert.equal(decisionsProvider.key, 'decisions');
    assert.deepEqual(decisionsProvider.capabilities.map((cap) => cap.action), ['set_filter', 'prefill_ban']);
    const ipInput = findAll(decisionsContainer, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'ip')[0];
    const reasonInput = findAll(decisionsContainer, (el) => el.tagName === 'INPUT' && el.getAttribute('name') === 'reason')[0];
    ipInput.value = '198.51.100.9';
    reasonInput.value = 'AI 预填测试';
    const decisionsSnapshot = snapshotFromPage(decisionsProvider, {
      key: 'decisions',
      title: '封禁',
      segments: ['decisions'],
      query: { status: 'active' },
    });
    assert.deepEqual(decisionsSnapshot.route.query, { status: 'active' });
    assert.equal(decisionsSnapshot.state.filters.status, 'active');
    assert.equal(decisionsSnapshot.state.filters.ip, '203.0.113.5');
    assert.deepEqual(decisionsSnapshot.state.pagination, { offset: 0, limit: 50 });
    assert.equal(decisionsSnapshot.state.form.ip, '198.51.100.9');
    assert.equal(decisionsSnapshot.state.form.reason, 'AI 预填测试');
    assert.equal(decisionsSnapshot.state.form.scope, 'local');
    assert.equal(decisionsSnapshot.state.form.duration_seconds, '3600');
    const decisionsJson = JSON.stringify(decisionsSnapshot);
    assert.equal(decisionsJson.includes(sensitive), false);
    assert.equal(decisionsJson.includes('<'), false);

    // events: filters, pagination and drawer open state; never raw evidence lines.
    const eventsContainer = new FakeElement('div');
    const eventsCapture = capturePageContext(['events'], { kind: 'rule_match' });
    eventsPage.render(eventsContainer, eventsCapture.ctx);
    await flushPromises();
    assert.equal(eventsCapture.state.calls, 1);
    const eventsProvider = eventsCapture.state.provider;
    assert.equal(eventsProvider.key, 'events');
    assert.deepEqual(eventsProvider.capabilities, [
      { action: 'set_filter', fields: ['server_id', 'kind', 'ip'] },
      { action: 'open_event' },
    ]);
    let eventsSnapshot = snapshotFromPage(eventsProvider, {
      key: 'events',
      title: '事件',
      segments: ['events'],
    });
    assert.equal(eventsSnapshot.state.filters.kind, 'rule_match');
    assert.deepEqual(eventsSnapshot.state.pagination, { offset: 0, limit: 50 });
    assert.deepEqual(eventsSnapshot.state.detail, { open: false, event_id: '' });
    const evidenceButton = findAll(eventsContainer, (el) => el.tagName === 'BUTTON' && el.textContent.includes('证据'))[0];
    assert.ok(evidenceButton, 'expected evidence button in rendered event row');
    await evidenceButton.click();
    await flushPromises();
    eventsSnapshot = snapshotFromPage(eventsProvider, {
      key: 'events',
      title: '事件',
      segments: ['events'],
    });
    assert.deepEqual(eventsSnapshot.state.detail, { open: true, event_id: 'evt-1' });
    const eventsJson = JSON.stringify(eventsSnapshot);
    assert.equal(eventsJson.includes(rawLog), false);
    assert.equal(eventsJson.includes('RAW_LOG'), false);
    assert.equal(eventsJson.includes('evidence'), false);
    assert.equal(eventsJson.includes('<'), false);

    // audit: filters and pagination.
    const auditContainer = new FakeElement('div');
    const auditCapture = capturePageContext(['audit'], { actor: 'admin' });
    auditPage.render(auditContainer, auditCapture.ctx);
    await flushPromises();
    assert.equal(auditCapture.state.calls, 1);
    const auditProvider = auditCapture.state.provider;
    assert.equal(auditProvider.key, 'audit');
    assert.deepEqual(auditProvider.capabilities, [{ action: 'set_filter', fields: ['actor', 'action'] }]);
    const auditSnapshot = snapshotFromPage(auditProvider, { key: 'audit', title: '审计', segments: ['audit'] });
    assert.equal(auditSnapshot.state.filters.actor, 'admin');
    assert.deepEqual(auditSnapshot.state.pagination, { offset: 0, limit: 20 });

    // servers list + detail: detail id snapshot.
    const serversContainer = new FakeElement('div');
    const serversCapture = capturePageContext(['servers']);
    serversPage.render(serversContainer, serversCapture.ctx);
    await flushPromises();
    assert.equal(serversCapture.state.calls, 1);
    const serversProvider = serversCapture.state.provider;
    assert.equal(serversProvider.key, 'servers');
    assert.deepEqual(serversProvider.capabilities, []);
    const serversSnapshot = snapshotFromPage(serversProvider, { key: 'servers', title: '服务器', segments: ['servers'] });
    assert.deepEqual(serversSnapshot.state, { view: 'list' });

    const detailContainer = new FakeElement('div');
    const detailCapture = capturePageContext(['servers', 'srv-1']);
    serversPage.renderDetail(detailContainer, detailCapture.ctx, 'srv-1');
    await flushPromises();
    assert.equal(detailCapture.state.calls, 1);
    const detailProvider = detailCapture.state.provider;
    assert.equal(detailProvider.key, 'servers');
    const detailSnapshot = snapshotFromPage(detailProvider, {
      key: 'servers',
      title: '服务器详情',
      segments: ['servers', 'srv-1'],
    });
    assert.deepEqual(detailSnapshot.route, { segments: ['servers', 'srv-1'], query: {} });
    assert.deepEqual(detailSnapshot.state, { view: 'detail', server_id: 'srv-1' });

    // Panel agent upgrade button is enabled for online supporting agents and
    // displays the returned result.
    const upgradeButton = findAll(
      detailContainer,
      (el) => el.tagName === 'BUTTON' && el.textContent.trim() === '升级 Agent',
    )[0];
    assert.ok(upgradeButton, 'expected agent upgrade button in server detail');
    assert.equal(upgradeButton.disabled, false);
    await upgradeButton.click();
    await flushPromises();
    assert.match(detailContainer.textContent, /Agent 升级成功/);
    assert.ok(detailContainer.textContent.includes('updated aaaaaaaaaaaa -> bbbbbbbbbbbb'));
  });

  // Source assertions: every management page calls ctx.registerAssistantPage
  // in render so the assistant sees its safe page state.
  const pages = [
    ['overview', 'overview', overviewPage],
    ['servers', 'servers', serversPage],
    ['decisions', 'decisions', decisionsPage],
    ['rules', 'rules', rulesPage],
    ['events', 'events', eventsPage],
    ['ai', 'ai', aiPage],
    ['audit', 'audit', auditPage],
    ['settings', 'settings', settingsPage],
  ];
  for (const [file, key] of pages) {
    const source = await readFile(path.join(webSrc, 'pages', `${file}.js`), 'utf8');
    assert.match(source, /ctx\.registerAssistantPage\(\{/);
    assert.match(source, new RegExp(`key: '${key}'`));
    assert.match(source, /getState:/);
    assert.match(source, /capabilities:/);
  }

  const appSource = await readFile(path.join(webSrc, 'app.js'), 'utf8');
  assert.match(appSource, /import \{ createPageBridge \} from '\.\/lib\/pageBridge\.js'/);
  assert.match(appSource, /pageBridge\.startRoute\(\{ generation/);
  assert.match(appSource, /registerAssistantPage\(provider\)\s*\{[\s\S]*?pageBridge\.registerPage\(generation, provider\)/);
  assert.match(appSource, /assistant\.setPageBridge\(pageBridge\)/);

  const assistantSource = await readFile(path.join(webSrc, 'components', 'assistant.js'), 'utf8');
  for (const label of ['pending', 'success', 'failed', 'skipped']) {
    assert.match(assistantSource, new RegExp(`${label}:`));
  }
  assert.match(assistantSource, /actionStatus: status/);
});

test('overview, rules, settings and ai pages register providers with safe page state', async () => {
  const fetchCalls = [];
  const fetchImpl = async (url) => {
    fetchCalls.push(url);
    if (url === '/api/overview') {
      return fakeResponse(200, {
        servers_total: 3,
        servers_online: 2,
        active_bans: 1,
        events_24h: [
          { hour: 0, count: 4 },
          { hour: 1, count: 2 },
        ],
        top_sources: [
          { ip: '203.0.113.5', count: 4 },
          { ip: '198.51.100.7', count: 2 },
        ],
      });
    }
    if (url === '/api/rules') return fakeResponse(200, { rules: [] });
    if (url === '/api/servers') return fakeResponse(200, { servers: [] });
    if (url.startsWith('/api/ai/drafts')) {
      return fakeResponse(200, {
        drafts: [{ id: 'draft-1', status: 'pending', rule: { name: 'SSH ban' }, created_by: 'admin', created_at: 1 }],
      });
    }
    if (url === '/api/settings') {
      return fakeResponse(200, {
        retention_days: 30,
        global_whitelist: ['203.0.113.5'],
        llm: {
          base_url: 'https://api.openai.com/v1',
          model: 'gpt-4o-mini',
          timeout_seconds: 30,
          configured: true,
          api_key_configured: true,
          api_key_masked: '****1234',
        },
      });
    }
    if (url === '/api/enrollment-tokens') return fakeResponse(200, { tokens: [] });
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    // overview: bounded summary counts and top source IP strings.
    const overviewContainer = new FakeElement('div');
    const overviewCapture = capturePageContext(['overview']);
    overviewPage.render(overviewContainer, overviewCapture.ctx);
    await flushPromises();
    assert.equal(overviewCapture.state.calls, 1);
    const overviewProvider = overviewCapture.state.provider;
    assert.equal(overviewProvider.key, 'overview');
    assert.deepEqual(overviewProvider.capabilities, []);
    const overviewSnapshot = snapshotFromPage(overviewProvider, {
      key: 'overview',
      title: '总览',
      segments: ['overview'],
    });
    assert.deepEqual(overviewSnapshot.state, {
      loaded: true,
      load_failed: false,
      servers_total: 3,
      servers_online: 2,
      active_bans: 1,
      events_24h: 6,
      top_sources: ['203.0.113.5', '198.51.100.7'],
    });
    assert.ok(bytesOf(overviewSnapshot) <= MAX_PAGE_SNAPSHOT_BYTES);

    // rules: list count plus live editor form state (opened via the existing button).
    const rulesContainer = new FakeElement('div');
    const rulesCapture = capturePageContext(['rules']);
    rulesPage.render(rulesContainer, rulesCapture.ctx);
    await flushPromises();
    assert.equal(rulesCapture.state.calls, 1);
    const rulesProvider = rulesCapture.state.provider;
    assert.equal(rulesProvider.key, 'rules');
    assert.deepEqual(rulesProvider.capabilities, [
      { action: 'open_rule_editor' },
      { action: 'prefill_rule' },
    ]);
    assert.equal(rulesProvider.getState().editor.open, false);
    assert.equal(rulesProvider.getState().rules_count, 0);
    const newRuleButton = findAll(
      rulesContainer,
      (el) => el.tagName === 'BUTTON' && el.textContent === '新建规则',
    )[0];
    assert.ok(newRuleButton);
    await newRuleButton.click();
    const ruleNameInput = findAll(
      rulesContainer,
      (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'rule-name',
    )[0];
    assert.ok(ruleNameInput);
    ruleNameInput.value = 'SSH brute force';
    const rulesSnapshot = snapshotFromPage(rulesProvider, {
      key: 'rules',
      title: '规则',
      segments: ['rules'],
    });
    assert.equal(rulesSnapshot.state.editor.open, true);
    assert.equal(rulesSnapshot.state.editor.mode, 'create');
    assert.equal(rulesSnapshot.state.editor.name, 'SSH brute force');
    assert.equal(rulesSnapshot.state.editor.parser, 'sshd');
    assert.deepEqual(rulesSnapshot.state.editor.conditions, []);
    assert.ok(bytesOf(rulesSnapshot) <= MAX_PAGE_SNAPSHOT_BYTES);

    // Rules page actions open the editor and prefill it without saving.
    const rulesBridge = bridgeForPage(rulesProvider, {
      key: 'rules',
      title: '规则',
      segments: ['rules'],
    });
    const prefilledRule = await rulesBridge.executeActions([
      {
        id: 'rule_prefill',
        action: 'prefill_rule',
        params: {
          name: 'SSH brute force AI',
          enabled: true,
          parser: 'sshd',
          conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
          threshold: 5,
          window_seconds: 60,
          ban_seconds: 3600,
          scope: 'local',
          max_bans_per_minute: 30,
        },
      },
    ]);
    assert.deepEqual(prefilledRule.map((entry) => entry.status), ['success']);
    const prefilledRuleState = rulesProvider.getState();
    assert.equal(prefilledRuleState.editor.open, true);
    assert.equal(prefilledRuleState.editor.name, 'SSH brute force AI');
    assert.equal(prefilledRuleState.editor.threshold, '5');
    assert.deepEqual(prefilledRuleState.editor.conditions, ['result eq failed']);
    const prefilledRuleSnapshot = snapshotFromPage(rulesProvider, {
      key: 'rules',
      title: '规则',
      segments: ['rules'],
    });
    assert.deepEqual(prefilledRuleSnapshot.state.editor.conditions, ['result eq failed']);
    assert.ok(bytesOf(prefilledRuleSnapshot) <= MAX_PAGE_SNAPSHOT_BYTES);
    const invalidRule = await rulesBridge.executeActions([
      {
        id: 'rule_bad',
        action: 'prefill_rule',
        params: {
          name: 'Bad',
          parser: 'bogus',
          conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
          threshold: 5,
          window_seconds: 60,
          ban_seconds: 3600,
          scope: 'local',
          max_bans_per_minute: 30,
        },
      },
    ]);
    assert.equal(invalidRule[0].status, 'failed');
    assert.match(invalidRule[0].error, /parser/);
    assert.equal(rulesProvider.getState().editor.name, 'SSH brute force AI');
    const missingEdit = await rulesBridge.executeActions([
      { id: 'rule_edit_missing', action: 'open_rule_editor', params: { mode: 'edit', rule_id: 'missing' } },
    ]);
    assert.equal(missingEdit[0].status, 'failed');
    assert.match(missingEdit[0].error, /未找到规则 missing/);

    // Bridge-validated params are trusted by the rules handler without
    // re-running capability checks or rule form validation.
    const validatedRule = await rulesProvider.executeAction(
      'prefill_rule',
      {
        mode: 'create',
        name: '桥接校验规则',
        enabled: true,
        parser: 'sshd',
        conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
        threshold: '10',
        window_seconds: '60',
        ban_seconds: '3600',
        scope: 'local',
        max_bans_per_minute: '30',
      },
      { validated: true, snapshot: { key: 'rules', capabilities: [] } },
    );
    assert.deepEqual(validatedRule, { ok: true });
    assert.equal(rulesProvider.getState().editor.name, '桥接校验规则');
    const directRuleRejected = await rulesProvider.executeAction(
      'prefill_rule',
      {
        mode: 'create',
        name: '直接调用',
        enabled: true,
        parser: 'sshd',
        conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
        threshold: '10',
        window_seconds: '60',
        ban_seconds: '3600',
        scope: 'local',
        max_bans_per_minute: '30',
      },
      { snapshot: { key: 'rules', capabilities: [] } },
    );
    assert.equal(directRuleRejected.ok, false);
    assert.match(directRuleRejected.error, /不支持动作 prefill_rule/);

    // ai drafts: filter/count metadata and a bounded list of draft ids.
    const aiContainer = new FakeElement('div');
    const aiCapture = capturePageContext(['ai']);
    aiPage.render(aiContainer, aiCapture.ctx);
    await flushPromises();
    assert.equal(aiCapture.state.calls, 1);
    const aiProvider = aiCapture.state.provider;
    assert.equal(aiProvider.key, 'ai');
    assert.deepEqual(aiProvider.capabilities, []);
    const aiSnapshot = snapshotFromPage(aiProvider, { key: 'ai', title: 'AI 草案', segments: ['ai'] });
    assert.equal(aiSnapshot.state.status_filter, 'pending');
    assert.equal(aiSnapshot.state.drafts_count, 1);
    assert.deepEqual(aiSnapshot.state.draft_ids, ['draft-1']);
    assert.equal(aiSnapshot.state.servers_count, 0);

    // settings: safe general/LLM form state without API key or password fields.
    const settingsContainer = new FakeElement('div');
    const settingsCapture = capturePageContext(['settings']);
    settingsPage.render(settingsContainer, settingsCapture.ctx);
    await flushPromises();
    assert.equal(settingsCapture.state.calls, 1);
    const settingsProvider = settingsCapture.state.provider;
    assert.equal(settingsProvider.key, 'settings');
    assert.deepEqual(settingsProvider.capabilities, [{ action: 'prefill_llm' }]);
    const modelInput = findAll(
      settingsContainer,
      (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'llm-model',
    )[0];
    assert.ok(modelInput);
    modelInput.value = 'gpt-4o-mini-custom';
    const settingsSnapshot = snapshotFromPage(settingsProvider, {
      key: 'settings',
      title: '设置',
      segments: ['settings'],
    });
    assert.equal(settingsSnapshot.state.loaded, true);
    assert.equal(settingsSnapshot.state.general.retention_days, '30');
    assert.equal(settingsSnapshot.state.general.whitelist_entries, 1);
    assert.equal(settingsSnapshot.state.llm.provider, 'openai');
    assert.equal(settingsSnapshot.state.llm.model, 'gpt-4o-mini-custom');
    assert.equal(settingsSnapshot.state.llm.key_configured, true);
    assert.equal(settingsSnapshot.state.llm.key_input_present, false);
    const settingsJson = JSON.stringify(settingsSnapshot);
    for (const forbidden of ['****1234', 'api_key', 'password', 'secret', 'token']) {
      assert.equal(settingsJson.includes(forbidden), false, `settings snapshot leaked ${forbidden}`);
    }
    assert.ok(bytesOf(settingsSnapshot) <= MAX_PAGE_SNAPSHOT_BYTES);

    // Settings page action prefills the LLM form (provider/model/timeout) but
    // never writes the API key or submits anything.
    const settingsBridge = bridgeForPage(settingsProvider, {
      key: 'settings',
      title: '设置',
      segments: ['settings'],
    });
    const callsBefore = fetchCalls.length;
    const prefilledLLM = await settingsBridge.executeActions([
      {
        id: 'llm_prefill',
        action: 'prefill_llm',
        params: { provider: 'deepseek', model: 'deepseek-chat', timeout_seconds: 45 },
      },
    ]);
    assert.deepEqual(prefilledLLM.map((entry) => entry.status), ['success']);
    const providerSelect = findAll(
      settingsContainer,
      (el) => el.tagName === 'SELECT' && el.getAttribute('id') === 'llm-provider',
    )[0];
    const timeoutInput = findAll(
      settingsContainer,
      (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'llm-timeout',
    )[0];
    const apiKeyInput = findAll(
      settingsContainer,
      (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'llm-api-key',
    )[0];
    assert.equal(providerSelect.value, 'deepseek');
    assert.equal(modelInput.value, 'deepseek-chat');
    assert.equal(timeoutInput.value, '45');
    assert.equal(apiKeyInput.value, '');
    const afterLLM = snapshotFromPage(settingsProvider, {
      key: 'settings',
      title: '设置',
      segments: ['settings'],
    });
    assert.equal(afterLLM.state.llm.provider, 'deepseek');
    assert.equal(afterLLM.state.llm.model, 'deepseek-chat');
    assert.equal(afterLLM.state.llm.timeout_seconds, '45');

    // Bridge-validated params are trusted by the settings handler without
    // re-running capability checks or LLM form validation.
    const validatedLLM = await settingsProvider.executeAction(
      'prefill_llm',
      { provider: 'deepseek', model: 'deepseek-chat', timeout_seconds: 45 },
      { validated: true, snapshot: { key: 'settings', capabilities: [] } },
    );
    assert.deepEqual(validatedLLM, { ok: true });
    const directLLMRejected = await settingsProvider.executeAction(
      'prefill_llm',
      { provider: 'deepseek', model: 'deepseek-chat', timeout_seconds: 45 },
      { snapshot: { key: 'settings', capabilities: [] } },
    );
    assert.equal(directLLMRejected.ok, false);
    assert.match(directLLMRejected.error, /不支持动作 prefill_llm/);

    const badLLM = await settingsBridge.executeActions([
      {
        id: 'llm_bad',
        action: 'prefill_llm',
        params: { provider: 'custom', base_url: 'ftp://bad.example/v1', model: 'x', timeout_seconds: 30 },
      },
    ]);
    assert.equal(badLLM[0].status, 'failed');
    assert.match(badLLM[0].error, /base_url|Base URL/);
    assert.equal(providerSelect.value, 'deepseek');

    // Cross-page actions are rejected by the page capability declarations.
    const crossPage = await settingsBridge.executeActions([
      {
        id: 'cross_page',
        action: 'prefill_rule',
        params: {
          name: 'x',
          parser: 'sshd',
          conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
          threshold: 5,
          window_seconds: 60,
          ban_seconds: 3600,
          scope: 'local',
          max_bans_per_minute: 30,
        },
      },
    ]);
    assert.equal(crossPage[0].status, 'failed');
    assert.match(crossPage[0].error, /不支持动作 prefill_rule/);
    assert.equal(fetchCalls.length, callsBefore);
  });
});

test('settings provider clears loaded state and form closures when refresh fails', async () => {
  let failSettings = false;
  const settingsBody = {
    retention_days: 30,
    global_whitelist: ['203.0.113.5'],
    llm: {
      base_url: 'https://api.openai.com/v1',
      model: 'gpt-4o-mini',
      timeout_seconds: 30,
      configured: true,
      api_key_configured: true,
      api_key_masked: '****1234',
    },
  };
  const fetchImpl = async (url) => {
    if (url === '/api/settings') {
      if (failSettings) {
        return fakeResponse(500, { error: { code: 'INTERNAL', message: 'settings unavailable' } });
      }
      return fakeResponse(200, settingsBody);
    }
    if (url === '/api/enrollment-tokens') return fakeResponse(200, { tokens: [] });
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  };

  await withFakeDom(fetchImpl, async () => {
    const container = new FakeElement('div');
    const capture = capturePageContext(['settings']);
    settingsPage.render(container, capture.ctx);
    await flushPromises();
    const provider = capture.state.provider;
    assert.equal(provider.getState().loaded, true);
    const modelInput = findAll(
      container,
      (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'llm-model',
    )[0];
    assert.ok(modelInput);
    modelInput.value = 'stale-model-before-failure';
    const bridge = bridgeForPage(provider, {
      key: 'settings',
      title: '设置',
      segments: ['settings'],
    });

    failSettings = true;
    const refreshButton = findAll(
      container,
      (el) => el.tagName === 'BUTTON' && el.textContent === '全部刷新',
    )[0];
    assert.ok(refreshButton);
    await refreshButton.click();
    await flushPromises();

    // The failed refresh removed the form and must not keep reporting stale state.
    assert.equal(provider.getState().loaded, false);
    assert.equal(provider.getState().load_failed, true);
    assert.deepEqual(provider.getState().llm, {});
    assert.deepEqual(provider.getState().general, {});
    const failedSnapshot = snapshotFromPage(provider, {
      key: 'settings',
      title: '设置',
      segments: ['settings'],
    });
    assert.equal(failedSnapshot.state.loaded, false);
    assert.equal(failedSnapshot.state.load_failed, true);
    assert.deepEqual(failedSnapshot.state.llm, {});
    assert.deepEqual(failedSnapshot.state.general, {});
    assert.equal(
      findAll(
        container,
        (el) => el.tagName === 'INPUT' && el.getAttribute('id') === 'llm-model',
      ).length,
      0,
    );

    // prefill_llm must fail instead of claiming success against the detached form.
    const result = await bridge.executeActions([
      {
        id: 'llm_after_failed_refresh',
        action: 'prefill_llm',
        params: { provider: 'deepseek', model: 'deepseek-chat', timeout_seconds: 45 },
      },
    ]);
    assert.equal(result[0].status, 'failed');
    assert.match(result[0].error, /LLM 配置表单尚未加载/);
    assert.equal(modelInput.value, 'stale-model-before-failure');
    assert.equal(provider.getState().loaded, false);
    assert.deepEqual(provider.getState().llm, {});
  });
});

// ---------------------------------------------------------------------------
// Assistant controller + snapshot + action card tests
// ---------------------------------------------------------------------------

test('assistant sends the current page snapshot before each request and omits secrets/DOM/logs', async () => {
  const bridge = createPageBridge();
  bridge.startRoute({ generation: 1, key: 'events', title: '事件', route: { segments: ['events'], query: { kind: 'rule_match' } } });
  bridge.registerPage(1, {
    key: 'events',
    getState: () => ({
      filters: { server_id: 'srv-1', kind: 'rule_match', ip: '203.0.113.5' },
      pagination: { offset: 50, limit: 50 },
      detail: { open: true, event_id: 'evt-1' },
      password: 'never-send-password',
      api_key: 'sk-never-send',
      session_token: 'token-never-send',
      html: '<div>DOM should not travel</div>',
      raw_logs: ['RAW_LOG_SHOULD_NOT_TRAVEL'],
    }),
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'kind', 'ip'] }, { action: 'open_event' }],
  });
  bridge.completeRoute(1);

  const order = [];
  const originalGetSnapshot = bridge.getSnapshot;
  bridge.getSnapshot = () => {
    order.push('snapshot');
    return originalGetSnapshot();
  };

  const bodies = [];
  const streamChat = async (body) => {
    order.push('stream');
    bodies.push(body);
    return { body: {} };
  };
  const parseStream = async function* parse() {
    yield { event: 'done', data: {} };
  };
  const controller = createAssistantController({
    storage: createMemoryStorage(),
    streamChat,
    parseStream,
    pageBridge: bridge,
  });
  controller.syncUser({ username: 'admin' });
  assert.equal(await controller.send('当前页面是什么'), true);
  assert.deepEqual(order, ['snapshot', 'stream']);
  assert.equal(bodies.length, 1);
  assert.equal(bodies[0].page.key, 'events');
  assert.deepEqual(bodies[0].page.route, { segments: ['events'], query: { kind: 'rule_match' } });
  assert.equal(bodies[0].page.state.filters.kind, 'rule_match');
  assert.deepEqual(bodies[0].page.state.detail, { open: true, event_id: 'evt-1' });
  assert.deepEqual(bodies[0].page.capabilities, [
    { action: 'set_filter', fields: ['server_id', 'kind', 'ip'] },
    { action: 'open_event' },
  ]);
  const firstPageText = JSON.stringify(bodies[0].page);
  for (const forbidden of ['never-send-password', 'sk-never-send', 'token-never-send', 'DOM should not travel', 'RAW_LOG_SHOULD_NOT_TRAVEL', 'password', 'api_key', 'raw_logs', '<div']) {
    assert.equal(firstPageText.includes(forbidden), false, `page snapshot leaked ${forbidden}`);
  }
  assert.ok(bytesOf(bodies[0].page) <= MAX_PAGE_SNAPSHOT_BYTES);

  // Route switch to an unregistered page falls back to the route-only default.
  bridge.startRoute({ generation: 2, key: 'settings', title: '设置', route: { segments: ['settings'], query: {} } });
  bridge.completeRoute(2);
  order.length = 0;
  assert.equal(await controller.send('现在在设置页'), true);
  assert.deepEqual(order, ['snapshot', 'stream']);
  assert.deepEqual(bodies[1].page, {
    key: 'settings',
    title: '设置',
    route: { segments: ['settings'], query: {} },
    capabilities: [],
  });
  const settingsText = JSON.stringify(bodies[1].page);
  assert.doesNotMatch(settingsText, /api_key|password|secret|token|llm|whitelist/i);
});

test('action events execute in order and update action cards success/failed/skipped', async () => {
  const storage = createMemoryStorage();
  const order = [];
  const navigations = [];
  const executed = [];
  const bridge = createPageBridge({
    navigate(hash, info) {
      navigations.push({ hash, info });
      order.push(`navigate:${hash}`);
      setTimeout(() => {
        const gen = bridge.getGeneration() + 1;
        order.push('route:begin');
        bridge.startRoute({
          generation: gen,
          key: 'decisions',
          title: '封禁',
          route: { segments: ['decisions'], query: { status: 'active' } },
        });
        assert.equal(
          bridge.registerPage(gen, {
            key: 'decisions',
            getState: () => ({ filters: { status: 'active' }, pagination: { offset: 0, limit: 50 } }),
            capabilities: [{ action: 'set_filter', fields: ['server_id', 'scope', 'status', 'ip'] }],
            executeAction(action, params) {
              order.push(`handler:${action}:${params.fields.status}`);
              executed.push({ action, params });
              return { ok: true };
            },
          }),
          true,
        );
        order.push('route:complete');
        bridge.completeRoute(gen);
      }, 5);
    },
  });
  bridge.startRoute({ generation: 1, key: 'events', title: '事件', route: { segments: ['events'], query: {} } });
  bridge.registerPage(1, {
    key: 'events',
    getState: () => ({ filters: { kind: '' } }),
    capabilities: [{ action: 'set_filter', fields: ['server_id', 'kind', 'ip'] }, { action: 'open_event' }],
  });
  bridge.completeRoute(1);

  const bodies = [];
  const controller = createAssistantController({
    storage,
    pageBridge: bridge,
    streamChat: async (body) => {
      bodies.push(body);
      return { body: {} };
    },
    parseStream: async function* parse() {
      yield {
        event: 'action',
        data: {
          id: 'act_1',
          action: 'navigate',
          params: { page: 'decisions', query: { status: 'active' } },
          description: '跳转到封禁页',
        },
      };
      yield {
        event: 'action',
        data: {
          id: 'act_2',
          action: 'set_filter',
          params: { fields: { status: 'active' } },
          description: '设置筛选条件：状态=active',
        },
      };
      yield {
        event: 'action',
        data: {
          id: 'act_3',
          action: 'open_event',
          params: { event_id: 'evt-1' },
          description: '打开事件 evt-1',
        },
      };
      yield {
        event: 'action',
        data: {
          id: 'act_4',
          action: 'navigate',
          params: { page: 'overview' },
          description: '跳转到总览',
        },
      };
      yield { event: 'done', data: {} };
    },
  });
  controller.syncUser({ username: 'admin' });
  assert.equal(await controller.send('导航到封禁页并筛选'), true);

  assert.equal(bodies[0].page.key, 'events');
  assert.deepEqual(navigations, [
    { hash: '#/decisions?status=active', info: { page: 'decisions' } },
  ]);
  assert.deepEqual(executed, [{ action: 'set_filter', params: { fields: { status: 'active' } } }]);
  assert.deepEqual(order, [
    'navigate:#/decisions?status=active',
    'route:begin',
    'route:complete',
    'handler:set_filter:active',
  ]);

  const snapshot = controller.getSnapshot();
  const assistant = snapshot.chat.messages[1];
  assert.deepEqual(
    assistant.actions.map((card) => [card.id, card.status]),
    [
      ['act_1', 'success'],
      ['act_2', 'success'],
      ['act_3', 'failed'],
      ['act_4', 'skipped'],
    ],
  );
  assert.match(assistant.actions[2].error, /不支持/);
  assert.match(assistant.actions[3].error, /前一个动作失败/);
  assert.deepEqual(assistant.actions.map((card) => card.description), [
    '跳转到封禁页',
    '设置筛选条件：状态=active',
    '打开事件 evt-1',
    '跳转到总览',
  ]);

  // Action card statuses survive persistence/restore.
  const restored = loadChatState(storage);
  const restoredAssistant = restored.messages[1];
  assert.deepEqual(
    restoredAssistant.actions.map((card) => [card.id, card.status, card.error || '']),
    [
      ['act_1', 'success', ''],
      ['act_2', 'success', ''],
      ['act_3', 'failed', assistant.actions[2].error],
      ['act_4', 'skipped', assistant.actions[3].error],
    ],
  );
});


test('shared page action contract matches front-end vocabulary, limits, whitelists and behavior', async () => {
  const contractPath = path.resolve(testDir, '..', '..', 'contracts', 'go-js-contract.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  const pageActions = contract.pageActions;

  assert.deepEqual(PAGE_ACTION_TYPES, pageActions.vocabulary);
  assert.equal(MAX_PAGE_ACTIONS_PER_REPLY, pageActions.limits.maxPerReply);
  assert.equal(MAX_ACTION_ARGUMENTS_BYTES, pageActions.limits.maxArgumentsBytes);
  assert.equal(MAX_ACTION_QUERY_KEYS, pageActions.limits.maxQueryKeys);
  assert.equal(MAX_ACTION_KEY_BYTES, pageActions.limits.maxKeyBytes);
  assert.equal(MAX_ACTION_VALUE_BYTES, pageActions.limits.maxValueBytes);
  assert.equal(MAX_ACTION_ID_BYTES, pageActions.limits.maxIDBytes);
  assert.equal(MAX_ACTION_REASON_BYTES, pageActions.limits.maxReasonBytes);

  assert.deepEqual(Object.keys(FILTER_WHITELISTS).sort(), Object.keys(pageActions.filterWhitelists).sort());
  for (const [page, fields] of Object.entries(pageActions.filterWhitelists)) {
    assert.deepEqual(FILTER_WHITELISTS[page], fields, `filter whitelist for ${page}`);
  }

  for (const tc of pageActions.filterCases) {
    const snapshot = {
      key: tc.pageKey,
      capabilities: [{ action: 'set_filter', fields: pageActions.filterWhitelists[tc.pageKey] }],
    };
    const result = validatePageAction('set_filter', { fields: tc.fields }, snapshot);
    assert.equal(result.ok, tc.valid, `${tc.pageKey} ${JSON.stringify(tc.fields)}`);
  }
  assert.equal(validatePageAction('unknown_action', {}, { key: 'overview', capabilities: [] }).ok, false);
});
