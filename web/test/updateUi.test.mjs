import assert from 'node:assert/strict';
import test from 'node:test';

import { createUpdateBanner } from '../src/components/updateBanner.js';
import { createUpdateCard } from '../src/components/updateCard.js';
import { normalizeUpdateStatus } from '../src/lib/updateState.js';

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

class FakeElement extends FakeNode {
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
    this.hidden = false;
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

  addEventListener(type, handler) {
    const list = this.listeners.get(type) || [];
    list.push(handler);
    this.listeners.set(type, list);
  }

  appendChild(child) {
    if (child.parentNode) {
      const index = child.parentNode.childNodes.indexOf(child);
      if (index >= 0) child.parentNode.childNodes.splice(index, 1);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  replaceChildren(...children) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        for (const item of child) this.appendChild(item);
      } else {
        this.appendChild(child);
      }
    }
  }

  async click() {
    const event = {
      type: 'click',
      target: this,
      currentTarget: this,
      preventDefault() {},
      stopPropagation() {},
    };
    for (const handler of this.listeners.get('click') || []) {
      await handler(event);
    }
  }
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

function buttonByText(root, text) {
  const button = findAll(
    root,
    (el) => el.tagName === 'BUTTON' && !el.hidden && el.textContent.trim() === text,
  )[0];
  assert.ok(button, `expected visible button ${JSON.stringify(text)}`);
  return button;
}

async function withFakeDom(run) {
  const saved = {
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
    Node: Object.getOwnPropertyDescriptor(globalThis, 'Node'),
  };
  const document = {
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeText(text);
    },
  };
  Object.defineProperty(globalThis, 'document', { value: document, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'Node', { value: FakeNode, configurable: true, writable: true });
  try {
    return await run();
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
}

function status(overrides = {}) {
  return normalizeUpdateStatus({
    configured: true,
    current_version: 'v1.0.0',
    latest_version: 'v2.0.0',
    channel: 'latest',
    download_base: 'https://dl.example.com/fugare',
    update_available: true,
    checked_at: 1_700_000_000_000,
    applying: false,
    error: '',
    ...overrides,
  });
}

function state(overrides = {}) {
  return {
    status: status(),
    loaded: true,
    phase: 'idle',
    error: '',
    targetVersion: '',
    dismissedKey: '',
    checkError: '',
    ...overrides,
  };
}

function fakeUpdates(initialState) {
  let current = initialState;
  const listeners = new Set();
  const calls = { startUpdate: 0, dismiss: 0, closeNotice: 0, refresh: [] };
  return {
    calls,
    getState: () => current,
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    emit(next) {
      current = next;
      for (const fn of [...listeners]) fn(current);
    },
    async startUpdate(options) {
      calls.startUpdate += 1;
      calls.lastStartOptions = options;
      current = { ...current, phase: 'updating', targetVersion: 'v2.0.0' };
      for (const fn of [...listeners]) fn(current);
      return { ok: true };
    },
    dismiss() {
      calls.dismiss += 1;
      current = { ...current, dismissedKey: 'v2.0.0' };
      for (const fn of [...listeners]) fn(current);
    },
    closeNotice() {
      calls.closeNotice += 1;
      current = { ...current, phase: 'idle', error: '' };
      for (const fn of [...listeners]) fn(current);
    },
    async refresh(options) {
      calls.refresh.push(options);
      return current;
    },
  };
}

test('update banner shows available release and handles confirm/dismiss/retry', async () => {
  await withFakeDom(async () => {
    const updates = fakeUpdates(state());
    const { element, destroy } = createUpdateBanner(updates);
    assert.equal(element.hidden, false);
    assert.equal(element.className, 'update-banner tone-info');
    assert.match(element.textContent, /发现新版本 v2\.0\.0/);
    assert.match(element.textContent, /通道 latest/);

    await buttonByText(element, '立即更新').click();
    assert.equal(updates.calls.startUpdate, 1);
    assert.deepEqual(updates.calls.lastStartOptions, { prompt: true });
    assert.match(element.textContent, /正在更新到 v2\.0\.0/);
    assert.equal(
      findAll(element, (el) => el.tagName === 'BUTTON' && !el.hidden).length,
      0,
      'updating banner should not offer actions',
    );

    updates.emit(state({ phase: 'failed', error: '更新失败原因' }));
    assert.equal(element.className, 'update-banner tone-danger');
    assert.match(element.textContent, /更新失败原因/);
    await buttonByText(element, '重试').click();
    assert.deepEqual(updates.calls.refresh.at(-1), { force: true });
    assert.equal(updates.calls.startUpdate, 2);
    updates.emit(state({ phase: 'failed', error: '再次失败' }));
    await buttonByText(element, '关闭').click();
    assert.equal(updates.calls.closeNotice, 1);

    updates.emit(state());
    await buttonByText(element, '稍后').click();
    assert.equal(updates.calls.dismiss, 1);
    assert.equal(element.hidden, true);

    updates.emit(state({ phase: 'succeeded' }));
    assert.equal(element.className, 'update-banner tone-success');
    assert.match(element.textContent, /更新完成/);

    updates.emit(state({ dismissedKey: 'v2.0.0' }));
    assert.equal(element.hidden, true);
    destroy();
  });
});

test('settings update card reflects status and triggers check/apply actions', async () => {
  await withFakeDom(async () => {
    const updates = fakeUpdates(state());
    const card = createUpdateCard({ updates });
    const { element } = card;
    assert.match(element.textContent, /系统更新/);
    assert.match(element.textContent, /发现新版本/);
    const check = buttonByText(element, '检查更新');
    const apply = buttonByText(element, '立即更新');
    assert.equal(check.disabled, false);
    assert.equal(apply.hidden, false);

    await check.click();
    assert.deepEqual(updates.calls.refresh.at(-1), { force: true });
    assert.equal(check.disabled, false);

    await apply.click();
    assert.equal(updates.calls.startUpdate, 1);
    assert.deepEqual(updates.calls.lastStartOptions, { prompt: true });
    assert.match(element.textContent, /正在更新到 v2\.0\.0/);
    assert.equal(check.disabled, true);
    assert.equal(apply.hidden, true);

    updates.emit(
      state({
        status: status({ update_available: false, latest_version: 'v1.0.0', current_version: 'v1.0.0' }),
        phase: 'succeeded',
      }),
    );
    assert.match(element.textContent, /更新完成/);
    assert.equal(apply.hidden, true);
    assert.equal(check.disabled, false);

    updates.emit(state({ status: status({ configured: false }) }));
    assert.match(element.textContent, /未配置更新源/);
    assert.equal(apply.hidden, true);

    updates.emit(state({ status: status(), checkError: '网络错误' }));
    assert.match(element.textContent, /检查更新失败：网络错误/);
    card.destroy();
  });
});

test('update card cleans up its subscription when the page is no longer active', async () => {
  await withFakeDom(async () => {
    let active = true;
    const updates = fakeUpdates(state());
    const card = createUpdateCard({ updates, isActive: () => active });
    active = false;
    updates.emit(state({ status: status({ update_available: false }) }));
    assert.match(card.element.textContent, /发现新版本/);
  });
});
