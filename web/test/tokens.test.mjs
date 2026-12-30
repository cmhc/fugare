import assert from 'node:assert/strict';
import test from 'node:test';

import { formatExpiry, formatTime, formatTimeShort } from '../src/lib/format.js';
import {
  copyText,
  DEFAULT_TOKEN_TTL_SECONDS,
  isNeverExpiringToken,
  isTokenRevokable,
  TOKEN_TTL_OPTIONS,
  tokenExpiresDetail,
  tokenExpiresShort,
  tokenStatusTone,
  tokenUsageText,
} from '../src/lib/tokens.js';

class FakeNode {
  constructor() {
    this.parentNode = null;
    this.childNodes = [];
  }

  get isConnected() {
    let node = this;
    while (node) {
      if (node === globalThis.document?.body) return true;
      node = node.parentNode;
    }
    return false;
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
    this.selected = false;
    this.hidden = false;
    this.checked = false;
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

  select() {
    this.selected = true;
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
    const results = [];
    for (const handler of this.listeners.get(type) || []) {
      results.push(handler(event));
    }
    for (const result of results) await result;
    return event;
  }

  async click() {
    return this.dispatch('click');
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

function findByText(root, text, tag = null) {
  const matches = findAll(
    root,
    (el) => (tag === null || el.tagName === tag) && el.textContent.trim() === text,
  );
  assert.ok(matches.length > 0, `expected element ${tag || ''} with text ${JSON.stringify(text)}`);
  return matches[0];
}

function findButton(root, text) {
  return findByText(root, text, 'BUTTON');
}

async function flushPromises() {
  for (let i = 0; i < 12; i++) {
    await new Promise((resolve) => setImmediate(resolve));
  }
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

function createHarness(options = {}) {
  const baseNow = Date.UTC(2026, 11, 21, 3, 0, 0);
  const requests = [];
  const confirmations = [];
  const clipboardWrites = [];
  const timeouts = [];
  let tokens = (
    options.tokens ?? [
      {
        id: 'tok-used',
        status: 'used',
        created_by: 'admin',
        created_at: baseNow - 7200_000,
        expires_at: baseNow - 3600_000,
        used_at: baseNow - 6600_000,
        used_by_server_id: 'srv-1',
      },
      {
        id: 'tok-active',
        status: 'active',
        created_by: 'admin',
        created_at: baseNow - 600_000,
        expires_at: baseNow + 24 * 3600_000,
      },
      {
        id: 'tok-never',
        status: 'active',
        created_by: 'admin',
        created_at: baseNow - 300_000,
        expires_at: 0,
      },
      {
        id: 'tok-revoked',
        status: 'revoked',
        created_by: 'admin',
        created_at: baseNow - 500_000,
        expires_at: baseNow + 12 * 3600_000,
        revoked_at: baseNow - 100_000,
      },
    ]
  ).map((token) => ({ ...token }));
  let confirmResult = true;

  const document = {
    body: new FakeElement('body'),
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeText(text);
    },
    execCommand() {
      return true;
    },
  };

  const navigator = {
    clipboard: {
      async writeText(text) {
        clipboardWrites.push(text);
      },
    },
  };

  const window = {
    isSecureContext: true,
    confirm(message) {
      confirmations.push(message);
      return confirmResult;
    },
  };

  async function fetchImpl(path, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const body = options.body ? JSON.parse(options.body) : undefined;
    requests.push({ method, path, body, headers: options.headers || {} });

    if (method === 'GET' && path === '/api/servers') {
      return fakeResponse(200, { servers: [] });
    }
    if (method === 'GET' && path === '/api/settings') {
      return fakeResponse(200, {
        retention_days: 30,
        global_whitelist: [],
        llm: { base_url: '', model: '', timeout_seconds: 30, configured: false, api_key_configured: false },
      });
    }
    if (method === 'GET' && path === '/api/enrollment-tokens') {
      return fakeResponse(200, { tokens: tokens.map((token) => ({ ...token })) });
    }
    if (method === 'POST' && path === '/api/enrollment-tokens') {
      const ttlSeconds = Number(body?.ttl_seconds ?? 0);
      const id = ttlSeconds === 0 ? `tok-never-issued-${tokens.length + 1}` : 'tok-issued';
      const issued = {
        id,
        token: ttlSeconds === 0 ? `secret-token-${id}` : 'secret-token',
        status: 'active',
        created_by: 'admin',
        created_at: baseNow,
        expires_at: ttlSeconds === 0 ? 0 : baseNow + ttlSeconds * 1000,
        center_url: 'https://center.example',
        install_script_url: 'https://center.example/install.sh',
      };
      tokens = [...tokens, issued];
      return fakeResponse(201, issued);
    }
    if (method === 'DELETE' && path.startsWith('/api/enrollment-tokens/')) {
      const id = decodeURIComponent(path.slice('/api/enrollment-tokens/'.length));
      tokens = tokens.map((token) =>
        token.id === id ? { ...token, status: 'revoked', revoked_at: baseNow } : token,
      );
      return fakeResponse(200, { revoked: true });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  }

  const saved = {
    window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
    navigator: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
    Node: Object.getOwnPropertyDescriptor(globalThis, 'Node'),
    fetch: Object.getOwnPropertyDescriptor(globalThis, 'fetch'),
    setTimeout: Object.getOwnPropertyDescriptor(globalThis, 'setTimeout'),
  };

  Object.defineProperty(globalThis, 'window', { value: window, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'navigator', { value: navigator, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'document', { value: document, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'Node', { value: FakeNode, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'fetch', { value: fetchImpl, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'setTimeout', {
    value: (fn, delay) => {
      timeouts.push({ fn, delay });
      return timeouts.length;
    },
    configurable: true,
    writable: true,
  });

  const container = new FakeElement('div');
  document.body.appendChild(container);

  return {
    container,
    requests,
    confirmations,
    clipboardWrites,
    timeouts,
    setConfirm(value) {
      confirmResult = value;
    },
    restore() {
      for (const [key, descriptor] of Object.entries(saved)) {
        if (descriptor) Object.defineProperty(globalThis, key, descriptor);
        else delete globalThis[key];
      }
    },
  };
}

test('token TTL options and presentation helpers', () => {
  assert.equal(DEFAULT_TOKEN_TTL_SECONDS, 86400);
  assert.deepEqual(TOKEN_TTL_OPTIONS, [
    { value: 3600, label: '1 小时' },
    { value: 86400, label: '24 小时（默认）' },
    { value: 604800, label: '7 天' },
    { value: 2592000, label: '30 天' },
    { value: 0, label: '永不过期' },
  ]);

  assert.equal(isNeverExpiringToken({ expires_at: 0 }), true);
  assert.equal(isNeverExpiringToken({ expires_at: 123 }), false);
  assert.equal(isNeverExpiringToken(null), false);
  assert.equal(tokenExpiresShort(0), '永不过期');
  assert.equal(tokenExpiresDetail(0), '永不过期');
  assert.equal(tokenExpiresShort('0'), '永不过期');
  const expiry = Date.UTC(2026, 11, 21, 5, 0, 0);
  assert.equal(tokenExpiresShort(expiry), formatTimeShort(expiry));
  assert.equal(tokenExpiresDetail(expiry), formatExpiry(expiry));

  assert.equal(tokenStatusTone('active'), 'success');
  assert.equal(tokenStatusTone('expired'), 'warn');
  assert.equal(tokenStatusTone('used'), 'muted');
  assert.equal(tokenStatusTone('revoked'), 'muted');
  assert.equal(tokenStatusTone(''), 'muted');

  assert.equal(isTokenRevokable({ status: 'active' }), true);
  assert.equal(isTokenRevokable({ status: 'used' }), false);
  assert.equal(isTokenRevokable({ status: 'revoked' }), false);
  assert.equal(isTokenRevokable({ status: 'expired' }), false);
  assert.equal(isTokenRevokable(null), false);

  const usedAt = Date.UTC(2026, 11, 20, 8, 30, 0);
  assert.equal(tokenUsageText({ used_by_server_id: 'srv-1', used_at: usedAt }), '服务器 srv-1');
  assert.equal(tokenUsageText({ used_at: usedAt }), formatTime(usedAt));
  assert.equal(tokenUsageText({}), '—');
  assert.equal(tokenUsageText(null), '—');
});

test('copyText uses clipboard when secure and falls back to execCommand otherwise', async () => {
  const saved = {
    window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
    navigator: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
  };
  const define = (key, value) => Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  try {
    const wrote = [];
    define('window', { isSecureContext: true });
    define('navigator', {
      clipboard: {
        async writeText(text) {
          wrote.push(text);
        },
      },
    });
    assert.equal(await copyText('clipboard-text'), true);
    assert.deepEqual(wrote, ['clipboard-text']);

    const body = new FakeElement('body');
    const created = [];
    const commands = [];
    define('window', { isSecureContext: false });
    define('navigator', {});
    define('document', {
      body,
      createElement(tag) {
        const el = new FakeElement(tag);
        created.push(el);
        return el;
      },
      execCommand(command) {
        commands.push(command);
        return true;
      },
    });
    assert.equal(await copyText('fallback-text'), true);
    assert.equal(created.length, 1);
    assert.equal(created[0].tagName, 'TEXTAREA');
    assert.equal(created[0].value, 'fallback-text');
    assert.equal(created[0].selected, true);
    assert.deepEqual(commands, ['copy']);
    assert.equal(body.childNodes.length, 0, 'temporary textarea should be removed');

    define('document', {
      body,
      createElement(tag) {
        return new FakeElement(tag);
      },
      execCommand() {
        return false;
      },
    });
    assert.equal(await copyText('copy-fails'), false);
    assert.equal(body.childNodes.length, 0, 'temporary textarea should be removed on failure');
  } finally {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  }
});

const PAGES = [
  {
    name: 'servers',
    page: '../src/pages/servers.js',
    cardTitle: '注册 Token 与接入',
    issuedTitle: '一次性注册 Token',
    issuedDescription: '创建于',
    commandLabel: '安装命令（在目标 Linux 主机以 root 执行）',
    hint: '若尚未构建 agent 下载产物，安装脚本中的下载路由会返回 404 DOWNLOAD_NOT_BUILT；请先在 center 侧执行 make center。',
    ctx: { isCurrent: () => true },
  },
  {
    name: 'settings',
    page: '../src/pages/settings.js',
    cardTitle: '注册 Token 与安装命令',
    issuedTitle: '一次性注册 Token 与安装命令',
    issuedDescription: '创建于',
    commandLabel: '完整安装命令（在目标 Linux 主机以 root 执行）',
    hint: '命令通过 center 的 /install.sh 下载对应架构 agent 并注册；若尚未构建下载产物会返回 404 DOWNLOAD_NOT_BUILT，请先在 center 侧执行 make center。',
    ctx: { isCurrent: () => true },
  },
];

for (const spec of PAGES) {
  test(`${spec.name} page renders, creates, copies, and revokes enrollment tokens`, async () => {
    const harness = createHarness();
    try {
      const page = await import(spec.page);
      page.render(harness.container, spec.ctx);
      await flushPromises();

      // Initial token table: active tokens are revokable, used tokens are not.
      assert.ok(harness.container.textContent.includes(spec.cardTitle), 'card title should render');
      const initialText = harness.container.textContent;
      assert.ok(initialText.includes('tok-used'));
      assert.ok(initialText.includes('已使用'));
      assert.ok(initialText.includes('服务器 srv-1'));
      assert.ok(initialText.includes('tok-active'));
      assert.ok(initialText.includes('有效'));
      const neverRow = findAll(
        harness.container,
        (el) => el.tagName === 'TR' && el.textContent.includes('tok-never'),
      )[0];
      assert.ok(neverRow, 'never-expiring token row should render');
      const neverCells = findAll(neverRow, (el) => el.tagName === 'TD');
      assert.equal(neverCells[1].textContent.trim(), '有效');
      assert.equal(neverCells[4].textContent.trim(), '永不过期');
      assert.ok(!neverCells[4].textContent.includes('—'), 'never-expiring expiry must not show a dash');
      const initialRevokeButtons = findAll(
        harness.container,
        (el) => el.tagName === 'BUTTON' && el.textContent.trim() === '吊销',
      );
      assert.equal(initialRevokeButtons.length, 2, 'only active tokens should have a revoke button');

      // Default tab hides revoked tokens; the revoked tab shows only them.
      assert.ok(!initialText.includes('tok-revoked'), 'revoked tokens must stay off the default tab');
      const unrevokedTab = findButton(harness.container, '未吊销');
      const revokedTab = findButton(harness.container, '已吊销');
      assert.equal(unrevokedTab.getAttribute('aria-selected'), 'true');
      assert.equal(revokedTab.getAttribute('aria-selected'), 'false');
      await revokedTab.click();
      const revokedText = harness.container.textContent;
      assert.ok(revokedText.includes('tok-revoked'), 'revoked tab should show revoked tokens');
      assert.ok(!revokedText.includes('tok-used'), 'revoked tab should hide non-revoked tokens');
      assert.ok(!revokedText.includes('tok-active'));
      assert.ok(!revokedText.includes('tok-never'));
      const initialRevokedRow = findAll(
        harness.container,
        (el) => el.tagName === 'TR' && el.textContent.includes('tok-revoked'),
      )[0];
      assert.ok(initialRevokedRow, 'revoked token row should render on the revoked tab');
      assert.equal(
        findAll(initialRevokedRow, (el) => el.tagName === 'TD')[1].textContent.trim(),
        '已吊销',
      );
      assert.ok(
        !findAll(initialRevokedRow, (el) => el.tagName === 'BUTTON').some(
          (el) => el.textContent.trim() === '吊销',
        ),
        'revoked token must not have a revoke button',
      );
      await findButton(harness.container, '未吊销').click();
      assert.ok(harness.container.textContent.includes('tok-active'));
      assert.ok(!harness.container.textContent.includes('tok-revoked'));
      assert.equal(findButton(harness.container, '未吊销').getAttribute('aria-selected'), 'true');

      // Default TTL is 24h; creating a token renders the one-time plaintext
      // token, the installation command, and copy buttons.
      const createButton = findButton(harness.container, '创建注册 Token');
      await createButton.click();
      await flushPromises();
      const post = harness.requests.find(
        (req) => req.method === 'POST' && req.path === '/api/enrollment-tokens',
      );
      assert.deepEqual(post.body, { ttl_seconds: 86400 });

      const afterCreateText = harness.container.textContent;
      assert.ok(afterCreateText.includes(spec.issuedTitle), 'issued title should render');
      assert.ok(afterCreateText.includes(spec.issuedDescription));
      assert.ok(afterCreateText.includes('secret-token'), 'one-time plaintext token should render');
      assert.ok(afterCreateText.includes(spec.commandLabel));
      assert.ok(afterCreateText.includes(spec.hint));
      const expectedCommand =
        "curl -fsSL 'https://center.example/install.sh' | sudo sh -s -- --center-url 'https://center.example' --token 'secret-token'";
      assert.ok(afterCreateText.includes(expectedCommand), 'install command should render');

      // Copy token button uses clipboard and resets its label after 1.5s.
      const copyTokenButton = findButton(harness.container, '复制 Token');
      await copyTokenButton.click();
      assert.deepEqual(harness.clipboardWrites, ['secret-token']);
      assert.equal(copyTokenButton.textContent, '已复制');
      assert.equal(harness.timeouts.at(-1).delay, 1500);
      harness.timeouts.at(-1).fn();
      assert.equal(copyTokenButton.textContent, '复制 Token');

      // Copy command button copies the generated install command.
      const copyCommandButton = findButton(harness.container, '复制命令');
      await copyCommandButton.click();
      assert.equal(harness.clipboardWrites.at(-1), expectedCommand);
      assert.equal(copyCommandButton.textContent, '已复制');
      harness.timeouts.at(-1).fn();
      assert.equal(copyCommandButton.textContent, '复制命令');

      // Choosing 永不过期 sends ttl_seconds: 0 and displays the never-expiring
      // state in the issued summary and token list.
      const ttlSelect = findAll(
        harness.container,
        (el) =>
          el.tagName === 'SELECT' &&
          findAll(el, (opt) => opt.tagName === 'OPTION').some((opt) => opt.value === '0'),
      )[0];
      assert.ok(ttlSelect, 'TTL select should render');
      assert.ok(
        findAll(ttlSelect, (el) => el.tagName === 'OPTION').some(
          (el) => el.value === '0' && el.textContent.trim() === '永不过期',
        ),
        '永不过期 option should exist',
      );
      ttlSelect.value = '0';
      await createButton.click();
      await flushPromises();
      const posts = harness.requests.filter(
        (req) => req.method === 'POST' && req.path === '/api/enrollment-tokens',
      );
      assert.deepEqual(posts.at(-1).body, { ttl_seconds: 0 });
      const issuedSlot = findAll(harness.container, (el) => el.className === 'token-issued')[0];
      assert.ok(issuedSlot, 'issued summary should render');
      assert.ok(issuedSlot.textContent.includes('永不过期'), 'issued summary should show 永不过期');
      assert.ok(!issuedSlot.textContent.includes('到期（'), 'issued summary must not treat 0 as a date');
      const issuedNeverRow = findAll(
        harness.container,
        (el) => el.tagName === 'TR' && el.textContent.includes('tok-never-issued'),
      )[0];
      assert.ok(issuedNeverRow, 'issued never-expiring token should appear in the list');
      assert.equal(
        findAll(issuedNeverRow, (el) => el.tagName === 'TD')[4].textContent.trim(),
        '永不过期',
      );

      // Revoking asks for confirmation; cancelling sends no DELETE request.
      const activeRevoke = findAll(
        harness.container,
        (el) =>
          el.tagName === 'BUTTON' &&
          el.textContent.trim() === '吊销' &&
          el.parentNode.parentNode.textContent.includes('tok-active'),
      )[0];
      assert.ok(activeRevoke, 'active token should have a revoke button');
      const deleteCountBefore = harness.requests.filter((req) => req.method === 'DELETE').length;
      harness.setConfirm(false);
      await activeRevoke.click();
      await flushPromises();
      assert.equal(
        harness.requests.filter((req) => req.method === 'DELETE').length,
        deleteCountBefore,
        'cancelled confirmation must not revoke',
      );
      assert.equal(harness.confirmations.at(-1), '确定吊销该注册 Token？未使用的 Token 将立即失效。');

      harness.setConfirm(true);
      await activeRevoke.click();
      await flushPromises();
      const deletes = harness.requests.filter((req) => req.method === 'DELETE');
      assert.equal(deletes.length, deleteCountBefore + 1);
      assert.equal(deletes.at(-1).path, '/api/enrollment-tokens/tok-active');
      assert.ok(
        !findAll(
          harness.container,
          (el) => el.tagName === 'TR' && el.textContent.includes('tok-active'),
        ).length,
        'revoked token should leave the default tab',
      );
      await findButton(harness.container, '已吊销').click();
      const revokedAfterDelete = findAll(
        harness.container,
        (el) => el.tagName === 'TR' && el.textContent.includes('tok-active'),
      )[0];
      assert.ok(revokedAfterDelete, 'revoked token should move to the revoked tab');
      assert.equal(
        findAll(revokedAfterDelete, (el) => el.tagName === 'TD')[1].textContent.trim(),
        '已吊销',
      );
      assert.ok(
        harness.container.textContent.includes('tok-revoked'),
        'previously revoked tokens should still be listed',
      );
    } finally {
      harness.restore();
    }
  });
}

test('token tabs show distinct empty states', async () => {
  const harness = createHarness({ tokens: [] });
  try {
    const { createEnrollmentTokensCard } = await import('../src/components/enrollmentTokens.js');
    const card = createEnrollmentTokensCard({
      title: '注册 Token',
      description: '测试',
      issuedTitle: '一次性注册 Token',
      issuedCommandLabel: '安装命令',
      issuedHint: '提示',
      isActive: () => true,
    });
    harness.container.appendChild(card.element);
    await card.loadTokens();
    await flushPromises();

    assert.ok(harness.container.textContent.includes('还没有注册 Token'));
    assert.ok(!harness.container.textContent.includes('还没有已吊销的 Token'));
    await findButton(harness.container, '已吊销').click();
    assert.ok(harness.container.textContent.includes('还没有已吊销的 Token'));
    assert.ok(!harness.container.textContent.includes('还没有注册 Token'));
  } finally {
    harness.restore();
  }
});
