import assert from 'node:assert/strict';
import test from 'node:test';

import {
  FakeElement,
  FakeNode,
  byId,
  closestForm,
  createFakeDocument,
  fakeResponse,
  findAll,
  findButton,
  flushPromises,
  installGlobals,
} from './helpers/fakeDom.mjs';

function normalizeLLM(llm) {
  const baseUrl = llm.base_url || '';
  const model = llm.model || '';
  const apiKeyConfigured = Boolean(llm._apiKeyConfigured);
  return {
    base_url: baseUrl,
    model,
    timeout_seconds: llm.timeout_seconds || 30,
    configured: Boolean(baseUrl && model),
    api_key_configured: apiKeyConfigured,
    api_key_masked: apiKeyConfigured ? '****1234' : '',
  };
}

function createHarness(initialLLM = {}) {
  const requests = [];
  let settings = {
    retention_days: 30,
    global_whitelist: [],
    llm: normalizeLLM({ timeout_seconds: 30, ...initialLLM }),
  };
  let modelsResponse = { status: 200, body: { models: ['deepseek-chat', 'deepseek-reasoner'] } };

  const document = createFakeDocument();

  const window = {
    confirm() {
      return true;
    },
    sessionStorage: {
      setItem() {},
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
      return fakeResponse(200, settings);
    }
    if (method === 'GET' && path === '/api/enrollment-tokens') {
      return fakeResponse(200, { tokens: [] });
    }
    if (method === 'PUT' && path === '/api/settings') {
      const update = body || {};
      if (update.llm) {
        const prev = settings.llm;
        const next = { ...prev, ...update.llm };
        next._apiKeyConfigured = Boolean(update.llm.api_key) || Boolean(prev._apiKeyConfigured);
        settings = { ...settings, llm: normalizeLLM(next) };
      }
      if (update.clear_api_key) {
        settings = {
          ...settings,
          llm: normalizeLLM({ ...settings.llm, _apiKeyConfigured: false }),
        };
      }
      if (update.retention_days !== undefined) {
        settings = { ...settings, retention_days: update.retention_days };
      }
      if (update.global_whitelist !== undefined) {
        settings = { ...settings, global_whitelist: update.global_whitelist };
      }
      return fakeResponse(200, settings);
    }
    if (method === 'POST' && path === '/api/auth/password') {
      if (body && body.current_password === 'wrong-password') {
        return fakeResponse(400, {
          error: { code: 'CURRENT_PASSWORD_INVALID', message: 'current password is invalid' },
        });
      }
      return fakeResponse(200, {});
    }
    if (method === 'POST' && path === '/api/settings/llm/models') {
      return fakeResponse(modelsResponse.status, modelsResponse.body);
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  }

  const restore = installGlobals({
    window,
    document,
    Node: FakeNode,
    fetch: fetchImpl,
  });

  const container = new FakeElement('div');
  document.body.appendChild(container);

  return {
    container,
    requests,
    setModelsResponse(status, body) {
      modelsResponse = { status, body };
    },
    restore,
  };
}

async function renderSettings(harness, ctx = {}) {
  const page = await import('../src/pages/settings.js');
  page.render(harness.container, { isCurrent: () => true, ...ctx });
  await flushPromises();
}

test('settings general card validates whitelist preview and saves retention and whitelist', async () => {
  const harness = createHarness();
  try {
    await renderSettings(harness);
    const retentionInput = byId(harness.container, 'settings-retention-days');
    const whitelistInput = byId(harness.container, 'settings-global-whitelist');
    assert.equal(retentionInput.value, '30');
    assert.equal(whitelistInput.value, '');

    whitelistInput.value = '10.0.0.0/8\nnot-an-ip';
    await whitelistInput.dispatch('input');
    assert.match(harness.container.textContent, /已识别 1 条有效条目，另有 1 行无效/);
    await closestForm(findButton(harness.container, '保存通用设置')).dispatch('submit');
    await flushPromises();
    assert.equal(
      harness.requests.filter((req) => req.method === 'PUT' && req.path === '/api/settings').length,
      0,
      'invalid whitelist should not call backend',
    );

    whitelistInput.value = '# allowlist\n10.0.0.0/8\n203.0.113.5';
    retentionInput.value = '45';
    await whitelistInput.dispatch('input');
    await closestForm(findButton(harness.container, '保存通用设置')).dispatch('submit');
    await flushPromises();
    const put = harness.requests.filter((req) => req.method === 'PUT' && req.path === '/api/settings').at(-1);
    assert.deepEqual(put.body, {
      retention_days: 45,
      global_whitelist: ['10.0.0.0/8', '203.0.113.5'],
    });
    assert.match(harness.container.textContent, /通用设置已保存/);
  } finally {
    harness.restore();
  }
});

test('settings password card validates input, reports API errors, and clears session on success', async () => {
  const harness = createHarness();
  let cleared = 0;
  const navigated = [];
  try {
    await renderSettings(harness, {
      clearSession() {
        cleared += 1;
      },
      navigate(hash) {
        navigated.push(hash);
      },
    });
    const submitForm = () => closestForm(findButton(harness.container, '修改密码')).dispatch('submit');

    await submitForm();
    assert.match(harness.container.textContent, /请输入当前密码/);

    byId(harness.container, 'password-current').value = 'wrong-password';
    byId(harness.container, 'password-new').value = 'new-password-1';
    byId(harness.container, 'password-confirm').value = 'new-password-1';
    await submitForm();
    await flushPromises();
    assert.match(harness.container.textContent, /当前密码不正确，请重新输入（CURRENT_PASSWORD_INVALID）/);
    assert.equal(navigated.length, 0);

    byId(harness.container, 'password-current').value = 'old-password';
    byId(harness.container, 'password-new').value = 'new-password-1';
    byId(harness.container, 'password-confirm').value = 'new-password-1';
    await submitForm();
    await flushPromises();
    assert.equal(cleared, 1);
    assert.deepEqual(navigated, ['#/login']);
    assert.equal(byId(harness.container, 'password-current').value, '');
    assert.equal(byId(harness.container, 'password-new').value, '');
    assert.equal(byId(harness.container, 'password-confirm').value, '');
  } finally {
    harness.restore();
  }
});

test('settings LLM card hides Base URL for built-in providers and shows it for custom', async () => {
  const harness = createHarness();
  try {
    await renderSettings(harness);

    let providerSelect = byId(harness.container, 'llm-provider');
    assert.equal(providerSelect.value, 'openai');
    assert.equal(byId(harness.container, 'llm-base-url-field').hidden, true);

    // Selecting DeepSeek keeps Base URL hidden; saving sends its fixed URL.
    providerSelect.value = 'deepseek';
    await providerSelect.dispatch('change');
    assert.equal(byId(harness.container, 'llm-base-url-field').hidden, true);
    assert.match(harness.container.textContent, /https:\/\/api\.deepseek\.com\/v1/);
    byId(harness.container, 'llm-model').value = 'deepseek-chat';
    byId(harness.container, 'llm-timeout').value = '45';
    await closestForm(findButton(harness.container, '保存 LLM 配置')).dispatch('submit');
    await flushPromises();

    let put = harness.requests.filter((req) => req.method === 'PUT' && req.path === '/api/settings').at(-1);
    assert.deepEqual(put.body, {
      llm: {
        base_url: 'https://api.deepseek.com/v1',
        model: 'deepseek-chat',
        timeout_seconds: 45,
      },
    });

    // Re-rendered config still recognizes DeepSeek and keeps Base URL hidden.
    providerSelect = byId(harness.container, 'llm-provider');
    assert.equal(providerSelect.value, 'deepseek');
    assert.equal(byId(harness.container, 'llm-base-url-field').hidden, true);

    // Selecting custom reveals the editable Base URL and saves the typed URL.
    providerSelect.value = 'custom';
    await providerSelect.dispatch('change');
    const baseUrlField = byId(harness.container, 'llm-base-url-field');
    assert.equal(baseUrlField.hidden, false);
    const baseUrlInput = byId(harness.container, 'llm-base-url');
    baseUrlInput.value = 'https://my.example.com/v1';
    await closestForm(findButton(harness.container, '保存 LLM 配置')).dispatch('submit');
    await flushPromises();

    put = harness.requests.filter((req) => req.method === 'PUT' && req.path === '/api/settings').at(-1);
    assert.equal(put.body.llm.base_url, 'https://my.example.com/v1');
    assert.equal(put.body.llm.model, 'deepseek-chat');
    assert.equal(byId(harness.container, 'llm-provider').value, 'custom');
    assert.equal(byId(harness.container, 'llm-base-url-field').hidden, false);
  } finally {
    harness.restore();
  }
});

test('settings LLM card requires re-entering API key after switching provider or base URL', async () => {
  const harness = createHarness({
    base_url: 'https://api.openai.com/v1/',
    model: 'gpt-4o-mini',
    _apiKeyConfigured: true,
  });
  try {
    await renderSettings(harness);
    const apiKeyInput = byId(harness.container, 'llm-api-key');
    let providerSelect = byId(harness.container, 'llm-provider');
    assert.equal(providerSelect.value, 'openai');
    assert.equal(apiKeyInput.getAttribute('placeholder'), '留空表示保持不变');

    // Same provider/base URL may reuse the saved key.
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    let post = harness.requests
      .filter((req) => req.method === 'POST' && req.path === '/api/settings/llm/models')
      .at(-1);
    assert.deepEqual(post.body, {
      provider: 'openai',
      base_url: 'https://api.openai.com/v1',
    });

    // Switching provider asks for a fresh key and blocks a blank-key fetch
    // instead of sending the saved key to the new provider.
    providerSelect.value = 'deepseek';
    await providerSelect.dispatch('change');
    assert.match(apiKeyInput.getAttribute('placeholder'), /重新输入 API Key/);
    assert.match(harness.container.textContent, /不会复用已保存的 Key/);
    const before = harness.requests.length;
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    assert.equal(harness.requests.length, before, 'blank key after provider switch should not call backend');
    assert.ok(
      findAll(harness.container, (el) => el.getAttribute('role') === 'alert').some((el) =>
        el.textContent.includes('请重新输入 API Key'),
      ),
    );

    // Entering a key allows the fetch and forwards it explicitly.
    apiKeyInput.value = 'sk-new-key';
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    post = harness.requests
      .filter((req) => req.method === 'POST' && req.path === '/api/settings/llm/models')
      .at(-1);
    assert.deepEqual(post.body, {
      provider: 'deepseek',
      base_url: 'https://api.deepseek.com/v1',
      api_key: 'sk-new-key',
    });

    // Returning to the saved base URL restores saved-key reuse, while editing
    // a custom URL away from it requires re-entering the key again.
    apiKeyInput.value = '';
    providerSelect.value = 'custom';
    await providerSelect.dispatch('change');
    const baseUrlInput = byId(harness.container, 'llm-base-url');
    baseUrlInput.value = 'https://api.openai.com/v1';
    await baseUrlInput.dispatch('input');
    assert.equal(apiKeyInput.getAttribute('placeholder'), '留空表示保持不变');
    baseUrlInput.value = 'https://evil.example/v1';
    await baseUrlInput.dispatch('input');
    assert.match(apiKeyInput.getAttribute('placeholder'), /重新输入 API Key/);
  } finally {
    harness.restore();
  }
});

test('settings LLM card prefills custom for unknown saved base URLs', async () => {
  const harness = createHarness({
    base_url: 'https://internal-llm.example/v1/',
    model: 'internal-model',
    _apiKeyConfigured: true,
  });
  try {
    await renderSettings(harness);
    const providerSelect = byId(harness.container, 'llm-provider');
    assert.equal(providerSelect.value, 'custom');
    const baseUrlField = byId(harness.container, 'llm-base-url-field');
    assert.equal(baseUrlField.hidden, false);
    assert.equal(byId(harness.container, 'llm-base-url').value, 'https://internal-llm.example/v1/');
  } finally {
    harness.restore();
  }
});

test('settings LLM card fetches models, selects them, and reports errors inline', async () => {
  const harness = createHarness();
  try {
    await renderSettings(harness);
    let providerSelect = byId(harness.container, 'llm-provider');
    providerSelect.value = 'deepseek';
    await providerSelect.dispatch('change');

    // Fetch models with a blank key (backend reuses any saved key).
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    let post = harness.requests.filter(
      (req) => req.method === 'POST' && req.path === '/api/settings/llm/models',
    ).at(-1);
    assert.deepEqual(post.body, {
      provider: 'deepseek',
      base_url: 'https://api.deepseek.com/v1',
    });
    let modelSelect = byId(harness.container, 'llm-model-select');
    assert.equal(modelSelect.hidden, false);
    const optionValues = findAll(modelSelect, (el) => el.tagName === 'OPTION').map((el) => el.value);
    assert.deepEqual(optionValues, ['', 'deepseek-chat', 'deepseek-reasoner']);
    assert.match(harness.container.textContent, /已获取 2 个模型/);

    // Choosing a model fills the editable Model input.
    modelSelect.value = 'deepseek-reasoner';
    await modelSelect.dispatch('change');
    assert.equal(byId(harness.container, 'llm-model').value, 'deepseek-reasoner');

    // A typed API key is forwarded for the model fetch.
    byId(harness.container, 'llm-api-key').value = ' sk-typed-key ';
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    post = harness.requests.filter(
      (req) => req.method === 'POST' && req.path === '/api/settings/llm/models',
    ).at(-1);
    assert.deepEqual(post.body, {
      provider: 'deepseek',
      base_url: 'https://api.deepseek.com/v1',
      api_key: 'sk-typed-key',
    });

    // Backend errors render an inline alert instead of crashing the page.
    harness.setModelsResponse(502, {
      error: { code: 'LLM_ERROR', message: 'LLM model list request failed: HTTP 401' },
    });
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    const alerts = findAll(harness.container, (el) => el.getAttribute('role') === 'alert');
    assert.ok(alerts.length > 0, 'expected inline error alert');
    assert.ok(alerts.some((el) => el.textContent.includes('LLM_ERROR')));
    modelSelect = byId(harness.container, 'llm-model-select');
    assert.equal(modelSelect.hidden, true);

    // Custom provider with an empty Base URL reports a validation error locally.
    providerSelect = byId(harness.container, 'llm-provider');
    providerSelect.value = 'custom';
    await providerSelect.dispatch('change');
    const before = harness.requests.length;
    await findButton(harness.container, '获取模型').click();
    await flushPromises();
    assert.equal(harness.requests.length, before, 'invalid custom URL should not call backend');
    assert.ok(
      findAll(harness.container, (el) => el.getAttribute('role') === 'alert').some((el) =>
        el.textContent.includes('Base URL 不能为空'),
      ),
    );
  } finally {
    harness.restore();
  }
});
