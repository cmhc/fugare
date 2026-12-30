import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  AI_ERROR_MESSAGES,
  buildRuleDiff,
  draftStatusTone,
  formatEvidenceSample,
  formatReplaySummary,
  formatRuleField,
  formatRuleJson,
  formatSampleFields,
  formatToolArguments,
  formatToolName,
  llmConfigured,
  MAX_SAMPLE_LOG_LINES,
  normalizeChatResult,
  normalizeReplayResult,
  parseSampleLogs,
  summarizeReplayResult,
  summarizeRuleDiff,
  aiErrorCopy,
  aiErrorText,
} from '../src/lib/ai.js';

const T = Date.UTC(2026, 11, 21, 2, 24, 0); // 2026-12-21 02:24:00 UTC

const SAMPLE_RULE = Object.freeze({
  id: 'rule-ssh-bruteforce',
  name: 'SSH 暴力破解',
  enabled: true,
  version: 2,
  parser: 'sshd',
  conditions: [
    { field: 'user', operator: 'eq', value: 'root' },
    { field: 'result', operator: 'in', value: 'failed,invalid_user' },
  ],
  threshold: 5,
  window_seconds: 60,
  ban_seconds: 3600,
  scope: 'global',
  max_bans_per_minute: 10,
});

test('AI error copy covers LLM_NOT_CONFIGURED and AGENT_OFFLINE', () => {
  assert.match(AI_ERROR_MESSAGES.LLM_NOT_CONFIGURED, /未配置 LLM/);
  assert.match(AI_ERROR_MESSAGES.LLM_NOT_CONFIGURED, /其他功能不受影响/);
  assert.match(AI_ERROR_MESSAGES.AGENT_OFFLINE, /离线/);
  assert.match(AI_ERROR_MESSAGES.AGENT_OFFLINE, /样本日志/);

  assert.equal(aiErrorCopy('LLM_NOT_CONFIGURED'), AI_ERROR_MESSAGES.LLM_NOT_CONFIGURED);
  assert.equal(aiErrorCopy('AGENT_OFFLINE'), AI_ERROR_MESSAGES.AGENT_OFFLINE);
  assert.equal(aiErrorCopy('', '回退文案'), '回退文案');
  assert.equal(aiErrorCopy('SOMETHING_NEW', '服务器说明'), '服务器说明');
  assert.equal(aiErrorCopy('SOMETHING_NEW'), 'SOMETHING_NEW');

  const notConfigured = aiErrorText({ code: 'LLM_NOT_CONFIGURED', message: 'LLM is not configured' });
  assert.match(notConfigured, /尚未配置 LLM/);
  assert.match(notConfigured, /LLM_NOT_CONFIGURED/);

  const offline = aiErrorText({ code: 'AGENT_OFFLINE', message: 'agent offline' });
  assert.match(offline, /离线/);
  assert.match(offline, /AGENT_OFFLINE/);

  assert.match(aiErrorText('AGENT_OFFLINE'), /离线/);
  assert.match(aiErrorText('AGENT_OFFLINE'), /AGENT_OFFLINE/);
  assert.equal(aiErrorText(new Error('boom')), 'boom');
  assert.equal(aiErrorText(null), '操作失败');

  assert.equal(llmConfigured({ llm: { configured: true } }), true);
  assert.equal(llmConfigured({ llm: { configured: false } }), false);
  assert.equal(llmConfigured({}), false);
  assert.equal(llmConfigured(null), false);

  assert.equal(draftStatusTone('pending'), 'warn');
  assert.equal(draftStatusTone('approved'), 'success');
  assert.equal(draftStatusTone('rejected'), 'muted');
});

test('formatRuleField displays every structured draft rule field', () => {
  assert.equal(formatRuleField('id', SAMPLE_RULE.id), 'rule-ssh-bruteforce');
  assert.equal(formatRuleField('name', SAMPLE_RULE.name), 'SSH 暴力破解');
  assert.equal(formatRuleField('enabled', true), '启用');
  assert.equal(formatRuleField('enabled', false), '停用');
  assert.equal(formatRuleField('version', 2), 'v2');
  assert.equal(formatRuleField('parser', 'sshd'), 'sshd（SSH 登录日志）');
  assert.equal(formatRuleField('parser', 'nginx'), 'nginx（Nginx 访问日志）');
  assert.equal(formatRuleField('scope', 'local'), '本机（local）');
  assert.equal(formatRuleField('scope', 'global'), '全局（global）');
  assert.equal(
    formatRuleField('conditions', SAMPLE_RULE.conditions),
    'user eq root；result in failed,invalid_user',
  );
  assert.equal(formatRuleField('threshold', 5), '5 次');
  assert.equal(formatRuleField('window_seconds', 60), '1 分钟（60 秒）');
  assert.equal(formatRuleField('ban_seconds', 3600), '1 小时（3600 秒）');
  assert.equal(formatRuleField('max_bans_per_minute', 10), '10 次/分钟');

  // Empty/invalid values fall back to a dash instead of throwing.
  assert.equal(formatRuleField('conditions', []), '—');
  assert.equal(formatRuleField('threshold', null), '—');
  assert.equal(formatRuleField('name', ''), '—');
  assert.equal(formatRuleField('parser', undefined), '—');
  assert.equal(formatRuleField('unknown', null), '—');
  assert.equal(formatRuleField('unknown', { a: 1 }), '{"a":1}');
});

test('buildRuleDiff marks new rules and changed existing fields', () => {
  const newDiff = buildRuleDiff(SAMPLE_RULE, null);
  assert.equal(newDiff.isNew, true);
  assert.equal(newDiff.status, 'new');
  assert.equal(newDiff.changedCount, newDiff.rows.length);
  assert.equal(newDiff.rows.length, 11);
  assert.ok(newDiff.rows.every((row) => row.change === 'new' && row.changed));
  const conditionRow = newDiff.rows.find((row) => row.key === 'conditions');
  assert.equal(conditionRow.afterText, 'user eq root；result in failed,invalid_user');
  const thresholdRow = newDiff.rows.find((row) => row.key === 'threshold');
  assert.equal(thresholdRow.beforeText, '—');
  assert.equal(thresholdRow.afterText, '5 次');
  assert.match(summarizeRuleDiff(newDiff), /新建规则草案/);

  const existing = {
    ...SAMPLE_RULE,
    threshold: 3,
    scope: 'local',
    conditions: [
      { field: 'user', operator: 'eq', value: 'admin' },
      { field: 'result', operator: 'in', value: 'failed,invalid_user' },
    ],
  };
  const changedDiff = buildRuleDiff(SAMPLE_RULE, existing);
  assert.equal(changedDiff.isNew, false);
  assert.equal(changedDiff.status, 'changed');
  assert.deepEqual(
    changedDiff.changedRows.map((row) => row.key).sort(),
    ['conditions', 'scope', 'threshold'],
  );
  assert.equal(changedDiff.changedCount, 3);

  const scopeRow = changedDiff.rows.find((row) => row.key === 'scope');
  assert.equal(scopeRow.changed, true);
  assert.equal(scopeRow.change, 'changed');
  assert.equal(scopeRow.beforeText, '本机（local）');
  assert.equal(scopeRow.afterText, '全局（global）');

  const thresholdRow2 = changedDiff.rows.find((row) => row.key === 'threshold');
  assert.equal(thresholdRow2.beforeText, '3 次');
  assert.equal(thresholdRow2.afterText, '5 次');

  const nameRow = changedDiff.rows.find((row) => row.key === 'name');
  assert.equal(nameRow.changed, false);
  assert.equal(nameRow.change, 'unchanged');
  assert.match(summarizeRuleDiff(changedDiff), /修改 3 个字段/);
  assert.match(summarizeRuleDiff(changedDiff), /作用域/);

  // Identical rules (even with condition object keys in another order) are unchanged.
  const reordered = {
    ...SAMPLE_RULE,
    conditions: SAMPLE_RULE.conditions.map((condition) => ({
      value: condition.value,
      operator: condition.operator,
      field: condition.field,
    })),
  };
  const sameDiff = buildRuleDiff(SAMPLE_RULE, reordered);
  assert.equal(sameDiff.status, 'unchanged');
  assert.equal(sameDiff.changedCount, 0);
  assert.equal(summarizeRuleDiff(sameDiff), '与现有规则完全一致');

  assert.equal(summarizeRuleDiff(null), '无规则内容');
});

test('formatRuleJson pretty-prints rule JSON', () => {
  const text = formatRuleJson(SAMPLE_RULE);
  assert.match(text, /\n  "id": "rule-ssh-bruteforce"/);
  assert.deepEqual(JSON.parse(text), SAMPLE_RULE);
  assert.equal(formatRuleJson(null), '{}');
});

test('replay summary and samples display scanned lines, matches, IPs and samples', () => {
  const replay = {
    scanned_lines: 120,
    match_count: 3,
    sample_ips: ['203.0.113.9', '198.51.100.7'],
    samples: [
      {
        ts: T,
        line: 'Failed password for root from 203.0.113.9 port 2222 ssh2',
        fields: { user: 'root', ip: '203.0.113.9' },
      },
    ],
  };

  const normalized = normalizeReplayResult(replay);
  assert.equal(normalized.scannedLines, 120);
  assert.equal(normalized.matchCount, 3);
  assert.deepEqual(normalized.sampleIps, ['203.0.113.9', '198.51.100.7']);
  assert.equal(normalized.samples.length, 1);

  const summary = summarizeReplayResult(replay);
  assert.equal(summary.scannedLines, 120);
  assert.equal(summary.matchCount, 3);
  assert.equal(summary.hasMatches, true);
  assert.equal(summary.matchRateText, '2.5%');
  assert.equal(summary.headline, '扫描 120 行，命中 3 条');
  assert.equal(summary.detail, '命中率 2.5% · 样本 IP 2 个 · 样本 1 条');
  assert.equal(summary.sampleIpText, '203.0.113.9, 198.51.100.7');

  const text = formatReplaySummary(replay);
  assert.match(text, /扫描 120 行，命中 3 条/);
  assert.match(text, /命中率 2\.5%/);
  assert.match(text, /203\.0\.113\.9, 198\.51\.100\.7/);

  const zero = summarizeReplayResult({ scanned_lines: 0, match_count: 0, sample_ips: [], samples: [] });
  assert.equal(zero.hasMatches, false);
  assert.equal(zero.matchRateText, '—');
  assert.equal(zero.headline, '扫描 0 行，命中 0 条');
  assert.equal(zero.sampleIpText, '无');
  assert.equal(formatReplaySummary({}), '扫描 0 行，命中 0 条（命中率 —）；样本 IP：无');

  const messy = normalizeReplayResult({
    scanned_lines: -5,
    match_count: 'x',
    sample_ips: ['203.0.113.9', '', null, 42],
    samples: 'not-an-array',
  });
  assert.equal(messy.scannedLines, 0);
  assert.equal(messy.matchCount, 0);
  assert.deepEqual(messy.sampleIps, ['203.0.113.9']);
  assert.deepEqual(messy.samples, []);
  assert.equal(normalizeReplayResult(null).replayedAt, 0);

  const fieldsText = formatSampleFields({ user: 'root', ip: '203.0.113.9', empty: '' });
  assert.equal(fieldsText, 'user=root · ip=203.0.113.9');
  assert.equal(formatSampleFields(null), '—');
  assert.equal(formatSampleFields({}), '—');
  assert.equal(formatSampleFields(['root']), '—');

  const sample = formatEvidenceSample({
    ts: T,
    line: 'Failed password for root',
    fields: { user: 'root' },
  });
  assert.equal(sample.ts, T);
  assert.equal(sample.timeText, formatEvidenceSample({ ts: T }).timeText);
  assert.equal(sample.lineText, 'Failed password for root');
  assert.equal(sample.fieldsText, 'user=root');

  const emptySample = formatEvidenceSample({ ts: 0, line: '' });
  assert.equal(emptySample.timeText, '—');
  assert.equal(emptySample.lineText, '—');
  assert.equal(emptySample.fieldsText, '—');
});

test('chat result and tool call normalization', () => {
  assert.equal(formatToolName('list_servers'), '查询服务器（list_servers）');
  assert.equal(formatToolName('draft_rule'), '创建规则草案（draft_rule）');
  assert.equal(formatToolName('unknown_tool'), 'unknown_tool');
  assert.equal(formatToolName(''), '未知工具');

  assert.equal(formatToolArguments('{"a":1}'), '{\n  "a": 1\n}');
  assert.equal(formatToolArguments('not json'), 'not json');
  assert.equal(formatToolArguments(''), '');
  assert.equal(formatToolArguments(null), '');
  assert.equal(formatToolArguments({ b: 2 }), '{\n  "b": 2\n}');

  const chat = normalizeChatResult({
    reply: 'Drafted a rule.',
    draft_id: 'draft-1',
    tool_calls: [
      {
        name: 'draft_rule',
        arguments: '{"rule":{"id":"r"}}',
        result_summary: '已创建待审批草案 draft-1',
      },
      { name: 'list_servers', arguments: '', result_summary: null },
      null,
    ],
  });
  assert.equal(chat.reply, 'Drafted a rule.');
  assert.equal(chat.draftId, 'draft-1');
  assert.equal(chat.toolCalls.length, 2);
  assert.equal(chat.toolCalls[0].label, '创建规则草案（draft_rule）');
  assert.match(chat.toolCalls[0].argumentsText, /"id": "r"/);
  assert.equal(chat.toolCalls[0].resultSummary, '已创建待审批草案 draft-1');
  assert.equal(chat.toolCalls[1].resultSummary, '');
  assert.equal(chat.toolCalls[1].argumentsText, '');

  const empty = normalizeChatResult(null);
  assert.equal(empty.reply, '');
  assert.equal(empty.draftId, '');
  assert.deepEqual(empty.toolCalls, []);

  assert.equal(MAX_SAMPLE_LOG_LINES, 5000);
  assert.deepEqual(parseSampleLogs('line one\r\n\n  \nline two\n'), ['line one', 'line two']);
  assert.deepEqual(parseSampleLogs(null), []);
});

test('AI drafts page module exports title and render without chat wiring', async () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const pagePath = path.resolve(testDir, '../src/pages/ai.js');
  const pageSource = await readFile(pagePath, 'utf8');
  const appSource = await readFile(path.resolve(testDir, '../src/app.js'), 'utf8');
  const pageUrl = pathToFileURL(pagePath).href;
  const mod = await import(pageUrl);
  assert.equal(mod.title, 'AI 草案');
  assert.equal(typeof mod.render, 'function');

  // The page no longer owns chat state or calls the legacy non-streaming chat API.
  assert.doesNotMatch(pageSource, /\/api\/ai\/chat/);
  assert.doesNotMatch(pageSource, /chat-log|chat-form|chatInput|normalizeChatResult|sendMessage/);
  assert.match(pageSource, /export const title = 'AI 草案'/);
  assert.match(pageSource, /ctx\.openAssistant\(\)/);
  assert.match(pageSource, /ASSISTANT_DRAFT_CREATED_EVENT/);
  assert.match(pageSource, /ctx\.isCurrent\(\)/);
  assert.match(appSource, /\{ key: 'ai', label: 'AI 草案', hash: '#\/ai' \}/);
});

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
    this.selected = false;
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

function findButton(root, text) {
  const matches = findAll(
    root,
    (el) => el.tagName === 'BUTTON' && el.textContent.trim() === text,
  );
  assert.ok(matches.length > 0, `expected button ${JSON.stringify(text)}`);
  return matches[0];
}

function byAriaLabel(root, label) {
  const matches = findAll(root, (el) => el.getAttribute('aria-label') === label);
  assert.ok(matches.length > 0, `expected element aria-label ${JSON.stringify(label)}`);
  return matches[0];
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
    async text() {
      return text;
    },
    async json() {
      return body;
    },
  };
}

const DRAFT_RULE = {
  id: 'rule-ssh-bruteforce',
  name: 'SSH 暴力破解',
  enabled: true,
  version: 1,
  parser: 'sshd',
  conditions: [{ field: 'result', operator: 'in', value: 'failed,invalid_user' }],
  threshold: 5,
  window_seconds: 60,
  ban_seconds: 3600,
  scope: 'global',
  max_bans_per_minute: 10,
};

function makeDraft(id, status = 'pending', extra = {}) {
  return {
    id,
    status,
    rule: { ...DRAFT_RULE, id: `rule-${id}` },
    created_by: 'admin',
    created_at: T,
    summary: '新建 SSH 暴力破解规则',
    ...extra,
  };
}

function createPageHarness(initialDrafts = []) {
  const requests = [];
  const confirmations = [];
  let drafts = initialDrafts.map((draft) => ({ ...draft }));
  const replayResult = {
    scanned_lines: 120,
    match_count: 3,
    sample_ips: ['203.0.113.9'],
    samples: [{ ts: T, line: 'Failed password for root', fields: { ip: '203.0.113.9' } }],
  };

  async function fetchImpl(url, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const body = options.body ? JSON.parse(options.body) : undefined;
    requests.push({ method, path: url, body });

    if (method === 'GET' && url === '/api/servers') {
      return fakeResponse(200, { servers: [] });
    }
    if (method === 'GET' && url === '/api/rules') {
      return fakeResponse(200, { rules: [] });
    }
    if (method === 'GET' && url.startsWith('/api/ai/drafts')) {
      const query = new URLSearchParams(url.split('?')[1] || '');
      const status = query.get('status');
      const filtered = status ? drafts.filter((draft) => draft.status === status) : drafts;
      return fakeResponse(200, { drafts: filtered });
    }
    let match = /^\/api\/ai\/drafts\/([^/]+)\/replay$/.exec(url);
    if (method === 'POST' && match) {
      return fakeResponse(200, replayResult);
    }
    match = /^\/api\/ai\/drafts\/([^/]+)\/(approve|reject)$/.exec(url);
    if (method === 'POST' && match) {
      const draftId = decodeURIComponent(match[1]);
      const nextStatus = match[2] === 'approve' ? 'approved' : 'rejected';
      drafts = drafts.map((draft) =>
        draft.id === draftId ? { ...draft, status: nextStatus } : draft,
      );
      return fakeResponse(200, { ok: true });
    }
    return fakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  }

  const window = new EventTarget();
  window.confirm = (text) => {
    confirmations.push(text);
    return true;
  };
  const document = {
    body: new FakeElement('body'),
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeText(text);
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
  define('window', window);
  define('document', document);
  define('Node', FakeNode);
  define('fetch', fetchImpl);

  const container = new FakeElement('div');
  document.body.appendChild(container);

  return {
    container,
    requests,
    confirmations,
    window,
    restore() {
      for (const [key, descriptor] of Object.entries(saved)) {
        if (descriptor) Object.defineProperty(globalThis, key, descriptor);
        else delete globalThis[key];
      }
    },
  };
}

test('AI drafts page renders draft list, replay and approve without a chat card', async () => {
  const harness = createPageHarness([makeDraft('draft_1', 'pending')]);
  try {
    const page = await import('../src/pages/ai.js');
    let openedTimes = 0;
    const ctx = {
      isCurrent: () => true,
      openAssistant: () => {
        openedTimes += 1;
        return true;
      },
    };
    page.render(harness.container, ctx);
    await flushPromises();

    // Header/title/nav wording and the global assistant entry point.
    const heading = findAll(harness.container, (el) => el.tagName === 'H1')[0];
    assert.equal(heading.textContent, 'AI 草案');
    assert.doesNotMatch(harness.container.textContent, /只读对话/);
    assert.doesNotMatch(harness.container.textContent, /AI 对话助手/);
    assert.equal(findAll(harness.container, (el) => el.className.includes('chat-')).length, 0);
    assert.doesNotMatch(harness.container.textContent, /发送给 AI 的消息|对话消息/);
    await findButton(harness.container, '打开 AI 助手').click();
    assert.equal(openedTimes, 1);
    assert.equal(
      harness.requests.some((req) => req.path.startsWith('/api/settings')),
      false,
      'draft page should not load LLM settings for a chat card',
    );

    // Draft cards still show diff, replay form and approve/reject actions.
    assert.match(harness.container.textContent, /draft_1/);
    assert.match(harness.container.textContent, /SSH 暴力破解/);
    assert.match(harness.container.textContent, /规则字段/);
    assert.equal(findAll(harness.container, (el) => el.dataset.draftId === 'draft_1').length, 1);

    // Replay posts sample logs and renders the replay result inline.
    const logsInput = byAriaLabel(harness.container, '样本日志');
    logsInput.value = 'Failed password for root from 203.0.113.9 port 2222 ssh2';
    await findButton(harness.container, '开始回放').click();
    await flushPromises();
    const replayRequest = harness.requests.find(
      (req) => req.method === 'POST' && req.path === '/api/ai/drafts/draft_1/replay',
    );
    assert.ok(replayRequest);
    assert.deepEqual(replayRequest.body, {
      sample_logs: ['Failed password for root from 203.0.113.9 port 2222 ssh2'],
    });
    assert.match(harness.container.textContent, /已回放草案 draft_1/);
    assert.match(harness.container.textContent, /回放结果：扫描 120 行，命中 3 条/);

    // Approve posts to the API, reloads drafts/rules and reports success.
    await findButton(harness.container, '批准并启用').click();
    await flushPromises();
    assert.ok(
      harness.requests.some(
        (req) => req.method === 'POST' && req.path === '/api/ai/drafts/draft_1/approve',
      ),
    );
    assert.match(harness.container.textContent, /已批准草案 draft_1/);
    assert.equal(findButtonText(harness.container, '批准并启用'), null);
  } finally {
    harness.restore();
  }
});

function findButtonText(root, text) {
  const matches = findAll(
    root,
    (el) => el.tagName === 'BUTTON' && el.textContent.trim() === text,
  );
  return matches.length ? matches[0] : null;
}

test('AI drafts page rejects a pending draft after confirmation', async () => {
  const harness = createPageHarness([makeDraft('draft_2', 'pending')]);
  try {
    const page = await import('../src/pages/ai.js');
    page.render(harness.container, { isCurrent: () => true, openAssistant: () => true });
    await flushPromises();
    await findButton(harness.container, '拒绝').click();
    await flushPromises();
    assert.ok(harness.confirmations.some((text) => /确定拒绝该草案/.test(text)));
    assert.ok(
      harness.requests.some(
        (req) => req.method === 'POST' && req.path === '/api/ai/drafts/draft_2/reject',
      ),
    );
    assert.match(harness.container.textContent, /已拒绝草案 draft_2/);
  } finally {
    harness.restore();
  }
});
