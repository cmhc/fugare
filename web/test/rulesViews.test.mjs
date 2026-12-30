import assert from 'node:assert/strict';
import test from 'node:test';

import {
  conditionChips,
  editorConditionSummaries,
  optionElement,
  renderHistoryCard,
  renderRulesTable,
} from '../src/components/rulesViews.js';
import { findAll, withFakeDom } from './helpers/fakeDom.mjs';

test('optionElement renders value, selected state and label', async () => {
  await withFakeDom(() => {
    const option = optionElement('in', '属于', true);
    assert.equal(option.tagName, 'OPTION');
    assert.equal(option.value, 'in');
    assert.equal(option.selected, true);
    assert.equal(option.textContent, '属于');
    assert.equal(optionElement('eq', '等于', false).selected, false);
  });
});

test('conditionChips renders a muted dash when empty and formatted chips otherwise', async () => {
  await withFakeDom(() => {
    const empty = conditionChips([]);
    assert.equal(empty.tagName, 'SPAN');
    assert.equal(empty.className, 'muted');
    assert.equal(empty.textContent, '—');
    assert.equal(conditionChips(null).textContent, '—');

    const chips = conditionChips([
      { field: 'result', operator: 'eq', value: 'failed' },
      { field: 'user', operator: 'in', value: 'root,admin' },
    ]);
    assert.equal(chips.className, 'chip-list');
    const items = findAll(chips, (el) => el.tagName === 'SPAN');
    assert.deepEqual(items.map((el) => el.textContent), ['result eq failed', 'user in root,admin']);
    assert.ok(items.every((el) => el.className === 'chip mono'));
  });
});

test('editorConditionSummaries skips blank rows and caps at 16 summaries', () => {
  assert.deepEqual(editorConditionSummaries(null), []);
  assert.deepEqual(
    editorConditionSummaries([
      { field: ' ', operator: 'eq', value: ' ' },
      { field: 'result', operator: 'eq', value: 'failed' },
      null,
      { field: 'user', operator: 'in', value: 'root,admin' },
    ]),
    ['result eq failed', 'user in root,admin'],
  );
  const many = Array.from({ length: 20 }, (_, i) => ({ field: `f${i}`, operator: 'eq', value: 'v' }));
  assert.equal(editorConditionSummaries(many).length, 16);
});

test('renderRulesTable keeps headers, cell text and row actions', async () => {
  await withFakeDom(async () => {
    const events = [];
    const rule = {
      id: 'rule-1',
      name: 'SSH 暴力破解',
      enabled: true,
      parser: 'sshd',
      conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
      threshold: 10,
      window_seconds: 60,
      ban_seconds: 3600,
      scope: 'global',
      max_bans_per_minute: 30,
      version: 3,
    };
    const disabled = { ...rule, id: 'rule-2', name: '', enabled: false, scope: 'local', conditions: [], version: 0 };
    const table = renderRulesTable([rule, disabled], {
      onEdit: (target) => events.push(`edit:${target.id}`),
      onToggle: (target, button) => events.push(`toggle:${target.id}:${button.textContent}`),
      onHistory: (target) => events.push(`history:${target.id}`),
    });

    assert.equal(table.className, 'table-wrap');
    assert.deepEqual(
      findAll(table, (el) => el.tagName === 'TH').map((el) => el.textContent),
      ['名称', '状态', 'Parser', '条件', '阈值 / 窗口', '封禁时长', '作用域', '熔断阈值', '版本', '操作'],
    );
    const rows = findAll(table, (el) => el.tagName === 'TR').slice(1);
    assert.equal(rows.length, 2);
    const firstCells = rows[0].childNodes;
    assert.match(firstCells[0].textContent, /SSH 暴力破解/);
    assert.match(firstCells[0].textContent, /rule-1/);
    assert.equal(firstCells[1].textContent, '已启用');
    assert.equal(firstCells[2].textContent, 'sshd');
    assert.equal(firstCells[3].textContent, 'result eq failed');
    assert.match(firstCells[4].textContent, /10 次 \/ 1 分钟/);
    assert.match(firstCells[4].textContent, /窗口 60 秒/);
    assert.match(firstCells[5].textContent, /1 小时/);
    assert.equal(firstCells[6].textContent, '全局');
    assert.equal(firstCells[7].textContent, '30 次/分钟');
    assert.equal(firstCells[8].textContent, 'v3');
    const secondCells = rows[1].childNodes;
    assert.match(secondCells[0].textContent, /rule-2/);
    assert.equal(secondCells[1].textContent, '已停用');
    assert.equal(secondCells[3].textContent, '—');
    assert.equal(secondCells[6].textContent, '本机');
    assert.equal(secondCells[8].textContent, 'v0');

    const buttons = findAll(rows[0], (el) => el.tagName === 'BUTTON');
    assert.deepEqual(buttons.map((el) => el.textContent), ['编辑', '停用', '版本历史']);
    await buttons[0].click();
    await buttons[1].click();
    await buttons[2].click();
    const link = findAll(rows[0], (el) => el.tagName === 'A')[0];
    await link.click();
    assert.deepEqual(events, [
      'edit:rule-1',
      'toggle:rule-1:停用',
      'history:rule-1',
      'edit:rule-1',
    ]);
    assert.equal(findAll(rows[1], (el) => el.tagName === 'BUTTON')[1].textContent, '启用');
  });
});

test('renderHistoryCard renders loading, error, empty and sorted version states', async () => {
  await withFakeDom(async () => {
    const handlers = {
      refreshed: 0,
      closed: 0,
      onRefresh() {
        this.refreshed += 1;
      },
      onClose() {
        this.closed += 1;
      },
    };

    const loading = renderHistoryCard(
      { ruleId: 'rule-1', name: 'SSH', loading: true, versions: [], error: null },
      handlers,
    );
    assert.match(findAll(loading, (el) => el.tagName === 'H2')[0].textContent, /版本历史 · SSH/);
    assert.match(loading.textContent, /正在加载版本历史…/);
    const loadingButtons = findAll(loading, (el) => el.tagName === 'BUTTON');
    assert.equal(loadingButtons[0].disabled, true);
    await loadingButtons[1].click();
    assert.equal(handlers.closed, 1);

    const failed = renderHistoryCard(
      { ruleId: 'rule-1', name: 'SSH', loading: false, versions: [], error: '加载失败' },
      handlers,
    );
    assert.match(failed.textContent, /加载失败/);
    await findAll(failed, (el) => el.tagName === 'BUTTON')[0].click();
    assert.equal(handlers.refreshed, 1);
    await findAll(failed, (el) => el.tagName === 'BUTTON')[1].click();
    assert.equal(handlers.closed, 2);

    const empty = renderHistoryCard(
      { ruleId: 'rule-1', loading: false, versions: [], error: null },
      handlers,
    );
    assert.match(empty.textContent, /该规则还没有版本记录/);
    assert.match(findAll(empty, (el) => el.tagName === 'H2')[0].textContent, /版本历史 · rule-1/);

    const versioned = renderHistoryCard(
      {
        ruleId: 'rule-1',
        name: '回退名称',
        loading: false,
        error: null,
        versions: [
          {
            version: 1,
            created_by: 'alice',
            created_at: 1700000000,
            rule: {
              name: '旧规则',
              enabled: false,
              parser: 'sshd',
              scope: 'global',
              threshold: 2,
              window_seconds: 60,
              ban_seconds: 3600,
              max_bans_per_minute: 5,
              conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
            },
          },
          {
            version: 2,
            created_by: '',
            created_at: 1700000060,
            rule: { name: '新规则', enabled: true, parser: 'nginx', scope: 'local' },
          },
        ],
      },
      handlers,
    );
    const items = findAll(versioned, (el) => el.className === 'history-item');
    assert.equal(items.length, 2);
    assert.match(items[0].textContent, /v2/);
    assert.match(items[0].textContent, /修改人 —/);
    assert.match(items[0].textContent, /新规则 · parser nginx/);
    assert.match(items[1].textContent, /v1/);
    assert.match(items[1].textContent, /修改人 alice/);
    assert.match(items[1].textContent, /旧规则 · parser sshd · 作用域 全局/);
    assert.equal(findAll(items[1], (el) => el.className === 'chip mono')[0].textContent, 'result eq failed');
    assert.equal(findAll(items[0], (el) => el.className === 'chip mono').length, 0);
  });
});
