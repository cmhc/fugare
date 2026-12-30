// Rules list and version history views. Pure rendering helpers; page state and
// actions stay in pages/rules.js and arrive through callbacks.

import { badge, emptyState, errorBox, h } from '../lib/dom.js';
import { formatDuration, formatScope, formatTime } from '../lib/format.js';
import { formatCondition } from '../lib/rules.js';

export function optionElement(value, label, selected) {
  return h('option', { value, selected }, label);
}

export function conditionChips(conditions) {
  const list = Array.isArray(conditions) ? conditions : [];
  if (!list.length) return h('span', { class: 'muted' }, '—');
  return h(
    'div',
    { class: 'chip-list' },
    list.map((condition) => h('span', { class: 'chip mono' }, formatCondition(condition) || '—')),
  );
}

// Page snapshots only keep string arrays, so editor conditions are flattened to
// readable "field operator value" strings here. Incomplete blank rows are
// skipped so the assistant never sees a phantom condition.
export function editorConditionSummaries(conditions) {
  if (!Array.isArray(conditions)) return [];
  const out = [];
  for (const condition of conditions) {
    if (out.length >= 16) break;
    if (!condition || typeof condition !== 'object') continue;
    const field = condition.field != null ? String(condition.field).trim() : '';
    const value = condition.value != null ? String(condition.value).trim() : '';
    if (!field && !value) continue;
    const text = formatCondition(condition);
    if (text) out.push(text);
  }
  return out;
}

export function renderRulesTable(rules, handlers) {
  const rows = rules.map((rule) => {
    const enabled = rule.enabled !== false;
    const toggleLabel = enabled ? '停用' : '启用';
    const toggleButton = h('button', { class: 'btn btn-small', type: 'button' }, toggleLabel);
    toggleButton.addEventListener('click', () => handlers.onToggle(rule, toggleButton));
    return h(
      'tr',
      {},
      h(
        'td',
        {},
        h('a', { href: '#/rules', class: 'link-strong', onClick: (event) => { event.preventDefault(); handlers.onEdit(rule); } }, rule.name || rule.id || '未命名规则'),
        h('div', { class: 'mono muted small' }, rule.id || '—'),
      ),
      h('td', {}, badge(enabled ? '已启用' : '已停用', enabled ? 'success' : 'muted')),
      h('td', { class: 'mono' }, rule.parser || '—'),
      h('td', { class: 'cell-wrap' }, conditionChips(rule.conditions)),
      h(
        'td',
        {},
        `${Number(rule.threshold) || 0} 次 / ${formatDuration(Number(rule.window_seconds) || 0)}`,
        h('div', { class: 'muted small' }, `窗口 ${Number(rule.window_seconds) || 0} 秒`),
      ),
      h('td', {}, formatDuration(Number(rule.ban_seconds) || 0)),
      h('td', {}, badge(formatScope(rule.scope), rule.scope === 'global' ? 'info' : 'muted')),
      h('td', {}, `${Number(rule.max_bans_per_minute) || 0} 次/分钟`),
      h('td', { class: 'mono' }, `v${Number(rule.version) || 0}`),
      h(
        'td',
        {},
        h(
          'div',
          { class: 'actions' },
          h('button', { class: 'btn btn-small', type: 'button', onClick: () => handlers.onEdit(rule) }, '编辑'),
          toggleButton,
          h('button', { class: 'btn btn-small', type: 'button', onClick: () => handlers.onHistory(rule) }, '版本历史'),
        ),
      ),
    );
  });
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: 'table' },
      h(
        'thead',
        {},
        h(
          'tr',
          {},
          h('th', {}, '名称'),
          h('th', {}, '状态'),
          h('th', {}, 'Parser'),
          h('th', {}, '条件'),
          h('th', {}, '阈值 / 窗口'),
          h('th', {}, '封禁时长'),
          h('th', {}, '作用域'),
          h('th', {}, '熔断阈值'),
          h('th', {}, '版本'),
          h('th', {}, '操作'),
        ),
      ),
      h('tbody', {}, rows),
    ),
  );
}

export function renderHistoryCard(history, handlers) {
  const versions = Array.isArray(history.versions) ? history.versions : [];
  const sorted = versions.slice().sort((a, b) => (Number(b.version) || 0) - (Number(a.version) || 0));
  let body;
  if (history.loading) {
    body = h('p', { class: 'muted' }, '正在加载版本历史…');
  } else if (history.error) {
    body = errorBox(history.error, { onRetry: () => handlers.onRefresh() });
  } else if (!sorted.length) {
    body = emptyState('该规则还没有版本记录', '');
  } else {
    body = h(
      'div',
      { class: 'history-list' },
      sorted.map((version) => {
        const snapshot = version.rule && typeof version.rule === 'object' ? version.rule : {};
        const enabled = snapshot.enabled !== false;
        const conditions = Array.isArray(snapshot.conditions) ? snapshot.conditions : [];
        return h(
          'div',
          { class: 'history-item' },
          h(
            'div',
            { class: 'history-head' },
            h('strong', {}, `v${Number(version.version) || 0}`),
            badge(enabled ? '已启用' : '已停用', enabled ? 'success' : 'muted'),
            h('span', { class: 'history-meta' }, `修改人 ${version.created_by || '—'} · ${formatTime(version.created_at)}`),
          ),
          h(
            'div',
            { class: 'history-meta' },
            `${snapshot.name || history.name || '—'} · parser ${snapshot.parser || '—'} · 作用域 ${formatScope(snapshot.scope)} · 阈值 ${Number(snapshot.threshold) || 0} 次 / ${formatDuration(Number(snapshot.window_seconds) || 0)} · 封禁 ${formatDuration(Number(snapshot.ban_seconds) || 0)} · 每分钟上限 ${Number(snapshot.max_bans_per_minute) || 0}`,
          ),
          conditions.length
            ? h('div', { class: 'chip-list history-conditions' }, conditions.map((condition) => h('span', { class: 'chip mono' }, formatCondition(condition))))
            : null,
          h(
            'details',
            { class: 'details-block' },
            h('summary', {}, '查看完整快照'),
            h('pre', { class: 'code-block code-multiline' }, JSON.stringify(snapshot, null, 2)),
          ),
        );
      }),
    );
  }

  return h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, `版本历史 · ${history.name || history.ruleId || ''}`),
      h(
        'div',
        { class: 'actions' },
        h('button', { class: 'btn btn-small', type: 'button', disabled: history.loading, onClick: () => handlers.onRefresh() }, '刷新'),
        h('button', { class: 'btn btn-small', type: 'button', onClick: () => handlers.onClose() }, '关闭'),
      ),
    ),
    body,
  );
}
