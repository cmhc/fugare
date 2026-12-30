// "通用设置" settings card: retention days and global whitelist editing with
// live whitelist validation preview.

import { api, formatApiError } from '../api.js';
import { badge, clear, errorBox, h, setBusy } from '../lib/dom.js';
import { validateRetentionDays } from '../lib/settings.js';
import { formatWhitelistText, parseWhitelistText } from '../lib/whitelist.js';

export function buildGeneralCard(settings, { onSaved, onStateReader }) {
  const retentionInput = h('input', {
    class: 'input',
    id: 'settings-retention-days',
    type: 'number',
    min: '1',
    max: '3650',
    step: '1',
    value: String(settings && settings.retention_days != null ? settings.retention_days : 30),
  });
  const whitelistInput = h('textarea', {
    class: 'input',
    id: 'settings-global-whitelist',
    rows: '6',
    placeholder: '10.0.0.0/8\n203.0.113.5\n2001:db8::/32',
    value: formatWhitelistText(Array.isArray(settings && settings.global_whitelist) ? settings.global_whitelist : []),
  });
  const whitelistHint = h('p', { class: 'form-hint' });
  const whitelistErrorsSlot = h('div', { class: 'form-error-slot' });
  const messageSlot = h('div', { class: 'form-error-slot' });
  const saveButton = h('button', { class: 'btn btn-primary', type: 'submit' }, '保存通用设置');

  function refreshWhitelistPreview() {
    const parsed = parseWhitelistText(whitelistInput.value);
    if (parsed.errors.length) {
      whitelistHint.textContent = `已识别 ${parsed.entries.length} 条有效条目，另有 ${parsed.errors.length} 行无效；每行一条 IP 或 CIDR，支持 # 注释。`;
      whitelistErrorsSlot.replaceChildren(
        h('div', { class: 'notice notice-danger', role: 'alert' }, parsed.errors.map((item) => item.message).join('；')),
      );
    } else {
      whitelistErrorsSlot.replaceChildren();
      whitelistHint.textContent = parsed.entries.length
        ? `已识别 ${parsed.entries.length} 条白名单条目（IP 或 CIDR），每行一条，支持 # 注释。保存后随策略快照下发。`
        : '当前白名单为空；回环地址始终受保护。每行一条 IP 或 CIDR，支持 # 注释。';
    }
  }
  whitelistInput.addEventListener('input', refreshWhitelistPreview);
  refreshWhitelistPreview();

  if (typeof onStateReader === 'function') {
    onStateReader(() => {
      const parsed = parseWhitelistText(whitelistInput.value);
      return {
        retention_days: retentionInput.value,
        whitelist_entries: parsed.entries.length,
        whitelist_errors: parsed.errors.length,
      };
    });
  }

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (event) => {
        event.preventDefault();
        clear(messageSlot);
        const retention = validateRetentionDays(retentionInput.value);
        const whitelist = parseWhitelistText(whitelistInput.value);
        const problems = [];
        if (!retention.ok) problems.push(retention.error);
        if (!whitelist.ok) problems.push(...whitelist.errors.map((item) => item.message));
        if (problems.length) {
          messageSlot.replaceChildren(errorBox(problems.join('；')));
          return;
        }
        setBusy(saveButton, true, '保存中…');
        try {
          const updated = await api.put('/api/settings', {
            retention_days: retention.value,
            global_whitelist: whitelist.entries,
          });
          const safe = updated && typeof updated === 'object' ? updated : {};
          retentionInput.value = String(safe.retention_days != null ? safe.retention_days : retention.value);
          whitelistInput.value = formatWhitelistText(
            Array.isArray(safe.global_whitelist) ? safe.global_whitelist : whitelist.entries,
          );
          refreshWhitelistPreview();
          messageSlot.replaceChildren(h('div', { class: 'notice notice-success', role: 'status' }, '通用设置已保存'));
          if (typeof onSaved === 'function') onSaved(safe);
        } catch (err) {
          messageSlot.replaceChildren(errorBox(formatApiError(err)));
        } finally {
          setBusy(saveButton, false);
        }
      },
    },
    h(
      'div',
      { class: 'field' },
      h('label', { for: 'settings-retention-days' }, '事件与审计保留天数 retention_days'),
      retentionInput,
      h('p', { class: 'form-hint' }, '范围 1–3650 天；超过保留天数的事件与审计记录会按策略清理。'),
    ),
    h(
      'div',
      { class: 'field' },
      h('label', { for: 'settings-global-whitelist' }, '全局白名单 global_whitelist（IP 或 CIDR，每行一条）'),
      whitelistInput,
      whitelistHint,
      whitelistErrorsSlot,
      h('p', { class: 'form-hint' }, '全局白名单对所有 agent 生效，白名单 IP 永远不会被规则、手动封禁或 AI 路径封禁。'),
    ),
    messageSlot,
    h('div', { class: 'form-actions' }, saveButton),
  );

  return h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '通用设置'),
      badge('保留天数与全局白名单', 'info'),
    ),
    form,
  );
}
