import { api, formatApiError } from '../api.js';
import { createRuleEditor } from '../components/ruleEditor.js';
import {
  editorConditionSummaries,
  renderHistoryCard,
  renderRulesTable,
} from '../components/rulesViews.js';
import { clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import { PAGE_ACTION_CAPABILITIES } from '../lib/pageActions.js';
import { validateForPage } from '../lib/pageBridge.js';

export const title = '规则';
export const ASSISTANT_CAPABILITIES = PAGE_ACTION_CAPABILITIES.rules;

export function render(container, ctx) {
  const editorSlot = h('div', {});
  const historySlot = h('div', {});
  const feedbackSlot = h('div', { class: 'stack' });
  const listSlot = h('div', {});

  let rules = [];
  let editor = null;
  let history = null;
  let readEditorForm = null;
  let fillEditorForm = null;
  let resolveRulesReady;
  const rulesReady = new Promise((resolve) => {
    resolveRulesReady = resolve;
  });

  const isActive = () => !ctx || typeof ctx.isCurrent !== 'function' || ctx.isCurrent();

  async function executeAssistantAction(action, params, context = {}) {
    const validated = validateForPage('rules', ASSISTANT_CAPABILITIES, action, params, context);
    if (!validated.ok) return { ok: false, error: validated.error };
    if (action === 'open_rule_editor') {
      const target = await findRuleForAction(validated.params);
      if (!target.ok) return target;
      openEditor(validated.params.mode, target.rule);
      return { ok: true };
    }
    if (action === 'prefill_rule') {
      const target = await findRuleForAction(validated.params);
      if (!target.ok) return target;
      openEditor(validated.params.mode, target.rule);
      if (typeof fillEditorForm !== 'function') {
        return { ok: false, error: '规则编辑器未就绪' };
      }
      try {
        fillEditorForm(validated.params);
        return { ok: true };
      } catch (err) {
        return {
          ok: false,
          error: `预填规则表单失败：${err && err.message ? err.message : String(err || '未知错误')}`,
        };
      }
    }
    return { ok: false, error: `当前页面 rules 不支持动作 ${String(action || '')}` };
  }

  async function findRuleForAction(params) {
    if (params.mode !== 'edit') return { ok: true, rule: null };
    if (rules.length === 0) await rulesReady;
    const found = rules.find((rule) => rule && String(rule.id) === params.rule_id) || null;
    if (!found) return { ok: false, error: `未找到规则 ${params.rule_id}` };
    return { ok: true, rule: found };
  }

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'rules',
      getState: () => {
        let editorState = { open: false };
        if (typeof readEditorForm === 'function') {
          try {
            const form = readEditorForm();
            if (form) {
              editorState = {
                open: true,
                ...form,
                conditions: editorConditionSummaries(form.conditions),
              };
            }
          } catch {
            editorState = { open: true };
          }
        }
        return {
          rules_count: rules.length,
          editor: editorState,
          history_open: Boolean(history),
          history_rule_id: history && typeof history.ruleId === 'string' ? history.ruleId : '',
        };
      },
      capabilities: ASSISTANT_CAPABILITIES,
      executeAction: executeAssistantAction,
    });
  }

  function showNotice(message) {
    clear(feedbackSlot).appendChild(h('div', { class: 'notice notice-success', role: 'status' }, message));
  }

  function showActionError(message) {
    clear(feedbackSlot).appendChild(errorBox(message));
  }

  function clearFeedback() {
    clear(feedbackSlot);
  }

  function renderList() {
    const card = h(
      'section',
      { class: 'card' },
      h(
        'div',
        { class: 'card-header' },
        h('h2', { class: 'card-title' }, `规则列表（${rules.length}）`),
        h('button', { class: 'btn btn-small', type: 'button', onClick: () => loadRules() }, '刷新'),
      ),
    );
    if (!rules.length) {
      card.appendChild(
        emptyState('还没有规则', '点击右上角“新建规则”创建第一条检测规则；规则创建或更新后会立即生成策略快照下发给在线 agent。'),
      );
    } else {
      card.appendChild(
        renderRulesTable(rules, {
          onEdit: (rule) => openEditor('edit', rule),
          onToggle: (rule, button) => toggleRule(rule, button),
          onHistory: (rule) => openHistory(rule),
        }),
      );
    }
    clear(listSlot).appendChild(card);
  }

  async function loadRules() {
    try {
      const data = await api.get('/api/rules');
      if (!isActive()) return;
      rules = Array.isArray(data && data.rules) ? data.rules : [];
      renderList();
    } catch (err) {
      if (!isActive()) return;
      clear(listSlot).appendChild(
        h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: () => loadRules() })),
      );
    } finally {
      resolveRulesReady();
    }
  }

  async function toggleRule(rule, button) {
    clearFeedback();
    const wasEnabled = rule.enabled !== false;
    setBusy(button, true, wasEnabled ? '停用中…' : '启用中…');
    try {
      const updated = await api.put(`/api/rules/${encodeURIComponent(rule.id)}`, { enabled: !wasEnabled });
      if (!isActive()) return;
      const nowEnabled = updated && updated.enabled !== undefined ? updated.enabled !== false : !wasEnabled;
      showNotice(`规则“${(updated && updated.name) || rule.name || rule.id}”已${nowEnabled ? '启用' : '停用'}`);
      await loadRules();
    } catch (err) {
      if (!isActive()) return;
      showActionError(formatApiError(err));
      setBusy(button, false);
    }
  }

  function renderEditor() {
    clear(editorSlot);
    readEditorForm = null;
    fillEditorForm = null;
    if (!editor) return;
    const isEdit = editor.mode === 'edit';
    const rule = editor.rule && typeof editor.rule === 'object' ? editor.rule : {};
    const created = createRuleEditor({
      isEdit,
      rule,
      isActive,
      onCancel: () => {
        editor = null;
        renderEditor();
      },
      onSaved: async ({ savedName }) => {
        editor = null;
        renderEditor();
        showNotice(`规则“${savedName}”已${isEdit ? '更新' : '创建'}`);
        await loadRules();
      },
    });
    fillEditorForm = created.fill;
    readEditorForm = created.read;
    editorSlot.appendChild(created.element);
  }

  function openEditor(mode, rule) {
    clearFeedback();
    editor = {
      mode,
      rule: rule || null,
    };
    history = null;
    renderHistory();
    renderEditor();
    if (editorSlot.scrollIntoView && typeof editorSlot.scrollIntoView === 'function') {
      try {
        editorSlot.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } catch {
        // Scroll is a progressive enhancement only.
      }
    }
  }

  function renderHistory() {
    clear(historySlot);
    if (!history) return;
    historySlot.appendChild(
      renderHistoryCard(history, {
        onRefresh: () => refreshHistory(),
        onClose: () => {
          history = null;
          renderHistory();
        },
      }),
    );
  }

  async function refreshHistory() {
    if (!history) return;
    const ruleId = history.ruleId;
    history.loading = true;
    history.error = null;
    renderHistory();
    try {
      const data = await api.get(`/api/rules/${encodeURIComponent(ruleId)}/versions`);
      if (!isActive()) return;
      if (!history || history.ruleId !== ruleId) return;
      history.versions = Array.isArray(data && data.versions) ? data.versions : [];
      history.loading = false;
      history.error = null;
      renderHistory();
    } catch (err) {
      if (!isActive()) return;
      if (!history || history.ruleId !== ruleId) return;
      history.loading = false;
      history.error = formatApiError(err);
      renderHistory();
    }
  }

  function openHistory(rule) {
    history = {
      ruleId: rule.id,
      name: rule.name || rule.id,
      loading: true,
      versions: [],
      error: null,
    };
    renderHistory();
    refreshHistory();
  }

  container.appendChild(
    h(
      'div',
      { class: 'page' },
      h(
        'header',
        { class: 'page-header' },
        h(
          'div',
          {},
          h('h1', { class: 'page-title' }, '规则'),
          h('p', { class: 'page-subtitle muted' }, '规则条件编辑、启停、熔断阈值与版本历史；保存后下发策略快照到在线 agent'),
        ),
        h(
          'div',
          { class: 'actions' },
          h('button', { class: 'btn', type: 'button', onClick: () => { clearFeedback(); loadRules(); } }, '刷新'),
          h('button', { class: 'btn btn-primary', type: 'button', onClick: () => openEditor('create') }, '新建规则'),
        ),
      ),
      h('div', { class: 'stack' }, editorSlot, historySlot, feedbackSlot, listSlot),
    ),
  );

  clear(listSlot).appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载规则…')));
  loadRules();
}
