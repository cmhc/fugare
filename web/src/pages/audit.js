import { api, formatApiError } from '../api.js';
import { badge, clear, emptyState, errorBox, h } from '../lib/dom.js';
import { AUDIT_ACTION_LABELS, auditActionLabel, auditActionTone, buildAuditQuery } from '../lib/decisions.js';
import { formatPagination, formatTime, normalizePagination } from '../lib/format.js';
import { PAGE_ACTION_CAPABILITIES, createAuditActions } from '../lib/pageActions.js';
import { sanitizeFilterValue } from '../lib/pageBridge.js';

export const title = '审计';

export const ASSISTANT_CAPABILITIES = PAGE_ACTION_CAPABILITIES.audit;

const PAGE_SIZE_OPTIONS = [20, 50, 100];

function option(value, label, selected = false) {
  return h('option', { value, selected }, label);
}

function targetCell(entry) {
  if (!entry.target_type && !entry.target_id) return h('span', { class: 'muted' }, '—');
  return h(
    'div',
    { class: 'small' },
    entry.target_type ? h('span', {}, entry.target_type) : null,
    entry.target_id ? h('div', { class: 'mono muted small' }, entry.target_id) : null,
  );
}

export function render(container, ctx = {}) {
  const initialQuery = ctx.query && typeof ctx.query === 'object' ? ctx.query : {};
  const state = {
    filters: {
      actor: typeof initialQuery.actor === 'string' ? initialQuery.actor : '',
      action: sanitizeFilterValue('audit', 'action', initialQuery.action),
    },
    offset: 0,
    limit: PAGE_SIZE_OPTIONS.includes(Number(initialQuery.limit)) ? Number(initialQuery.limit) : 20,
  };

  const filterActor = h('input', {
    class: 'input input-inline',
    type: 'text',
    name: 'actor',
    placeholder: '按操作者过滤',
    value: state.filters.actor,
    autocomplete: 'off',
  });
  const actionOptions = [
    { value: '', label: '全部操作' },
    ...Object.keys(AUDIT_ACTION_LABELS).map((action) => ({ value: action, label: `${AUDIT_ACTION_LABELS[action]}（${action}）` })),
  ];
  const filterAction = h(
    'select',
    { class: 'input input-inline', name: 'action' },
    actionOptions.map((opt) => option(opt.value, opt.label, opt.value === state.filters.action)),
  );

  function syncFilterControls() {
    filterActor.value = state.filters.actor;
    filterAction.value = state.filters.action;
  }

  const filterForm = h(
    'form',
    {
      class: 'filter-bar',
      onSubmit(event) {
        event.preventDefault();
        state.filters = { actor: filterActor.value.trim(), action: filterAction.value };
        state.offset = 0;
        loadAudit();
      },
    },
    h('label', { class: 'field-inline-label' }, '操作者', filterActor),
    h('label', { class: 'field-inline-label' }, '操作', filterAction),
    h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选'),
    h('button', {
      class: 'btn',
      type: 'button',
      onClick() {
        state.filters = { actor: '', action: '' };
        syncFilterControls();
        state.offset = 0;
        loadAudit();
      },
    }, '重置'),
  );

  const listTitle = h('h2', { class: 'card-title' }, '审计日志');
  const listRefresh = h('button', { class: 'btn btn-small', type: 'button' }, '刷新');
  const listBox = h('div', {});
  const pageSizeSelect = h(
    'select',
    { class: 'input input-inline', 'aria-label': '每页条数' },
    PAGE_SIZE_OPTIONS.map((size) => option(String(size), `每页 ${size} 条`, size === state.limit)),
  );
  let loadSeq = 0;

  listRefresh.addEventListener('click', () => loadAudit());
  pageSizeSelect.addEventListener('change', () => {
    const size = Number(pageSizeSelect.value);
    state.limit = PAGE_SIZE_OPTIONS.includes(size) ? size : 20;
    state.offset = 0;
    loadAudit();
  });

  function renderAuditTable(entries, info) {
    if (!entries.length) {
      return emptyState(
        '没有符合条件的审计记录',
        '规则变更、手动封禁/解封、注册 Token、设置更新与 AI 草案审批都会写入审计日志。',
      );
    }
    const rows = entries.map((entry) =>
      h(
        'tr',
        {},
        h('td', { title: formatTime(entry.ts) }, formatTime(entry.ts)),
        h('td', {}, entry.actor || '—'),
        h(
          'td',
          {},
          badge(auditActionLabel(entry.action), auditActionTone(entry.action || '')),
          h('div', { class: 'muted small mono' }, entry.action || '—'),
        ),
        h('td', {}, targetCell(entry)),
        h('td', { class: 'cell-wrap small' }, entry.detail || h('span', { class: 'muted' }, '—')),
        h('td', { class: 'mono small' }, entry.remote_ip || '—'),
      ),
    );
    const table = h(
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
            h('th', {}, '时间'),
            h('th', {}, '操作者'),
            h('th', {}, '操作'),
            h('th', {}, '对象'),
            h('th', {}, '详情'),
            h('th', {}, '来源 IP'),
          ),
        ),
        h('tbody', {}, rows),
      ),
    );
    const prevButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasPrev, onClick: () => goToOffset(info.prevOffset) }, '上一页');
    const nextButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasNext, onClick: () => goToOffset(info.nextOffset) }, '下一页');
    return h(
      'div',
      { class: 'stack-tight' },
      table,
      h(
        'div',
        { class: 'pager' },
        h('span', { class: 'muted small' }, formatPagination(info)),
        h('div', { class: 'pager-actions' }, h('span', { class: 'muted small' }, `第 ${info.page} / ${info.totalPages} 页`), prevButton, nextButton),
      ),
    );
  }

  function goToOffset(offset) {
    state.offset = Math.max(0, offset);
    loadAudit();
  }

  async function loadAudit() {
    const seq = ++loadSeq;
    const requestedOffset = state.offset;
    clear(listBox).appendChild(h('p', { class: 'muted' }, '正在加载审计日志…'));
    try {
      const query = buildAuditQuery({ ...state.filters, limit: state.limit, offset: state.offset });
      const data = await api.get(`/api/audit${query}`);
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const entries = Array.isArray(data?.entries) ? data.entries : [];
      const info = normalizePagination({
        total: data?.total ?? entries.length,
        limit: data?.limit ?? state.limit,
        offset: data?.offset ?? state.offset,
      });
      if (info.offset !== state.offset) state.offset = info.offset;
      if (entries.length === 0 && info.total > 0 && info.offset !== requestedOffset) {
        return loadAudit();
      }
      listTitle.textContent = `审计日志（${info.total}）`;
      clear(listBox).appendChild(renderAuditTable(entries, info));
      return { ok: true };
    } catch (err) {
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const message = formatApiError(err);
      listTitle.textContent = '审计日志';
      clear(listBox).appendChild(errorBox(message, { onRetry: () => loadAudit() }));
      return { ok: false, error: message };
    }
  }

  const refreshAll = h('button', { class: 'btn', type: 'button' }, '刷新');
  refreshAll.addEventListener('click', () => loadAudit());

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
          h('h1', { class: 'page-title' }, '审计日志'),
          h('p', { class: 'page-subtitle muted' }, '管理员与系统操作的分页记录，按时间倒序排列'),
        ),
        h('div', { class: 'actions' }, h('label', { class: 'field-inline-label' }, '每页条数', pageSizeSelect), refreshAll),
      ),
      h(
        'section',
        { class: 'card' },
        h('div', { class: 'card-header' }, listTitle, listRefresh),
        filterForm,
        listBox,
      ),
    ),
  );

  const executeAssistantAction = createAuditActions({
    getFilters: () => state.filters,
    applyFilters: async (nextFilters) => {
      const previousFilters = { ...state.filters };
      const previousOffset = state.offset;
      const previousLimit = state.limit;
      state.filters = {
        actor: typeof nextFilters.actor === 'string' ? nextFilters.actor : state.filters.actor,
        action: typeof nextFilters.action === 'string' ? nextFilters.action : state.filters.action,
      };
      const appliedFilters = { ...state.filters };
      syncFilterControls();
      state.offset = 0;
      const expectedLoadSeq = loadSeq + 1;
      const result = await loadAudit();
      if (!result || !result.ok) {
        const unchanged =
          loadSeq === expectedLoadSeq &&
          state.limit === previousLimit &&
          state.offset === 0 &&
          state.filters.actor === appliedFilters.actor &&
          state.filters.action === appliedFilters.action;
        if (unchanged) {
          state.filters = previousFilters;
          state.offset = previousOffset;
          syncFilterControls();
        }
        throw new Error((result && result.error) || '审计日志加载失败');
      }
    },
  });

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'audit',
      getState: () => ({
        filters: { actor: state.filters.actor, action: state.filters.action },
        pagination: { offset: state.offset, limit: state.limit },
      }),
      capabilities: ASSISTANT_CAPABILITIES,
      executeAction: executeAssistantAction,
    });
  }

  syncFilterControls();
  loadAudit();
}
