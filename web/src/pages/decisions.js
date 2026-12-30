import { api, formatApiError } from '../api.js';
import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import {
  buildDecisionQuery,
  decisionSourceLabel,
  decisionSourceTone,
  decisionStatusLabel,
  decisionStatusTone,
  DECISION_FILTER_OPTIONS,
  manualBanErrorMessage,
  scopeLabel,
  scopeTone,
  validateManualBan,
} from '../lib/decisions.js';
import {
  formatExpiry,
  formatPagination,
  formatTime,
  formatTimeShort,
  normalizePagination,
} from '../lib/format.js';
import { PAGE_ACTION_CAPABILITIES, createDecisionsActions } from '../lib/pageActions.js';
import { sanitizeFilterValue } from '../lib/pageBridge.js';

export const title = '封禁';

export const ASSISTANT_CAPABILITIES = PAGE_ACTION_CAPABILITIES.decisions;

const DEFAULT_LIMIT = 50;

function option(value, label, selected = false) {
  return h('option', { value, selected }, label);
}

function selectOptions(options, current) {
  return options.map((opt) => option(opt.value, opt.label, opt.value === current));
}

function serverLabel(server) {
  if (!server) return '—';
  const hostname = server.hostname || server.id || '未命名服务器';
  return server.id && server.hostname ? `${server.hostname}（${server.id}）` : hostname;
}

function renderPager(info, onPage) {
  if (info.total === 0) return h('div', { class: 'pager muted small' }, formatPagination(info));
  const prevButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasPrev, onClick: () => onPage(info.prevOffset) }, '上一页');
  const nextButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasNext, onClick: () => onPage(info.nextOffset) }, '下一页');
  return h(
    'div',
    { class: 'pager' },
    h('span', { class: 'muted small' }, formatPagination(info)),
    h('div', { class: 'pager-actions' }, prevButton, nextButton),
  );
}

export function render(container, ctx = {}) {
  const initialQuery = ctx.query && typeof ctx.query === 'object' ? ctx.query : {};
  const initialFilters = {
    server_id: typeof initialQuery.server_id === 'string' ? initialQuery.server_id : '',
    scope: sanitizeFilterValue('decisions', 'scope', initialQuery.scope),
    status: sanitizeFilterValue('decisions', 'status', initialQuery.status),
    ip: typeof initialQuery.ip === 'string' ? initialQuery.ip : '',
  };

  const state = {
    filters: { ...initialFilters },
    offset: 0,
    limit: DEFAULT_LIMIT,
    servers: [],
  };

  // --- Manual ban form ---
  const banIP = h('input', { class: 'input mono', id: 'ban-ip', type: 'text', name: 'ip', placeholder: '203.0.113.10', autocomplete: 'off', required: true });
  const banScope = h(
    'select',
    { class: 'input', id: 'ban-scope', name: 'scope' },
    option('local', '本机（local）', true),
    option('global', '全局（global）'),
  );
  const banServer = h('select', { class: 'input', id: 'ban-server', name: 'server_id' }, option('', '请选择服务器'));
  const banDuration = h('input', {
    class: 'input mono',
    id: 'ban-duration',
    type: 'number',
    name: 'duration_seconds',
    min: '60',
    max: '2592000',
    step: '60',
    value: '3600',
    required: true,
  });
  const banReason = h('input', { class: 'input', id: 'ban-reason', type: 'text', name: 'reason', placeholder: '例如：多次 SSH 登录失败', autocomplete: 'off', required: true });
  const banButton = h('button', { class: 'btn btn-primary', type: 'submit' }, '创建手动封禁');
  const banNoticeSlot = h('div', { class: 'form-success-slot', dataset: { banNotice: '' } });
  const banErrorSlot = h('div', { class: 'form-error-slot' });
  const banSuccessSlot = h('div', { class: 'form-success-slot' });
  const banScopeHint = h('span', { class: 'muted small' }, '本机封禁只下发给所选服务器；全局封禁下发给所有在线 agent。');

  function syncBanScope() {
    const isGlobal = banScope.value === 'global';
    banServer.disabled = isGlobal;
    if (isGlobal) banServer.removeAttribute('required');
    banScopeHint.textContent = isGlobal
      ? '全局封禁下发给所有在线 agent，并受回环与全局白名单保护。'
      : '本机封禁只下发给所选服务器；全局封禁下发给所有在线 agent。';
  }

  banScope.addEventListener('change', syncBanScope);

  async function submitBan(event) {
    if (event) event.preventDefault();
    clear(banNoticeSlot);
    clear(banErrorSlot);
    clear(banSuccessSlot);
    const result = validateManualBan({
      ip: banIP.value,
      scope: banScope.value,
      server_id: banServer.value,
      duration_seconds: banDuration.value,
      reason: banReason.value,
    });
    if (!result.ok) {
      banErrorSlot.appendChild(errorBox(result.error));
      return;
    }
    setBusy(banButton, true, '提交中…');
    try {
      const created = await api.post('/api/decisions', result.payload);
      clear(banSuccessSlot).appendChild(
        h(
          'div',
          { class: 'success-box', role: 'status' },
          `已创建封禁：${created?.ip || result.payload.ip}（${scopeLabel(created?.scope || result.payload.scope)}，到期 ${formatTime(created?.expires_at)}）`,
        ),
      );
      banIP.value = '';
      banReason.value = '';
      state.offset = 0;
      await loadDecisions();
    } catch (err) {
      clear(banErrorSlot).appendChild(errorBox(manualBanErrorMessage(err)));
    } finally {
      setBusy(banButton, false);
    }
  }

  const banForm = h(
    'form',
    { class: 'ban-form', novalidate: true, onSubmit: submitBan },
    h(
      'div',
      { class: 'form-grid' },
      h('div', { class: 'field' }, h('label', { for: 'ban-ip' }, 'IP 地址'), banIP),
      h('div', { class: 'field' }, h('label', { for: 'ban-scope' }, '作用域'), banScope),
      h('div', { class: 'field' }, h('label', { for: 'ban-server' }, '目标服务器'), banServer),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'ban-duration' }, '时长（秒）'),
        banDuration,
        h('span', { class: 'muted small' }, `60–2592000 秒，默认 3600 秒（1 小时）`),
      ),
      h('div', { class: 'field field-wide' }, h('label', { for: 'ban-reason' }, '原因'), banReason),
    ),
    h('div', { class: 'form-actions' }, banButton, banScopeHint),
    banNoticeSlot,
    banErrorSlot,
    banSuccessSlot,
  );

  // --- Filters ---
  const filterServer = h('select', { class: 'input input-inline', name: 'server_id' }, option('', '全部服务器'));
  const filterScope = h(
    'select',
    { class: 'input input-inline', name: 'scope' },
    selectOptions(DECISION_FILTER_OPTIONS.scopes, state.filters.scope),
  );
  const filterStatus = h(
    'select',
    { class: 'input input-inline', name: 'status' },
    selectOptions(DECISION_FILTER_OPTIONS.statuses, state.filters.status),
  );
  const filterIP = h('input', {
    class: 'input input-inline mono',
    type: 'text',
    name: 'ip',
    placeholder: '按 IP 过滤',
    value: state.filters.ip,
    autocomplete: 'off',
  });
  const filterSubmit = h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选');
  const filterReset = h('button', { class: 'btn', type: 'button' }, '重置');

  function syncFilterControls() {
    filterServer.value = state.filters.server_id;
    filterScope.value = state.filters.scope;
    filterStatus.value = state.filters.status;
    filterIP.value = state.filters.ip;
  }

  function applyFilters() {
    state.filters = {
      server_id: filterServer.value,
      scope: filterScope.value,
      status: filterStatus.value,
      ip: filterIP.value.trim(),
    };
    state.offset = 0;
    loadDecisions();
  }

  const filterForm = h(
    'form',
    {
      class: 'filter-bar',
      onSubmit(event) {
        event.preventDefault();
        applyFilters();
      },
    },
    h('label', { class: 'field-inline-label' }, '服务器', filterServer),
    h('label', { class: 'field-inline-label' }, '作用域', filterScope),
    h('label', { class: 'field-inline-label' }, '状态', filterStatus),
    h('label', { class: 'field-inline-label' }, 'IP', filterIP),
    filterSubmit,
    filterReset,
  );

  filterReset.addEventListener('click', () => {
    state.filters = { server_id: '', scope: '', status: '', ip: '' };
    syncFilterControls();
    state.offset = 0;
    loadDecisions();
  });

  // --- Decision table ---
  const listTitle = h('h2', { class: 'card-title' }, '决策列表');
  const listRefresh = h('button', { class: 'btn btn-small', type: 'button' }, '刷新');
  const actionErrorSlot = h('div', { class: 'form-error-slot' });
  const actionSuccessSlot = h('div', { class: 'form-success-slot' });
  const listBox = h('div', {});

  listRefresh.addEventListener('click', () => loadDecisions());

  function serverName(serverId) {
    if (!serverId) return '—';
    const found = state.servers.find((server) => server.id === serverId);
    return found ? found.hostname || found.id : serverId;
  }

  async function unbanDecision(decision, button) {
    clear(actionErrorSlot);
    clear(actionSuccessSlot);
    if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
      const ok = window.confirm(`确定解封 ${decision.ip || '该 IP'} 的这条决策？在线 agent 将立即收到解封指令。`);
      if (!ok) return;
    }
    setBusy(button, true, '解封中…');
    try {
      const updated = await api.post(`/api/decisions/${encodeURIComponent(decision.id)}/unban`, {});
      actionSuccessSlot.replaceChildren(
        h('div', { class: 'success-box', role: 'status' }, `已解封 ${updated?.ip || decision.ip || '—'}，当前状态：${decisionStatusLabel(updated?.status || 'removed')}`),
      );
      await loadDecisions();
    } catch (err) {
      actionErrorSlot.replaceChildren(errorBox(manualBanErrorMessage(err)));
      setBusy(button, false);
    }
  }

  function decisionRow(decision) {
    const status = decision.status || '';
    const expiryLine =
      status === 'active'
        ? formatExpiry(decision.expires_at)
        : status === 'removed'
          ? '已移除'
          : status === 'expired'
            ? '已过期'
            : '—';
    const actionCell =
      status === 'active'
        ? h('button', { class: 'btn btn-small btn-danger', type: 'button' }, '解封')
        : h('span', { class: 'muted small' }, '—');
    if (status === 'active') {
      const unbanButton = actionCell;
      unbanButton.addEventListener('click', () => unbanDecision(decision, unbanButton));
    }
    return h(
      'tr',
      {},
      h('td', { class: 'mono' }, decision.ip || '—'),
      h('td', {}, badge(scopeLabel(decision.scope), scopeTone(decision.scope))),
      h(
        'td',
        {},
        decision.rule_id ? h('span', { class: 'mono small' }, decision.rule_id) : h('span', { class: 'muted small' }, '手动 / 无规则'),
      ),
      h('td', { class: 'small' }, decision.scope === 'global' ? h('span', { class: 'muted' }, '全部服务器') : serverName(decision.server_id)),
      h(
        'td',
        { title: formatTime(decision.expires_at) },
        formatTimeShort(decision.expires_at),
        h('div', { class: 'muted small' }, expiryLine),
      ),
      h('td', {}, badge(decisionStatusLabel(status), decisionStatusTone(status))),
      h(
        'td',
        {},
        badge(decisionSourceLabel(decision.source), decisionSourceTone(decision.source)),
        h('div', { class: 'muted small' }, `${decision.created_by || '—'} · ${formatTimeShort(decision.created_at)}`),
      ),
      h('td', {}, actionCell),
    );
  }

  function renderDecisionTable(decisions, info) {
    if (!decisions.length) {
      return emptyState(
        '没有符合条件的决策',
        '调整服务器、作用域、状态或 IP 过滤条件，或在顶部创建手动封禁；规则命中后 agent 上报的决策也会出现在这里。',
      );
    }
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
            h('th', {}, 'IP'),
            h('th', {}, '作用域'),
            h('th', {}, '规则'),
            h('th', {}, '服务器'),
            h('th', {}, '到期时间'),
            h('th', {}, '状态'),
            h('th', {}, '创建来源'),
            h('th', {}, '操作'),
          ),
        ),
        h('tbody', {}, decisions.map(decisionRow)),
      ),
    );
    return h('div', { class: 'stack-tight' }, table, renderPager(info, goToOffset));
  }

  function goToOffset(offset) {
    state.offset = Math.max(0, offset);
    loadDecisions();
  }

  let loadSeq = 0;

  async function loadDecisions() {
    const seq = ++loadSeq;
    const requestedOffset = state.offset;
    clear(actionErrorSlot);
    clear(listBox).appendChild(h('p', { class: 'muted' }, '正在加载决策…'));
    try {
      const query = buildDecisionQuery({ ...state.filters, limit: state.limit, offset: state.offset });
      const data = await api.get(`/api/decisions${query}`);
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const decisions = Array.isArray(data?.decisions) ? data.decisions : [];
      const info = normalizePagination({
        total: data?.total ?? decisions.length,
        limit: data?.limit ?? state.limit,
        offset: data?.offset ?? state.offset,
      });
      if (info.offset !== state.offset) state.offset = info.offset;
      if (decisions.length === 0 && info.total > 0 && info.offset !== requestedOffset) {
        return loadDecisions();
      }
      listTitle.textContent = `决策列表（${info.total}）`;
      clear(listBox).appendChild(renderDecisionTable(decisions, info));
      return { ok: true };
    } catch (err) {
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const message = formatApiError(err);
      listTitle.textContent = '决策列表';
      clear(listBox).appendChild(errorBox(message, { onRetry: () => loadDecisions() }));
      return { ok: false, error: message };
    }
  }

  // --- Servers for selects ---
  function ensureBanServerOption(serverId) {
    if (!serverId) return;
    for (const child of banServer.childNodes) {
      if (child && child.value === serverId) return;
    }
    const known = state.servers.find((server) => server && server.id === serverId);
    const label = known
      ? serverLabel(known)
      : `${serverId}（服务器列表尚未加载或未找到）`;
    banServer.appendChild(option(serverId, label, true));
  }

  function fillServerSelects() {
    const currentFilter = state.filters.server_id;
    clear(filterServer).appendChild(option('', '全部服务器', currentFilter === ''));
    for (const server of state.servers) {
      filterServer.appendChild(option(server.id, serverLabel(server), server.id === currentFilter));
    }
    const currentBanServer = banServer.value;
    clear(banServer).appendChild(option('', '请选择服务器', currentBanServer === ''));
    let matched = currentBanServer === '';
    for (const server of state.servers) {
      const selected = server.id === currentBanServer;
      if (selected) matched = true;
      banServer.appendChild(option(server.id, serverLabel(server), selected));
    }
    if (currentBanServer && !matched) {
      // Preserve a server chosen by prefill_ban before /api/servers finished
      // loading (or when that request failed) instead of silently clearing it.
      banServer.appendChild(
        option(currentBanServer, `${currentBanServer}（未在当前服务器列表中找到）`, true),
      );
    }
    if (currentBanServer) banServer.value = currentBanServer;
  }

  async function loadServers() {
    try {
      const data = await api.get('/api/servers');
      if (!container.isConnected) return;
      state.servers = Array.isArray(data?.servers) ? data.servers : [];
      fillServerSelects();
      syncBanScope();
    } catch {
      // The decisions list still loads if the server list fails; the selects
      // retain their placeholder option.
    }
  }

  const banCard = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '手动封禁'),
      badge('白名单始终优先', 'warn'),
    ),
    h(
      'p',
      { class: 'muted small' },
      '所有封禁必须带到期时间。回环地址与全局白名单中的 IP 会被 center 拒绝（422 WHITELIST_PROTECTED）。',
    ),
    banForm,
  );

  const listCard = h(
    'section',
    { class: 'card' },
    h('div', { class: 'card-header' }, listTitle, listRefresh),
    h('p', { class: 'muted small' }, '按服务器、作用域、状态与 IP 过滤；仅生效中的决策可执行解封。'),
    filterForm,
    actionErrorSlot,
    actionSuccessSlot,
    listBox,
  );

  const refreshAll = h('button', { class: 'btn', type: 'button' }, '全部刷新');
  refreshAll.addEventListener('click', () => {
    loadServers();
    loadDecisions();
  });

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
          h('h1', { class: 'page-title' }, '封禁与决策'),
          h('p', { class: 'page-subtitle muted' }, '规则命中与手动封禁产生的决策、到期时间、状态与解封操作'),
        ),
        h('div', { class: 'actions' }, refreshAll),
      ),
      h('div', { class: 'stack' }, banCard, listCard),
    ),
  );

  const executeAssistantAction = createDecisionsActions({
    getFilters: () => state.filters,
    applyFilters: async (nextFilters) => {
      const previousFilters = { ...state.filters };
      const previousOffset = state.offset;
      const previousLimit = state.limit;
      state.filters = {
        server_id: typeof nextFilters.server_id === 'string' ? nextFilters.server_id : state.filters.server_id,
        scope: typeof nextFilters.scope === 'string' ? nextFilters.scope : state.filters.scope,
        status: typeof nextFilters.status === 'string' ? nextFilters.status : state.filters.status,
        ip: typeof nextFilters.ip === 'string' ? nextFilters.ip : state.filters.ip,
      };
      const appliedFilters = { ...state.filters };
      syncFilterControls();
      state.offset = 0;
      const expectedLoadSeq = loadSeq + 1;
      const result = await loadDecisions();
      if (!result || !result.ok) {
        const unchanged =
          loadSeq === expectedLoadSeq &&
          state.limit === previousLimit &&
          state.offset === 0 &&
          state.filters.server_id === appliedFilters.server_id &&
          state.filters.scope === appliedFilters.scope &&
          state.filters.status === appliedFilters.status &&
          state.filters.ip === appliedFilters.ip;
        if (unchanged) {
          state.filters = previousFilters;
          state.offset = previousOffset;
          syncFilterControls();
        }
        throw new Error((result && result.error) || '决策列表加载失败');
      }
    },
    fillBanForm: (payload) => {
      banIP.value = payload.ip;
      banScope.value = payload.scope;
      const serverId = payload.scope === 'local' ? payload.server_id || '' : '';
      ensureBanServerOption(serverId);
      banServer.value = serverId;
      banDuration.value = String(payload.duration_seconds);
      banReason.value = payload.reason;
      clear(banErrorSlot);
      clear(banSuccessSlot);
      syncBanScope();
    },
    showBanNotice: (message) => {
      clear(banNoticeSlot).appendChild(
        h('div', { class: 'notice-box notice-warn', role: 'status' }, message),
      );
    },
  });

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'decisions',
      getState: () => ({
        filters: {
          server_id: state.filters.server_id,
          scope: state.filters.scope,
          status: state.filters.status,
          ip: state.filters.ip,
        },
        pagination: { offset: state.offset, limit: state.limit },
        // Explicitly built from the page's own controls; never scraped from DOM text.
        form: {
          ip: banIP.value,
          scope: banScope.value,
          server_id: banServer.value,
          duration_seconds: banDuration.value,
          reason: banReason.value,
        },
      }),
      capabilities: ASSISTANT_CAPABILITIES,
      executeAction: executeAssistantAction,
    });
  }

  syncBanScope();
  syncFilterControls();
  loadServers();
  loadDecisions();
}
