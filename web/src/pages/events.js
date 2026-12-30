import { api, formatApiError } from '../api.js';
import { badge, clear, emptyState, errorBox, h } from '../lib/dom.js';
import { buildEventQuery, normalizeEvidence, truncateEvidenceLine } from '../lib/decisions.js';
import {
  EVENT_KIND_LABELS,
  formatDuration,
  formatEventKind,
  formatExpiry,
  formatPagination,
  formatRelativeTime,
  formatScope,
  formatTime,
  formatTimeShort,
  normalizePagination,
} from '../lib/format.js';
import { PAGE_ACTION_CAPABILITIES, createEventsActions } from '../lib/pageActions.js';
import { sanitizeFilterValue } from '../lib/pageBridge.js';

export const title = '事件';

export const ASSISTANT_CAPABILITIES = PAGE_ACTION_CAPABILITIES.events;

const DEFAULT_LIMIT = 50;

const EVENT_ACTION_LABELS = Object.freeze({
  ban: '封禁',
  unban: '解封',
  pause: '暂停',
});

function eventActionLabel(action) {
  if (!action) return '—';
  return EVENT_ACTION_LABELS[action] || String(action);
}

function kindTone(kind) {
  if (kind === 'rule_match') return 'danger';
  if (kind === 'ban_applied' || kind === 'ban_rejected_whitelist') return 'warn';
  if (kind === 'circuit_breaker') return 'warn';
  if (kind === 'ban_expired' || kind === 'ban_removed') return 'muted';
  return 'info';
}

function option(value, label, selected = false) {
  return h('option', { value, selected }, label);
}

function serverLabel(server) {
  if (!server) return '—';
  if (server.hostname && server.id) return `${server.hostname}（${server.id}）`;
  return server.hostname || server.id || '未命名服务器';
}

export function render(container, ctx = {}) {
  const initialQuery = ctx.query && typeof ctx.query === 'object' ? ctx.query : {};
  const state = {
    filters: {
      server_id: typeof initialQuery.server_id === 'string' ? initialQuery.server_id : '',
      kind: sanitizeFilterValue('events', 'kind', initialQuery.kind),
      ip: typeof initialQuery.ip === 'string' ? initialQuery.ip : '',
    },
    offset: 0,
    limit: DEFAULT_LIMIT,
    servers: [],
    events: [],
    detail: { open: false, event_id: '' },
  };

  const filterServer = h('select', { class: 'input input-inline', name: 'server_id' }, option('', '全部服务器'));
  const kindOptions = [
    { value: '', label: '全部类型' },
    ...Object.keys(EVENT_KIND_LABELS).map((kind) => ({ value: kind, label: `${EVENT_KIND_LABELS[kind]}（${kind}）` })),
  ];
  const filterKind = h(
    'select',
    { class: 'input input-inline', name: 'kind' },
    kindOptions.map((opt) => option(opt.value, opt.label, opt.value === state.filters.kind)),
  );
  const filterIP = h('input', {
    class: 'input input-inline mono',
    type: 'text',
    name: 'ip',
    placeholder: '按来源 IP 过滤',
    value: state.filters.ip,
    autocomplete: 'off',
  });

  function syncFilterControls() {
    filterServer.value = state.filters.server_id;
    filterKind.value = state.filters.kind;
    filterIP.value = state.filters.ip;
  }

  const filterForm = h(
    'form',
    {
      class: 'filter-bar',
      onSubmit(event) {
        event.preventDefault();
        state.filters = {
          server_id: filterServer.value,
          kind: filterKind.value,
          ip: filterIP.value.trim(),
        };
        state.offset = 0;
        loadEvents();
      },
    },
    h('label', { class: 'field-inline-label' }, '服务器', filterServer),
    h('label', { class: 'field-inline-label' }, '事件类型', filterKind),
    h('label', { class: 'field-inline-label' }, '来源 IP', filterIP),
    h('button', { class: 'btn btn-primary', type: 'submit' }, '筛选'),
    h('button', {
      class: 'btn',
      type: 'button',
      onClick() {
        state.filters = { server_id: '', kind: '', ip: '' };
        syncFilterControls();
        state.offset = 0;
        loadEvents();
      },
    }, '重置'),
  );

  const listTitle = h('h2', { class: 'card-title' }, '事件时间线');
  const listRefresh = h('button', { class: 'btn btn-small', type: 'button' }, '刷新');
  const listBox = h('div', {});
  let loadSeq = 0;
  let drawer = null;

  listRefresh.addEventListener('click', () => loadEvents());

  function serverName(serverId) {
    if (!serverId) return '—';
    const found = state.servers.find((server) => server.id === serverId);
    return found ? found.hostname || found.id : serverId;
  }

  function closeDrawer() {
    if (drawer && typeof drawer.close === 'function') {
      drawer.close();
      drawer = null;
    }
  }

  function fieldItem(label, value) {
    return h('div', { class: 'detail-item' }, h('dt', { class: 'detail-label muted' }, label), h('dd', { class: 'detail-value' }, value));
  }

  function renderEvidenceDrawerContent(event) {
    const evidence = normalizeEvidence(event?.evidence);
    const summary = h(
      'section',
      { class: 'drawer-section' },
      h('h3', { class: 'drawer-section-title' }, '事件概览'),
      h(
        'dl',
        { class: 'detail-grid' },
        fieldItem('事件 ID', h('span', { class: 'mono small' }, event?.id || '—')),
        fieldItem('时间', `${formatTime(event?.ts)}（${formatRelativeTime(event?.ts)}）`),
        fieldItem('类型', h('span', {}, badge(formatEventKind(event?.kind), kindTone(event?.kind)), event?.kind ? h('span', { class: 'muted small mono' }, ` ${event.kind}`) : null)),
        fieldItem('服务器', serverName(event?.server_id)),
        fieldItem('来源 IP', h('span', { class: 'mono' }, event?.ip || '—')),
        fieldItem('作用域', formatScope(event?.scope)),
        fieldItem('动作', eventActionLabel(event?.action)),
        fieldItem('原因', event?.reason || '—'),
        fieldItem('规则', event?.rule_id ? h('span', { class: 'mono small' }, event.rule_id) : '—'),
        fieldItem('决策 ID', event?.decision_id ? h('span', { class: 'mono small' }, event.decision_id) : '—'),
        fieldItem('封禁时长', event?.ban_seconds ? formatDuration(Number(event.ban_seconds)) : '—'),
        fieldItem('到期时间', event?.expires_at ? `${formatTime(event.expires_at)}（${formatExpiry(event.expires_at)}）` : '—'),
      ),
    );

    const evidenceNodes = [];
    if (!evidence.length) {
      evidenceNodes.push(emptyState('该事件没有附带证据', '只有规则命中相关事件会上报解析字段与原始日志行，最多 3 条。'));
    } else {
      evidence.forEach((entry, index) => {
        const truncated = truncateEvidenceLine(entry.line, 512);
        const fieldsNode = entry.fields.length
          ? h(
              'dl',
              { class: 'detail-grid evidence-fields' },
              entry.fields.map((field) =>
                h(
                  'div',
                  { class: 'detail-item' },
                  h('dt', { class: 'detail-label muted mono' }, field.key),
                  h('dd', { class: 'detail-value mono' }, field.value || '—'),
                ),
              ),
            )
          : h('p', { class: 'muted small' }, '没有解析字段');
        evidenceNodes.push(
          h(
            'article',
            { class: 'evidence-item' },
            h(
              'div',
              { class: 'evidence-head' },
              h('span', { class: 'evidence-index mono' }, `#${index + 1}`),
              h('span', { class: 'small' }, formatTime(entry.ts)),
              entry.ts ? h('span', { class: 'muted small' }, formatRelativeTime(entry.ts)) : null,
              truncated.truncated ? badge('原始行已截断', 'warn') : null,
            ),
            h('div', { class: 'field-label' }, '解析字段'),
            fieldsNode,
            h(
              'div',
              { class: 'field-label' },
              `原始行（最多 512 字节${truncated.byteLength > 0 ? `，原始 ${truncated.byteLength} 字节` : ''}）`,
            ),
            h('pre', { class: 'code-block code-multiline evidence-line' }, truncated.text || '（空行）'),
          ),
        );
      });
    }

    return h(
      'div',
      { class: 'stack' },
      summary,
      h(
        'section',
        { class: 'drawer-section' },
        h('h3', { class: 'drawer-section-title' }, `证据（${evidence.length}）`),
        h('p', { class: 'muted small' }, '日志行作为不可信数据处理：按 512 字节截断后展示，解析字段仅用于定位检测依据。'),
        evidenceNodes,
      ),
    );
  }

  function openEvidenceDrawer(eventSummary, preloadedEvent = null) {
    closeDrawer();
    const body = h('div', { class: 'drawer-body' }, h('p', { class: 'muted' }, '正在加载事件证据…'));
    let closed = false;
    const closeButton = h('button', { class: 'btn btn-small', type: 'button', 'aria-label': '关闭证据抽屉' }, '关闭');
    const aside = h(
      'aside',
      { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': '事件证据' },
      h(
        'div',
        { class: 'drawer-header' },
        h(
          'div',
          {},
          h('h2', { class: 'drawer-title' }, '事件证据'),
          h('p', { class: 'muted small mono' }, eventSummary?.id || ''),
        ),
        closeButton,
      ),
      body,
    );
    const layer = h('div', { class: 'drawer-layer' }, h('div', { class: 'drawer-backdrop', onClick: () => close() }), aside);

    function close() {
      if (closed) return;
      closed = true;
      document.removeEventListener('keydown', onKey);
      layer.remove();
      if (drawer && drawer.layer === layer) {
        drawer = null;
        state.detail = { open: false, event_id: '' };
      }
    }
    function onKey(event) {
      if (!layer.isConnected) {
        document.removeEventListener('keydown', onKey);
        return;
      }
      if (event.key === 'Escape') close();
    }

    closeButton.addEventListener('click', close);
    document.addEventListener('keydown', onKey);
    drawer = { close, layer };
    state.detail = { open: true, event_id: typeof eventSummary?.id === 'string' ? eventSummary.id : '' };
    container.appendChild(layer);

    async function loadDetail() {
      clear(body).appendChild(h('p', { class: 'muted' }, '正在加载事件证据…'));
      try {
        const event = await api.get(`/api/events/${encodeURIComponent(eventSummary.id)}`);
        if (closed || !layer.isConnected) return;
        clear(body).appendChild(renderEvidenceDrawerContent(event));
      } catch (err) {
        if (closed || !layer.isConnected) return;
        clear(body).appendChild(errorBox(formatApiError(err), { onRetry: () => loadDetail() }));
      }
    }
    if (preloadedEvent && typeof preloadedEvent === 'object') {
      clear(body).appendChild(renderEvidenceDrawerContent(preloadedEvent));
    } else {
      loadDetail();
    }
  }

  function renderEventRow(event) {
    const evidenceCount = Array.isArray(event.evidence) ? event.evidence.length : 0;
    const detailButton = h('button', { class: 'btn btn-small', type: 'button' }, `证据（${evidenceCount}）`);
    detailButton.addEventListener('click', () => openEvidenceDrawer(event));
    const secondary = [];
    if (event.rule_id) secondary.push(`规则 ${event.rule_id}`);
    if (event.decision_id) secondary.push(`决策 ${event.decision_id}`);
    return h(
      'tr',
      {},
      h(
        'td',
        { title: formatTime(event.ts) },
        formatTimeShort(event.ts),
        h('div', { class: 'muted small' }, formatRelativeTime(event.ts)),
      ),
      h('td', {}, badge(formatEventKind(event.kind), kindTone(event.kind)), h('div', { class: 'muted small mono' }, event.kind || '—')),
      h('td', { class: 'small' }, serverName(event.server_id)),
      h('td', { class: 'mono' }, event.ip || '—'),
      h('td', {}, formatScope(event.scope)),
      h('td', { class: 'small' }, eventActionLabel(event.action)),
      h(
        'td',
        { class: 'cell-wrap' },
        event.reason || '—',
        secondary.length ? h('div', { class: 'muted small mono' }, secondary.join(' · ')) : null,
        event.ban_seconds ? h('div', { class: 'muted small' }, `封禁 ${formatDuration(Number(event.ban_seconds))}`) : null,
      ),
      h('td', {}, detailButton),
    );
  }

  function renderEvents(events, info) {
    if (!events.length) {
      return emptyState(
        '没有符合条件的事件',
        '调整服务器、事件类型或来源 IP 过滤条件；agent 离线期间产生的事件会在重连后补传。',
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
            h('th', {}, '时间'),
            h('th', {}, '类型'),
            h('th', {}, '服务器'),
            h('th', {}, '来源 IP'),
            h('th', {}, '作用域'),
            h('th', {}, '动作'),
            h('th', {}, '原因 / 关联'),
            h('th', {}, '证据'),
          ),
        ),
        h('tbody', {}, events.map(renderEventRow)),
      ),
    );
    const prevButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasPrev, onClick: () => goToOffset(info.prevOffset) }, '上一页');
    const nextButton = h('button', { class: 'btn btn-small', type: 'button', disabled: !info.hasNext, onClick: () => goToOffset(info.nextOffset) }, '下一页');
    return h(
      'div',
      { class: 'stack-tight' },
      table,
      h('div', { class: 'pager' }, h('span', { class: 'muted small' }, formatPagination(info)), h('div', { class: 'pager-actions' }, prevButton, nextButton)),
    );
  }

  function goToOffset(offset) {
    state.offset = Math.max(0, offset);
    loadEvents();
  }

  async function loadEvents() {
    const seq = ++loadSeq;
    const requestedOffset = state.offset;
    state.events = [];
    clear(listBox).appendChild(h('p', { class: 'muted' }, '正在加载事件…'));
    try {
      const query = buildEventQuery({ ...state.filters, limit: state.limit, offset: state.offset });
      const data = await api.get(`/api/events${query}`);
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const events = Array.isArray(data?.events) ? data.events : [];
      state.events = events;
      const info = normalizePagination({
        total: data?.total ?? events.length,
        limit: data?.limit ?? state.limit,
        offset: data?.offset ?? state.offset,
      });
      if (info.offset !== state.offset) state.offset = info.offset;
      if (events.length === 0 && info.total > 0 && info.offset !== requestedOffset) {
        return loadEvents();
      }
      listTitle.textContent = `事件时间线（${info.total}）`;
      clear(listBox).appendChild(renderEvents(events, info));
      return { ok: true };
    } catch (err) {
      if (seq !== loadSeq || !container.isConnected) return { ok: false, error: '加载已取消' };
      const message = formatApiError(err);
      listTitle.textContent = '事件时间线';
      clear(listBox).appendChild(errorBox(message, { onRetry: () => loadEvents() }));
      return { ok: false, error: message };
    }
  }

  function fillServerSelect() {
    const current = state.filters.server_id;
    clear(filterServer).appendChild(option('', '全部服务器', current === ''));
    for (const server of state.servers) {
      filterServer.appendChild(option(server.id, serverLabel(server), server.id === current));
    }
  }

  async function loadServers() {
    try {
      const data = await api.get('/api/servers');
      if (!container.isConnected) return;
      state.servers = Array.isArray(data?.servers) ? data.servers : [];
      fillServerSelect();
    } catch {
      // Keep the placeholder option; the event list still loads.
    }
  }

  const refreshAll = h('button', { class: 'btn', type: 'button' }, '全部刷新');
  refreshAll.addEventListener('click', () => {
    loadServers();
    loadEvents();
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
          h('h1', { class: 'page-title' }, '事件时间线'),
          h('p', { class: 'page-subtitle muted' }, 'agent 上报的规则命中、封禁生效/到期/移除、白名单拒绝与熔断暂停事件'),
        ),
        h('div', { class: 'actions' }, refreshAll),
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

  const executeAssistantAction = createEventsActions({
    getFilters: () => state.filters,
    applyFilters: async (nextFilters) => {
      const previousFilters = { ...state.filters };
      const previousOffset = state.offset;
      const previousLimit = state.limit;
      state.filters = {
        server_id: typeof nextFilters.server_id === 'string' ? nextFilters.server_id : state.filters.server_id,
        kind: typeof nextFilters.kind === 'string' ? nextFilters.kind : state.filters.kind,
        ip: typeof nextFilters.ip === 'string' ? nextFilters.ip : state.filters.ip,
      };
      const appliedFilters = { ...state.filters };
      syncFilterControls();
      state.offset = 0;
      const expectedLoadSeq = loadSeq + 1;
      const result = await loadEvents();
      if (!result || !result.ok) {
        const unchanged =
          loadSeq === expectedLoadSeq &&
          state.limit === previousLimit &&
          state.offset === 0 &&
          state.filters.server_id === appliedFilters.server_id &&
          state.filters.kind === appliedFilters.kind &&
          state.filters.ip === appliedFilters.ip;
        if (unchanged) {
          state.filters = previousFilters;
          state.offset = previousOffset;
          syncFilterControls();
        }
        throw new Error((result && result.error) || '事件列表加载失败');
      }
    },
    findEvent: (eventId) =>
      state.events.find((event) => event && String(event.id) === eventId) || null,
    fetchEvent: (eventId) => api.get(`/api/events/${encodeURIComponent(eventId)}`),
    openEvent: (event, meta = {}) => {
      openEvidenceDrawer(event, meta.preloaded ? event : null);
    },
  });

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'events',
      getState: () => ({
        filters: {
          server_id: state.filters.server_id,
          kind: state.filters.kind,
          ip: state.filters.ip,
        },
        pagination: { offset: state.offset, limit: state.limit },
        detail: { open: state.detail.open, event_id: state.detail.event_id },
      }),
      capabilities: ASSISTANT_CAPABILITIES,
      executeAction: executeAssistantAction,
    });
  }

  syncFilterControls();
  loadServers();
  loadEvents();
}
