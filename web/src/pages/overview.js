import { api, formatApiError } from '../api.js';
import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import { formatHourLabel, formatTime } from '../lib/format.js';

export const title = '总览';

function statCard(label, value, hint, tone = '') {
  return h(
    'div',
    { class: `stat-card${tone ? ` stat-${tone}` : ''}` },
    h('div', { class: 'stat-label' }, label),
    h('div', { class: 'stat-value' }, String(value)),
    hint ? h('div', { class: 'stat-hint muted' }, hint) : null,
  );
}

function renderEventChart(buckets, timeZone) {
  if (!buckets.length) {
    return emptyState('暂无 24 小时事件数据', '事件桶由 center 按小时汇总返回。');
  }
  const maxCount = buckets.reduce((max, bucket) => Math.max(max, Number(bucket.count) || 0), 0);
  const columns = buckets.map((bucket, index) => {
    const count = Number(bucket.count) || 0;
    const label = formatHourLabel(bucket.hour, { timeZone });
    const heightPct = maxCount > 0 ? (count > 0 ? Math.max(6, Math.round((count / maxCount) * 100)) : 0) : 0;
    const showTick = index % 6 === 0 || index === buckets.length - 1;
    return h(
      'div',
      { class: 'chart-col', title: `${label} · ${count} 条事件` },
      h(
        'div',
        { class: 'chart-bar-wrap' },
        h('div', {
          class: `chart-bar${count === 0 ? ' is-empty' : ''}`,
          style: { height: `${heightPct}%` },
          dataset: { count: String(count) },
        }),
      ),
      h('span', { class: 'chart-tick' }, showTick ? label : ''),
    );
  });
  return h(
    'div',
    { class: 'chart-block' },
    h(
      'div',
      { class: 'chart-meta muted small' },
      h('span', {}, `峰值 ${maxCount} 条/小时`),
      h('span', {}, '悬停柱状条查看具体小时与事件数'),
    ),
    h('div', { class: 'chart-bars', role: 'img', 'aria-label': `过去 24 小时事件分布，峰值 ${maxCount} 条每小时` }, columns),
  );
}

function renderTopSources(sources) {
  if (!sources.length) {
    return emptyState('24 小时内暂无攻击来源', '事件上报后会按来源 IP 聚合展示。');
  }
  const rows = sources.map((source, index) =>
    h(
      'tr',
      {},
      h('td', { class: 'mono' }, `#${index + 1}`),
      h('td', { class: 'mono' }, source.ip || '—'),
      h('td', {}, String(Number(source.count) || 0)),
    ),
  );
  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: 'table' },
      h('thead', {}, h('tr', {}, h('th', {}, '排名'), h('th', {}, '来源 IP'), h('th', {}, '事件数'))),
      h('tbody', {}, rows),
    ),
  );
}

export function render(container, ctx) {
  const content = h('div', { class: 'overview-content' });
  const updatedAt = h('span', { class: 'muted small' });
  const refreshButton = h('button', { class: 'btn', type: 'button' }, '刷新');
  let overviewState = {
    loaded: false,
    load_failed: false,
    servers_total: 0,
    servers_online: 0,
    active_bans: 0,
    events_24h: 0,
    top_sources: [],
  };

  function applyOverviewState(data) {
    const overview = data && typeof data === 'object' ? data : {};
    const buckets = Array.isArray(overview.events_24h) ? overview.events_24h : [];
    const topSources = Array.isArray(overview.top_sources) ? overview.top_sources : [];
    overviewState = {
      loaded: true,
      load_failed: false,
      servers_total: Number(overview.servers_total) || 0,
      servers_online: Number(overview.servers_online) || 0,
      active_bans: Number(overview.active_bans) || 0,
      events_24h: buckets.reduce((sum, bucket) => sum + (Number(bucket && bucket.count) || 0), 0),
      top_sources: topSources
        .slice(0, 5)
        .map((source) => (source && typeof source.ip === 'string' ? source.ip : ''))
        .filter(Boolean),
    };
  }

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'overview',
      getState: () => ({ ...overviewState, top_sources: overviewState.top_sources.slice() }),
      capabilities: [],
    });
  }

  async function load() {
    setBusy(refreshButton, true, '刷新中…');
    clear(content).appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载总览…')));
    try {
      const data = await api.get('/api/overview');
      applyOverviewState(data);
      renderOverview(data);
      updatedAt.textContent = `更新于 ${formatTime(Date.now())}`;
    } catch (err) {
      overviewState = { ...overviewState, load_failed: true };
      clear(content).appendChild(
        h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: () => load() })),
      );
    } finally {
      setBusy(refreshButton, false);
    }
  }

  function renderOverview(data) {
    const overview = data && typeof data === 'object' ? data : {};
    const serversTotal = Number(overview.servers_total) || 0;
    const serversOnline = Number(overview.servers_online) || 0;
    const activeBans = Number(overview.active_bans) || 0;
    const buckets = Array.isArray(overview.events_24h) ? overview.events_24h : [];
    const topSources = Array.isArray(overview.top_sources) ? overview.top_sources : [];
    const events24h = buckets.reduce((sum, bucket) => sum + (Number(bucket.count) || 0), 0);

    const onlineTone = serversOnline > 0 ? 'success' : serversTotal > 0 ? 'warn' : '';
    const cards = h(
      'div',
      { class: 'stat-grid' },
      statCard('在线服务器', `${serversOnline} / ${serversTotal}`, `共 ${serversTotal} 台已注册，${serversOnline} 台在线`, onlineTone),
      statCard('活跃封禁', activeBans, '当前未过期且生效的去重 IP 数', activeBans > 0 ? 'danger' : ''),
      statCard('24 小时事件', events24h, '过去 24 小时全部事件总数'),
    );

    const chartCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, '24 小时事件趋势'), badge('每小时事件数', 'info')),
      renderEventChart(buckets, undefined),
    );
    const sourcesCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, 'Top 攻击源'), badge('24 小时', 'info')),
      renderTopSources(topSources),
    );

    clear(content).appendChild(h('div', { class: 'stack' }, cards, chartCard, sourcesCard));
  }

  refreshButton.addEventListener('click', () => load());
  container.appendChild(
    h(
      'div',
      { class: 'page' },
      h(
        'header',
        { class: 'page-header' },
        h('div', {}, h('h1', { class: 'page-title' }, '总览'), h('p', { class: 'page-subtitle muted' }, '服务器在线情况、活跃封禁与 24 小时攻击概况')),
        h('div', { class: 'actions' }, updatedAt, refreshButton),
      ),
      content,
    ),
  );
  load();
}
