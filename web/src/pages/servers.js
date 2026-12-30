import { api, formatApiError } from '../api.js';
import { createEnrollmentTokensCard } from '../components/enrollmentTokens.js';
import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import {
  agentUpdateAvailability,
  agentUpdateResultNotice,
  formatBytes,
  formatEnforcerMode,
  formatNginxLogOrigin,
  formatRelativeTime,
  formatServerStatus,
  formatTime,
  formatTimeShort,
} from '../lib/format.js';
import {
  LOG_SOURCE_FORMATS,
  LOG_SOURCE_FIRST_SAVE_NOTICE,
  LOG_SOURCE_UNSUPPORTED_MESSAGE,
  addLogSource,
  attachLogPath,
  detachLogPath,
  formatLogSourceType,
  initialLogSourcesDraft,
  isGlobPattern,
  logSourceToForm,
  logSourcesPayload,
  logSourcesStatusView,
  nginxLogActionView,
  removeLogSource,
  targetLogSources,
  updateLogSourcePath,
  validateLogSources,
} from '../lib/logSources.js';
import {
  renderLogSourcesCard,
  renderLogSourcesErrorCard,
  renderNginxLogsCard,
} from '../components/serverLogSources.js';

export const title = '服务器';

export const ASSISTANT_CAPABILITIES = Object.freeze([]);

function serverStatusTone(online) {
  return online === true ? 'success' : 'muted';
}

function lastSeenCell(lastSeenAt) {
  if (!lastSeenAt) return h('span', { class: 'muted' }, '—');
  return h(
    'span',
    { title: formatTime(lastSeenAt) },
    `${formatRelativeTime(lastSeenAt)}`,
    h('span', { class: 'muted small' }, ` · ${formatTimeShort(lastSeenAt)}`),
  );
}

function listPreview(items, max = 2) {
  if (!items.length) return null;
  const shown = items.slice(0, max).join(', ');
  const more = items.length > max ? ` +${items.length - max}` : '';
  return h('div', { class: 'mono muted small' }, `${shown}${more}`);
}

function renderServersList(servers, onRefresh) {
  const card = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, `服务器列表（${servers.length}）`),
      h('button', { class: 'btn btn-small', type: 'button', onClick: onRefresh }, '刷新'),
    ),
  );

  if (!servers.length) {
    card.appendChild(
      emptyState('还没有已注册的服务器', '在下方创建一个注册 Token，然后在 Linux 主机上以 root 执行安装命令完成接入。'),
    );
    return card;
  }

  const rows = servers.map((server) => {
    const activeBans = Array.isArray(server.active_bans) ? server.active_bans : [];
    const pausedRules = Array.isArray(server.paused_rules) ? server.paused_rules : [];
    const nginxLogs = Array.isArray(server.nginx_logs) ? server.nginx_logs : [];
    const tailedLogs = nginxLogs.filter((item) => item && item.tailed === true).length;
    const detailHash = `#/servers/${encodeURIComponent(server.id || '')}`;
    return h(
      'tr',
      {},
      h(
        'td',
        {},
        h('a', { href: detailHash, class: 'link-strong' }, server.hostname || server.id || '未命名服务器'),
        h('div', { class: 'mono muted small' }, server.id || '—'),
      ),
      h('td', {}, badge(formatServerStatus(server.online), serverStatusTone(server.online))),
      h('td', { class: 'mono' }, server.version || '—'),
      h('td', { class: 'mono' }, `${server.os || '—'} / ${server.arch || '—'}`),
      h('td', { class: 'mono' }, formatEnforcerMode(server.enforcer_mode)),
      h('td', {}, lastSeenCell(server.last_seen_at)),
      h(
        'td',
        {},
        h('span', { class: activeBans.length ? 'count-danger' : '' }, String(activeBans.length)),
        listPreview(activeBans),
      ),
      h(
        'td',
        {},
        h('span', { class: pausedRules.length ? 'count-warn' : '' }, String(pausedRules.length)),
        listPreview(pausedRules),
      ),
      h(
        'td',
        {},
        nginxLogs.length
          ? h('span', { class: tailedLogs ? '' : 'count-warn' }, `${nginxLogs.length}（已接入 ${tailedLogs}）`)
          : h('span', { class: 'muted' }, '—'),
      ),
      h('td', { class: 'mono' }, String(Number(server.queue_depth) || 0)),
      h('td', {}, h('a', { href: detailHash, class: 'link' }, '详情')),
    );
  });

  card.appendChild(
    h(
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
            h('th', {}, '主机名'),
            h('th', {}, '状态'),
            h('th', {}, '版本'),
            h('th', {}, '系统 / 架构'),
            h('th', {}, 'Enforcer'),
            h('th', {}, '最后心跳'),
            h('th', {}, '活跃封禁'),
            h('th', {}, '暂停规则'),
            h('th', {}, 'Nginx 日志'),
            h('th', {}, '队列'),
            h('th', {}, '操作'),
          ),
        ),
        h('tbody', {}, rows),
      ),
    ),
  );
  return card;
}

export function render(container, ctx) {
  const serverSection = h('div', { class: 'stack' });
  const isActive = () => !ctx || typeof ctx.isCurrent !== 'function' || ctx.isCurrent();

  const { element: tokensCard, loadTokens } = createEnrollmentTokensCard({
    isActive,
    title: '注册 Token 与接入',
    description:
      '一次性 token 默认 24 小时有效，仅存哈希；创建后明文只返回一次，用于执行安装脚本接入 Linux 主机。',
    issuedTitle: '一次性注册 Token',
    issuedCommandLabel: '安装命令（在目标 Linux 主机以 root 执行）',
    issuedHint:
      '若尚未构建 agent 下载产物，安装脚本中的下载路由会返回 404 DOWNLOAD_NOT_BUILT；请先在 center 侧执行 make center。',
  });

  async function loadServers() {
    clear(serverSection).appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载服务器…')));
    try {
      const data = await api.get('/api/servers');
      const servers = Array.isArray(data?.servers) ? data.servers : [];
      clear(serverSection).appendChild(renderServersList(servers, loadServers));
    } catch (err) {
      clear(serverSection).appendChild(
        h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: loadServers })),
      );
    }
  }

  container.appendChild(
    h(
      'div',
      { class: 'page' },
      h(
        'header',
        { class: 'page-header' },
        h('div', {}, h('h1', { class: 'page-title' }, '服务器'), h('p', { class: 'page-subtitle muted' }, '已接入 agent 的状态、版本、心跳与封禁情况，以及一次性注册 Token')),
        h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onClick: () => { loadServers(); loadTokens(); } }, '全部刷新')),
      ),
      h('div', { class: 'stack' }, serverSection, tokensCard),
    ),
  );

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'servers',
      getState: () => ({ view: 'list' }),
      capabilities: ASSISTANT_CAPABILITIES,
    });
  }

  loadServers();
  loadTokens();
}

function detailItem(label, value) {
  return h('div', { class: 'detail-item' }, h('dt', { class: 'detail-label muted' }, label), h('dd', { class: 'detail-value' }, value));
}

function renderServerDetail(server, handlers = {}) {
  const activeBans = Array.isArray(server.active_bans) ? server.active_bans : [];
  const pausedRules = Array.isArray(server.paused_rules) ? server.paused_rules : [];
  const availability = agentUpdateAvailability(server);
  const updateMessage = h('div', { class: 'stack', hidden: true });
  const upgradeButtons = [];
  let upgradeBusy = false;

  function setUpgradeBusy(busy) {
    upgradeBusy = busy;
    for (const button of upgradeButtons) {
      if (busy) {
        if (button.dataset.idleLabel === undefined) button.dataset.idleLabel = button.textContent;
        button.disabled = true;
        button.textContent = '升级中…';
      } else {
        button.disabled = !availability.available;
        button.textContent = '升级 Agent';
        button.title = availability.reason || '';
        delete button.dataset.idleLabel;
      }
    }
  }

  async function handleUpgrade() {
    if (upgradeBusy || !availability.available) return;
    if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
      const ok = window.confirm(
        `确定升级服务器 ${server.hostname || server.id || ''} 的 Agent？升级过程中会下载并替换 agent 二进制，随后重启服务。`,
      );
      if (!ok) return;
    }
    updateMessage.hidden = true;
    updateMessage.replaceChildren();
    setUpgradeBusy(true);
    try {
      const result = await api.post(`/api/servers/${encodeURIComponent(server.id || '')}/update-agent`, {});
      const notice = agentUpdateResultNotice(result);
      updateMessage.replaceChildren(
        h('div', { class: `notice${notice.tone ? ` notice-${notice.tone}` : ''}`, role: 'status' }, notice.text),
      );
      updateMessage.hidden = false;
      if (
        result &&
        result.status === 'updated' &&
        typeof window !== 'undefined' &&
        typeof window.setTimeout === 'function'
      ) {
        window.setTimeout(() => {
          if (typeof handlers.reload === 'function') handlers.reload();
        }, 3000);
      }
    } catch (err) {
      updateMessage.replaceChildren(
        h('div', { class: 'notice notice-danger', role: 'alert' }, formatApiError(err)),
      );
      updateMessage.hidden = false;
    } finally {
      setUpgradeBusy(false);
    }
  }

  function makeUpgradeButton() {
    const button = h(
      'button',
      {
        class: 'btn btn-primary btn-small',
        type: 'button',
        disabled: !availability.available,
        title: availability.reason || '',
        onClick: handleUpgrade,
      },
      '升级 Agent',
    );
    upgradeButtons.push(button);
    return button;
  }

  const summaryCard = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '基本信息'),
      h(
        'div',
        { class: 'actions' },
        badge(formatServerStatus(server.online), serverStatusTone(server.online)),
        makeUpgradeButton(),
      ),
    ),
    h(
      'dl',
      { class: 'detail-grid' },
      detailItem('主机名', server.hostname || '—'),
      detailItem('服务器 ID', h('span', { class: 'mono' }, server.id || '—')),
      detailItem('状态', formatServerStatus(server.online)),
      detailItem('版本', h('span', { class: 'mono' }, server.version || '—')),
      detailItem('Center 提供的 Agent 版本', h('span', { class: 'mono' }, server.agent_version || '—')),
      detailItem('操作系统', h('span', { class: 'mono' }, server.os || '—')),
      detailItem('架构', h('span', { class: 'mono' }, server.arch || '—')),
      detailItem('Enforcer 模式', h('span', { class: 'mono' }, formatEnforcerMode(server.enforcer_mode))),
      detailItem('最后心跳', server.last_seen_at ? `${formatRelativeTime(server.last_seen_at)}（${formatTime(server.last_seen_at)}）` : '—'),
      detailItem('注册时间', formatTime(server.created_at)),
      detailItem('待补传队列深度', String(Number(server.queue_depth) || 0)),
      detailItem('活跃封禁数', String(activeBans.length)),
      detailItem('暂停规则数', String(pausedRules.length)),
    ),
    availability.reason ? h('p', { class: 'muted small' }, availability.reason) : null,
    updateMessage,
  );

  const bansCard = h(
    'section',
    { class: 'card' },
    h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, `活跃封禁（${activeBans.length}）`)),
    activeBans.length
      ? h('div', { class: 'chip-list' }, activeBans.map((ip) => h('span', { class: 'chip chip-danger mono' }, ip)))
      : emptyState('该服务器当前没有活跃封禁', ''),
  );

  const pausedCard = h(
    'section',
    { class: 'card' },
    h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, `暂停规则（${pausedRules.length}）`)),
    pausedRules.length
      ? h('div', { class: 'chip-list' }, pausedRules.map((ruleId) => h('span', { class: 'chip chip-warn mono' }, ruleId)))
      : emptyState('该服务器没有因熔断而暂停的规则', '规则在 60 秒内封禁次数超过 max_bans_per_minute 时会触发熔断暂停。'),
  );

  const logSourcesCard = handlers.logError && !handlers.logView
    ? renderLogSourcesErrorCard(handlers.logError, handlers.onRetryLogSources)
    : renderLogSourcesCard(handlers.logView, {
        notice: handlers.logNotice,
        logError: handlers.logError,
        onRetry: handlers.onRetryLogSources,
        onSave: handlers.onSaveLogSources,
        makeUpgradeButton,
      });

  return h(
    'div',
    { class: 'stack' },
    summaryCard,
    logSourcesCard,
    renderNginxLogsCard(server, handlers.logView, {
      onSave: handlers.onSaveLogSources,
      logError: handlers.logError,
    }),
    h('div', { class: 'grid-2' }, bansCard, pausedCard),
  );
}

export function renderDetail(container, ctx, serverId) {
  const content = h('div', {});
  const heading = h('h1', { class: 'page-title' }, '服务器详情');
  let serverState = null;
  let logView = null;
  let logError = '';
  let logNotice = null;

  const isActive = () => !ctx || typeof ctx.isCurrent !== 'function' || ctx.isCurrent();

  function renderAll() {
    if (!serverState || !isActive()) return;
    if (serverState.hostname) heading.textContent = serverState.hostname;
    clear(content).appendChild(
      renderServerDetail(serverState, {
        logView,
        logError,
        logNotice,
        reload: load,
        onRetryLogSources: refreshLogSources,
        onSaveLogSources: saveLogSources,
      }),
    );
  }

  async function saveLogSources(sources) {
    const previousView = logView;
    const firstSave = Boolean(
      previousView && previousView.supported === true && Number(previousView.desired_revision) <= 0,
    );
    try {
      const updated = await api.put(
        `/api/servers/${encodeURIComponent(serverId)}/log-sources`,
        logSourcesPayload(sources),
      );
      if (!isActive()) return { ok: false, error: '页面已切换，未应用响应' };
      logView = updated && typeof updated === 'object' ? updated : logView;
      logError = '';
      logNotice = {
        tone: 'success',
        text: firstSave
          ? LOG_SOURCE_FIRST_SAVE_NOTICE
          : `日志源配置已保存${logView && logView.desired_revision ? `（期望 revision ${logView.desired_revision}）` : ''}，等待 Agent 应用或查看下方状态。`,
      };
      renderAll();
      return { ok: true, view: logView };
    } catch (err) {
      return { ok: false, error: formatApiError(err), code: err && err.code };
    }
  }

  async function refreshLogSources() {
    try {
      const view = await api.get(`/api/servers/${encodeURIComponent(serverId)}/log-sources`);
      if (!isActive()) return;
      logView = view;
      logError = '';
      logNotice = null;
      renderAll();
    } catch (err) {
      if (!isActive()) return;
      logError = formatApiError(err);
      renderAll();
    }
  }

  async function load() {
    clear(content).appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载服务器详情…')));
    logNotice = null;
    try {
      const results = await Promise.allSettled([
        api.get(`/api/servers/${encodeURIComponent(serverId)}`),
        api.get(`/api/servers/${encodeURIComponent(serverId)}/log-sources`),
      ]);
      if (!isActive()) return;
      const serverResult = results[0];
      const logResult = results[1];
      if (serverResult.status === 'rejected') throw serverResult.reason;
      serverState = serverResult.value;
      if (logResult.status === 'fulfilled') {
        logView = logResult.value;
        logError = '';
      } else {
        logView = null;
        logError = formatApiError(logResult.reason);
      }
      renderAll();
    } catch (err) {
      if (!isActive()) return;
      if (err && err.code === 'NOT_FOUND') {
        clear(content).appendChild(
          h(
            'div',
            { class: 'card' },
            emptyState('服务器不存在', '它可能尚未注册，或链接中的服务器 ID 有误。'),
            h('div', { class: 'center-actions' }, h('a', { class: 'btn', href: '#/servers' }, '返回服务器列表')),
          ),
        );
      } else {
        clear(content).appendChild(
          h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: () => load() })),
        );
      }
    }
  }

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'servers',
      getState: () => ({ view: 'detail', server_id: String(serverId) }),
      capabilities: ASSISTANT_CAPABILITIES,
    });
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
          h('a', { class: 'back-link', href: '#/servers' }, '← 返回服务器列表'),
          heading,
          h('p', { class: 'page-subtitle muted mono' }, serverId),
        ),
        h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', onClick: () => load() }, '刷新')),
      ),
      content,
    ),
  );
  load();
}
