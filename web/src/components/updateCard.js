// "系统更新" settings card. Shows the release status from the shared update
// controller and lets administrators check for updates or confirm an update.

import { badge, h, setBusy } from '../lib/dom.js';
import { formatTime } from '../lib/format.js';
import {
  isUpdateActionable,
  normalizeUpdateStatus,
  updateTargetLabel,
  updateVersionKey,
} from '../lib/updateState.js';

function detailItem(label, valueNode) {
  return h(
    'div',
    { class: 'detail-item' },
    h('dt', { class: 'detail-label muted' }, label),
    h('dd', { class: 'detail-value' }, valueNode),
  );
}

function statusPresentation(state) {
  const status = state.status || normalizeUpdateStatus({});
  if (state.phase === 'updating' || status.applying) return ['正在更新', 'warn'];
  if (state.phase === 'succeeded') return ['更新完成', 'success'];
  if (state.phase === 'failed') return ['更新失败', 'danger'];
  if (state.checkError) return ['检查失败', 'danger'];
  if (status.error) return ['检查失败', 'danger'];
  if (!status.configured) return state.loaded ? ['未配置更新源', 'muted'] : ['未检查', 'muted'];
  if (status.update_available) return ['发现新版本', 'warn'];
  if (state.loaded) return ['已是最新', 'success'];
  return ['未检查', 'muted'];
}

function noticeFor(state) {
  const status = state.status || normalizeUpdateStatus({});
  if (state.phase === 'updating' || status.applying) {
    const target = state.targetVersion || updateTargetLabel(status);
    return {
      tone: 'warn',
      text: `正在更新${target ? `到 ${target}` : ''}，正在下载，可能需要几分钟；center 重启期间面板会短暂不可用，完成后页面会自动刷新。`,
    };
  }
  if (state.phase === 'failed') {
    return { tone: 'danger', text: `更新失败：${state.error || '请稍后重试或查看服务日志。'}` };
  }
  if (state.phase === 'succeeded') {
    return { tone: 'success', text: '更新完成，正在刷新页面…' };
  }
  if (state.checkError) {
    return { tone: 'danger', text: `检查更新失败：${state.checkError}` };
  }
  if (status.error) {
    return { tone: 'danger', text: `更新检查失败：${status.error}` };
  }
  if (!status.configured) {
    return {
      tone: '',
      text: '未配置更新源：未找到 /etc/fugare/update.json 或 download_base 为空。可在服务器上手动执行 fugarectl update，或使用 install-center.sh 重新安装以启用面板更新。',
    };
  }
  if (status.update_available) {
    const target = updateTargetLabel(status) || '新版本';
    return {
      tone: 'warn',
      text: `发现新版本 ${target}（当前 ${status.current_version || '未知'}）。点击“立即更新”并确认后，系统会下载、校验并替换二进制，随后重启 center；健康检查失败会自动回滚。`,
    };
  }
  return { tone: 'success', text: '当前已是最新版本。' };
}

export function createUpdateCard({ updates, isActive = () => true }) {
  const badgeSlot = h('span', {});
  const notice = h('div', { class: 'notice', hidden: true });
  const currentValue = h('span', { class: 'mono' }, '—');
  const latestValue = h('span', { class: 'mono' }, '—');
  const channelValue = h('span', { class: 'mono' }, '—');
  const sourceValue = h('span', { class: 'mono' }, '—');
  const checkedValue = h('span', {}, '—');
  const statusValue = h('span', {}, '未检查');
  const messageSlot = h('div', { class: 'form-error-slot' });

  let unsubscribe = null;
  let disposed = false;

  function cleanup() {
    if (disposed) return;
    disposed = true;
    if (unsubscribe) {
      unsubscribe();
      unsubscribe = null;
    }
  }

  const checkButton = h(
    'button',
    {
      class: 'btn',
      type: 'button',
      id: 'update-check-button',
      onClick: async () => {
        messageSlot.replaceChildren();
        setBusy(checkButton, true, '检查中…');
        try {
          await updates.refresh({ force: true });
        } finally {
          if (!disposed) setBusy(checkButton, false);
        }
      },
    },
    '检查更新',
  );

  const applyButton = h(
    'button',
    {
      class: 'btn btn-primary',
      type: 'button',
      id: 'update-apply-button',
      onClick: async () => {
        messageSlot.replaceChildren();
        const result = await updates.startUpdate({ prompt: true });
        if (result && !result.ok && !result.cancelled && result.error) {
          messageSlot.replaceChildren(h('div', { class: 'notice notice-danger', role: 'alert' }, result.error));
        }
      },
    },
    '立即更新',
  );

  const element = h(
    'section',
    { class: 'card', id: 'update-card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '系统更新'),
      badgeSlot,
    ),
    notice,
    h(
      'dl',
      { class: 'detail-grid' },
      detailItem('当前版本', currentValue),
      detailItem('最新版本', latestValue),
      detailItem('更新通道', channelValue),
      detailItem('下载源', sourceValue),
      detailItem('上次检查', checkedValue),
      detailItem('状态', statusValue),
    ),
    h(
      'p',
      { class: 'form-hint' },
      '更新由 root 权限的 fugare-update.service 执行；面板默认只在管理员确认后触发更新，不自动应用。',
    ),
    messageSlot,
    h('div', { class: 'form-actions' }, checkButton, applyButton),
  );

  function render(state) {
    const status = state.status || normalizeUpdateStatus({});
    const [label, tone] = statusPresentation(state);
    badgeSlot.replaceChildren(badge(label, tone));
    statusValue.textContent = label;

    currentValue.textContent = status.current_version || '—';
    latestValue.textContent =
      status.latest_version || (status.latest_center_sha256 ? `sha ${status.latest_center_sha256.slice(0, 12)}` : '—');
    channelValue.textContent = status.channel || '—';
    sourceValue.textContent = status.download_base || '—';
    checkedValue.textContent = formatTime(status.checked_at);

    const updating = state.phase === 'updating' || status.applying;
    const actionable = isUpdateActionable(status) && state.phase !== 'updating';
    applyButton.hidden = !actionable;
    applyButton.disabled = updating;
    checkButton.disabled = updating;

    if (state.loaded || updating || state.phase === 'failed' || state.phase === 'succeeded') {
      const view = noticeFor(state);
      notice.hidden = false;
      notice.className = view.tone ? `notice notice-${view.tone}` : 'notice';
      notice.textContent = view.text;
    } else {
      notice.hidden = true;
    }
  }

  function safeRender(state) {
    if (disposed) return;
    if (!isActive()) {
      cleanup();
      return;
    }
    render(state);
  }

  unsubscribe = updates.subscribe(safeRender);
  render(updates.getState());

  return {
    element,
    refresh(force = true) {
      return updates.refresh({ force });
    },
    destroy: cleanup,
  };
}

// Re-exported for tests/callers that want the same release key logic.
export { updateVersionKey };
