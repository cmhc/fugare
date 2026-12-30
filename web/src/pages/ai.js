import { api } from '../api.js';
import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import {
  aiErrorText,
  buildRuleDiff,
  draftStatusTone,
  formatEvidenceSample,
  formatReplaySummary,
  formatRuleJson,
  MAX_SAMPLE_LOG_LINES,
  parseSampleLogs,
  summarizeReplayResult,
  summarizeRuleDiff,
} from '../lib/ai.js';
import { ASSISTANT_DRAFT_CREATED_EVENT } from '../lib/assistantState.js';
import { buildQuery, formatStatus, formatTime } from '../lib/format.js';

export const title = 'AI 草案';

// The drafts page keeps a single window-level listener across renders so
// re-rendering the page replaces the old callback instead of stacking
// duplicate refreshes. Each callback also checks ctx.isCurrent() so a stale
// page never reloads drafts after navigation.
let draftCreatedBinding = null;

function bindDraftCreatedListener(ctx, onDraftCreated) {
  if (draftCreatedBinding) {
    const { target, listener } = draftCreatedBinding;
    if (target && typeof target.removeEventListener === 'function') {
      target.removeEventListener(ASSISTANT_DRAFT_CREATED_EVENT, listener);
    }
    draftCreatedBinding = null;
  }
  const target = typeof window !== 'undefined' ? window : null;
  if (!target || typeof target.addEventListener !== 'function') return;
  const listener = () => {
    if (!ctx || typeof ctx.isCurrent !== 'function' || !ctx.isCurrent()) return;
    onDraftCreated();
  };
  target.addEventListener(ASSISTANT_DRAFT_CREATED_EVENT, listener);
  draftCreatedBinding = { target, listener };
}

const DRAFT_STATUS_OPTIONS = [
  { value: 'pending', label: '待审批' },
  { value: '', label: '全部状态' },
  { value: 'approved', label: '已批准' },
  { value: 'rejected', label: '已拒绝' },
];

function renderRuleDiffTable(diff) {
  const headerCells = [h('th', {}, '字段')];
  if (!diff.isNew) headerCells.push(h('th', {}, '现有值'));
  headerCells.push(h('th', {}, '草案值'), h('th', {}, '变化'));

  const rows = diff.rows.map((row) => {
    const changeBadge =
      row.change === 'new'
        ? badge('新增', 'success')
        : row.change === 'changed'
          ? badge('变更', 'warn')
          : badge('未变', 'muted');
    const cells = [h('td', {}, row.label)];
    if (!diff.isNew) cells.push(h('td', { class: row.changed ? 'diff-before' : 'muted' }, row.beforeText));
    cells.push(h('td', { class: 'diff-after mono' }, row.afterText));
    cells.push(h('td', {}, changeBadge));
    return h('tr', { class: row.changed ? 'diff-row-changed' : '' }, cells);
  });

  return h(
    'div',
    { class: 'table-wrap' },
    h(
      'table',
      { class: 'table diff-table' },
      h('thead', {}, h('tr', {}, headerCells)),
      h('tbody', {}, rows),
    ),
  );
}

function renderReplayResult(replay) {
  const summary = summarizeReplayResult(replay);
  const replayMeta = summary.replayedAt
    ? h('span', { class: 'muted small' }, `回放时间 ${formatTime(summary.replayedAt)}`)
    : null;

  const ipBlock = summary.sampleIps.length
    ? h(
        'div',
        { class: 'chip-list' },
        summary.sampleIps.map((ip) => h('span', { class: 'chip chip-danger mono' }, ip)),
      )
    : h('span', { class: 'muted small' }, '无');

  const sampleBlock = summary.samples.length
    ? h(
        'div',
        { class: 'sample-list' },
        summary.samples.map((sample) => {
          const formatted = formatEvidenceSample(sample);
          return h(
            'div',
            { class: 'sample-item' },
            h(
              'div',
              { class: 'sample-meta' },
              h('span', { class: 'mono' }, formatted.timeText),
              h('span', { class: 'mono' }, formatted.fieldsText),
            ),
            h('pre', { class: 'sample-line' }, formatted.lineText),
          );
        }),
      )
    : h('p', { class: 'muted small' }, '没有匹配到样本行');

  return h(
    'div',
    { class: 'replay-result' },
    h(
      'div',
      { class: 'section-head' },
      h('h4', {}, `回放结果：${summary.headline}`),
      replayMeta,
    ),
    h(
      'div',
      { class: 'replay-stats' },
      badge(`扫描 ${summary.scannedLines} 行`, 'info'),
      badge(`命中 ${summary.matchCount} 条`, summary.hasMatches ? 'warn' : 'muted'),
      badge(`命中率 ${summary.matchRateText}`, 'info'),
      h('span', { class: 'muted small' }, `样本 IP：${summary.sampleIpText}`),
    ),
    h(
      'div',
      { class: 'field-label' },
      '样本 IP',
    ),
    ipBlock,
    h('div', { class: 'field-label' }, `样本（${summary.samples.length}）`),
    sampleBlock,
  );
}

function renderDraftCard(draft, state, actions) {
  const id = typeof draft.id === 'string' ? draft.id : '';
  const rule = draft.rule && typeof draft.rule === 'object' ? draft.rule : {};
  const status = typeof draft.status === 'string' ? draft.status : '';
  const existingRule = rule.id ? state.existingRules.get(rule.id) || null : null;
  const diff = buildRuleDiff(rule, existingRule);

  const cardErrorSlot = h('div', { class: 'form-error-slot' });

  const metaParts = [
    h('span', { class: 'mono' }, id || '—'),
    h('span', {}, `规则 ${rule.id || '—'}`),
    h('span', {}, `创建者 ${draft.created_by || '—'}`),
    h('span', {}, `创建于 ${formatTime(draft.created_at)}`),
  ];
  if (draft.reviewed_by) {
    metaParts.push(h('span', {}, `审批人 ${draft.reviewed_by}`));
  }
  if (draft.reviewed_at) {
    metaParts.push(h('span', {}, `审批于 ${formatTime(draft.reviewed_at)}`));
  }
  if (draft.rule_id) {
    metaParts.push(h('span', {}, `已生成规则 ${draft.rule_id}`));
  }

  const header = h(
    'div',
    { class: 'card-header' },
    h(
      'div',
      {},
      h('h3', { class: 'card-title' }, rule.name || '未命名规则'),
      h('div', { class: 'draft-meta muted small' }, metaParts.map((part, index) => (index ? [h('span', { class: 'muted' }, '·'), part] : part))),
    ),
    h('div', { class: 'draft-status' }, badge(formatStatus(status), draftStatusTone(status))),
  );

  const summaryBlock = draft.summary ? h('p', { class: 'draft-summary' }, draft.summary) : null;

  const diffBlock = h(
    'div',
    { class: 'draft-section' },
    h(
      'div',
      { class: 'section-head' },
      h('h4', {}, diff.isNew ? '规则字段（新建规则）' : '规则字段 diff'),
      h('span', { class: 'muted small' }, summarizeRuleDiff(diff)),
    ),
    renderRuleDiffTable(diff),
    h(
      'details',
      { class: 'rule-json-details' },
      h('summary', {}, '查看规则 JSON'),
      h('pre', { class: 'code-block code-multiline' }, formatRuleJson(rule)),
    ),
  );

  const replayResultBlock = draft.replay ? renderReplayResult(draft.replay) : null;

  let replayFormBlock = null;
  let actionsBlock = null;

  if (status === 'pending') {
    // Replay form: choose an online server or paste sample logs.
    const onlineCount = state.serverList.filter((server) => server && server.online).length;
    const modeSelect = h(
      'select',
      { class: 'input input-inline', 'aria-label': '回放来源' },
      h('option', { value: 'server', selected: onlineCount > 0 }, '在线服务器'),
      h('option', { value: 'logs', selected: onlineCount === 0 }, '粘贴样本日志'),
    );

    const serverOptions = [
      h('option', { value: '' }, state.serverList.length ? '请选择服务器' : state.serversError ? '服务器列表加载失败' : '暂无已注册服务器'),
    ];
    for (const server of state.serverList) {
      if (!server || !server.id) continue;
      const statusText = server.online ? '在线' : '离线';
      serverOptions.push(
        h(
          'option',
          { value: server.id },
          `${server.hostname || server.id}（${server.id}）· ${statusText}`,
        ),
      );
    }
    const serverSelect = h('select', { class: 'input input-inline', 'aria-label': '在线服务器' }, serverOptions);
    const serverHint = h('p', { class: 'muted small' }, '');

    function updateServerHint() {
      const selected = state.serverList.find((server) => server && server.id === serverSelect.value);
      if (!selected) {
        serverHint.textContent = state.serversError
          ? `服务器列表加载失败：${aiErrorText(state.serversError)}。可改用粘贴样本日志。`
          : '';
        return;
      }
      serverHint.textContent = selected.online
        ? '回放会在该在线 agent 上扫描最近的日志，不执行任何封禁。'
        : '该服务器当前离线，在线回放会返回 AGENT_OFFLINE；建议改用粘贴样本日志。';
    }
    serverSelect.addEventListener('change', updateServerHint);
    updateServerHint();

    const logsInput = h('textarea', {
      class: 'input',
      rows: '5',
      placeholder: '每行一条日志，例如：\nFailed password for root from 203.0.113.9 port 2222 ssh2',
      'aria-label': '样本日志',
    });
    const logsHint = h(
      'p',
      { class: 'muted small' },
      `每行一条日志，最多 ${MAX_SAMPLE_LOG_LINES} 行；只在 center 侧按草案规则回放，不会执行封禁。`,
    );
    const serverRow = h(
      'div',
      { class: 'replay-form-row' },
      h('label', { class: 'field-inline-label' }, '服务器'),
      serverSelect,
    );
    const logsBlock = h(
      'div',
      { class: 'field' },
      h('label', {}, '样本日志'),
      logsInput,
      logsHint,
    );
    serverRow.hidden = modeSelect.value !== 'server';
    logsBlock.hidden = modeSelect.value !== 'logs';
    modeSelect.addEventListener('change', () => {
      serverRow.hidden = modeSelect.value !== 'server';
      logsBlock.hidden = modeSelect.value !== 'logs';
    });

    const replayButton = h('button', { class: 'btn btn-primary', type: 'button' }, '开始回放');
    const replayErrorSlot = h('div', { class: 'form-error-slot' });

    replayButton.addEventListener('click', async () => {
      clear(replayErrorSlot);
      clear(actions.noticeSlot);
      const mode = modeSelect.value;
      let body;
      if (mode === 'server') {
        const serverId = serverSelect.value.trim();
        if (!serverId) {
          replayErrorSlot.replaceChildren(
            errorBox(
              state.serverList.length
                ? '请选择一台服务器，或改用粘贴样本日志。'
                : '暂无已注册服务器，请改用粘贴样本日志。',
            ),
          );
          return;
        }
        body = { server_id: serverId };
      } else {
        const logs = parseSampleLogs(logsInput.value);
        if (!logs.length) {
          replayErrorSlot.replaceChildren(errorBox('请粘贴至少一行样本日志。'));
          return;
        }
        if (logs.length > MAX_SAMPLE_LOG_LINES) {
          replayErrorSlot.replaceChildren(
            errorBox(`样本日志最多 ${MAX_SAMPLE_LOG_LINES} 行，当前为 ${logs.length} 行，请精简后重试。`),
          );
          return;
        }
        body = { sample_logs: logs };
      }

      setBusy(replayButton, true, '回放中…');
      try {
        const result = await api.post(`/api/ai/drafts/${encodeURIComponent(id)}/replay`, body);
        actions.onReplaySuccess(id, result);
      } catch (err) {
        replayErrorSlot.replaceChildren(errorBox(aiErrorText(err)));
        setBusy(replayButton, false);
      }
    });

    replayFormBlock = h(
      'div',
      { class: 'draft-section' },
      h(
        'div',
        { class: 'section-head' },
        h('h4', {}, '回放草案规则'),
        badge('不执行封禁', 'info'),
      ),
      h(
        'div',
        { class: 'replay-form' },
        h(
          'div',
          { class: 'replay-form-row' },
          h('label', { class: 'field-inline-label' }, '回放来源'),
          modeSelect,
          replayButton,
        ),
        serverRow,
        serverHint,
        logsBlock,
        replayErrorSlot,
      ),
    );

    // Approve / reject actions.
    const approveButton = h('button', { class: 'btn btn-primary', type: 'button' }, '批准并启用');
    const rejectButton = h('button', { class: 'btn btn-danger', type: 'button' }, '拒绝');

    async function review(action, button, otherButton, confirmText, busyLabel) {
      if (typeof window.confirm === 'function' && !window.confirm(confirmText)) return;
      clear(cardErrorSlot);
      clear(actions.noticeSlot);
      setBusy(button, true, busyLabel);
      otherButton.disabled = true;
      try {
        await api.post(`/api/ai/drafts/${encodeURIComponent(id)}/${action}`);
        actions.onReviewSuccess(id, action);
      } catch (err) {
        cardErrorSlot.replaceChildren(errorBox(aiErrorText(err)));
        setBusy(button, false);
        otherButton.disabled = false;
      }
    }

    approveButton.addEventListener('click', () =>
      review(
        'approve',
        approveButton,
        rejectButton,
        '确定批准该草案？批准后将创建或更新规则版本（enabled=true）并下发到在线服务器。',
        '批准中…',
      ),
    );
    rejectButton.addEventListener('click', () =>
      review(
        'reject',
        rejectButton,
        approveButton,
        '确定拒绝该草案？拒绝后不会创建规则，也不会下发策略。',
        '拒绝中…',
      ),
    );

    actionsBlock = h(
      'div',
      { class: 'draft-section' },
      h(
        'div',
        { class: 'draft-actions' },
        approveButton,
        rejectButton,
        h('span', { class: 'muted small' }, '批准/拒绝由当前登录管理员执行，并写入审计日志。'),
      ),
    );
  }

  return h(
    'article',
    { class: 'card draft-card', dataset: { draftId: id, draftStatus: status } },
    header,
    summaryBlock,
    cardErrorSlot,
    diffBlock,
    replayResultBlock,
    replayFormBlock,
    actionsBlock,
  );
}

export function render(container, ctx) {
  const state = {
    drafts: [],
    draftsLoading: false,
    draftsError: null,
    statusFilter: 'pending',
    serverList: [],
    serversError: null,
    existingRules: new Map(),
  };

  const draftsSlot = h('div', { class: 'stack' });
  const draftsNoticeSlot = h('div', {});
  const draftsMeta = h('span', { class: 'muted small' });
  const refreshButton = h('button', { class: 'btn', type: 'button' }, '刷新');
  const openAssistantButton = h(
    'button',
    {
      class: 'btn btn-primary',
      type: 'button',
      onClick: () => {
        if (ctx && typeof ctx.openAssistant === 'function') ctx.openAssistant();
      },
    },
    '打开 AI 助手',
  );
  const statusSelect = h(
    'select',
    { class: 'input input-inline', 'aria-label': '草案状态筛选' },
    DRAFT_STATUS_OPTIONS.map((option) =>
      h('option', { value: option.value, selected: option.value === state.statusFilter }, option.label),
    ),
  );

  function setNotice(text, tone) {
    clear(draftsNoticeSlot);
    if (!text) return;
    draftsNoticeSlot.appendChild(h('div', { class: `notice-box notice-${tone || 'warn'}`, role: 'status' }, text));
  }

  async function loadServers() {
    try {
      const data = await api.get('/api/servers');
      state.serverList = Array.isArray(data?.servers) ? data.servers : [];
      state.serversError = null;
    } catch (err) {
      state.serverList = [];
      state.serversError = err;
    }
  }

  async function loadRules() {
    try {
      const data = await api.get('/api/rules');
      const rules = Array.isArray(data?.rules) ? data.rules : [];
      const map = new Map();
      for (const rule of rules) {
        if (rule && typeof rule.id === 'string' && rule.id) map.set(rule.id, rule);
      }
      state.existingRules = map;
    } catch {
      // Existing-rule lookup is only a diff baseline; keep the previous map.
    }
  }

  let loadSeq = 0;

  async function loadDrafts() {
    const seq = ++loadSeq;
    state.draftsLoading = true;
    renderDrafts();
    try {
      const query = buildQuery({ status: state.statusFilter, limit: 100 });
      const data = await api.get(`/api/ai/drafts${query}`);
      if (seq !== loadSeq || container.isConnected === false) return;
      state.drafts = Array.isArray(data?.drafts) ? data.drafts : [];
      state.draftsError = null;
    } catch (err) {
      if (seq !== loadSeq || container.isConnected === false) return;
      state.drafts = [];
      state.draftsError = err;
    } finally {
      if (seq === loadSeq) {
        state.draftsLoading = false;
        renderDrafts();
      }
    }
  }

  async function reloadDraftsAndRules() {
    await loadRules();
    await loadDrafts();
  }

  function renderDrafts() {
    clear(draftsSlot);
    draftsMeta.textContent = state.draftsLoading ? '草案加载中…' : `共 ${state.drafts.length} 条`;

    if (state.draftsLoading) {
      draftsSlot.appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载草案…')));
      return;
    }
    if (state.draftsError) {
      draftsSlot.appendChild(
        h(
          'div',
          { class: 'card' },
          errorBox(aiErrorText(state.draftsError), { onRetry: () => loadDrafts() }),
        ),
      );
      return;
    }
    if (!state.drafts.length) {
      draftsSlot.appendChild(
        h(
          'div',
          { class: 'card' },
          emptyState(
            '没有符合条件的草案',
            state.statusFilter === 'pending'
              ? '打开 AI 助手让 AI 起草规则草案，或切换状态筛选查看历史草案。'
              : '切换状态筛选或刷新列表。',
          ),
        ),
      );
      return;
    }

    const actions = {
      noticeSlot: draftsNoticeSlot,
      async onReplaySuccess(draftId, result) {
        const replay = { ...(result && typeof result === 'object' ? result : {}) };
        // Invalidate any in-flight list load so a pre-commit snapshot cannot
        // overwrite the replay result we just applied locally.
        loadSeq += 1;
        state.draftsLoading = false;
        state.draftsError = null;
        state.drafts = state.drafts.map((draft) =>
          draft && draft.id === draftId ? { ...draft, replay } : draft,
        );
        const summary = summarizeReplayResult(replay);
        setNotice(
          `已回放草案 ${draftId}：${formatReplaySummary(replay)}（${summary.detail}）`,
          'success',
        );
        renderDrafts();
      },
      async onReviewSuccess(draftId, action) {
        await reloadDraftsAndRules();
        setNotice(
          action === 'approve'
            ? `已批准草案 ${draftId}，规则已创建/更新并下发到在线服务器。`
            : `已拒绝草案 ${draftId}，不会创建规则。`,
          'success',
        );
      },
    };

    for (const draft of state.drafts) {
      draftsSlot.appendChild(renderDraftCard(draft, state, actions));
    }
  }

  async function loadAll() {
    setBusy(refreshButton, true, '刷新中…');
    try {
      await Promise.all([loadServers(), loadRules()]);
      await loadDrafts();
    } finally {
      setBusy(refreshButton, false);
    }
  }

  const draftsCard = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, 'AI 规则草案与审批'),
      h(
        'div',
        { class: 'actions' },
        draftsMeta,
        statusSelect,
        h('button', { class: 'btn btn-small', type: 'button', onClick: () => loadDrafts() }, '刷新草案'),
      ),
    ),
    h(
      'p',
      { class: 'muted small' },
      '草案默认以 pending 状态保存。可查看结构化字段 diff 与 JSON，选择在线服务器或粘贴样本日志回放草案规则，确认后由管理员批准或拒绝。',
    ),
    draftsNoticeSlot,
    draftsSlot,
  );

  statusSelect.addEventListener('change', () => {
    state.statusFilter = statusSelect.value;
    clear(draftsNoticeSlot);
    loadDrafts();
  });
  refreshButton.addEventListener('click', () => loadAll());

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
          h('h1', { class: 'page-title' }, title),
          h('p', { class: 'page-subtitle muted' }, '规则草案 diff、在线/样本日志回放与管理员审批'),
        ),
        h('div', { class: 'actions' }, openAssistantButton, refreshButton),
      ),
      h(
        'p',
        { class: 'muted small' },
        '需要询问服务器状态、查看决策或事件，或让 AI 起草规则草案？打开 AI 助手侧边栏，生成的草案会自动刷新到下方列表。',
      ),
      h('div', { class: 'stack' }, draftsCard),
    ),
  );

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'ai',
      getState: () => ({
        status_filter: state.statusFilter,
        drafts_loading: Boolean(state.draftsLoading),
        drafts_count: state.drafts.length,
        draft_ids: state.drafts
          .slice(0, 20)
          .map((draft) => (draft && typeof draft.id === 'string' ? draft.id : ''))
          .filter(Boolean),
        servers_count: state.serverList.length,
        servers_failed: Boolean(state.serversError),
      }),
      capabilities: [],
    });
  }

  bindDraftCreatedListener(ctx, () => {
    loadDrafts();
  });
  renderDrafts();
  loadAll();
}
