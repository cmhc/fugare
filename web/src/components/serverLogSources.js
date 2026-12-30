// Server detail widgets for center-managed log sources and nginx log
// discovery. Pure rendering helpers; all actions arrive through callbacks.

import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import {
  formatBytes,
  formatNginxLogOrigin,
  formatRelativeTime,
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

function noticeClass(tone) {
  switch (tone) {
    case 'danger':
      return 'notice notice-danger';
    case 'warn':
      return 'notice notice-warn';
    case 'success':
      return 'notice notice-success';
    case 'info':
      return 'notice notice-info';
    default:
      return 'notice';
  }
}

function buildSelectOptions(values, current) {
  const list = Array.isArray(values) ? values.slice() : [];
  if (!list.includes(current)) list.push(current);
  return list.map((value) => h('option', { value, selected: value === current }, value === '' ? '自动' : value));
}

function renderEffectiveLogSources(logView) {
  const sources = Array.isArray(logView && logView.effective_sources) ? logView.effective_sources : [];
  const managed = Boolean(logView && logView.effective_managed === true);
  const rows = sources.map((source) => {
    const form = logSourceToForm(source);
    const type = formatLogSourceType(source);
    const location = form.type === 'journald' ? `unit ${form.unit || '—'}` : form.path || '—';
    const format = form.type === 'journald' ? '' : form.format || 'auto';
    return h(
      'div',
      { class: 'log-source-effective-row' },
      badge(type, type === 'journald' ? 'info' : type === 'glob' ? 'warn' : 'muted'),
      h('span', { class: 'mono log-source-effective-path' }, location),
      format ? h('span', { class: 'mono muted small' }, `format=${format}`) : null,
      form.exclude.length
        ? h('span', { class: 'muted small log-source-effective-exclude' }, `排除 ${form.exclude.join('，')}`)
        : null,
    );
  });
  return h(
    'div',
    { class: 'log-source-effective' },
    h(
      'div',
      { class: 'log-source-effective-head' },
      h('h3', { class: 'log-source-subtitle' }, `当前实际生效源（${sources.length}）`),
      badge(managed ? '面板托管' : '本地配置（未托管）', managed ? 'success' : 'muted'),
    ),
    rows.length
      ? h('div', { class: 'log-source-effective-list' }, rows)
      : h('p', { class: 'muted small' }, 'Agent 当前没有实际生效的日志源。'),
  );
}

export function renderLogSourcesErrorCard(error, onRetry) {
  return h(
    'section',
    { class: 'card log-sources-card' },
    h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, '日志读取')),
    errorBox(error || '日志读取状态加载失败', { onRetry }),
  );
}

export function renderLogSourcesCard(logView, options = {}) {
  if (!logView) {
    return renderLogSourcesErrorCard(options.logError, options.onRetry);
  }
  const status = logSourcesStatusView(logView);
  const supported = logView.supported === true;
  const locked = !supported;
  const card = h('section', { class: 'card log-sources-card' });

  card.appendChild(
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '日志读取'),
      badge(status.label, status.tone),
    ),
  );

  if (options.notice && options.notice.text) {
    card.appendChild(
      h(
        'div',
        { class: noticeClass(options.notice.tone), role: options.notice.tone === 'danger' ? 'alert' : 'status' },
        options.notice.text,
      ),
    );
  }

  const statusContent = [];
  if (status.state === 'unsupported') {
    statusContent.push(
      h('p', { class: 'log-source-status-message' }, LOG_SOURCE_UNSUPPORTED_MESSAGE),
      h(
        'div',
        { class: 'log-source-upgrade-actions' },
        options.makeUpgradeButton ? options.makeUpgradeButton() : null,
        h('span', { class: 'muted small' }, '升级前日志源控制保持只读；升级完成并重新上线后可在此编辑。'),
      ),
    );
  } else if (status.state === 'failed') {
    statusContent.push(
      h('p', { class: 'log-source-status-message' }, status.errorText),
      h('p', {}, status.effectiveNote),
    );
  } else {
    statusContent.push(h('p', { class: 'log-source-status-message' }, status.detail));
    if (status.hint && status.hint !== status.detail) {
      statusContent.push(h('p', { class: 'muted small' }, status.hint));
    }
    if (status.state === 'unmanaged') {
      statusContent.push(
        h(
          'p',
          { class: 'small' },
          `首次保存后将由面板托管，/etc/fugare/agent.json 的 sources 不再生效。允许目录：${'/var/log/、/www/wwwlogs/、/var/lib/docker/containers/'}。`,
        ),
      );
    }
  }
  card.appendChild(
    h('div', { class: `log-source-status ${noticeClass(status.tone)}` }, statusContent),
  );

  card.appendChild(renderEffectiveLogSources(logView));

  // --- Editable desired-source draft ---
  let draft = initialLogSourcesDraft(logView);
  let validation = validateLogSources(draft);
  let saving = false;
  let rowSyncs = [];

  const rowsContainer = h('div', { class: 'log-source-rows' });
  const validationSummary = h('div', { class: 'log-source-validation-summary', role: 'status' });
  const saveErrorSlot = h('div', { class: 'form-error-slot' });
  const saveLabel = status.state === 'failed' ? '重试' : '保存';
  const saveButton = h(
    'button',
    {
      class: 'btn btn-primary btn-small',
      type: 'button',
      disabled: locked || !validation.valid,
      onClick: () => {
        handleSave();
      },
    },
    saveLabel,
  );

  function syncValidation() {
    validation = validateLogSources(draft);
    const issuesByIndex = new Map(validation.issues.map((issue) => [issue.index, issue]));
    for (let i = 0; i < rowSyncs.length; i++) {
      rowSyncs[i](issuesByIndex.get(i));
    }
    const messages = [];
    if (validation.errors.length) messages.push(...validation.errors);
    if (validation.issues.length) {
      messages.push(`有 ${validation.issues.length} 项日志源校验未通过，请修正或移除标红的源后再保存。`);
    }
    validationSummary.textContent = messages.join(' ');
    validationSummary.classList.toggle('has-errors', !validation.valid);
    saveButton.disabled = locked || saving || !validation.valid;
  }

  function buildEditorRow(source, index) {
    const src = () => draft[index] || source;
    const typeValues = ['file', 'glob', 'journald'];
    const typeSelect = h(
      'select',
      {
        class: 'input log-source-type-select',
        'aria-label': '日志源类型',
        disabled: locked,
      },
      buildSelectOptions(typeValues, src().type),
    );
    const pathInput = h('input', {
      class: 'input mono',
      type: 'text',
      value: src().path,
      placeholder: '/var/log/nginx/*.log',
      autocomplete: 'off',
      spellcheck: 'false',
      disabled: locked,
      'aria-label': '日志路径或 glob 模式',
    });
    const unitInput = h('input', {
      class: 'input mono',
      type: 'text',
      value: src().unit,
      placeholder: 'sshd 或 nginx',
      autocomplete: 'off',
      spellcheck: 'false',
      disabled: locked,
      'aria-label': 'journald unit',
    });
    const formatSelect = h(
      'select',
      {
        class: 'input log-source-format-select',
        'aria-label': '日志格式',
        disabled: locked,
      },
      buildSelectOptions(LOG_SOURCE_FORMATS, src().format || 'auto'),
    );
    const excludeInput = h('textarea', {
      class: 'input log-source-exclude mono',
      rows: '2',
      value: src().exclude.join('\n'),
      placeholder: '每行一个排除路径或 glob 模式',
      spellcheck: 'false',
      disabled: locked,
      'aria-label': 'glob 排除路径',
    });

    const typeField = h(
      'div',
      { class: 'field log-source-type-field' },
      h('label', {}, '类型'),
      typeSelect,
    );
    const pathField = h('div', { class: 'field log-source-path-field' }, h('label', {}, '路径 / glob 模式'), pathInput);
    const unitField = h('div', { class: 'field log-source-unit-field' }, h('label', {}, 'journald unit'), unitInput);
    const formatField = h('div', { class: 'field log-source-format-field' }, h('label', {}, '格式'), formatSelect);
    const excludeField = h(
      'div',
      { class: 'field field-wide log-source-exclude-field' },
      h('label', {}, '排除（仅 glob 可编辑）'),
      excludeInput,
    );
    const removeButton = h(
      'button',
      {
        class: 'btn btn-small btn-danger',
        type: 'button',
        disabled: locked,
        onClick: () => {
          draft = removeLogSource(draft, index);
          renderRows();
          syncValidation();
        },
      },
      '移除',
    );
    const errorDiv = h('div', { class: 'log-source-row-error', hidden: true });
    const row = h(
      'div',
      { class: 'log-source-row' },
      h(
        'div',
        { class: 'log-source-row-fields' },
        typeField,
        pathField,
        unitField,
        formatField,
        h('div', { class: 'log-source-row-remove' }, removeButton),
      ),
      excludeField,
      errorDiv,
    );

    function syncFields() {
      const current = src();
      const isJournald = current.type === 'journald';
      pathField.hidden = isJournald;
      formatField.hidden = isJournald;
      unitField.hidden = !isJournald;
      const excludeEditable = !isJournald && isGlobPattern(current.path || '');
      excludeField.hidden = !excludeEditable;
    }

    function writeFieldsFromDraft() {
      const current = src();
      typeSelect.value = current.type;
      pathInput.value = current.path;
      unitInput.value = current.unit;
      formatSelect.value = current.format || 'auto';
      excludeInput.value = current.exclude.join('\n');
      syncFields();
    }

    typeSelect.addEventListener('change', () => {
      const current = src();
      const nextType = typeSelect.value;
      if (nextType === 'journald') {
        draft[index] = {
          ...current,
          type: 'journald',
          path: '',
          format: '',
          exclude: [],
        };
      } else {
        const globType = nextType === 'glob' || isGlobPattern(current.path || '');
        draft[index] = {
          ...current,
          type: globType ? 'glob' : 'file',
          unit: '',
          format: current.format || 'auto',
          exclude: globType ? current.exclude : [],
        };
      }
      writeFieldsFromDraft();
      syncValidation();
    });

    pathInput.addEventListener('input', () => {
      const current = src();
      const updated = updateLogSourcePath(current, pathInput.value);
      draft[index] = updated;
      if (typeSelect.value !== updated.type) typeSelect.value = updated.type;
      // Keep the hidden exclude textarea in sync when a glob becomes a literal
      // path so switching back to a glob does not resurface stale excludes.
      if (!updated.exclude.length) excludeInput.value = '';
      syncFields();
      syncValidation();
    });

    unitInput.addEventListener('input', () => {
      draft[index] = { ...src(), unit: unitInput.value };
      syncValidation();
    });

    formatSelect.addEventListener('change', () => {
      draft[index] = { ...src(), format: formatSelect.value };
      syncValidation();
    });

    excludeInput.addEventListener('input', () => {
      const exclude = excludeInput.value
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean);
      draft[index] = { ...src(), exclude };
      syncValidation();
    });

    syncFields();

    return {
      element: row,
      sync(issue) {
        if (issue) {
          row.classList.add('log-source-row-invalid');
          errorDiv.hidden = false;
          errorDiv.textContent = issue.message;
        } else {
          row.classList.remove('log-source-row-invalid');
          errorDiv.hidden = true;
          errorDiv.textContent = '';
        }
      },
    };
  }

  function renderRows() {
    clear(rowsContainer);
    rowSyncs = [];
    draft.forEach((source, index) => {
      const built = buildEditorRow(source, index);
      rowsContainer.appendChild(built.element);
      rowSyncs.push(built.sync);
    });
  }

  async function handleSave() {
    if (locked || saving) return;
    clear(saveErrorSlot);
    validation = validateLogSources(draft);
    if (!validation.valid) {
      syncValidation();
      return;
    }
    saving = true;
    setBusy(saveButton, true, '保存中…');
    try {
      const result = await options.onSave(draft);
      if (result && result.ok) return; // parent re-renders with the saved view
      saving = false;
      setBusy(saveButton, false);
      saveButton.textContent = saveLabel;
      syncValidation();
      clear(saveErrorSlot).appendChild(
        h('div', { class: 'notice notice-danger', role: 'alert' }, (result && result.error) || '保存失败'),
      );
    } catch (err) {
      saving = false;
      setBusy(saveButton, false);
      saveButton.textContent = saveLabel;
      syncValidation();
      clear(saveErrorSlot).appendChild(
        h('div', { class: 'notice notice-danger', role: 'alert' }, formatApiError(err)),
      );
    }
  }

  const addButtons = [
    ['file', '添加 file'],
    ['glob', '添加 glob'],
    ['journald', '添加 journald'],
  ].map(([type, label]) =>
    h(
      'button',
      {
        class: 'btn btn-small',
        type: 'button',
        disabled: locked,
        onClick: () => {
          draft = addLogSource(draft, type);
          renderRows();
          syncValidation();
        },
      },
      label,
    ),
  );

  card.appendChild(
    h(
      'div',
      { class: 'log-sources-editor' },
      h(
        'div',
        { class: 'log-sources-editor-head' },
        h('h3', { class: 'log-source-subtitle' }, '面板期望配置'),
        h(
          'p',
          { class: 'muted small' },
          'globs 以 type=file + 通配路径保存；新增源固定 format=auto；exclude 仅 glob 源可编辑。允许目录：/var/log/、/www/wwwlogs/、/var/lib/docker/containers/。',
        ),
      ),
      rowsContainer,
      draft.length ? null : h('p', { class: 'muted small' }, '当前草稿没有日志源；保存空清单将停止全部日志读取。'),
      h('div', { class: 'form-actions log-sources-editor-actions' }, addButtons, h('span', { class: 'log-source-actions-spacer' }), saveButton),
      validationSummary,
      saveErrorSlot,
    ),
  );

  renderRows();
  syncValidation();
  return card;
}

export function renderNginxLogsCard(server, logView, options = {}) {
  const logs = Array.isArray(server.nginx_logs) ? server.nginx_logs : [];
  const tailed = logs.filter((item) => item && item.tailed === true).length;
  const logStateUnavailable = !logView;
  const unsupported = Boolean(logView && logView.supported !== true);
  const rows = logs.map((item) => {
    const verified = item.verified === true;
    const isTailed = item.tailed === true;
    const action = nginxLogActionView(logView, item);
    const actionErrorSlot = h('div', { class: 'form-error-slot nginx-log-action-error' });
    const actionTitle = logStateUnavailable
      ? options.logError || '日志源状态加载失败，请刷新后重试'
      : action.reason || '';
    const actionButton = h(
      'button',
      {
        class: 'btn btn-small',
        type: 'button',
        disabled: action.disabled || logStateUnavailable || !options.onSave,
        title: actionTitle || undefined,
        onClick: async () => {
          clear(actionErrorSlot);
          if (action.disabled || logStateUnavailable || !options.onSave) return;
          const baseSources = targetLogSources(logView);
          const nextSources =
            action.action === 'detach'
              ? detachLogPath(baseSources, item.path)
              : attachLogPath(baseSources, item.path);
          const nextValidation = validateLogSources(nextSources);
          if (!nextValidation.valid) {
            const firstIssue = nextValidation.issues[0];
            const message =
              (firstIssue && firstIssue.message) || nextValidation.errors[0] || '日志源校验未通过';
            clear(actionErrorSlot).appendChild(
              h('div', { class: 'notice notice-danger', role: 'alert' }, `无法保存日志源：${message}`),
            );
            return;
          }
          setBusy(actionButton, true, action.action === 'detach' ? '取消中…' : '接入中…');
          try {
            const result = await options.onSave(nextSources);
            if (result && result.ok) return; // parent re-renders with the saved view
            setBusy(actionButton, false);
            clear(actionErrorSlot).appendChild(
              h('div', { class: 'notice notice-danger', role: 'alert' }, (result && result.error) || '保存失败'),
            );
          } catch (err) {
            setBusy(actionButton, false);
            clear(actionErrorSlot).appendChild(
              h('div', { class: 'notice notice-danger', role: 'alert' }, formatApiError(err)),
            );
          }
        },
      },
      action.label,
    );

    const statusCell = h(
      'td',
      {},
      isTailed ? badge('已接入监控', 'success') : badge('未接入', 'warn'),
      action.pendingNotice ? h('div', { class: 'log-source-target-diff' }, badge(action.pendingNotice, 'info')) : null,
    );
    const actionCell = h(
      'td',
      { class: 'nginx-log-action-cell' },
      actionButton,
      action.supported && action.action === 'attach' && !action.allowed
        ? h('div', { class: 'log-source-row-error nginx-log-blocked' }, '不在面板允许目录，无法接入')
        : null,
      actionErrorSlot,
    );
    return h(
      'tr',
      {},
      h('td', { class: 'mono' }, item.path || '—'),
      h('td', {}, badge(formatNginxLogOrigin(item.origin), item.origin === 'configured' ? 'success' : 'info')),
      statusCell,
      h('td', {}, verified ? badge(`样本命中 ${Number(item.sample_matches) || 0} 行`, 'success') : badge('未校验', 'muted')),
      h('td', { class: 'mono' }, item.format || '—'),
      h('td', { class: 'mono' }, formatBytes(item.size_bytes)),
      h('td', {}, item.modified_at ? formatTime(item.modified_at) : '—'),
      actionCell,
    );
  });
  const notices = [];
  if (logStateUnavailable && options.logError) {
    notices.push(h('div', { class: 'notice notice-warn' }, `日志源状态加载失败，日志源操作暂不可用：${options.logError}`));
  } else if (unsupported) {
    notices.push(h('div', { class: 'notice notice-warn' }, `${LOG_SOURCE_UNSUPPORTED_MESSAGE}，无法从检测列表接入或取消接入。`));
  } else if (logView && logView.state === 'pending') {
    notices.push(
      h(
        'div',
        { class: 'notice notice-info' },
        logView.online === true
          ? '日志源目标配置正在下发/应用，检测状态仍以 Agent 实际生效结果为准。'
          : '日志源目标配置已保存，服务器离线，待 Agent 上线后应用；下表状态仍为上一次实际生效结果。',
      ),
    );
  }
  return h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, `Nginx 日志检测（${logs.length}）`),
      badge(`已接入 ${tailed} / ${logs.length}`, tailed ? 'success' : 'muted'),
    ),
    h(
      'p',
      { class: 'muted small' },
      'agent 默认低频检测 nginx 配置与宝塔/常见日志目录（容器日志需显式开启），用近期日志样本校验格式；结果变化时才随心跳上报。',
    ),
    notices,
    logs.length
      ? h(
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
                h('th', {}, '日志路径'),
                h('th', {}, '来源'),
                h('th', {}, '实际监控状态'),
                h('th', {}, '样本校验'),
                h('th', {}, '格式'),
                h('th', {}, '大小'),
                h('th', {}, '最后修改'),
                h('th', {}, '操作'),
              ),
            ),
            h('tbody', {}, rows),
          ),
        )
      : emptyState(
          '暂未检测到 nginx 访问日志',
          '请确认该服务器 agent 已升级到支持日志检测的版本，且 nginx 访问日志位于常见目录、nginx 配置声明的路径或容器日志目录中。',
        ),
  );
}
