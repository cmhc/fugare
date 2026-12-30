// Pure helpers for panel-managed log source controls.
//
// The center API stores and validates LogSource objects exactly like the Go
// protocol package: file paths are literal or glob patterns (type stays
// "file"), journald sources use a unit, and excludes are only valid on glob
// file sources. This module mirrors the relevant Go validation and matching
// rules so the panel can render status and validate drafts before PUT.

export const LOG_SOURCE_STATUS_LABELS = Object.freeze({
  unsupported: '不支持',
  unmanaged: '未托管',
  pending: '待生效',
  applied: '已生效',
  failed: '失败',
});

export const LOG_SOURCE_FORMATS = Object.freeze(['auto', 'raw', 'docker-json', 'cri']);

export const MANAGED_LOG_PREFIXES = Object.freeze([
  '/var/log/',
  '/www/wwwlogs/',
  '/var/lib/docker/containers/',
]);

export const LOG_SOURCE_UNSUPPORTED_MESSAGE = '该 Agent 版本不支持面板控制日志读取，请先升级 Agent';

export const LOG_SOURCE_FIRST_SAVE_NOTICE =
  '已保存。此后该服务器的日志读取由面板托管，/etc/fugare/agent.json 的 sources 不再生效。';

export const MAX_LOG_SOURCES = 64;
export const MAX_LOG_SOURCE_EXCLUDES = 64;
export const MAX_LOG_SOURCE_PATH_BYTES = 1024;

export const FILE_ALLOWED_FORMATS = ['', ...LOG_SOURCE_FORMATS];

export function asString(value) {
  if (value === undefined || value === null) return '';
  return String(value);
}

export function startsWithAny(value, prefixes) {
  return prefixes.some((prefix) => value.startsWith(prefix));
}

export function utf8ByteLength(value) {
  let bytes = 0;
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    if (cp <= 0x7f) bytes += 1;
    else if (cp <= 0x7ff) bytes += 2;
    else if (cp <= 0xffff) bytes += 3;
    else bytes += 4;
  }
  return bytes;
}

export function hasLoneSurrogate(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

// Matches Go unicode.IsControl for the C0/C1 ranges relevant to paths.
export function hasControlCharacter(value) {
  return /[\u0000-\u001f\u007f-\u009f]/.test(value);
}

// --- Status derivation and presentation ---

export function numericRevision(value) {
  const number = Number(value);
  return Number.isFinite(number) && number > 0 ? Math.floor(number) : 0;
}

/**
 * Derive the panel log source state from a GET/PUT log-sources view. Mirrors
 * the center's buildLogSourcesView ordering exactly.
 */
export function deriveLogSourcesState(view) {
  if (!view || typeof view !== 'object' || view.supported !== true) return 'unsupported';
  const desiredRevision = numericRevision(view.desired_revision);
  if (desiredRevision === 0) return 'unmanaged';
  const reportedRevision = numericRevision(view.reported_revision);
  const reportedStatus = asString(view.reported_status);
  if (reportedRevision === desiredRevision && reportedStatus === 'failed') return 'failed';
  if (
    reportedRevision === desiredRevision &&
    reportedStatus === 'applied' &&
    view.effective_managed === true
  ) {
    return 'applied';
  }
  return 'pending';
}

/** Whether this agent advertises panel log source control support. */
export function isLogSourcesSupported(view) {
  return Boolean(view && typeof view === 'object' && view.supported === true);
}

/** All log source buttons/inputs are disabled for old agents. */
export function areLogSourcesDisabled(view) {
  return !isLogSourcesSupported(view);
}

/**
 * Build badge/text presentation for a log-sources view.
 *
 * The failed case distinguishes whether the still-running old sources were
 * panel-managed (effective_managed=true) or local agent.json sources
 * (effective_managed=false), so a failed first apply is never presented as
 * if it had already become panel-managed.
 */
export function logSourcesStatusView(view) {
  const state = deriveLogSourcesState(view);
  const supported = isLogSourcesSupported(view);
  const online = Boolean(view && view.online === true);
  const desiredRevision = numericRevision(view && view.desired_revision);
  const reportedRevision = numericRevision(view && view.reported_revision);
  const reportedStatus = asString(view && view.reported_status);
  const effectiveManaged = Boolean(view && view.effective_managed === true);
  const errorCode = asString(view && view.error_code);
  const error = asString(view && view.error);

  if (state === 'unsupported') {
    return {
      state,
      label: LOG_SOURCE_STATUS_LABELS.unsupported,
      tone: 'danger',
      detail: LOG_SOURCE_UNSUPPORTED_MESSAGE,
      hint: LOG_SOURCE_UNSUPPORTED_MESSAGE,
      upgradeRequired: true,
      disabled: true,
      desiredRevision,
      reportedRevision,
      effectiveManaged,
    };
  }

  if (state === 'unmanaged') {
    const detail = '当前使用 Agent 本地配置（/etc/fugare/agent.json 的 sources），尚未由面板托管。';
    return {
      state,
      label: LOG_SOURCE_STATUS_LABELS.unmanaged,
      tone: 'muted',
      detail,
      hint: '首次保存后将由面板托管，agent.json 的 sources 不再生效。',
      upgradeRequired: false,
      disabled: false,
      desiredRevision,
      reportedRevision,
      effectiveManaged,
    };
  }

  if (state === 'applied') {
    const detail = `面板配置（revision ${desiredRevision}）已应用生效。`;
    return {
      state,
      label: LOG_SOURCE_STATUS_LABELS.applied,
      tone: 'success',
      detail,
      hint: detail,
      upgradeRequired: false,
      disabled: false,
      desiredRevision,
      reportedRevision,
      effectiveManaged,
    };
  }

  if (state === 'failed') {
    const attemptedRevision = reportedRevision || desiredRevision;
    const errorText = `应用 revision ${attemptedRevision} 失败${errorCode ? `（${errorCode}）` : ''}：${error || '未知错误'}`;
    const effectiveNote = effectiveManaged
      ? `当前生效源仍是上一次成功应用的面板托管旧配置，本次 revision ${attemptedRevision} 未生效。`
      : `当前生效源仍是 Agent 本地配置（/etc/fugare/agent.json 的 sources，未由面板托管），本次 revision ${attemptedRevision} 未生效。`;
    return {
      state,
      label: LOG_SOURCE_STATUS_LABELS.failed,
      tone: 'danger',
      detail: `${errorText} ${effectiveNote}`,
      hint: effectiveNote,
      errorText,
      effectiveNote,
      errorCode,
      error,
      attemptedRevision,
      effectiveManaged,
      upgradeRequired: false,
      disabled: false,
      desiredRevision,
      reportedRevision,
    };
  }

  const detail = online
    ? `目标配置 revision ${desiredRevision} 已提交，正在下发并等待在线 Agent 应用（已上报 revision ${reportedRevision}${reportedStatus ? `，${reportedStatus}` : ''}）。`
    : `目标配置 revision ${desiredRevision} 已保存；服务器离线，待 Agent 上线后下发并应用（已上报 revision ${reportedRevision}${reportedStatus ? `，${reportedStatus}` : ''}）。`;
  return {
    state,
    label: LOG_SOURCE_STATUS_LABELS.pending,
    tone: online ? 'info' : 'warn',
    detail,
    hint: online ? '等待在线 Agent 应用目标配置，下方“实际生效源”在生效前保持不变。' : '服务器离线但支持面板控制，可继续编辑保存；Agent 上线后自动下发。',
    online,
    upgradeRequired: false,
    disabled: false,
    desiredRevision,
    reportedRevision,
    effectiveManaged,
  };
}
