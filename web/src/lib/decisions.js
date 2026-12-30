// Pure helpers for the decisions, events and audit pages: filter query
// builders, status/scope/source display mappings, manual-ban form validation
// and evidence line truncation. No DOM access so `node --test` can import it
// directly.

import { formatApiError } from '../api.js';
import {
  DECISION_STATUS_LABELS,
  SCOPE_LABELS,
  buildQuery,
  formatDecisionStatus,
  formatScope,
} from './format.js';

const DASH = '—';

export const MANUAL_BAN_DEFAULT_DURATION = 3600;
export const MANUAL_BAN_MIN_DURATION = 60;
export const MANUAL_BAN_MAX_DURATION = 2592000;

export const EVIDENCE_LINE_MAX_BYTES = 512;

const DECISION_SOURCE_LABELS = Object.freeze({
  agent_rule: 'Agent 规则',
  center: '中心',
});

const DECISION_STATUS_TONES = Object.freeze({
  active: 'danger',
  expired: 'muted',
  removed: 'warn',
});

const SCOPE_TONES = Object.freeze({
  local: 'info',
  global: 'warn',
});

const DECISION_SOURCE_TONES = Object.freeze({
  agent_rule: 'info',
  center: 'warn',
});

// Error messages shown by the manual ban form. The machine code stays visible
// so operators can correlate with center logs and API docs.
export const DECISION_ERROR_MESSAGES = Object.freeze({
  WHITELIST_PROTECTED: '该 IP 受白名单保护（回环地址或全局白名单），无法封禁',
  VALIDATION_ERROR: '封禁参数无效，请检查 IP、作用域、服务器、时长与原因',
  AGENT_OFFLINE: '目标服务器当前离线，无法立即下发封禁',
  NOT_FOUND: '目标服务器或决策不存在',
  CONFLICT: '决策已存在或状态冲突，请刷新后重试',
  FORBIDDEN: '没有权限执行该操作',
});

export const AUDIT_ACTION_LABELS = Object.freeze({
  'rule.create': '创建规则',
  'rule.update': '更新规则',
  'rule.enable': '启用规则',
  'rule.disable': '停用规则',
  'ban.create': '手动封禁',
  unban: '解封决策',
  'rule_match.ban': '规则命中封禁',
  'rule_match.rejected_whitelist': '规则命中被白名单拒绝',
  'rule_match.expired': '规则命中决策已过期',
  'decision.report': 'Agent 上报决策状态',
  'decision.removed': '决策已移除',
  'decision.expired': '决策已过期',
  'decision.rejected': '决策上报被拒绝',
  'enrollment_token.create': '创建注册 Token',
  'enrollment_token.revoke': '吊销注册 Token',
  'settings.update': '更新设置',
  'update.apply': '确认更新 center',
  'agent.update': '升级 Agent',
  'log_sources.update': '更新日志源',
  'auth.password_change': '修改管理员密码',
  'auth.password_reset': '重置管理员密码',
  'ai_draft.approve': '批准 AI 草案',
  'ai_draft.reject': '拒绝 AI 草案',
  login: '登录',
  logout: '退出登录',
});

function ownValue(map, value) {
  if (typeof value !== 'string' || value === '') return undefined;
  return Object.prototype.hasOwnProperty.call(map, value) ? map[value] : undefined;
}

function trimText(value) {
  if (value === undefined || value === null) return '';
  return typeof value === 'string' ? value.trim() : String(value).trim();
}

function pageNumber(value, { min = 0 } = {}) {
  if (value === undefined || value === null || value === '') return undefined;
  const n = Number(value);
  if (!Number.isFinite(n) || !Number.isInteger(n) || n < min) return undefined;
  return n;
}

function buildListQuery(params, { limit, offset } = {}) {
  const query = { ...params };
  const safeLimit = pageNumber(limit, { min: 1 });
  const safeOffset = pageNumber(offset, { min: 0 });
  if (safeLimit !== undefined) query.limit = safeLimit;
  if (safeOffset !== undefined) query.offset = safeOffset;
  return buildQuery(query);
}

/**
 * Build the GET /api/decisions query string. Accepts either camel or snake
 * case style keys for pagination and trims all text filters.
 *
 * @param {{ server_id?: string, scope?: string, status?: string, ip?: string, limit?: number, offset?: number }} [filters]
 */
export function buildDecisionQuery(filters = {}) {
  const f = filters && typeof filters === 'object' ? filters : {};
  return buildListQuery(
    {
      server_id: trimText(f.server_id),
      scope: trimText(f.scope),
      status: trimText(f.status),
      ip: trimText(f.ip),
    },
    { limit: f.limit, offset: f.offset },
  );
}

/**
 * Build the GET /api/events query string (server, kind and optional IP filter).
 */
export function buildEventQuery(filters = {}) {
  const f = filters && typeof filters === 'object' ? filters : {};
  return buildListQuery(
    {
      server_id: trimText(f.server_id),
      kind: trimText(f.kind),
      ip: trimText(f.ip),
    },
    { limit: f.limit, offset: f.offset },
  );
}

/**
 * Build the GET /api/audit query string (actor, action, target and time range).
 */
export function buildAuditQuery(filters = {}) {
  const f = filters && typeof filters === 'object' ? filters : {};
  return buildListQuery(
    {
      actor: trimText(f.actor),
      action: trimText(f.action),
      target_type: trimText(f.target_type),
      target_id: trimText(f.target_id),
      since: pageNumber(f.since, { min: 0 }),
      until: pageNumber(f.until, { min: 0 }),
    },
    { limit: f.limit, offset: f.offset },
  );
}

export function decisionStatusLabel(status) {
  return formatDecisionStatus(status);
}

export function decisionStatusTone(status) {
  return ownValue(DECISION_STATUS_TONES, status) || 'muted';
}

export function scopeLabel(scope) {
  return formatScope(scope);
}

export function scopeTone(scope) {
  return ownValue(SCOPE_TONES, scope) || 'muted';
}

export function decisionSourceLabel(source) {
  return ownValue(DECISION_SOURCE_LABELS, source) || (source === undefined || source === null || source === '' ? DASH : String(source));
}

export function decisionSourceTone(source) {
  return ownValue(DECISION_SOURCE_TONES, source) || 'muted';
}

export function auditActionLabel(action) {
  return ownValue(AUDIT_ACTION_LABELS, action) || (action === undefined || action === null || action === '' ? DASH : String(action));
}

export function auditActionTone(action) {
  if (!action) return 'muted';
  if (action === 'ban.create' || action === 'rule_match.ban' || action.startsWith('rule_match.')) return 'danger';
  if (action === 'unban' || action === 'rule.create' || action === 'rule.update' || action === 'rule.enable' || action === 'rule.disable') return 'info';
  if (action === 'settings.update' || action === 'update.apply' || action === 'agent.update' || action === 'auth.password_change' || action.includes('token')) return 'warn';
  if (action === 'ai_draft.approve' || action === 'ai_draft.reject') return 'warn';
  return 'muted';
}

/**
 * Friendly message for manual ban / unban failures. Known codes (notably
 * WHITELIST_PROTECTED) get an explicit explanation with the machine code kept
 * in parentheses; other errors fall back to formatApiError.
 *
 * @param {unknown} err ApiError, Error, or plain error-code string
 */
export function manualBanErrorMessage(err) {
  const code = typeof err === 'string' ? err.trim() : err && typeof err.code === 'string' ? err.code : '';
  const message = ownValue(DECISION_ERROR_MESSAGES, code);
  if (message) return `${message}（${code}）`;
  return formatApiError(err);
}

/**
 * Validate and normalize the manual ban form.
 *
 * Returns `{ ok: true, payload }` where payload matches POST /api/decisions
 * (`{ip, scope, server_id?, duration_seconds, reason}`; server_id is omitted
 * for global bans), or `{ ok: false, error }` with a display message.
 */
export function validateManualBan(form = {}) {
  const f = form && typeof form === 'object' ? form : {};
  const ip = trimText(f.ip);
  if (!ip) return { ok: false, error: '请输入要封禁的 IP 地址' };
  if (/\s/.test(ip) || ip.includes(',')) return { ok: false, error: 'IP 地址格式无效' };

  const scope = trimText(f.scope);
  if (scope !== 'local' && scope !== 'global') {
    return { ok: false, error: '作用域必须是 local 或 global' };
  }
  const serverID = trimText(f.server_id);
  if (scope === 'local' && !serverID) {
    return { ok: false, error: '本机封禁需要选择目标服务器' };
  }

  let duration = MANUAL_BAN_DEFAULT_DURATION;
  const rawDuration = f.duration_seconds;
  if (rawDuration !== undefined && rawDuration !== null && String(rawDuration).trim() !== '') {
    if (typeof rawDuration === 'boolean') {
      return { ok: false, error: '时长必须是整数秒' };
    }
    const parsed = Number(rawDuration);
    if (!Number.isFinite(parsed) || !Number.isInteger(parsed)) {
      return { ok: false, error: '时长必须是整数秒' };
    }
    duration = parsed === 0 ? MANUAL_BAN_DEFAULT_DURATION : parsed;
  }
  if (duration < MANUAL_BAN_MIN_DURATION || duration > MANUAL_BAN_MAX_DURATION) {
    return {
      ok: false,
      error: `时长必须在 ${MANUAL_BAN_MIN_DURATION}–${MANUAL_BAN_MAX_DURATION} 秒之间`,
    };
  }

  const reason = trimText(f.reason);
  if (!reason) return { ok: false, error: '请填写封禁原因' };

  const payload = { ip, scope, duration_seconds: duration, reason };
  if (scope === 'local') payload.server_id = serverID;
  return { ok: true, payload };
}

/**
 * Truncate a raw evidence log line to at most maxBytes UTF-8 bytes without
 * splitting a multi-byte character. Returns `{ text, truncated, byteLength }`
 * where byteLength is the original line length in bytes.
 */
export function truncateEvidenceLine(line, maxBytes = EVIDENCE_LINE_MAX_BYTES) {
  const source = line === undefined || line === null ? '' : String(line);
  const limit = Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : EVIDENCE_LINE_MAX_BYTES;
  const bytes = new TextEncoder().encode(source);
  if (bytes.length <= limit) {
    return { text: source, truncated: false, byteLength: bytes.length };
  }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let end = limit;
  while (end > 0) {
    try {
      const prefix = decoder.decode(bytes.slice(0, end));
      return { text: `${prefix}…`, truncated: true, byteLength: bytes.length };
    } catch {
      end -= 1;
    }
  }
  return { text: '…', truncated: true, byteLength: bytes.length };
}

/**
 * Normalize an event evidence array for the evidence drawer: fields become a
 * sorted array of `{ key, value }` entries so rendering is deterministic.
 */
export function normalizeEvidence(evidence) {
  if (!Array.isArray(evidence)) return [];
  return evidence
    .filter((item) => item && typeof item === 'object')
    .map((item) => {
      const tsNumber = Number(item.ts);
      const fieldsSource = item.fields && typeof item.fields === 'object' && !Array.isArray(item.fields) ? item.fields : {};
      const fields = Object.keys(fieldsSource)
        .sort()
        .map((key) => ({ key, value: fieldsSource[key] === undefined || fieldsSource[key] === null ? '' : String(fieldsSource[key]) }));
      return {
        ts: Number.isFinite(tsNumber) && tsNumber > 0 ? tsNumber : 0,
        line: item.line === undefined || item.line === null ? '' : String(item.line),
        fields,
      };
    });
}

export const DECISION_FILTER_OPTIONS = Object.freeze({
  scopes: Object.freeze([
    { value: '', label: '全部作用域' },
    { value: 'local', label: SCOPE_LABELS.local },
    { value: 'global', label: SCOPE_LABELS.global },
  ]),
  statuses: Object.freeze([
    { value: '', label: '全部状态' },
    { value: 'active', label: DECISION_STATUS_LABELS.active },
    { value: 'expired', label: DECISION_STATUS_LABELS.expired },
    { value: 'removed', label: DECISION_STATUS_LABELS.removed },
  ]),
});
