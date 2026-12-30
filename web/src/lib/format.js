// Pure formatting helpers for the fugare web panel: timestamps, durations,
// status labels, pagination, and query-string building. No DOM access so the
// module can be imported directly by `node --test`.

const DASH = '—';

function validTimestamp(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms <= 0) return null;
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? null : date;
}

function dateTimeParts(date, timeZone) {
  const options = {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hourCycle: 'h23',
  };
  if (timeZone !== undefined) options.timeZone = timeZone;
  let formatter;
  try {
    formatter = new Intl.DateTimeFormat('en-GB', options);
  } catch {
    // Unknown time zone: fall back to the runtime local zone.
    delete options.timeZone;
    formatter = new Intl.DateTimeFormat('en-GB', options);
  }
  const parts = {};
  for (const part of formatter.formatToParts(date)) {
    if (part.type !== 'literal') parts[part.type] = part.value;
  }
  return parts;
}

/**
 * Format a Unix millisecond timestamp as "YYYY-MM-DD HH:mm:ss".
 * Returns "—" for unset/invalid values (0 and non-positive mean "not set" in
 * the center API).
 *
 * @param {number} ms
 * @param {{ timeZone?: string, withSeconds?: boolean }} [options]
 */
export function formatTime(ms, options = {}) {
  const date = validTimestamp(ms);
  if (!date) return DASH;
  const { timeZone, withSeconds = true } = options;
  const parts = dateTimeParts(date, timeZone);
  const clock = withSeconds ? `${parts.hour}:${parts.minute}:${parts.second}` : `${parts.hour}:${parts.minute}`;
  return `${parts.year}-${parts.month}-${parts.day} ${clock}`;
}

/**
 * Format a Unix millisecond timestamp as "MM-DD HH:mm".
 */
export function formatTimeShort(ms, options = {}) {
  const date = validTimestamp(ms);
  if (!date) return DASH;
  const parts = dateTimeParts(date, options.timeZone);
  return `${parts.month}-${parts.day} ${parts.hour}:${parts.minute}`;
}

/**
 * Format an hourly bucket timestamp as "HH:00" (used by the 24h event chart).
 */
export function formatHourLabel(ms, options = {}) {
  const date = validTimestamp(ms);
  if (!date) return DASH;
  const parts = dateTimeParts(date, options.timeZone);
  return `${parts.hour}:00`;
}

/**
 * Format a timestamp relative to now: "刚刚", "30 秒前", "5 分钟前",
 * "2 小时后", "3 天前". Falls back to an absolute timestamp after 30 days.
 *
 * @param {number} ms
 * @param {number} [nowMs]
 */
export function formatRelativeTime(ms, nowMs = Date.now()) {
  const date = validTimestamp(ms);
  if (!date || typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return DASH;
  const delta = nowMs - ms;
  const abs = Math.abs(delta);
  if (abs < 5000) return '刚刚';
  const suffix = delta >= 0 ? '前' : '后';
  const seconds = Math.floor(abs / 1000);
  if (seconds < 60) return `${seconds} 秒${suffix}`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分钟${suffix}`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} 小时${suffix}`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days} 天${suffix}`;
  return formatTime(ms);
}

/**
 * Format a duration in seconds using at most two units, for example
 * "45 秒", "1 分钟 30 秒", "1 小时", "1 天 1 小时".
 */
export function formatDuration(seconds) {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return DASH;
  let remaining = Math.max(0, Math.floor(seconds));
  if (remaining === 0) return '0 秒';
  const units = [
    ['天', 86400],
    ['小时', 3600],
    ['分钟', 60],
    ['秒', 1],
  ];
  const parts = [];
  for (const [label, size] of units) {
    if (parts.length >= 2) break;
    if (remaining >= size) {
      const value = Math.floor(remaining / size);
      parts.push(`${value} ${label}`);
      remaining -= value * size;
    }
  }
  return parts.join(' ');
}

/**
 * Format an expiry timestamp relative to now: "已过期" or "1 小时后到期".
 */
export function formatExpiry(ms, nowMs = Date.now()) {
  const date = validTimestamp(ms);
  if (!date || typeof nowMs !== 'number' || !Number.isFinite(nowMs)) return DASH;
  if (ms <= nowMs) return '已过期';
  const remainingSeconds = Math.ceil((ms - nowMs) / 1000);
  return `${formatDuration(remainingSeconds)}后到期`;
}

export const DECISION_STATUS_LABELS = Object.freeze({
  active: '生效中',
  expired: '已过期',
  removed: '已移除',
});

export const TOKEN_STATUS_LABELS = Object.freeze({
  active: '有效',
  used: '已使用',
  expired: '已过期',
  revoked: '已吊销',
});

export const SCOPE_LABELS = Object.freeze({
  local: '本机',
  global: '全局',
});

export const ENFORCER_MODE_LABELS = Object.freeze({
  nftables: 'nftables',
  'nft-json': 'nft -j',
  memory: 'memory',
});

export const NGINX_LOG_ORIGIN_LABELS = Object.freeze({
  configured: '已配置',
  nginx_config: 'nginx 配置',
  common: '常见路径',
  container: '容器日志',
});

export const EVENT_KIND_LABELS = Object.freeze({
  rule_match: '规则命中',
  ban_applied: '封禁生效',
  ban_expired: '封禁到期',
  ban_removed: '封禁移除',
  ban_rejected_whitelist: '白名单拒绝',
  circuit_breaker: '熔断暂停',
});

const GENERIC_STATUS_LABELS = Object.freeze({
  active: '生效中',
  expired: '已过期',
  removed: '已移除',
  used: '已使用',
  revoked: '已吊销',
  pending: '待审批',
  approved: '已批准',
  rejected: '已拒绝',
  online: '在线',
  offline: '离线',
});

function labelFrom(map, value) {
  if (value === undefined || value === null || value === '') return DASH;
  if (typeof value === 'string' && Object.prototype.hasOwnProperty.call(map, value)) return map[value];
  return String(value);
}

export function formatServerStatus(online) {
  return online === true ? '在线' : '离线';
}

export function formatDecisionStatus(status) {
  return labelFrom(DECISION_STATUS_LABELS, status);
}

export function formatTokenStatus(status) {
  return labelFrom(TOKEN_STATUS_LABELS, status);
}

export function formatScope(scope) {
  return labelFrom(SCOPE_LABELS, scope);
}

export function formatEnforcerMode(mode) {
  return labelFrom(ENFORCER_MODE_LABELS, mode);
}

export function formatEventKind(kind) {
  return labelFrom(EVENT_KIND_LABELS, kind);
}

export function formatNginxLogOrigin(origin) {
  return labelFrom(NGINX_LOG_ORIGIN_LABELS, origin);
}

/** Whether a server can be upgraded from the panel. */
export function agentUpdateAvailability(server) {
  if (!server || server.online !== true) {
    return { available: false, reason: '服务器离线，上线后才能通过面板升级 Agent。' };
  }
  if (server.agent_update_supported !== true) {
    return { available: false, reason: '该 Agent 版本不支持面板升级，请先在服务器上手动升级一次。' };
  }
  return { available: true, reason: '' };
}

/** Normalize an agent update result payload into notice presentation. */
export function agentUpdateResultNotice(result) {
  const status = result && result.status;
  const message = result && result.message ? String(result.message) : '';
  if (status === 'updated') {
    return {
      tone: 'success',
      text: `Agent 升级成功${message ? `：${message}` : ''}，正在重启，请稍后刷新查看版本。`,
    };
  }
  if (status === 'up_to_date') {
    return { tone: '', text: message ? `Agent 已是最新版本：${message}` : 'Agent 已是最新版本。' };
  }
  return { tone: 'danger', text: `Agent 升级失败${message ? `：${message}` : '，请查看服务器日志'}` };
}

/**
 * Format a byte count using binary units, for example "1.5 KiB" or "0 B".
 */
export function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let remaining = value;
  let unit = 0;
  while (remaining >= 1024 && unit < units.length - 1) {
    remaining /= 1024;
    unit++;
  }
  const rounded = unit === 0 || remaining >= 100 ? Math.round(remaining) : Math.round(remaining * 10) / 10;
  return `${rounded} ${units[unit]}`;
}

export function formatStatus(status) {
  return labelFrom(GENERIC_STATUS_LABELS, status);
}

/**
 * Normalize pagination inputs returned by list APIs (total, limit, offset)
 * into display-friendly fields.
 */
export function normalizePagination({ total = 0, limit = 20, offset = 0 } = {}) {
  const totalNumber = Number(total);
  const safeTotal = Number.isFinite(totalNumber) ? Math.max(0, Math.floor(totalNumber)) : 0;
  const limitNumber = Number(limit);
  const safeLimit = Number.isFinite(limitNumber) && limitNumber > 0 ? Math.floor(limitNumber) : 20;
  const offsetNumber = Number(offset);
  const requestedOffset = Number.isFinite(offsetNumber) && offsetNumber > 0 ? Math.floor(offsetNumber) : 0;
  const maxOffset = safeTotal === 0 ? 0 : Math.floor((safeTotal - 1) / safeLimit) * safeLimit;
  const safeOffset = Math.min(requestedOffset, maxOffset);
  const totalPages = Math.max(1, Math.ceil(safeTotal / safeLimit));
  const page = Math.floor(safeOffset / safeLimit) + 1;
  const from = safeTotal === 0 ? 0 : safeOffset + 1;
  const to = safeTotal === 0 ? 0 : Math.min(safeTotal, safeOffset + safeLimit);
  const hasPrev = safeOffset > 0;
  const hasNext = safeOffset + safeLimit < safeTotal;
  return {
    total: safeTotal,
    limit: safeLimit,
    offset: safeOffset,
    page,
    totalPages,
    from,
    to,
    hasPrev,
    hasNext,
    prevOffset: hasPrev ? Math.max(0, safeOffset - safeLimit) : 0,
    nextOffset: hasNext ? safeOffset + safeLimit : safeOffset,
  };
}

/**
 * Format pagination as "第 21–40 条，共 45 条（第 2 / 3 页）" or "共 0 条".
 * Accepts either a normalized info object or (total, limit, offset).
 */
export function formatPagination(infoOrTotal, limit = 20, offset = 0) {
  const info =
    infoOrTotal !== null && typeof infoOrTotal === 'object'
      ? normalizePagination(infoOrTotal)
      : normalizePagination({ total: infoOrTotal, limit, offset });
  if (info.total === 0) return '共 0 条';
  return `第 ${info.from}–${info.to} 条，共 ${info.total} 条（第 ${info.page} / ${info.totalPages} 页）`;
}

/**
 * Build a query string from params, skipping undefined/null/empty values.
 * Array values are joined with commas. Returns "" when nothing remains,
 * otherwise a string starting with "?".
 */
export function buildQuery(params = {}) {
  if (!params || typeof params !== 'object') return '';
  const search = new URLSearchParams();
  for (const [key, raw] of Object.entries(params)) {
    if (raw === undefined || raw === null) continue;
    let value;
    if (Array.isArray(raw)) {
      value = raw.filter((item) => item !== undefined && item !== null && String(item) !== '').join(',');
    } else {
      value = String(raw);
    }
    if (value === '' || (typeof raw === 'string' && raw.trim() === '')) continue;
    search.append(key, value);
  }
  const qs = search.toString();
  return qs ? `?${qs}` : '';
}
