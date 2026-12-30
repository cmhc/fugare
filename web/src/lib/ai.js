// Pure helpers for the AI assistant and draft review page. No DOM access so
// the module can be imported directly by `node --test`.

import { formatDuration, formatTime } from './format.js';

const DASH = '—';

// Friendly Chinese copy for the AI and draft endpoints. Kept separate from
// api.js so the page can surface the specific recovery hint (for example
// switching to pasted sample logs when an agent is offline).
export const AI_ERROR_MESSAGES = Object.freeze({
  LLM_NOT_CONFIGURED: '尚未配置 LLM，AI 助手不可用；其他功能不受影响',
  LLM_ERROR: 'LLM 服务调用失败，请检查配置或稍后重试',
  AGENT_OFFLINE: '目标服务器当前离线，无法在线回放；请改用粘贴样本日志或等待服务器上线',
  NOT_FOUND: '草案或服务器不存在，可能已被删除',
  CONFLICT: '草案已被审批或拒绝，请刷新后查看最新状态',
  VALIDATION_ERROR: '请求参数无效，请检查后重试',
  UNAUTHENTICATED: '未登录或会话已过期，请重新登录',
  CSRF_INVALID: 'CSRF 校验失败，请刷新页面后重试',
  FORBIDDEN: '没有权限执行该操作',
  WHITELIST_PROTECTED: '该 IP 受白名单保护，无法封禁',
  INTERNAL: '服务器内部错误',
  NETWORK_ERROR: '无法连接到 center 服务',
});

// Maximum log lines accepted by the replay endpoint.
export const MAX_SAMPLE_LOG_LINES = 5000;

/** Return friendly copy for an AI error code, falling back to fallback/code. */
export function aiErrorCopy(code, fallback = '') {
  if (!code) return fallback || '操作失败';
  if (Object.prototype.hasOwnProperty.call(AI_ERROR_MESSAGES, code)) return AI_ERROR_MESSAGES[code];
  return fallback || String(code);
}

/**
 * Format an ApiError, Error, or plain error code for display, keeping the
 * machine code visible, e.g. "尚未配置 LLM，AI 助手不可用；其他功能不受影响（LLM_NOT_CONFIGURED）".
 */
export function aiErrorText(err) {
  if (!err) return '操作失败';
  if (typeof err === 'string') {
    const copy = aiErrorCopy(err);
    return copy.includes(err) ? copy : `${copy}（${err}）`;
  }
  const code = typeof err.code === 'string' ? err.code : '';
  const fallback = typeof err.message === 'string' && err.message ? err.message : '';
  const base = aiErrorCopy(code, fallback || '操作失败');
  if (code && !base.includes(code)) return `${base}（${code}）`;
  return base;
}

/** Whether GET /api/settings reports a configured LLM. */
export function llmConfigured(settings) {
  if (!settings || typeof settings !== 'object') return false;
  const llm = settings.llm;
  return Boolean(llm && typeof llm === 'object' && llm.configured === true);
}

/** Badge tone for a draft status. */
export function draftStatusTone(status) {
  if (status === 'pending') return 'warn';
  if (status === 'approved') return 'success';
  return 'muted';
}

// Ordered rule fields shown on a draft card.
export const RULE_FIELD_DEFINITIONS = Object.freeze([
  { key: 'id', label: '规则 ID' },
  { key: 'name', label: '名称' },
  { key: 'enabled', label: '启用状态' },
  { key: 'parser', label: '解析器' },
  { key: 'scope', label: '作用域' },
  { key: 'conditions', label: '匹配条件' },
  { key: 'threshold', label: '命中阈值' },
  { key: 'window_seconds', label: '统计窗口' },
  { key: 'ban_seconds', label: '封禁时长' },
  { key: 'max_bans_per_minute', label: '熔断阈值' },
  { key: 'version', label: '版本' },
]);

function finiteNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const num = Number(value);
  return Number.isFinite(num) ? num : null;
}

function formatCondition(condition) {
  if (!condition || typeof condition !== 'object') return String(condition ?? DASH);
  const field = condition.field ?? '?';
  const operator = condition.operator ?? '?';
  const value = condition.value ?? '';
  return `${field} ${operator} ${value}`;
}

function formatSeconds(value) {
  const num = finiteNumber(value);
  if (num === null || num < 0) return DASH;
  return `${formatDuration(num)}（${num} 秒）`;
}

/** Format one rule field value for structured display. */
export function formatRuleField(key, value) {
  switch (key) {
    case 'enabled':
      if (value === true) return '启用';
      if (value === false) return '停用';
      return value === null || value === undefined ? DASH : String(value);
    case 'parser':
      if (value === 'sshd') return 'sshd（SSH 登录日志）';
      if (value === 'nginx') return 'nginx（Nginx 访问日志）';
      return value === null || value === undefined || value === '' ? DASH : String(value);
    case 'scope':
      if (value === 'local') return '本机（local）';
      if (value === 'global') return '全局（global）';
      return value === null || value === undefined || value === '' ? DASH : String(value);
    case 'conditions':
      if (!Array.isArray(value) || value.length === 0) return DASH;
      return value.map(formatCondition).join('；');
    case 'threshold': {
      const num = finiteNumber(value);
      return num === null ? DASH : `${num} 次`;
    }
    case 'window_seconds':
    case 'ban_seconds':
      return formatSeconds(value);
    case 'max_bans_per_minute': {
      const num = finiteNumber(value);
      return num === null ? DASH : `${num} 次/分钟`;
    }
    case 'version': {
      const num = finiteNumber(value);
      return num === null ? DASH : `v${num}`;
    }
    case 'id':
    case 'name':
      return value === null || value === undefined || value === '' ? DASH : String(value);
    default:
      if (value === null || value === undefined || value === '') return DASH;
      if (typeof value === 'object') {
        try {
          return JSON.stringify(value);
        } catch {
          return String(value);
        }
      }
      return String(value);
  }
}

function ruleFieldComparable(key, value) {
  if (key === 'conditions') {
    if (!Array.isArray(value)) return '';
    return value
      .map((condition) =>
        [condition?.field, condition?.operator, condition?.value].map((part) => String(part ?? '')).join('\u0000'),
      )
      .join('\u0001');
  }
  return JSON.stringify(value ?? null);
}

/**
 * Build structured rule diff rows. When existingRule is null every field is
 * marked as new; otherwise each field compares the existing value with the
 * proposed rule and marks changed rows.
 */
export function buildRuleDiff(rule, existingRule = null) {
  const next = rule && typeof rule === 'object' ? rule : {};
  const hasExisting = Boolean(existingRule && typeof existingRule === 'object');
  const prev = hasExisting ? existingRule : {};
  const rows = RULE_FIELD_DEFINITIONS.map(({ key, label }) => {
    const beforeValue = hasExisting ? prev[key] : undefined;
    const afterValue = next[key];
    const changed = hasExisting
      ? ruleFieldComparable(key, beforeValue) !== ruleFieldComparable(key, afterValue)
      : true;
    return {
      key,
      label,
      beforeValue,
      afterValue,
      beforeText: hasExisting ? formatRuleField(key, beforeValue) : DASH,
      afterText: formatRuleField(key, afterValue),
      changed,
      change: hasExisting ? (changed ? 'changed' : 'unchanged') : 'new',
    };
  });
  const changedRows = rows.filter((row) => row.changed);
  return {
    rows,
    changedRows,
    changedCount: changedRows.length,
    isNew: !hasExisting,
    status: !hasExisting ? 'new' : changedRows.length ? 'changed' : 'unchanged',
  };
}

/** One-line summary of a buildRuleDiff result for the card header. */
export function summarizeRuleDiff(diff) {
  if (!diff || !Array.isArray(diff.rows)) return '无规则内容';
  if (diff.isNew) return `新建规则草案（${diff.rows.length} 个字段）`;
  if (!diff.changedCount) return '与现有规则完全一致';
  return `修改 ${diff.changedCount} 个字段：${diff.changedRows.map((row) => row.label).join('、')}`;
}

/** Pretty-print a rule as JSON for the draft card. */
export function formatRuleJson(rule) {
  if (!rule || typeof rule !== 'object') return '{}';
  try {
    return JSON.stringify(rule, null, 2);
  } catch {
    return '{}';
  }
}

function toNonNegativeInt(value) {
  const num = Number(value);
  if (!Number.isFinite(num) || num < 0) return 0;
  return Math.floor(num);
}

/** Normalize a replay response (fresh or stored on a draft). */
export function normalizeReplayResult(result) {
  const raw = result && typeof result === 'object' ? result : {};
  return {
    scannedLines: toNonNegativeInt(raw.scanned_lines),
    matchCount: toNonNegativeInt(raw.match_count),
    sampleIps: Array.isArray(raw.sample_ips)
      ? raw.sample_ips.filter((ip) => typeof ip === 'string' && ip !== '')
      : [],
    samples: Array.isArray(raw.samples) ? raw.samples : [],
    replayedAt: toNonNegativeInt(raw.replayed_at),
  };
}

/**
 * Summarize a replay result: scanned lines, match count, match rate, sample
 * IPs, and samples.
 */
export function summarizeReplayResult(result) {
  const normalized = normalizeReplayResult(result);
  const { scannedLines, matchCount, sampleIps, samples } = normalized;
  const matchRate = scannedLines > 0 ? Math.min(1, matchCount / scannedLines) : 0;
  const matchRateText = scannedLines > 0 ? `${(matchRate * 100).toFixed(1)}%` : DASH;
  return {
    ...normalized,
    hasMatches: matchCount > 0,
    matchRate,
    matchRateText,
    headline: `扫描 ${scannedLines} 行，命中 ${matchCount} 条`,
    detail: `命中率 ${matchRateText} · 样本 IP ${sampleIps.length} 个 · 样本 ${samples.length} 条`,
    sampleIpText: sampleIps.length ? sampleIps.join(', ') : '无',
  };
}

/** Format a replay result as a single display string. */
export function formatReplaySummary(result) {
  const summary = summarizeReplayResult(result);
  return `${summary.headline}（命中率 ${summary.matchRateText}）；样本 IP：${summary.sampleIpText}`;
}

/** Format an evidence fields map as "key=value · key=value". */
export function formatSampleFields(fields) {
  if (!fields || typeof fields !== 'object' || Array.isArray(fields)) return DASH;
  const entries = Object.entries(fields).filter(
    ([, value]) => value !== undefined && value !== null && String(value) !== '',
  );
  if (!entries.length) return DASH;
  return entries.map(([key, value]) => `${key}=${value}`).join(' · ');
}

/** Normalize one replay evidence sample for display. */
export function formatEvidenceSample(sample) {
  const raw = sample && typeof sample === 'object' ? sample : {};
  const tsNum = Number(raw.ts);
  const ts = Number.isFinite(tsNum) && tsNum > 0 ? tsNum : 0;
  const line = typeof raw.line === 'string' ? raw.line : '';
  return {
    ts,
    timeText: ts > 0 ? formatTime(ts) : DASH,
    line,
    lineText: line || DASH,
    fieldsText: formatSampleFields(raw.fields),
  };
}

// Friendly labels for the six read-only AI tools.
export const AI_TOOL_LABELS = Object.freeze({
  list_servers: '查询服务器',
  list_decisions: '查询决策',
  query_events: '查询事件',
  explain_decision: '解释决策',
  draft_rule: '创建规则草案',
  dryrun_rule: '回放规则',
});

/** Friendly tool name with the raw tool name kept visible. */
export function formatToolName(name) {
  if (!name) return '未知工具';
  if (Object.prototype.hasOwnProperty.call(AI_TOOL_LABELS, name)) {
    return `${AI_TOOL_LABELS[name]}（${name}）`;
  }
  return String(name);
}

/** Pretty-print tool call arguments (JSON string or object). */
export function formatToolArguments(args) {
  if (args === null || args === undefined) return '';
  if (typeof args !== 'string') {
    try {
      return JSON.stringify(args, null, 2);
    } catch {
      return String(args);
    }
  }
  const trimmed = args.trim();
  if (!trimmed) return '';
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2);
  } catch {
    return trimmed;
  }
}

/** Normalize a POST /api/ai/chat response for rendering. */
export function normalizeChatResult(result) {
  const raw = result && typeof result === 'object' ? result : {};
  const toolCalls = Array.isArray(raw.tool_calls)
    ? raw.tool_calls
        .filter((call) => call && typeof call === 'object')
        .map((call) => ({
          name: typeof call.name === 'string' ? call.name : '',
          label: formatToolName(call.name),
          argumentsText: formatToolArguments(call.arguments),
          resultSummary:
            typeof call.result_summary === 'string'
              ? call.result_summary
              : call.result_summary === null || call.result_summary === undefined
                ? ''
                : String(call.result_summary),
        }))
    : [];
  return {
    reply: typeof raw.reply === 'string' ? raw.reply : raw.reply === null || raw.reply === undefined ? '' : String(raw.reply),
    toolCalls,
    draftId: typeof raw.draft_id === 'string' ? raw.draft_id : '',
  };
}

/** Parse pasted log text into non-empty lines. */
export function parseSampleLogs(text) {
  if (typeof text !== 'string') return [];
  return text
    .split(/\r?\n/)
    .filter((line) => line.trim() !== '');
}
