// Page action validation against a page snapshot.

import {
  FILTER_VALUE_ENUMS,
  FILTER_WHITELISTS,
  MAX_ACTION_ID_BYTES,
  MAX_ACTION_KEY_BYTES,
  MAX_ACTION_QUERY_KEYS,
  MAX_ACTION_REASON_BYTES,
  MAX_ACTION_VALUE_BYTES,
  hasControlChars,
  isPageAction,
  isPageKey,
  isPlainObject,
  utf8ByteLength,
} from './pageSnapshot.js';
import {
  MANUAL_BAN_DEFAULT_DURATION,
  MANUAL_BAN_MAX_DURATION,
  MANUAL_BAN_MIN_DURATION,
} from './decisions.js';
import { isValidHttpUrl, LLM_PROVIDERS, validateLLMForm } from './llm.js';
import { validateRuleForm } from './rules.js';
import { isValidIP } from './whitelist.js';

const MAX_RULE_NAME_BYTES = 200;
const MAX_RULE_CONDITIONS = 32;
const MAX_CONDITION_FIELD_BYTES = 64;
const MAX_CONDITION_VALUE_BYTES = 1024;
const MAX_LLM_MODEL_BYTES = 200;

function normalizeId(value) {
  if (typeof value !== 'string') return '';
  if (hasControlChars(value)) return '';
  const trimmed = value.trim();
  if (!trimmed || utf8ByteLength(trimmed) > MAX_ACTION_ID_BYTES) return '';
  return trimmed;
}

function normalizeFilterFields(fields, allowedList, label, valueEnums) {
  if (!isPlainObject(fields)) return { ok: false, error: `${label} 必须是对象` };
  const entries = Object.entries(fields);
  if (entries.length === 0) return { ok: false, error: `${label} 不能为空` };
  if (entries.length > MAX_ACTION_QUERY_KEYS) {
    return { ok: false, error: `${label} 字段过多` };
  }
  if (!Array.isArray(allowedList)) {
    return { ok: false, error: '当前页面不支持筛选字段' };
  }
  const allowed = new Set(allowedList);
  const out = {};
  for (const [rawKey, rawValue] of entries) {
    if (typeof rawKey !== 'string' || rawKey === '' || rawKey !== rawKey.trim()) {
      return { ok: false, error: `${label} 字段名无效` };
    }
    if (utf8ByteLength(rawKey) > MAX_ACTION_KEY_BYTES) {
      return { ok: false, error: `${label} 字段名过长` };
    }
    if (hasControlChars(rawKey)) return { ok: false, error: `${label} 字段名包含非法字符` };
    if (!allowed.has(rawKey)) {
      return { ok: false, error: `${label} 字段 ${rawKey} 不在本页白名单中` };
    }
    if (typeof rawValue !== 'string') {
      return { ok: false, error: `${label}.${rawKey} 必须是字符串` };
    }
    if (hasControlChars(rawValue)) {
      return { ok: false, error: `${label}.${rawKey} 包含非法字符` };
    }
    const value = rawValue.trim();
    if (utf8ByteLength(value) > MAX_ACTION_VALUE_BYTES) {
      return { ok: false, error: `${label}.${rawKey} 超过 ${MAX_ACTION_VALUE_BYTES} 字节` };
    }
    if (valueEnums && Object.prototype.hasOwnProperty.call(valueEnums, rawKey)) {
      const allowedValues = valueEnums[rawKey];
      if (!Array.isArray(allowedValues) || !allowedValues.includes(value)) {
        return {
          ok: false,
          error: `${label}.${rawKey} 取值 ${value === '' ? '（空）' : value} 不在允许值内`,
        };
      }
    }
    out[rawKey] = value;
  }
  return { ok: true, fields: out };
}

/** Validate and normalize navigate params against the target page whitelist. */
export function validateNavigateParams(params) {
  if (!isPlainObject(params)) return { ok: false, error: 'navigate 参数必须是对象' };
  for (const key of Object.keys(params)) {
    if (key !== 'page' && key !== 'query' && key !== 'item_id') {
      return { ok: false, error: `navigate 不支持字段 ${key}` };
    }
  }
  if (typeof params.page !== 'string' || params.page.trim() === '') {
    return { ok: false, error: 'navigate 需要指定 page' };
  }
  if (hasControlChars(params.page)) return { ok: false, error: 'navigate.page 包含非法字符' };
  const page = params.page.trim();
  if (!isPageKey(page)) return { ok: false, error: `未知页面 ${page}` };
  const out = { page };

  if (params.query !== undefined) {
    if (!isPlainObject(params.query)) return { ok: false, error: 'navigate.query 必须是对象' };
    const entries = Object.entries(params.query);
    if (entries.length > 0) {
      const allowedList = FILTER_WHITELISTS[page];
      if (!allowedList) {
        return { ok: false, error: `页面 ${page} 不接受查询参数` };
      }
      const normalized = normalizeFilterFields(
        params.query,
        allowedList,
        'navigate.query',
        FILTER_VALUE_ENUMS[page],
      );
      if (!normalized.ok) return normalized;
      out.query = normalized.fields;
    }
  }

  if (params.item_id !== undefined) {
    if (page !== 'servers') {
      return { ok: false, error: 'navigate.item_id 仅 servers 页面允许' };
    }
    if (typeof params.item_id !== 'string') {
      return { ok: false, error: 'navigate.item_id 必须是字符串' };
    }
    if (hasControlChars(params.item_id)) {
      return { ok: false, error: 'navigate.item_id 包含非法字符' };
    }
    const itemId = params.item_id.trim();
    if (!itemId || utf8ByteLength(itemId) > MAX_ACTION_ID_BYTES) {
      return { ok: false, error: 'navigate.item_id 无效' };
    }
    out.item_id = itemId;
  }
  return { ok: true, params: out };
}

function capabilityFor(snapshot, action) {
  if (!snapshot || !Array.isArray(snapshot.capabilities)) return null;
  return snapshot.capabilities.find((capability) => capability.action === action) || null;
}

function supportError(action, snapshot) {
  const pageKey = snapshot && typeof snapshot.key === 'string' ? snapshot.key : '';
  return { ok: false, error: `当前页面 ${pageKey || '未知'} 不支持动作 ${action}` };
}

/** Validate one action against the current snapshot's declared capabilities. */
export function validatePageAction(action, params, snapshot) {
  if (!isPageAction(action)) {
    return { ok: false, error: `不支持的页面动作 ${String(action || '')}` };
  }
  if (action === 'navigate') {
    const result = validateNavigateParams(params);
    if (!result.ok) return result;
    return { ok: true, action, params: result.params };
  }
  if (!isPlainObject(params)) {
    return { ok: false, error: `${action} 参数必须是对象` };
  }
  const capability = capabilityFor(snapshot, action);
  if (!capability) return supportError(action, snapshot);

  if (action === 'set_filter') {
    for (const key of Object.keys(params)) {
      if (key !== 'fields') return { ok: false, error: `set_filter 不支持字段 ${key}` };
    }
    if (params.fields === undefined) return { ok: false, error: 'set_filter 需要 fields' };
    const pageKey = snapshot.key;
    const normalized = normalizeFilterFields(
      params.fields,
      FILTER_WHITELISTS[pageKey],
      'set_filter.fields',
      FILTER_VALUE_ENUMS[pageKey],
    );
    if (!normalized.ok) return normalized;
    if (Array.isArray(capability.fields) && capability.fields.length > 0) {
      const declared = new Set(capability.fields);
      for (const key of Object.keys(normalized.fields)) {
        if (!declared.has(key)) {
          return { ok: false, error: `当前页面未声明筛选字段 ${key}` };
        }
      }
    }
    return { ok: true, action, params: { fields: normalized.fields } };
  }

  if (action === 'open_event') {
    for (const key of Object.keys(params)) {
      if (key !== 'event_id') return { ok: false, error: `open_event 不支持字段 ${key}` };
    }
    const eventId = normalizeId(params.event_id);
    if (!eventId) return { ok: false, error: 'open_event 需要有效的 event_id' };
    return { ok: true, action, params: { event_id: eventId } };
  }

  if (action === 'prefill_ban') {
    const allowedKeys = new Set(['ip', 'scope', 'server_id', 'duration_seconds', 'reason']);
    for (const key of Object.keys(params)) {
      if (!allowedKeys.has(key)) return { ok: false, error: `prefill_ban 不支持字段 ${key}` };
    }
    if (typeof params.ip !== 'string' || hasControlChars(params.ip)) {
      return { ok: false, error: 'prefill_ban.ip 格式无效' };
    }
    const ip = params.ip.trim();
    if (!ip || utf8ByteLength(ip) > MAX_ACTION_ID_BYTES || !isValidIP(ip)) {
      return { ok: false, error: 'prefill_ban.ip 格式无效' };
    }
    if (typeof params.scope !== 'string' || hasControlChars(params.scope)) {
      return { ok: false, error: 'prefill_ban.scope 必须是 local 或 global' };
    }
    const scope = params.scope.trim();
    if (scope !== 'local' && scope !== 'global') {
      return { ok: false, error: 'prefill_ban.scope 必须是 local 或 global' };
    }
    let serverId = '';
    if (params.server_id !== undefined) {
      if (typeof params.server_id !== 'string' || hasControlChars(params.server_id)) {
        return { ok: false, error: 'prefill_ban.server_id 无效' };
      }
      serverId = params.server_id.trim();
      if (utf8ByteLength(serverId) > MAX_ACTION_ID_BYTES) {
        return { ok: false, error: `prefill_ban.server_id 超过 ${MAX_ACTION_ID_BYTES} 字节` };
      }
    }
    if (scope === 'local' && !serverId) {
      return { ok: false, error: 'prefill_ban 本机封禁需要 server_id' };
    }
    if (scope === 'global') serverId = '';
    const rawDuration = params.duration_seconds;
    if (typeof rawDuration !== 'number' || !Number.isInteger(rawDuration)) {
      return { ok: false, error: 'prefill_ban.duration_seconds 时长必须是整数秒' };
    }
    const duration = rawDuration === 0 ? MANUAL_BAN_DEFAULT_DURATION : rawDuration;
    if (duration < MANUAL_BAN_MIN_DURATION || duration > MANUAL_BAN_MAX_DURATION) {
      return {
        ok: false,
        error: `prefill_ban.duration_seconds 时长必须在 ${MANUAL_BAN_MIN_DURATION}–${MANUAL_BAN_MAX_DURATION} 秒之间`,
      };
    }
    if (typeof params.reason !== 'string' || hasControlChars(params.reason)) {
      return { ok: false, error: 'prefill_ban.reason 无效' };
    }
    const reason = params.reason.trim();
    if (!reason) return { ok: false, error: 'prefill_ban.reason 不能为空' };
    if (utf8ByteLength(reason) > MAX_ACTION_REASON_BYTES) {
      return { ok: false, error: `prefill_ban.reason 超过 ${MAX_ACTION_REASON_BYTES} 字节` };
    }
    const payload = { ip, scope };
    if (scope === 'local') payload.server_id = serverId;
    payload.duration_seconds = duration;
    payload.reason = reason;
    return { ok: true, action, params: payload };
  }

  if (action === 'open_rule_editor') {
    const target = normalizeRuleTarget(params, 'open_rule_editor');
    if (!target.ok) return target;
    return { ok: true, action, params: target.params };
  }

  if (action === 'prefill_rule') {
    const allowedKeys = new Set([
      'mode',
      'rule_id',
      'name',
      'enabled',
      'parser',
      'conditions',
      'threshold',
      'window_seconds',
      'ban_seconds',
      'scope',
      'max_bans_per_minute',
    ]);
    for (const key of Object.keys(params)) {
      if (!allowedKeys.has(key)) return { ok: false, error: `prefill_rule 不支持字段 ${key}` };
    }
    if (params.enabled !== undefined && typeof params.enabled !== 'boolean') {
      return { ok: false, error: 'prefill_rule.enabled 必须是布尔值' };
    }
    const target = normalizeRuleTarget(
      { mode: params.mode, rule_id: params.rule_id },
      'prefill_rule',
    );
    if (!target.ok) return target;
    if (typeof params.name !== 'string' || hasControlChars(params.name)) {
      return { ok: false, error: 'prefill_rule.name 无效' };
    }
    const name = params.name.trim();
    if (!name || utf8ByteLength(name) > MAX_RULE_NAME_BYTES) {
      return { ok: false, error: `prefill_rule.name 不能为空且不能超过 ${MAX_RULE_NAME_BYTES} 字节` };
    }
    if (typeof params.parser !== 'string' || hasControlChars(params.parser)) {
      return { ok: false, error: 'prefill_rule.parser 无效' };
    }
    if (!Array.isArray(params.conditions)) {
      return { ok: false, error: 'prefill_rule.conditions 必须是数组' };
    }
    if (params.conditions.length === 0 || params.conditions.length > MAX_RULE_CONDITIONS) {
      return { ok: false, error: `prefill_rule.conditions 数量必须在 1–${MAX_RULE_CONDITIONS} 之间` };
    }
    for (const condition of params.conditions) {
      if (!isPlainObject(condition)) {
        return { ok: false, error: 'prefill_rule.conditions 每项必须是对象' };
      }
      for (const key of Object.keys(condition)) {
        if (key !== 'field' && key !== 'operator' && key !== 'value') {
          return { ok: false, error: `prefill_rule.conditions 不支持字段 ${key}` };
        }
      }
      if (
        typeof condition.field !== 'string' ||
        typeof condition.operator !== 'string' ||
        typeof condition.value !== 'string'
      ) {
        return { ok: false, error: 'prefill_rule.conditions 的 field/operator/value 必须是字符串' };
      }
      if (
        hasControlChars(condition.field) ||
        hasControlChars(condition.operator) ||
        hasControlChars(condition.value)
      ) {
        return { ok: false, error: 'prefill_rule.conditions 包含非法控制字符' };
      }
      const field = condition.field.trim();
      const value = condition.value.trim();
      if (!field || utf8ByteLength(field) > MAX_CONDITION_FIELD_BYTES) {
        return { ok: false, error: `prefill_rule.conditions.field 不能为空且不能超过 ${MAX_CONDITION_FIELD_BYTES} 字节` };
      }
      if (!value || utf8ByteLength(value) > MAX_CONDITION_VALUE_BYTES) {
        return { ok: false, error: `prefill_rule.conditions.value 不能为空且不能超过 ${MAX_CONDITION_VALUE_BYTES} 字节` };
      }
    }
    if (typeof params.scope !== 'string' || hasControlChars(params.scope)) {
      return { ok: false, error: 'prefill_rule.scope 无效' };
    }
    for (const key of ['threshold', 'window_seconds', 'ban_seconds', 'max_bans_per_minute']) {
      if (typeof params[key] !== 'number' || !Number.isInteger(params[key])) {
        return { ok: false, error: `prefill_rule.${key} 必须是整数` };
      }
    }
    const validation = validateRuleForm({
      name: params.name,
      enabled: params.enabled === undefined ? true : params.enabled,
      parser: params.parser,
      conditions: params.conditions,
      threshold: params.threshold,
      window_seconds: params.window_seconds,
      ban_seconds: params.ban_seconds,
      scope: params.scope,
      max_bans_per_minute: params.max_bans_per_minute,
    });
    if (!validation.ok) {
      return {
        ok: false,
        error: `prefill_rule 校验失败：${validation.errors.map((item) => item.message).join('；')}`,
      };
    }
    const payload = validation.payload;
    const fields = {
      ...target.params,
      name: payload.name,
      enabled: payload.enabled,
      parser: payload.parser,
      conditions: payload.conditions.map((condition) => ({ ...condition })),
      threshold: String(payload.threshold),
      window_seconds: String(payload.window_seconds),
      ban_seconds: String(payload.ban_seconds),
      scope: payload.scope,
      max_bans_per_minute: String(payload.max_bans_per_minute),
    };
    return { ok: true, action, params: fields };
  }

  if (action === 'prefill_llm') {
    const allowedKeys = new Set(['provider', 'base_url', 'model', 'timeout_seconds']);
    for (const key of Object.keys(params)) {
      if (!allowedKeys.has(key)) return { ok: false, error: `prefill_llm 不支持字段 ${key}` };
    }
    if (typeof params.provider !== 'string' || hasControlChars(params.provider)) {
      return { ok: false, error: 'prefill_llm 需要有效的 provider' };
    }
    const provider = params.provider.trim();
    const providerValues = new Set(LLM_PROVIDERS.map((item) => item.value));
    if (!providerValues.has(provider)) {
      return { ok: false, error: `prefill_llm.provider 取值 ${provider || '（空）'} 不在允许值内` };
    }
    if (typeof params.model !== 'string' || hasControlChars(params.model) || params.model.trim() === '') {
      return { ok: false, error: 'prefill_llm 需要非空的 model' };
    }
    const model = params.model.trim();
    if (utf8ByteLength(model) > MAX_LLM_MODEL_BYTES) {
      return { ok: false, error: `prefill_llm.model 超过 ${MAX_LLM_MODEL_BYTES} 字节` };
    }
    if (typeof params.timeout_seconds !== 'number' || !Number.isInteger(params.timeout_seconds)) {
      return { ok: false, error: 'prefill_llm.timeout_seconds 必须是整数秒' };
    }
    let baseUrl = '';
    if (params.base_url !== undefined) {
      if (typeof params.base_url !== 'string') {
        return { ok: false, error: 'prefill_llm.base_url 必须是字符串' };
      }
      if (hasControlChars(params.base_url)) {
        return { ok: false, error: 'prefill_llm.base_url 包含非法字符' };
      }
      baseUrl = params.base_url.trim();
      if (utf8ByteLength(baseUrl) > MAX_ACTION_VALUE_BYTES) {
        return { ok: false, error: `prefill_llm.base_url 超过 ${MAX_ACTION_VALUE_BYTES} 字节` };
      }
    }
    if (provider === 'custom' && !isValidHttpUrl(baseUrl)) {
      return { ok: false, error: 'prefill_llm.custom provider 需要包含主机名的 http(s) base_url' };
    }
    const validation = validateLLMForm({
      provider,
      base_url: baseUrl,
      model,
      timeout_seconds: params.timeout_seconds,
    });
    if (!validation.ok) {
      return {
        ok: false,
        error: `prefill_llm 校验失败：${validation.errors.map((item) => item.message).join('；')}`,
      };
    }
    const normalized = {
      provider,
      model: validation.payload.model,
      timeout_seconds: validation.payload.timeout_seconds,
    };
    if (provider === 'custom') normalized.base_url = validation.payload.base_url;
    return { ok: true, action, params: normalized };
  }

  return { ok: false, error: `不支持的页面动作 ${action}` };
}

/** Pick the snapshot used when a page handler validates without the bridge. */
export function snapshotForValidation(pageKey, capabilities, context) {
  const provided = context && context.snapshot;
  if (
    provided &&
    typeof provided === 'object' &&
    provided.key === pageKey &&
    Array.isArray(provided.capabilities)
  ) {
    return { key: pageKey, capabilities: provided.capabilities };
  }
  return { key: pageKey, capabilities };
}

/**
 * Validate an action once for a page handler. The page bridge already
 * validated and normalized params against the current snapshot before calling
 * the handler with `context.validated === true`; direct calls validate here
 * against `context.snapshot` or the page's declared capabilities.
 */
export function validateForPage(pageKey, capabilities, action, params, context) {
  // Re-validating bridge-normalized params would repeat capability checks and
  // page form validators (`validateManualBan`, `validateRuleForm`,
  // `validateLLMForm`).
  if (context && context.validated === true) {
    return { ok: true, action, params };
  }
  return validatePageAction(action, params, snapshotForValidation(pageKey, capabilities, context));
}

function normalizeRuleTarget(params, label) {
  for (const key of Object.keys(params)) {
    if (key !== 'mode' && key !== 'rule_id') {
      return { ok: false, error: `${label} 不支持字段 ${key}` };
    }
  }
  let mode = 'create';
  if (params.mode !== undefined) {
    if (typeof params.mode !== 'string' || hasControlChars(params.mode) || params.mode.trim() === '') {
      return { ok: false, error: `${label}.mode 必须是 create 或 edit` };
    }
    mode = params.mode.trim();
    if (mode !== 'create' && mode !== 'edit') {
      return { ok: false, error: `${label}.mode 必须是 create 或 edit` };
    }
  }
  let ruleId = '';
  if (params.rule_id !== undefined) {
    if (typeof params.rule_id !== 'string') {
      return { ok: false, error: `${label}.rule_id 必须是字符串` };
    }
    if (hasControlChars(params.rule_id)) {
      return { ok: false, error: `${label}.rule_id 包含非法字符` };
    }
    ruleId = params.rule_id.trim();
    if (ruleId && utf8ByteLength(ruleId) > MAX_ACTION_ID_BYTES) {
      return { ok: false, error: `${label}.rule_id 超过 ${MAX_ACTION_ID_BYTES} 字节` };
    }
  }
  if (mode === 'edit' && !ruleId) {
    return { ok: false, error: `${label} 在 edit 模式下需要 rule_id` };
  }
  if (mode === 'create' && ruleId) {
    return { ok: false, error: `${label} 在 create 模式下不接受 rule_id` };
  }
  const out = { mode };
  if (ruleId) out.rule_id = ruleId;
  return { ok: true, params: out };
}

/** Build the hash route used by the existing hash router for a navigate action. */
export function buildNavigateHash(params) {
  const normalized = validateNavigateParams(params);
  if (!normalized.ok) return null;
  const { page, query, item_id } = normalized.params;
  if (item_id) return `#/servers/${encodeURIComponent(item_id)}`;
  const search = new URLSearchParams();
  if (query) {
    for (const [key, value] of Object.entries(query)) search.set(key, value);
  }
  const suffix = search.toString();
  return suffix ? `#/${page}?${suffix}` : `#/${page}`;
}
