// Rule model, presets, form validation, and payload building. No DOM access so
// the module can be imported directly by `node --test`.

import { parseStrictInteger } from './numbers.js';

export const RULE_PARSERS = Object.freeze([
  Object.freeze({ value: 'sshd', label: 'sshd', fields: Object.freeze(['src_ip', 'user', 'port', 'result']) }),
  Object.freeze({ value: 'nginx', label: 'nginx', fields: Object.freeze(['src_ip', 'method', 'path', 'status']) }),
]);

export const RULE_OPERATORS = Object.freeze([
  Object.freeze({ value: 'eq', label: 'eq（等于）' }),
  Object.freeze({ value: 'ne', label: 'ne（不等于）' }),
  Object.freeze({ value: 'in', label: 'in（属于，逗号分隔）' }),
  Object.freeze({ value: 'gte', label: 'gte（大于等于）' }),
  Object.freeze({ value: 'lte', label: 'lte（小于等于）' }),
]);

export const RULE_SCOPES = Object.freeze([
  Object.freeze({ value: 'local', label: 'local（仅本机）' }),
  Object.freeze({ value: 'global', label: 'global（全局广播）' }),
]);

const PARSER_VALUES = new Set(RULE_PARSERS.map((item) => item.value));
const OPERATOR_VALUES = new Set(RULE_OPERATORS.map((item) => item.value));
const SCOPE_VALUES = new Set(RULE_SCOPES.map((item) => item.value));

export function parserFieldOptions(parser) {
  const match = RULE_PARSERS.find((item) => item.value === parser);
  return match ? [...match.fields] : [];
}

function freezePreset(preset) {
  const conditions = Object.freeze(preset.conditions.map((condition) => Object.freeze(condition)));
  return Object.freeze({ ...preset, conditions });
}

/**
 * Read-only built-in ban rule templates for the "new rule" editor. Every
 * template is form-shaped and passes `validateRuleForm` as-is.
 */
export const presetRules = Object.freeze([
  freezePreset({
    key: 'ssh-brute-force',
    name: 'SSH 暴力破解',
    description: '同一 IP 在 60 秒内失败登录 5 次，封禁 1 小时',
    enabled: true,
    parser: 'sshd',
    conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
    threshold: '5',
    window_seconds: '60',
    ban_seconds: '3600',
    scope: 'local',
    max_bans_per_minute: '30',
  }),
  freezePreset({
    key: 'ssh-invalid-user',
    name: 'SSH 无效用户尝试',
    description: '针对 root、admin 等常见账号的无效用户登录尝试，5 次 / 60 秒封禁 1 小时',
    enabled: true,
    parser: 'sshd',
    conditions: [
      { field: 'result', operator: 'eq', value: 'invalid_user' },
      { field: 'user', operator: 'in', value: 'root,admin,test,guest,oracle,postgres,ubuntu' },
    ],
    threshold: '5',
    window_seconds: '60',
    ban_seconds: '3600',
    scope: 'local',
    max_bans_per_minute: '30',
  }),
  freezePreset({
    key: 'nginx-sensitive-path',
    name: 'nginx 敏感路径扫描',
    description: '探测 .env、.git、phpmyadmin 等敏感路径，5 次 / 60 秒封禁 1 小时',
    enabled: true,
    parser: 'nginx',
    conditions: [
      {
        field: 'path',
        operator: 'in',
        value: '/.env,/.git/config,/wp-login.php,/phpmyadmin,/admin,/xmlrpc.php',
      },
    ],
    threshold: '5',
    window_seconds: '60',
    ban_seconds: '3600',
    scope: 'local',
    max_bans_per_minute: '30',
  }),
  freezePreset({
    key: 'nginx-error-flood',
    name: 'nginx 404/403 高频扫描',
    description: '同一 IP 在 60 秒内产生 20 次 404/403 响应，封禁 30 分钟',
    enabled: true,
    parser: 'nginx',
    conditions: [{ field: 'status', operator: 'in', value: '404,403' }],
    threshold: '20',
    window_seconds: '60',
    ban_seconds: '1800',
    scope: 'local',
    max_bans_per_minute: '30',
  }),
  freezePreset({
    key: 'nginx-request-flood',
    name: 'nginx 请求洪水',
    description: '同一 IP 在 60 秒内产生 100 次 4xx/5xx 错误响应，封禁 10 分钟',
    enabled: true,
    parser: 'nginx',
    conditions: [{ field: 'status', operator: 'gte', value: '400' }],
    threshold: '100',
    window_seconds: '60',
    ban_seconds: '600',
    scope: 'local',
    max_bans_per_minute: '30',
  }),
]);

/** Find a built-in rule template by key; returns null when absent. */
export function findPresetRule(key) {
  if (typeof key !== 'string') return null;
  return presetRules.find((preset) => preset.key === key) || null;
}

/**
 * Build a fresh editable form from a built-in template (preset object or key).
 * Returns the empty form when the template is missing or unknown.
 */
export function presetRuleToForm(presetOrKey) {
  const preset =
    typeof presetOrKey === 'string' ? findPresetRule(presetOrKey) : presetOrKey && typeof presetOrKey === 'object' ? presetOrKey : null;
  if (!preset) return createEmptyRuleForm();
  return createEmptyRuleForm({
    name: preset.name || '',
    enabled: true,
    parser: preset.parser,
    conditions: Array.isArray(preset.conditions)
      ? preset.conditions.map((condition) => ({
          field: condition && condition.field != null ? String(condition.field) : '',
          operator: condition && condition.operator != null ? String(condition.operator) : 'eq',
          value: condition && condition.value != null ? String(condition.value) : '',
        }))
      : [],
    threshold: preset.threshold != null ? String(preset.threshold) : '',
    window_seconds: preset.window_seconds != null ? String(preset.window_seconds) : '',
    ban_seconds: preset.ban_seconds != null ? String(preset.ban_seconds) : '',
    scope: preset.scope,
    max_bans_per_minute: preset.max_bans_per_minute != null ? String(preset.max_bans_per_minute) : '',
  });
}

/** Create an empty condition row for the rule editor. */
export function createEmptyCondition(overrides = {}) {
  return {
    field: '',
    operator: 'eq',
    value: '',
    ...overrides,
  };
}

/** Create a rule form model with sensible defaults for a new rule. */
export function createEmptyRuleForm(overrides = {}) {
  const base = {
    name: '',
    enabled: true,
    parser: 'sshd',
    conditions: [createEmptyCondition()],
    threshold: '10',
    window_seconds: '60',
    ban_seconds: '3600',
    scope: 'local',
    max_bans_per_minute: '30',
  };
  const conditions = Array.isArray(overrides.conditions)
    ? overrides.conditions.map((condition) => createEmptyCondition(condition))
    : base.conditions;
  return { ...base, ...overrides, conditions };
}

/** Convert an API Rule object into the editable form model. */
export function ruleToForm(rule) {
  const source = rule && typeof rule === 'object' ? rule : {};
  const parser = PARSER_VALUES.has(source.parser) ? source.parser : 'sshd';
  const scope = SCOPE_VALUES.has(source.scope) ? source.scope : 'local';
  const rawConditions = Array.isArray(source.conditions) ? source.conditions : [];
  const conditions = rawConditions.length
    ? rawConditions.map((condition) => ({
        field: String(condition && condition.field != null ? condition.field : ''),
        operator: OPERATOR_VALUES.has(condition && condition.operator) ? condition.operator : 'eq',
        value: String(condition && condition.value != null ? condition.value : ''),
      }))
    : [createEmptyCondition()];
  const numberText = (value) => (typeof value === 'number' && Number.isFinite(value) ? String(value) : '');
  return {
    name: source.name != null ? String(source.name) : '',
    enabled: source.enabled !== false,
    parser,
    conditions,
    threshold: numberText(source.threshold),
    window_seconds: numberText(source.window_seconds),
    ban_seconds: numberText(source.ban_seconds),
    scope,
    max_bans_per_minute: numberText(source.max_bans_per_minute),
  };
}


function parsePositiveInteger(value) {
  const parsed = parseStrictInteger(value);
  if (parsed === null || parsed <= 0) return null;
  return parsed;
}

/**
 * Validate a rule form model and build the API payload.
 *
 * Returns `{ ok, errors, payload }` where `errors` is an array of
 * `{ field, message }` and `payload` is the Rule body (without id/version) when
 * valid, otherwise null.
 */
export function validateRuleForm(form = {}) {
  const source = form && typeof form === 'object' ? form : {};
  const errors = [];
  const addError = (field, message) => errors.push({ field, message });

  const name = source.name != null ? String(source.name).trim() : '';
  if (!name) addError('name', '规则名称不能为空');

  const parser = typeof source.parser === 'string' ? source.parser.trim() : '';
  if (!PARSER_VALUES.has(parser)) addError('parser', 'parser 必须是 sshd 或 nginx');

  const enabled = source.enabled === undefined ? true : Boolean(source.enabled);

  const rawConditions = Array.isArray(source.conditions) ? source.conditions : [];
  const conditions = [];
  if (rawConditions.length === 0) {
    addError('conditions', '至少需要一个匹配条件');
  }
  rawConditions.forEach((condition, index) => {
    const label = `第 ${index + 1} 个条件`;
    const item = condition && typeof condition === 'object' ? condition : {};
    const field = item.field != null ? String(item.field).trim() : '';
    const operator = item.operator != null ? String(item.operator).trim() : '';
    const rawValue = item.value != null ? String(item.value) : '';
    let valid = true;

    if (!field) {
      addError(`conditions.${index}.field`, `${label}的字段不能为空`);
      valid = false;
    }
    if (!OPERATOR_VALUES.has(operator)) {
      addError(`conditions.${index}.operator`, `${label}的 operator 必须是 eq、ne、in、gte 或 lte`);
      valid = false;
    }

    let value = rawValue.trim();
    if (!value) {
      addError(`conditions.${index}.value`, `${label}的值不能为空`);
      valid = false;
    } else if (operator === 'in') {
      const items = value.split(',').map((part) => part.trim());
      if (items.some((part) => part === '')) {
        addError(`conditions.${index}.value`, `${label}使用 in 时，值必须是用逗号分隔的非空项`);
        valid = false;
      } else {
        value = items.join(',');
      }
    }

    if (valid) conditions.push({ field, operator, value });
  });

  const numericFields = [
    ['threshold', 'threshold（阈值次数）'],
    ['window_seconds', 'window_seconds（统计窗口秒数）'],
    ['ban_seconds', 'ban_seconds（封禁秒数）'],
    ['max_bans_per_minute', 'max_bans_per_minute（每分钟最大封禁数）'],
  ];
  const numbers = {};
  for (const [key, label] of numericFields) {
    const parsed = parsePositiveInteger(source[key]);
    if (parsed === null) {
      addError(key, `${label}必须是大于 0 的整数`);
    } else {
      numbers[key] = parsed;
    }
  }

  const scope = typeof source.scope === 'string' ? source.scope.trim() : '';
  if (!SCOPE_VALUES.has(scope)) addError('scope', 'scope 必须是 local 或 global');

  const ok = errors.length === 0;
  const payload = ok
    ? {
        name,
        enabled,
        parser,
        conditions,
        threshold: numbers.threshold,
        window_seconds: numbers.window_seconds,
        ban_seconds: numbers.ban_seconds,
        scope,
        max_bans_per_minute: numbers.max_bans_per_minute,
      }
    : null;
  return { ok, errors, payload };
}

/** Build the API payload from a rule form or throw when validation fails. */
export function buildRulePayload(form) {
  const result = validateRuleForm(form);
  if (!result.ok) {
    const error = new Error(result.errors.map((item) => item.message).join('；'));
    error.name = 'RuleValidationError';
    error.errors = result.errors;
    throw error;
  }
  return result.payload;
}


/** Format one condition as "field operator value". */
export function formatCondition(condition) {
  if (!condition || typeof condition !== 'object') return '';
  const field = condition.field != null ? String(condition.field).trim() : '';
  const operator = condition.operator != null ? String(condition.operator).trim() : '';
  const value = condition.value != null ? String(condition.value).trim() : '';
  return [field, operator, value].filter(Boolean).join(' ');
}

/** Format a rule's conditions as a single readable summary. */
export function summarizeConditions(conditions) {
  if (!Array.isArray(conditions)) return '';
  return conditions.map(formatCondition).filter(Boolean).join(' 且 ');
}
