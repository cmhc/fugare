// Page snapshot limits, sanitization, and provider snapshot builders.

// Page context bridge for the global AI assistant.
//
// Responsibilities:
// - Keep the provider registered by the currently rendered page generation.
//   Route switches clear the provider immediately and late registrations from
//   an older render generation are ignored, so stale pages cannot leak state.
// - Build a bounded, explicit page snapshot (never DOM content, secrets,
//   tokens, raw logs, or settings credentials). Every current management page
//   registers a provider during render; when a page registers no provider the
//   app falls back to a default snapshot containing only key/title/route and
//   no capabilities/state.
// - Validate and execute front-end page actions, including the global
//   `navigate` action which waits for the new render generation to become
//   ready before the next action in the batch runs.
//
// No DOM or browser globals are referenced so the module can be imported
// directly by `node --test`.

import { AUDIT_ACTION_LABELS, DECISION_FILTER_OPTIONS, validateManualBan } from './decisions.js';
import { EVENT_KIND_LABELS } from './format.js';
import { LLM_PROVIDERS, validateLLMForm } from './llm.js';
import { validateRuleForm } from './rules.js';

export const MAX_PAGE_SNAPSHOT_BYTES = 8 * 1024;
export const MAX_PAGE_TITLE_BYTES = 200;
export const MAX_PAGE_ROUTE_SEGMENTS = 16;
export const MAX_PAGE_ROUTE_SEGMENT_BYTES = 128;
export const MAX_PAGE_ROUTE_QUERY_KEYS = 16;
export const MAX_PAGE_ROUTE_QUERY_KEY_BYTES = 64;
export const MAX_PAGE_ROUTE_QUERY_VALUE_BYTES = 512;
export const MAX_PAGE_CAPABILITIES = 16;
export const MAX_PAGE_CAPABILITY_FIELDS = 16;
export const MAX_PAGE_CAPABILITY_FIELD_BYTES = 64;
export const MAX_PAGE_STATE_DEPTH = 4;
export const MAX_PAGE_STATE_KEYS = 64;
export const MAX_PAGE_STATE_KEY_BYTES = 64;
export const MAX_PAGE_STATE_STRING_BYTES = 1024;
export const MAX_PAGE_STATE_ARRAY_ENTRIES = 64;

export const MAX_PAGE_ACTIONS_PER_REPLY = 5;
export const MAX_ACTION_ARGUMENTS_BYTES = 16 * 1024;
export const MAX_ACTION_QUERY_KEYS = 16;
export const MAX_ACTION_KEY_BYTES = 64;
export const MAX_ACTION_VALUE_BYTES = 512;
export const MAX_ACTION_ID_BYTES = 128;
export const MAX_ACTION_REASON_BYTES = 500;
export const DEFAULT_NAVIGATION_TIMEOUT_MS = 3000;

export const PAGE_TITLES = Object.freeze({
  overview: '总览',
  servers: '服务器',
  decisions: '封禁',
  rules: '规则',
  events: '事件',
  ai: 'AI 草案',
  audit: '审计',
  settings: '设置',
});

// Fixed management page keys. `login` is deliberately not a valid target.
export const PAGE_KEYS = Object.freeze(Object.keys(PAGE_TITLES));
const PAGE_KEY_SET = new Set(PAGE_KEYS);

export const PAGE_ACTION_TYPES = Object.freeze([
  'navigate',
  'set_filter',
  'open_event',
  'prefill_ban',
  'open_rule_editor',
  'prefill_rule',
  'prefill_llm',
]);
const PAGE_ACTION_SET = new Set(PAGE_ACTION_TYPES);

// Same-page filter/query whitelists shared with the server contract.
export const FILTER_WHITELISTS = Object.freeze({
  decisions: Object.freeze(['server_id', 'scope', 'status', 'ip']),
  events: Object.freeze(['server_id', 'kind', 'ip']),
  audit: Object.freeze(['actor', 'action']),
});

// Allowed select values for enum-backed filter fields. An empty string clears
// the filter (the "全部" option). Free-text fields are absent here and accept
// any bounded string.
export const FILTER_VALUE_ENUMS = Object.freeze({
  decisions: Object.freeze({
    scope: Object.freeze(DECISION_FILTER_OPTIONS.scopes.map((item) => item.value)),
    status: Object.freeze(DECISION_FILTER_OPTIONS.statuses.map((item) => item.value)),
  }),
  events: Object.freeze({
    kind: Object.freeze(['', ...Object.keys(EVENT_KIND_LABELS)]),
  }),
  audit: Object.freeze({
    action: Object.freeze(['', ...Object.keys(AUDIT_ACTION_LABELS)]),
  }),
});

/** Report whether value is allowed for a page filter field (free text passes). */
export function isAllowedFilterValue(pageKey, field, value) {
  const enums = FILTER_VALUE_ENUMS[pageKey];
  if (!enums || !Object.prototype.hasOwnProperty.call(enums, field)) return true;
  return typeof value === 'string' && enums[field].includes(value.trim());
}

/** Trim a filter value and fall back to '' when an enum select rejects it. */
export function sanitizeFilterValue(pageKey, field, value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return isAllowedFilterValue(pageKey, field, trimmed) ? trimmed : '';
}

// Pages that expose a dedicated provider during render. Navigating to one of
// these pages waits until the new generation registers its provider. Pages
// without a dedicated provider resolve with the route-only fallback.
export const PROVIDER_PAGE_KEYS = Object.freeze([
  'overview',
  'servers',
  'decisions',
  'rules',
  'events',
  'ai',
  'audit',
  'settings',
]);

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export function utf8ByteLength(text) {
  return encoder.encode(String(text)).length;
}

export function hasControlChars(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function stripControlChars(text) {
  let out = '';
  for (const ch of String(text)) {
    const code = ch.charCodeAt(0);
    if (code < 0x20 || code === 0x7f) continue;
    out += ch;
  }
  return out;
}

/** Truncate text to at most `maxBytes` UTF-8 bytes without splitting a character. */
export function truncateUtf8(text, maxBytes) {
  const source = String(text);
  const limit = Number.isFinite(maxBytes) && maxBytes >= 0 ? Math.floor(maxBytes) : 0;
  const bytes = encoder.encode(source);
  if (bytes.length <= limit) return source;
  if (limit === 0) return '';
  let end = Math.min(limit, bytes.length);
  while (end > 0) {
    try {
      return decoder.decode(bytes.slice(0, end));
    } catch {
      end -= 1;
    }
  }
  return '';
}

export function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function cloneRoute(route) {
  const segments =
    route && Array.isArray(route.segments) ? route.segments.filter((item) => typeof item === 'string') : [];
  const query =
    route && isPlainObject(route.query)
      ? Object.fromEntries(
          Object.entries(route.query).filter(([, value]) => typeof value === 'string'),
        )
      : {};
  return { segments, query };
}

export function isPageKey(key) {
  return typeof key === 'string' && PAGE_KEY_SET.has(key);
}

export function isPageAction(action) {
  return typeof action === 'string' && PAGE_ACTION_SET.has(action);
}

const SENSITIVE_STATE_KEY = /(secret|password|passwd|credential|token|api[_-]?key|private[_-]?key|authorization|csrf|cookie)/i;
const DOM_OR_LOG_STATE_KEY = /^(?:dom|html|outerhtml|innerhtml|textcontent|raw|raw_logs?|logs?|log_lines?|evidence_line|innertext)$/i;

function isBlockedStateKey(key) {
  if (!key) return true;
  if (SENSITIVE_STATE_KEY.test(key)) return true;
  if (DOM_OR_LOG_STATE_KEY.test(key)) return true;
  return false;
}

function normalizeStateValue(value, depth) {
  if (typeof value === 'string') {
    return truncateUtf8(value, MAX_PAGE_STATE_STRING_BYTES);
  }
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : undefined;
  }
  if (Array.isArray(value)) {
    const out = [];
    for (const item of value) {
      if (typeof item !== 'string') continue;
      out.push(truncateUtf8(item, MAX_PAGE_STATE_STRING_BYTES));
      if (out.length >= MAX_PAGE_STATE_ARRAY_ENTRIES) break;
    }
    return out;
  }
  if (isPlainObject(value)) {
    return normalizeStateObject(value, depth);
  }
  // null, undefined, functions, symbols and non-plain objects are dropped.
  return undefined;
}

function normalizeStateObject(value, depth) {
  if (!isPlainObject(value) || depth > MAX_PAGE_STATE_DEPTH) return undefined;
  const out = {};
  let count = 0;
  for (const [rawKey, rawValue] of Object.entries(value)) {
    if (count >= MAX_PAGE_STATE_KEYS) break;
    if (typeof rawKey !== 'string' || rawKey === '' || rawKey !== rawKey.trim()) continue;
    if (utf8ByteLength(rawKey) > MAX_PAGE_STATE_KEY_BYTES) continue;
    if (hasControlChars(rawKey)) continue;
    if (isBlockedStateKey(rawKey)) continue;
    const normalized = normalizeStateValue(rawValue, depth + 1);
    if (normalized === undefined) continue;
    out[rawKey] = normalized;
    count += 1;
  }
  return out;
}

/**
 * Sanitize page-supplied state to the backend's allowed shape:
 * scalars, string arrays, nested plain objects up to depth 4, bounded keys /
 * values / entry counts. Sensitive and DOM/log-like keys are dropped.
 */
export function sanitizePageState(state) {
  if (!isPlainObject(state)) return undefined;
  const normalized = normalizeStateObject(state, 1);
  if (!normalized || Object.keys(normalized).length === 0) return undefined;
  return normalized;
}

/** Normalize declared capabilities to the wire shape `{action, fields?}`. */
export function normalizeCapabilities(capabilities) {
  if (!Array.isArray(capabilities)) return [];
  const out = [];
  const seenActions = new Set();
  for (const capability of capabilities) {
    if (out.length >= MAX_PAGE_CAPABILITIES) break;
    if (!capability || typeof capability !== 'object') continue;
    const action = typeof capability.action === 'string' ? capability.action.trim() : '';
    if (!isPageAction(action) || seenActions.has(action)) continue;
    seenActions.add(action);
    const entry = { action };
    if (Array.isArray(capability.fields)) {
      const fields = [];
      const seenFields = new Set();
      for (const rawField of capability.fields) {
        if (fields.length >= MAX_PAGE_CAPABILITY_FIELDS) break;
        if (typeof rawField !== 'string') continue;
        if (rawField === '' || rawField !== rawField.trim()) continue;
        if (utf8ByteLength(rawField) > MAX_PAGE_CAPABILITY_FIELD_BYTES) continue;
        if (hasControlChars(rawField) || seenFields.has(rawField)) continue;
        seenFields.add(rawField);
        fields.push(rawField);
      }
      if (fields.length > 0) entry.fields = fields;
    }
    out.push(entry);
  }
  return out;
}

function normalizeRoute(route, key) {
  const source = cloneRoute(route);
  const segments = [];
  for (let segment of source.segments) {
    segment = truncateUtf8(stripControlChars(segment), MAX_PAGE_ROUTE_SEGMENT_BYTES);
    if (!segment) continue;
    segments.push(segment);
    if (segments.length >= MAX_PAGE_ROUTE_SEGMENTS) break;
  }
  if (segments.length === 0 || segments[0] !== key) {
    segments.length = 0;
    segments.push(key);
    // Preserve extra route segments only when they were already aligned with key.
  }
  const query = {};
  let count = 0;
  for (const [rawKey, rawValue] of Object.entries(source.query)) {
    if (count >= MAX_PAGE_ROUTE_QUERY_KEYS) break;
    if (rawKey === '' || rawKey !== rawKey.trim()) continue;
    if (utf8ByteLength(rawKey) > MAX_PAGE_ROUTE_QUERY_KEY_BYTES) continue;
    if (hasControlChars(rawKey) || typeof rawValue !== 'string') continue;
    if (hasControlChars(rawValue)) continue;
    query[rawKey] = truncateUtf8(rawValue, MAX_PAGE_ROUTE_QUERY_VALUE_BYTES);
    count += 1;
  }
  return { segments, query };
}

/**
 * Trim a normalized snapshot so its compact JSON stays within 8 KiB UTF-8.
 * Identity, route and capability metadata are preserved as long as possible;
 * oversized state is dropped key by key first.
 */
export function trimPageSnapshot(snapshot, maxBytes = MAX_PAGE_SNAPSHOT_BYTES) {
  if (!snapshot || typeof snapshot !== 'object') return snapshot;
  const limit =
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : MAX_PAGE_SNAPSHOT_BYTES;
  const next = {
    key: snapshot.key,
    title: snapshot.title || '',
    route: {
      segments: Array.isArray(snapshot.route?.segments) ? snapshot.route.segments.slice() : [],
      query: { ...(snapshot.route?.query || {}) },
    },
    capabilities: Array.isArray(snapshot.capabilities)
      ? snapshot.capabilities.map((cap) => ({
          action: cap.action,
          ...(Array.isArray(cap.fields) ? { fields: cap.fields.slice() } : {}),
        }))
      : [],
  };
  if (snapshot.state && isPlainObject(snapshot.state) && Object.keys(snapshot.state).length > 0) {
    next.state = { ...snapshot.state };
  }
  const size = () => utf8ByteLength(JSON.stringify(next));
  if (size() <= limit) return next;

  const deleteLastKey = (obj) => {
    const keys = Object.keys(obj);
    if (!keys.length) return false;
    delete obj[keys[keys.length - 1]];
    return true;
  };

  while (size() > limit && next.state && deleteLastKey(next.state)) {
    if (Object.keys(next.state).length === 0) delete next.state;
  }
  while (size() > limit && deleteLastKey(next.route.query)) {
    // Drop route query entries from the end when the route itself is oversized.
  }
  while (size() > limit && next.capabilities.length > 0) {
    const last = next.capabilities[next.capabilities.length - 1];
    if (Array.isArray(last.fields) && last.fields.length > 1) {
      last.fields.pop();
    } else {
      next.capabilities.pop();
    }
  }
  while (size() > limit && next.route.segments.length > 1) {
    next.route.segments.pop();
  }
  if (size() > limit && next.title) {
    next.title = truncateUtf8(next.title, Math.max(0, limit - utf8ByteLength(JSON.stringify({ ...next, title: '' }))));
  }
  if (size() > limit) {
    return {
      key: next.key,
      title: '',
      route: { segments: [next.key], query: {} },
      capabilities: [],
    };
  }
  return next;
}

/** Build the route-only fallback snapshot used when a page registers no provider. */
export function buildDefaultSnapshot({ key, title, route } = {}) {
  if (!isPageKey(key)) return null;
  const safeTitle = truncateUtf8(stripControlChars(title || PAGE_TITLES[key] || key), MAX_PAGE_TITLE_BYTES);
  return trimPageSnapshot({
    key,
    title: safeTitle,
    route: normalizeRoute(route, key),
    capabilities: [],
  });
}

export function buildProviderSnapshot({ key, title, route, provider }) {
  if (!isPageKey(key)) return null;
  const safeTitle = truncateUtf8(stripControlChars(title || PAGE_TITLES[key] || key), MAX_PAGE_TITLE_BYTES);
  const capabilities = normalizeCapabilities(provider ? provider.capabilities : []);
  const snapshot = {
    key,
    title: safeTitle,
    route: normalizeRoute(route, key),
    capabilities,
  };
  if (provider && typeof provider.getState === 'function') {
    let state;
    try {
      state = sanitizePageState(provider.getState());
    } catch {
      state = undefined;
    }
    if (state) snapshot.state = state;
  }
  return trimPageSnapshot(snapshot);
}

export function actionError(message) {
  const err = new Error(message || '动作执行失败');
  err.code = 'PAGE_ACTION_FAILED';
  return err;
}

export function abortError() {
  const err = new Error('已取消');
  err.name = 'AbortError';
  return err;
}

export function errorMessage(err) {
  if (!err) return '动作执行失败';
  if (typeof err === 'string') return err;
  if (typeof err.message === 'string' && err.message) return err.message;
  return String(err);
}
