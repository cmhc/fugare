// Front-end page action handlers for the global AI assistant.
//
// The server only validates the action vocabulary, field shape and value
// lengths. The page bridge validates each action against the current page's
// declared capabilities and passes already-normalized params to the page
// handler. Handlers called directly (for example in tests) still validate once
// against the capabilities in `context.snapshot` or the page defaults. Every
// side effect is injected as a callback so this module stays DOM-free and
// `node --test` can exercise every page without a browser.
//
// Read-only boundary: none of these handlers submit forms or call mutating
// APIs. `prefill_ban` only fills the manual-ban controls and shows a notice
// asking the administrator to review and submit manually.

import { formatApiError } from '../api.js';
import { FILTER_WHITELISTS, validateForPage } from './pageBridge.js';

export const PREFILL_BAN_NOTICE = 'AI 已填充，请核对后手动提交';

export const PAGE_ACTION_CAPABILITIES = Object.freeze({
  decisions: Object.freeze([
    Object.freeze({ action: 'set_filter', fields: FILTER_WHITELISTS.decisions }),
    Object.freeze({ action: 'prefill_ban' }),
  ]),
  events: Object.freeze([
    Object.freeze({ action: 'set_filter', fields: FILTER_WHITELISTS.events }),
    Object.freeze({ action: 'open_event' }),
  ]),
  audit: Object.freeze([
    Object.freeze({ action: 'set_filter', fields: FILTER_WHITELISTS.audit }),
  ]),
  rules: Object.freeze([
    Object.freeze({ action: 'open_rule_editor' }),
    Object.freeze({ action: 'prefill_rule' }),
  ]),
  settings: Object.freeze([
    Object.freeze({ action: 'prefill_llm' }),
  ]),
});

function errorMessage(err) {
  if (!err) return '未知错误';
  if (typeof err === 'string') return err;
  if (typeof err.message === 'string' && err.message) return err.message;
  return String(err);
}

function rawCapabilities(pageKey, override) {
  return override !== undefined ? override : PAGE_ACTION_CAPABILITIES[pageKey];
}

function mergeFilters(current, fields) {
  const base = current && typeof current === 'object' ? current : {};
  return { ...base, ...fields };
}

function isAborted(context) {
  return Boolean(context && context.signal && context.signal.aborted);
}

/**
 * Decisions page actions: `set_filter` and `prefill_ban`.
 *
 * Callbacks:
 * - `getFilters()` returns the current filter object.
 * - `applyFilters(nextFilters)` syncs controls, resets pagination and reloads.
 * - `fillBanForm(payload)` fills IP/scope/server/duration/reason only.
 * - `showBanNotice(message)` shows the manual-review notice.
 */
export function createDecisionsActions(callbacks = {}) {
  const capabilities = rawCapabilities('decisions', callbacks.capabilities);
  const getFilters = typeof callbacks.getFilters === 'function' ? callbacks.getFilters : () => ({});
  const applyFilters = typeof callbacks.applyFilters === 'function' ? callbacks.applyFilters : null;
  const fillBanForm = typeof callbacks.fillBanForm === 'function' ? callbacks.fillBanForm : null;
  const showBanNotice = typeof callbacks.showBanNotice === 'function' ? callbacks.showBanNotice : null;

  return async function executeDecisionsAction(action, params, context = {}) {
    if (action === 'set_filter') {
      const validated = validateForPage('decisions', capabilities, action, params, context);
      if (!validated.ok) return { ok: false, error: validated.error };
      if (isAborted(context)) return { ok: false, error: '已取消' };
      if (!applyFilters) return { ok: false, error: '当前页面不支持执行动作 set_filter' };
      try {
        let current = {};
        try {
          current = getFilters() || {};
        } catch {
          current = {};
        }
        await applyFilters(mergeFilters(current, validated.params.fields));
        return { ok: true };
      } catch (err) {
        return { ok: false, error: `设置筛选失败：${errorMessage(err)}` };
      }
    }

    if (action === 'prefill_ban') {
      const validated = validateForPage('decisions', capabilities, action, params, context);
      if (!validated.ok) return { ok: false, error: validated.error };
      if (isAborted(context)) return { ok: false, error: '已取消' };
      // `validatePageAction` already ran `validateManualBan` and returned its
      // normalized payload as `params`.
      if (!fillBanForm) return { ok: false, error: '当前页面不支持执行动作 prefill_ban' };
      try {
        fillBanForm(validated.params);
        if (showBanNotice) showBanNotice(PREFILL_BAN_NOTICE);
        return { ok: true };
      } catch (err) {
        return { ok: false, error: `填充封禁表单失败：${errorMessage(err)}` };
      }
    }

    return { ok: false, error: `当前页面 decisions 不支持动作 ${String(action || '')}` };
  };
}

/**
 * Events page actions: `set_filter` and `open_event`.
 *
 * Callbacks:
 * - `getFilters()` / `applyFilters(nextFilters)` as on the decisions page.
 * - `findEvent(eventId)` returns an event from the current list or null.
 * - `fetchEvent(eventId)` requests `GET /api/events/{id}`.
 * - `openEvent(event, meta)` opens the existing evidence drawer; `meta.preloaded`
 *   is true when the event was already fetched outside the drawer.
 */
export function createEventsActions(callbacks = {}) {
  const capabilities = rawCapabilities('events', callbacks.capabilities);
  const getFilters = typeof callbacks.getFilters === 'function' ? callbacks.getFilters : () => ({});
  const applyFilters = typeof callbacks.applyFilters === 'function' ? callbacks.applyFilters : null;
  const findEvent = typeof callbacks.findEvent === 'function' ? callbacks.findEvent : () => null;
  const fetchEvent = typeof callbacks.fetchEvent === 'function' ? callbacks.fetchEvent : null;
  const openEvent = typeof callbacks.openEvent === 'function' ? callbacks.openEvent : null;

  return async function executeEventsAction(action, params, context = {}) {
    if (action === 'set_filter') {
      const validated = validateForPage('events', capabilities, action, params, context);
      if (!validated.ok) return { ok: false, error: validated.error };
      if (isAborted(context)) return { ok: false, error: '已取消' };
      if (!applyFilters) return { ok: false, error: '当前页面不支持执行动作 set_filter' };
      try {
        let current = {};
        try {
          current = getFilters() || {};
        } catch {
          current = {};
        }
        await applyFilters(mergeFilters(current, validated.params.fields));
        return { ok: true };
      } catch (err) {
        return { ok: false, error: `设置筛选失败：${errorMessage(err)}` };
      }
    }

    if (action === 'open_event') {
      const validated = validateForPage('events', capabilities, action, params, context);
      if (!validated.ok) return { ok: false, error: validated.error };
      if (isAborted(context)) return { ok: false, error: '已取消' };
      if (!openEvent) return { ok: false, error: '当前页面不支持执行动作 open_event' };
      const eventId = validated.params.event_id;

      let localEvent = null;
      try {
        localEvent = findEvent(eventId);
      } catch {
        localEvent = null;
      }
      if (localEvent && typeof localEvent === 'object') {
        try {
          await openEvent(localEvent, { source: 'list', preloaded: false });
          return { ok: true };
        } catch (err) {
          return { ok: false, error: `打开事件证据失败：${errorMessage(err)}` };
        }
      }

      if (!fetchEvent) {
        return { ok: false, error: `未找到事件 ${eventId}` };
      }
      let fetched;
      try {
        fetched = await fetchEvent(eventId);
      } catch (err) {
        return { ok: false, error: `未找到事件 ${eventId}：${formatApiError(err)}` };
      }
      if (
        !fetched ||
        typeof fetched !== 'object' ||
        Array.isArray(fetched) ||
        fetched.id === undefined ||
        fetched.id === null ||
        String(fetched.id) !== eventId
      ) {
        return { ok: false, error: `未找到事件 ${eventId}` };
      }
      try {
        await openEvent(fetched, { source: 'detail', preloaded: true });
        return { ok: true };
      } catch (err) {
        return { ok: false, error: `打开事件证据失败：${errorMessage(err)}` };
      }
    }

    return { ok: false, error: `当前页面 events 不支持动作 ${String(action || '')}` };
  };
}

/**
 * Audit page actions: `set_filter` only.
 *
 * Callbacks:
 * - `getFilters()` / `applyFilters(nextFilters)` as on the decisions page.
 */
export function createAuditActions(callbacks = {}) {
  const capabilities = rawCapabilities('audit', callbacks.capabilities);
  const getFilters = typeof callbacks.getFilters === 'function' ? callbacks.getFilters : () => ({});
  const applyFilters = typeof callbacks.applyFilters === 'function' ? callbacks.applyFilters : null;

  return async function executeAuditAction(action, params, context = {}) {
    if (action === 'set_filter') {
      const validated = validateForPage('audit', capabilities, action, params, context);
      if (!validated.ok) return { ok: false, error: validated.error };
      if (isAborted(context)) return { ok: false, error: '已取消' };
      if (!applyFilters) return { ok: false, error: '当前页面不支持执行动作 set_filter' };
      try {
        let current = {};
        try {
          current = getFilters() || {};
        } catch {
          current = {};
        }
        await applyFilters(mergeFilters(current, validated.params.fields));
        return { ok: true };
      } catch (err) {
        return { ok: false, error: `设置筛选失败：${errorMessage(err)}` };
      }
    }

    return { ok: false, error: `当前页面 audit 不支持动作 ${String(action || '')}` };
  };
}
