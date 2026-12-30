// Pure, DOM-free streaming helpers for the global AI assistant sidebar.
//
// - `createSSEParser` incrementally decodes SSE bytes/text across arbitrary
//   chunk boundaries (including split UTF-8 sequences and CRLF pairs).
// - `parseAIStream` reads a ReadableStream / async iterable of chunks and
//   yields decoded, known protocol events; unknown events are ignored.
// - `createChatState` / `chatReducer` / `applyStreamEvent` model a streamed
//   conversation turn (deltas, tool cards, action cards, draft links,
//   completion, errors and cancellation).
// - `trimHistory` / `buildChatRequest` keep the current user message in
//   `message` only and attach trimmed prior history.
// - `serializeChatState` / `deserializeChatState` (plus storage helpers)
//   persist the conversation in sessionStorage-safe JSON.
//
// No DOM APIs are referenced so the module can be imported by `node --test`.

import { formatToolArguments, formatToolName } from './ai.js';

import {
  CHAT_STORAGE_KEY,
  HISTORY_MAX_BYTES,
  HISTORY_MAX_MESSAGES,
  MAX_CHAT_MESSAGE_BYTES,
  abortError,
  cloneJson,
  decodeAIStreamEvent,
  stringValue,
  utf8ByteLength,
} from './aiStreamSse.js';

export * from './aiStreamSse.js';

export function createChatState() {
  return {
    messages: [],
    streaming: false,
    activeAssistantId: null,
    knownDraftIds: [],
    pendingDraftEvents: [],
    nextId: 1,
  };
}

function createAssistantMessage(id) {
  return {
    id,
    role: 'assistant',
    text: '',
    status: 'streaming',
    tools: [],
    actions: [],
    draftId: '',
    draftIds: [],
    error: null,
    interrupted: false,
  };
}

function ensureActiveAssistant(state) {
  if (state.activeAssistantId) {
    const exists = state.messages.some(
      (message) => message.id === state.activeAssistantId && message.role === 'assistant',
    );
    if (exists) return state;
  }
  if (!state.streaming) return state;
  const id = `msg-${state.nextId}`;
  const assistant = createAssistantMessage(id);
  return {
    ...state,
    messages: [...state.messages, assistant],
    activeAssistantId: id,
    streaming: true,
    nextId: state.nextId + 1,
  };
}

function updateActiveAssistant(state, updater) {
  const index = state.messages.findIndex(
    (message) => message.id === state.activeAssistantId && message.role === 'assistant',
  );
  if (index === -1) return state;
  const current = state.messages[index];
  const updated = updater(current);
  if (updated === current) return state;
  const messages = state.messages.slice();
  messages[index] = updated;
  return { ...state, messages };
}

function recordDraft(state, assistantId, rawDraftId) {
  const draftId = stringValue(rawDraftId).trim();
  if (!draftId) return state;
  let next = state;
  const isNew = !next.knownDraftIds.includes(draftId);
  if (isNew) {
    next = {
      ...next,
      knownDraftIds: [...next.knownDraftIds, draftId],
      pendingDraftEvents: [...next.pendingDraftEvents, draftId],
    };
  }
  if (assistantId) {
    const index = next.messages.findIndex(
      (message) => message.id === assistantId && message.role === 'assistant',
    );
    if (index !== -1) {
      const message = next.messages[index];
      const draftIds = message.draftIds.includes(draftId)
        ? message.draftIds
        : [...message.draftIds, draftId];
      if (message.draftId !== draftId || draftIds !== message.draftIds) {
        const messages = next.messages.slice();
        messages[index] = { ...message, draftId, draftIds };
        next = { ...next, messages };
      }
    }
  }
  return next;
}

/**
 * Apply one decoded stream event (`{ event, data }`; raw `data` JSON strings
 * are also accepted) to the conversation state. Unknown events and malformed
 * payloads leave the state untouched.
 */
export function applyStreamEvent(state, frame) {
  const decoded = decodeAIStreamEvent(frame);
  if (!decoded) return state;
  const { event, data } = decoded;

  switch (event) {
    case 'delta': {
      const text = stringValue(data.text);
      if (!text) return state;
      const next = ensureActiveAssistant(state);
      if (!next.activeAssistantId) return state;
      return updateActiveAssistant(next, (message) => ({ ...message, text: message.text + text }));
    }
    case 'tool': {
      let next = ensureActiveAssistant(state);
      if (!next.activeAssistantId) return state;
      const draftId = stringValue(data.draft_id).trim();
      const card = {
        name: stringValue(data.name),
        label: formatToolName(data.name),
        argumentsText: formatToolArguments(data.arguments),
        resultSummary:
          typeof data.result_summary === 'string'
            ? data.result_summary
            : data.result_summary === null || data.result_summary === undefined
              ? ''
              : String(data.result_summary),
        draftId,
      };
      next = updateActiveAssistant(next, (message) => ({
        ...message,
        tools: [...message.tools, card],
      }));
      if (draftId) next = recordDraft(next, next.activeAssistantId, draftId);
      return next;
    }
    case 'action': {
      const actionName = stringValue(data.action);
      if (!actionName) return state;
      const next = ensureActiveAssistant(state);
      if (!next.activeAssistantId) return state;
      const card = {
        id: stringValue(data.id),
        action: actionName,
        params: cloneJson(data.params),
        description: stringValue(data.description),
        status: 'pending',
      };
      return updateActiveAssistant(next, (message) => ({
        ...message,
        actions: [...message.actions, card],
      }));
    }
    case 'done': {
      const activeId = state.activeAssistantId;
      let next = state;
      if (activeId && state.messages.some((message) => message.id === activeId)) {
        next = updateActiveAssistant(state, (message) => ({
          ...message,
          status: 'done',
          interrupted: false,
        }));
        next = { ...next, streaming: false, activeAssistantId: null };
      }
      const draftId = stringValue(data.draft_id).trim();
      if (draftId) next = recordDraft(next, activeId, draftId);
      return next;
    }
    case 'error': {
      const activeId = state.activeAssistantId;
      const rawError = data.error && typeof data.error === 'object' ? data.error : {};
      const error = {
        code: stringValue(rawError.code) || 'LLM_ERROR',
        message: stringValue(rawError.message),
      };
      let next = state;
      if (activeId && state.messages.some((message) => message.id === activeId)) {
        next = updateActiveAssistant(state, (message) => ({
          ...message,
          status: 'error',
          interrupted: true,
          error,
        }));
        next = { ...next, streaming: false, activeAssistantId: null };
      }
      const draftId = stringValue(data.draft_id).trim();
      if (draftId) next = recordDraft(next, activeId, draftId);
      return next;
    }
    default:
      return state;
  }
}

/**
 * Conversation reducer.
 *
 * Actions:
 * - `{ type: 'submit', text }` appends the user message and a streaming
 *   assistant placeholder (ignores empty text and concurrent submissions).
 * - `{ type: 'stream-event', event }` applies a decoded/buffered SSE event.
 * - `{ type: 'cancel' }` stops the active turn, keeping received text and
 *   marking it cancelled/interrupted.
 * - `{ type: 'reset' }` clears the conversation.
 */
export function chatReducer(state = createChatState(), action = {}) {
  const current = state || createChatState();
  switch (action && action.type) {
    case 'submit': {
      const text = stringValue(action.text);
      if (!text.trim() || current.streaming) return current;
      const nextId = current.nextId;
      const user = { id: `msg-${nextId}`, role: 'user', text };
      const assistant = createAssistantMessage(`msg-${nextId + 1}`);
      return {
        ...current,
        messages: [...current.messages, user, assistant],
        streaming: true,
        activeAssistantId: assistant.id,
        nextId: nextId + 2,
      };
    }
    case 'stream-event':
      return applyStreamEvent(current, action.event);
    case 'cancel': {
      if (!current.streaming) return current;
      const activeId = current.activeAssistantId;
      let next = current;
      if (activeId) {
        next = updateActiveAssistant(current, (message) => ({
          ...message,
          status: 'cancelled',
          interrupted: true,
        }));
      }
      return { ...next, streaming: false, activeAssistantId: null };
    }
    case 'reset':
      return createChatState();
    default:
      return current;
  }
}

/**
 * Drain newly discovered draft ids once. The returned `events` array contains
 * each draft id at most once across the whole conversation; callers should
 * dispatch one draft-created notification per entry.
 */
export function takeDraftEvents(state) {
  const events = Array.isArray(state && state.pendingDraftEvents) ? state.pendingDraftEvents : [];
  if (events.length === 0) return { state, events: [] };
  return { state: { ...state, pendingDraftEvents: [] }, events: events.slice() };
}

// ---------------------------------------------------------------------------
// Request body / history trimming
// ---------------------------------------------------------------------------

/** Validate a chat message against the 64 KiB contract. */
export function validateChatMessage(message) {
  if (typeof message !== 'string' || message.trim() === '') {
    return { ok: false, code: 'EMPTY_MESSAGE', message: '请输入消息内容' };
  }
  if (utf8ByteLength(message) > MAX_CHAT_MESSAGE_BYTES) {
    return { ok: false, code: 'MESSAGE_TOO_LONG', message: '消息过长，最多 64 KiB' };
  }
  return { ok: true, code: '', message: '' };
}

/**
 * Keep only the most recent prior history messages that fit within
 * `maxMessages` and `maxBytes` (UTF-8 bytes of the serialized history array).
 * Non user/assistant entries and invalid text are dropped.
 *
 * @param {Array<{role: string, text: string}>} messages
 * @param {{ maxMessages?: number, maxBytes?: number }} [options]
 */
export function trimHistory(messages, options = {}) {
  const maxMessages =
    Number.isFinite(options.maxMessages) && options.maxMessages >= 0
      ? Math.floor(options.maxMessages)
      : HISTORY_MAX_MESSAGES;
  const maxBytes =
    Number.isFinite(options.maxBytes) && options.maxBytes >= 0
      ? Math.floor(options.maxBytes)
      : HISTORY_MAX_BYTES;
  if (maxMessages === 0 || maxBytes === 0) return [];
  const source = Array.isArray(messages) ? messages : [];
  const normalized = [];
  for (const item of source) {
    if (!item || typeof item !== 'object') continue;
    if (item.role !== 'user' && item.role !== 'assistant') continue;
    if (typeof item.text !== 'string' || item.text.trim() === '') continue;
    normalized.push({ role: item.role, text: item.text });
  }
  const selected = [];
  for (let i = normalized.length - 1; i >= 0 && selected.length < maxMessages; i -= 1) {
    const candidate = [normalized[i], ...selected];
    if (utf8ByteLength(JSON.stringify(candidate)) > maxBytes) break;
    selected.unshift(normalized[i]);
  }
  return selected;
}

/**
 * Build the `POST /api/ai/chat/stream` JSON body.
 *
 * `history` must be the conversation from before appending the current user
 * message; the current message is sent only as `message` (never repeated in
 * `history`).
 */
export function buildChatRequest({ message, history = [], page } = {}) {
  const check = validateChatMessage(message);
  if (!check.ok) {
    const error = new Error(check.message);
    error.code = check.code;
    throw error;
  }
  const body = { message };
  // Defensively drop the current turn if callers pass the post-submit
  // conversation (user message + streaming assistant placeholder); the
  // current message must only travel in `message`.
  const sourceHistory = Array.isArray(history) ? history : [];
  let end = sourceHistory.length;
  const last = sourceHistory[end - 1];
  const beforeLast = sourceHistory[end - 2];
  if (last && typeof last === 'object' && last.role === 'user' && last.text === message) {
    end -= 1;
  } else if (
    end >= 2 &&
    last &&
    typeof last === 'object' &&
    last.role === 'assistant' &&
    last.status === 'streaming' &&
    beforeLast &&
    typeof beforeLast === 'object' &&
    beforeLast.role === 'user' &&
    beforeLast.text === message
  ) {
    end -= 2;
  }
  const trimmed = trimHistory(end === sourceHistory.length ? sourceHistory : sourceHistory.slice(0, end));
  if (trimmed.length > 0) body.history = trimmed;
  if (page && typeof page === 'object' && !Array.isArray(page)) body.page = page;
  return body;
}

// ---------------------------------------------------------------------------
// sessionStorage persistence
// ---------------------------------------------------------------------------

const VALID_STATUSES = new Set(['streaming', 'done', 'error', 'cancelled', 'interrupted']);

function normalizeStoredMessage(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const role = raw.role;
  if (role !== 'user' && role !== 'assistant') return null;
  const id =
    typeof raw.id === 'string' && raw.id !== '' ? raw.id : `msg-restored-${index + 1}`;
  const text = stringValue(raw.text);
  if (role === 'user') {
    return { id, role: 'user', text };
  }
  let status = typeof raw.status === 'string' && VALID_STATUSES.has(raw.status) ? raw.status : 'done';
  let interrupted = Boolean(raw.interrupted);
  if (status === 'streaming') {
    status = 'interrupted';
    interrupted = true;
  }
  if (status === 'error' || status === 'cancelled' || status === 'interrupted') {
    interrupted = true;
  }
  const draftIds = [];
  if (Array.isArray(raw.draftIds)) {
    for (const idValue of raw.draftIds) {
      if (typeof idValue === 'string' && idValue.trim() !== '' && !draftIds.includes(idValue.trim())) {
        draftIds.push(idValue.trim());
      }
    }
  }
  const draftId = stringValue(raw.draftId).trim();
  if (draftId && !draftIds.includes(draftId)) draftIds.push(draftId);
  const tools = Array.isArray(raw.tools)
    ? raw.tools
        .filter((tool) => tool && typeof tool === 'object' && !Array.isArray(tool))
        .map((tool) => ({
          name: stringValue(tool.name),
          label: stringValue(tool.label) || formatToolName(tool.name),
          argumentsText: stringValue(tool.argumentsText),
          resultSummary:
            typeof tool.resultSummary === 'string'
              ? tool.resultSummary
              : tool.resultSummary === null || tool.resultSummary === undefined
                ? ''
                : String(tool.resultSummary),
          draftId: stringValue(tool.draftId).trim(),
        }))
    : [];
  const actions = Array.isArray(raw.actions)
    ? raw.actions
        .filter((card) => card && typeof card === 'object' && !Array.isArray(card))
        .map((card) => {
          const normalized = {
            id: stringValue(card.id),
            action: stringValue(card.action),
            params: cloneJson(card.params),
            description: stringValue(card.description),
            status: stringValue(card.status) || 'pending',
          };
          const error = stringValue(card.error);
          if (error) normalized.error = error;
          return normalized;
        })
    : [];
  let error = null;
  if (raw.error && typeof raw.error === 'object' && !Array.isArray(raw.error)) {
    error = {
      code: stringValue(raw.error.code) || 'LLM_ERROR',
      message: stringValue(raw.error.message),
    };
  }
  return {
    id,
    role: 'assistant',
    text,
    status,
    tools,
    actions,
    draftId,
    draftIds,
    error,
    interrupted,
  };
}

function collectMessageDrafts(messages) {
  const ids = [];
  for (const message of messages) {
    if (!message || message.role !== 'assistant') continue;
    for (const id of message.draftIds || []) {
      if (!ids.includes(id)) ids.push(id);
    }
    if (message.draftId && !ids.includes(message.draftId)) ids.push(message.draftId);
  }
  return ids;
}

function computeNextId(rawNextId, messages) {
  let max = 0;
  for (const message of messages) {
    const match = /^msg-(\d+)$/.exec(message.id || '');
    if (match) max = Math.max(max, Number(match[1]));
  }
  const stored = Number.isFinite(Number(rawNextId)) && Number(rawNextId) > 0 ? Math.floor(Number(rawNextId)) : 1;
  return Math.max(stored, max + 1, 1);
}

/** Serialize conversation state into JSON safe for sessionStorage. */
export function serializeChatState(state) {
  const raw = state && typeof state === 'object' ? state : {};
  const sourceMessages = Array.isArray(raw.messages) ? raw.messages : [];
  const messages = [];
  for (let i = 0; i < sourceMessages.length; i += 1) {
    const message = normalizeStoredMessage(sourceMessages[i], i);
    if (message) messages.push(message);
  }
  const knownDraftIds = [];
  const rawKnown = Array.isArray(raw.knownDraftIds) ? raw.knownDraftIds : [];
  for (const idValue of [...rawKnown, ...collectMessageDrafts(messages)]) {
    if (typeof idValue === 'string' && idValue.trim() !== '') {
      const id = idValue.trim();
      if (!knownDraftIds.includes(id)) knownDraftIds.push(id);
    }
  }
  return JSON.stringify({
    version: 1,
    messages,
    knownDraftIds,
    nextId: computeNextId(raw.nextId, messages),
  });
}

/** Restore conversation state from sessionStorage JSON; invalid input yields a fresh state. */
export function deserializeChatState(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') return createChatState();
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return createChatState();
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return createChatState();
  }
  const messages = [];
  if (Array.isArray(parsed.messages)) {
    for (let i = 0; i < parsed.messages.length; i += 1) {
      const message = normalizeStoredMessage(parsed.messages[i], i);
      if (message) messages.push(message);
    }
  }
  const knownDraftIds = [];
  const rawKnown = Array.isArray(parsed.knownDraftIds) ? parsed.knownDraftIds : [];
  for (const idValue of [...rawKnown, ...collectMessageDrafts(messages)]) {
    if (typeof idValue === 'string' && idValue.trim() !== '') {
      const id = idValue.trim();
      if (!knownDraftIds.includes(id)) knownDraftIds.push(id);
    }
  }
  return {
    messages,
    streaming: false,
    activeAssistantId: null,
    knownDraftIds,
    pendingDraftEvents: [],
    nextId: computeNextId(parsed.nextId, messages),
  };
}

/** Save state to a sessionStorage-like object. Returns the serialized JSON. */
export function saveChatState(storage, state, key = CHAT_STORAGE_KEY) {
  const raw = serializeChatState(state);
  if (storage && typeof storage.setItem === 'function') {
    storage.setItem(key, raw);
  }
  return raw;
}

/** Load state from a sessionStorage-like object; storage failures yield a fresh state. */
export function loadChatState(storage, key = CHAT_STORAGE_KEY) {
  if (!storage || typeof storage.getItem !== 'function') return createChatState();
  try {
    return deserializeChatState(storage.getItem(key));
  } catch {
    return createChatState();
  }
}
