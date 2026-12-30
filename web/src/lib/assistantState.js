// Pure state, persistence and stream-controller helpers for the global AI
// assistant sidebar. No DOM APIs are referenced so the module can be imported
// directly by `node --test`.
//
// Storage layout in sessionStorage:
// - `ASSISTANT_UI_STORAGE_KEY`: `{"version":1,"expanded":boolean,"owner":"..."}`
//   holds the panel expansion and the username that owns this tab's session.
// - `ASSISTANT_CHAT_STORAGE_KEY` (`fugare.ai.chat.v1`): conversation state
//   serialized by `web/src/lib/aiStream.js`.
//
// Logging out (owner changes to empty), a 401 or switching users cancels any
// active stream and clears both keys.

import { streamChat as defaultStreamChat } from '../api.js';
import {
  CHAT_STORAGE_KEY,
  applyStreamEvent,
  buildChatRequest,
  chatReducer,
  createChatState,
  loadChatState,
  parseAIStream as defaultParseAIStream,
  saveChatState,
  takeDraftEvents,
  validateChatMessage,
} from './aiStream.js';
import { MAX_PAGE_ACTIONS_PER_REPLY } from './pageBridge.js';

export const ASSISTANT_UI_STORAGE_KEY = 'fugare.ai.assistant.ui.v1';
export const ASSISTANT_CHAT_STORAGE_KEY = CHAT_STORAGE_KEY;
export const ASSISTANT_DRAFT_CREATED_EVENT = 'fugare:ai-draft-created';
export const ASSISTANT_STORAGE_KEYS = Object.freeze([
  ASSISTANT_UI_STORAGE_KEY,
  ASSISTANT_CHAT_STORAGE_KEY,
]);

/** Normalize a session user object (or plain username string) to an owner id. */
export function assistantOwner(user) {
  if (typeof user === 'string') return user.trim();
  if (user && typeof user === 'object' && typeof user.username === 'string') {
    return user.username.trim();
  }
  return '';
}

/**
 * Decide what an owner transition should do:
 * - `unknown`: no user has been determined yet (initial boot, not logged in)
 * - `restore`: first known user after boot, restore sessionStorage state
 * - `none`: same owner, nothing to change
 * - `clear`: logout or user switch, cancel the stream and clear storage
 */
export function assistantOwnerTransition(previousOwner, nextOwner) {
  const prev =
    previousOwner === null || previousOwner === undefined
      ? null
      : typeof previousOwner === 'string'
        ? previousOwner.trim()
        : '';
  const next = typeof nextOwner === 'string' ? nextOwner.trim() : '';
  if (prev === null) return next ? 'restore' : 'unknown';
  if (prev === next) return 'none';
  return 'clear';
}

/** Read the persisted UI record from sessionStorage-like storage. */
export function readAssistantUI(storage, key = ASSISTANT_UI_STORAGE_KEY) {
  const empty = { expanded: false, owner: '' };
  if (!storage || typeof storage.getItem !== 'function') return empty;
  let raw;
  try {
    raw = storage.getItem(key);
  } catch {
    return empty;
  }
  if (typeof raw !== 'string' || raw.trim() === '') return empty;
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return empty;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return empty;
  return {
    expanded: parsed.expanded === true,
    owner: typeof parsed.owner === 'string' ? parsed.owner.trim() : '',
  };
}

/** Write the UI record to sessionStorage-like storage. Returns the JSON text. */
export function writeAssistantUI(storage, ui, key = ASSISTANT_UI_STORAGE_KEY) {
  const raw = JSON.stringify({
    version: 1,
    expanded: Boolean(ui && ui.expanded),
    owner: typeof (ui && ui.owner) === 'string' ? ui.owner.trim() : '',
  });
  if (storage && typeof storage.setItem === 'function') {
    try {
      storage.setItem(key, raw);
    } catch {
      // Session storage can be unavailable/full; the panel still works in memory.
    }
  }
  return raw;
}

/** Remove both assistant keys. Returns true when at least one key was targeted. */
export function clearAssistantStorage(storage) {
  if (!storage || typeof storage.removeItem !== 'function') return false;
  let cleared = false;
  for (const key of ASSISTANT_STORAGE_KEYS) {
    try {
      storage.removeItem(key);
      cleared = true;
    } catch {
      // Ignore storage failures; there is nothing else to clean up.
    }
  }
  return cleared;
}

/**
 * Persist expanded state and conversation for the current owner.
 * Returns `{ ui, chat }` serialized strings, or null when no owner is known.
 */
export function persistAssistantSession(storage, { owner, expanded, chat } = {}) {
  const ownerId = assistantOwner(owner);
  if (!ownerId) return null;
  const ui = writeAssistantUI(storage, { expanded: Boolean(expanded), owner: ownerId });
  let chatRaw = '';
  try {
    chatRaw = saveChatState(storage, chat || createChatState());
  } catch {
    // Storage may be unavailable; state remains in memory.
  }
  return { ui, chat: chatRaw };
}

/**
 * Restore expanded state and conversation for `user` from sessionStorage.
 *
 * If the stored owner differs from the current user (or stored chat data
 * exists without a matching owner), both keys are cleared and a fresh state
 * is returned. Returns `{ status, owner, expanded, chat, cleared }`.
 */
export function restoreAssistantSession(storage, user) {
  const owner = assistantOwner(user);
  if (!owner) {
    return {
      status: 'empty',
      owner: '',
      expanded: false,
      chat: createChatState(),
      cleared: false,
    };
  }
  const ui = readAssistantUI(storage);
  const savedChat = loadChatState(storage);
  const storedOwner = ui.owner;
  const chatHasContent =
    savedChat.messages.length > 0 ||
    savedChat.knownDraftIds.length > 0 ||
    savedChat.nextId > 1;
  if (storedOwner !== owner && (storedOwner !== '' || chatHasContent)) {
    clearAssistantStorage(storage);
    return {
      status: 'cleared',
      owner,
      expanded: false,
      chat: createChatState(),
      cleared: true,
    };
  }
  if (storedOwner === owner) {
    return {
      status: 'restored',
      owner,
      expanded: ui.expanded,
      chat: savedChat,
      cleared: false,
    };
  }
  return {
    status: 'empty',
    owner,
    expanded: false,
    chat: createChatState(),
    cleared: false,
  };
}

/** Link target for a draft created by the assistant. */
export function assistantDraftHref(draftId) {
  const id = typeof draftId === 'string' ? draftId.trim() : '';
  if (!id) return '#/ai';
  return `#/ai?draft=${encodeURIComponent(id)}`;
}

/** Draft links for a single assistant message, in discovery order. */
export function assistantMessageDraftLinks(message) {
  if (!message || message.role !== 'assistant') return [];
  const ids = [];
  if (Array.isArray(message.draftIds)) {
    for (const value of message.draftIds) {
      if (typeof value === 'string' && value.trim() !== '' && !ids.includes(value.trim())) {
        ids.push(value.trim());
      }
    }
  }
  if (typeof message.draftId === 'string' && message.draftId.trim() !== '') {
    const id = message.draftId.trim();
    if (!ids.includes(id)) ids.push(id);
  }
  return ids.map((draftId) => ({
    draftId,
    href: assistantDraftHref(draftId),
    label: `查看草案 ${draftId}`,
    messageId: typeof message.id === 'string' ? message.id : '',
  }));
}

/**
 * All draft links discovered in the conversation. A `draft_id` delivered by
 * `tool`, `error` or `done` appears as soon as its event is applied (without
 * waiting for `done`) and is never duplicated across the conversation.
 */
export function assistantDraftLinks(chatState) {
  const links = [];
  const seen = new Set();
  const add = (link) => {
    if (!link || !link.draftId || seen.has(link.draftId)) return;
    seen.add(link.draftId);
    links.push(link);
  };
  const messages =
    chatState && Array.isArray(chatState.messages) ? chatState.messages : [];
  for (const message of messages) {
    for (const link of assistantMessageDraftLinks(message)) add(link);
  }
  const known =
    chatState && Array.isArray(chatState.knownDraftIds) ? chatState.knownDraftIds : [];
  for (const value of known) {
    const draftId = typeof value === 'string' ? value.trim() : '';
    if (!draftId || seen.has(draftId)) continue;
    add({
      draftId,
      href: assistantDraftHref(draftId),
      label: `查看草案 ${draftId}`,
      messageId: '',
    });
  }
  return links;
}

/**
 * Pure activity indicators for the sidebar and its toggle button.
 * When the panel is closed while a stream is running, the toggle shows an
 * activity indicator; when open the panel header/stop button represent it.
 */
export function assistantActivity({ streaming, expanded } = {}) {
  const active = Boolean(streaming);
  const isExpanded = Boolean(expanded);
  const showToggleActivity = active && !isExpanded;
  return {
    active,
    showToggleActivity,
    toggleLabel: showToggleActivity ? 'AI 助手（正在回复）' : 'AI 助手',
    toggleActivityText: showToggleActivity ? '生成中' : '',
    panelStatus: active ? '正在生成回复…' : '',
    showStop: active,
    canSend: !active,
  };
}

/** Update one action card in the conversation state immutably. */
export function updateActionCardStatus(chatState, messageId, cardIndex, patch = {}) {
  if (!chatState || !Array.isArray(chatState.messages) || !messageId) return chatState;
  const messageIndex = chatState.messages.findIndex(
    (message) => message && message.id === messageId && message.role === 'assistant',
  );
  if (messageIndex === -1) return chatState;
  const message = chatState.messages[messageIndex];
  const actions = Array.isArray(message.actions) ? message.actions : [];
  const card = actions[cardIndex];
  if (!card) return chatState;
  const updatedCard = { ...card, ...patch };
  if (Object.prototype.hasOwnProperty.call(patch, 'error')) {
    if (patch.error) updatedCard.error = String(patch.error);
    else delete updatedCard.error;
  }
  const nextActions = actions.slice();
  nextActions[cardIndex] = updatedCard;
  const messages = chatState.messages.slice();
  messages[messageIndex] = { ...message, actions: nextActions };
  return { ...chatState, messages };
}

/** Mark every still-pending action card of a message as skipped. */
export function skipPendingActionCards(chatState, messageId, reason = '已取消') {
  if (!chatState || !Array.isArray(chatState.messages) || !messageId) return chatState;
  const messageIndex = chatState.messages.findIndex(
    (message) => message && message.id === messageId && message.role === 'assistant',
  );
  if (messageIndex === -1) return chatState;
  const message = chatState.messages[messageIndex];
  const actions = Array.isArray(message.actions) ? message.actions : [];
  let changed = false;
  const nextActions = actions.map((card) => {
    if (!card || card.status !== 'pending') return card;
    changed = true;
    return { ...card, status: 'skipped', error: reason };
  });
  if (!changed) return chatState;
  const messages = chatState.messages.slice();
  messages[messageIndex] = { ...message, actions: nextActions };
  return { ...chatState, messages };
}

/**
 * DOM-free assistant session controller shared by the sidebar component and
 * tests. It owns the conversation state, sessionStorage persistence, active
 * stream AbortController and draft notification dedupe.
 *
 * @param {{
 *   storage?: { getItem?: Function, setItem?: Function, removeItem?: Function } | null,
 *   streamChat?: Function,
 *   parseStream?: Function,
 *   onDraftCreated?: (draftId: string) => void,
 *   onChange?: (snapshot: object) => void,
 *   getPageSnapshot?: () => object | null,
 *   pageBridge?: object | null,
 * }} [options]
 */
export function createAssistantController(options = {}) {
  const storage = options.storage || null;
  const streamChatImpl =
    typeof options.streamChat === 'function' ? options.streamChat : defaultStreamChat;
  const parseStreamImpl =
    typeof options.parseStream === 'function' ? options.parseStream : defaultParseAIStream;
  const onDraftCreated =
    typeof options.onDraftCreated === 'function' ? options.onDraftCreated : null;
  const onChange = typeof options.onChange === 'function' ? options.onChange : null;
  const getPageSnapshot =
    typeof options.getPageSnapshot === 'function' ? options.getPageSnapshot : null;
  let pageBridge =
    options.pageBridge && typeof options.pageBridge === 'object' ? options.pageBridge : null;

  let owner = null; // null = unknown before boot, '' = logged out, otherwise username
  let expanded = false;
  let chat = createChatState();
  let notice = null;
  let abortController = null;
  let generation = 0;
  let lastPersistAt = 0;
  const listeners = new Set();
  const PERSIST_INTERVAL_MS = 500;

  function snapshot() {
    const streaming = Boolean(chat.streaming);
    return {
      owner: typeof owner === 'string' ? owner : '',
      visible: Boolean(owner),
      expanded: Boolean(expanded) && Boolean(owner),
      chat,
      streaming,
      activity: assistantActivity({ streaming, expanded: Boolean(expanded) }),
      draftLinks: assistantDraftLinks(chat),
      notice,
    };
  }

  function notify() {
    const value = snapshot();
    for (const listener of listeners) {
      try {
        listener(value);
      } catch {
        // A failing render listener must not break the stream loop.
      }
    }
    if (onChange) {
      try {
        onChange(value);
      } catch {
        // Ignore listener failures.
      }
    }
  }

  function subscribe(listener) {
    if (typeof listener !== 'function') return () => {};
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  // Persist structural changes immediately; streaming deltas are throttled so
  // a fast stream does not rewrite sessionStorage on every token. Terminal
  // events, cancellation and action updates always flush.
  function persist(force = true) {
    if (!owner) return;
    const now = Date.now();
    if (!force && now - lastPersistAt < PERSIST_INTERVAL_MS) return;
    lastPersistAt = now;
    persistAssistantSession(storage, { owner, expanded, chat });
  }

  function readPageSnapshot() {
    try {
      if (getPageSnapshot) return getPageSnapshot();
      if (pageBridge && typeof pageBridge.getSnapshot === 'function') {
        return pageBridge.getSnapshot();
      }
    } catch {
      // A broken provider falls back to no page context.
    }
    return null;
  }

  function setPageBridge(bridge) {
    pageBridge = bridge && typeof bridge.getSnapshot === 'function' ? bridge : null;
    return controllerApi;
  }

  function actionExecutor() {
    if (pageBridge && typeof pageBridge.executeActions === 'function') return pageBridge;
    return null;
  }

  async function updateActionCard(messageId, cardIndex, patch) {
    chat = updateActionCardStatus(chat, messageId, cardIndex, patch);
    persist();
    notify();
  }

  async function runActionCard(messageId, cardIndex, card, actionState, signal, token) {
    const bridge = actionExecutor();
    if (!bridge || !card) return;
    const finishSkipped = (reason) =>
      updateActionCard(messageId, cardIndex, { status: 'skipped', error: reason });

    if (actionState.stopped) {
      await finishSkipped('前一个动作失败，已跳过');
      return;
    }
    if (actionState.count >= MAX_PAGE_ACTIONS_PER_REPLY) {
      await finishSkipped(`单次回复最多执行 ${MAX_PAGE_ACTIONS_PER_REPLY} 个页面动作`);
      return;
    }
    actionState.count += 1;
    let results = [];
    try {
      results = await bridge.executeActions(
        [{ id: card.id, action: card.action, params: card.params }],
        { signal },
      );
    } catch (err) {
      const message = err && err.message ? String(err.message) : '动作执行失败';
      actionState.stopped = true;
      await updateActionCard(messageId, cardIndex, { status: 'failed', error: message });
      return;
    }
    if (token !== generation) return;
    const entry = Array.isArray(results) ? results[0] : null;
    const status = entry && entry.status ? entry.status : 'failed';
    const error = entry && entry.error ? String(entry.error) : '';
    if (status !== 'success') actionState.stopped = true;
    await updateActionCard(messageId, cardIndex, { status, error });
  }

  function drainDraftEvents() {
    const drained = takeDraftEvents(chat);
    chat = drained.state;
    for (const draftId of drained.events) {
      if (!onDraftCreated) continue;
      try {
        onDraftCreated(draftId);
      } catch {
        // Draft event listeners must not break the stream.
      }
    }
  }

  function abortActive() {
    generation += 1;
    const controller = abortController;
    abortController = null;
    if (controller && !controller.signal.aborted) {
      try {
        controller.abort();
      } catch {
        // Ignore abort failures from already-closed requests.
      }
    }
  }

  function applyUser(user) {
    const nextOwner = assistantOwner(user);
    const action = assistantOwnerTransition(owner, nextOwner);
    if (action === 'unknown' || action === 'none') return snapshot();
    if (action === 'clear') {
      abortActive();
      owner = nextOwner;
      expanded = false;
      chat = createChatState();
      notice = null;
      clearAssistantStorage(storage);
      notify();
      return snapshot();
    }
    owner = nextOwner;
    const restored = restoreAssistantSession(storage, nextOwner);
    expanded = restored.expanded;
    chat = restored.chat;
    notice = null;
    persist();
    notify();
    return snapshot();
  }

  function clearForLogout() {
    abortActive();
    owner = '';
    expanded = false;
    chat = createChatState();
    notice = null;
    clearAssistantStorage(storage);
    notify();
    return snapshot();
  }

  function open() {
    if (!owner) return false;
    if (!expanded) {
      expanded = true;
      persist();
      notify();
    }
    return true;
  }

  function close() {
    if (!expanded) return false;
    expanded = false;
    persist();
    notify();
    return true;
  }

  function toggle() {
    if (expanded) {
      close();
      return false;
    }
    return open();
  }

  function clearNotice() {
    if (!notice) return;
    notice = null;
    notify();
  }

  function stop() {
    if (!chat.streaming) return false;
    const activeId = chat.activeAssistantId;
    abortActive();
    chat = chatReducer(chat, { type: 'cancel' });
    if (activeId) chat = skipPendingActionCards(chat, activeId, '已取消');
    persist();
    notify();
    return true;
  }

  async function send(text) {
    if (!owner) return false;
    if (chat.streaming) return false;
    const check = validateChatMessage(text);
    if (!check.ok) {
      notice = { code: check.code, message: check.message };
      notify();
      return false;
    }
    const pageSnapshot = readPageSnapshot();
    let body;
    try {
      body = buildChatRequest({
        message: text,
        history: chat.messages,
        page: pageSnapshot && typeof pageSnapshot === 'object' ? pageSnapshot : undefined,
      });
    } catch (err) {
      notice = {
        code: (err && err.code) || 'VALIDATION_ERROR',
        message: (err && err.message) || '请求参数无效',
      };
      notify();
      return false;
    }

    notice = null;
    chat = chatReducer(chat, { type: 'submit', text });
    drainDraftEvents();
    persist();
    notify();

    const controller = new AbortController();
    abortController = controller;
    const token = ++generation;
    const actionState = { count: 0, stopped: false };

    try {
      const response = await streamChatImpl(body, { signal: controller.signal });
      if (token !== generation || controller.signal.aborted) return true;
      for await (const event of parseStreamImpl(response.body, { signal: controller.signal })) {
        if (token !== generation || controller.signal.aborted) return true;
        if (!event || typeof event.event !== 'string') continue;
        const activeIdBefore = chat.activeAssistantId;
        chat = applyStreamEvent(chat, event);
        drainDraftEvents();
        persist(event.event !== 'delta');
        notify();
        if (event.event === 'action' && activeIdBefore) {
          const message = chat.messages.find((item) => item && item.id === activeIdBefore);
          const actions = message && Array.isArray(message.actions) ? message.actions : [];
          const cardIndex = actions.length - 1;
          const card = cardIndex >= 0 ? actions[cardIndex] : null;
          if (card) {
            await runActionCard(activeIdBefore, cardIndex, card, actionState, controller.signal, token);
          }
        }
        if (token !== generation || controller.signal.aborted) return true;
        if (event.event === 'done' || event.event === 'error') break;
      }
      if (token !== generation || controller.signal.aborted) return true;
      if (chat.streaming) {
        // The protocol promises a terminal event; surface an unexpected EOF.
        chat = applyStreamEvent(chat, {
          event: 'error',
          data: { error: { code: 'INTERNAL', message: 'AI 流意外中断' } },
        });
        drainDraftEvents();
        persist();
        notify();
      }
      return true;
    } catch (err) {
      if (
        token !== generation ||
        controller.signal.aborted ||
        (err && err.name === 'AbortError')
      ) {
        return true;
      }
      const code = err && typeof err.code === 'string' && err.code ? err.code : 'INTERNAL';
      const message = err && err.message ? String(err.message) : '请求失败';
      chat = applyStreamEvent(chat, {
        event: 'error',
        data: { error: { code, message } },
      });
      drainDraftEvents();
      persist();
      notify();
      return true;
    } finally {
      if (abortController === controller) abortController = null;
    }
  }

  const controllerApi = {
    getSnapshot: snapshot,
    subscribe,
    syncUser: applyUser,
    clearForLogout,
    open,
    close,
    toggle,
    send,
    stop,
    clearNotice,
    setPageBridge,
  };
  return controllerApi;
}
