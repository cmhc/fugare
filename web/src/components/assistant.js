// Global AI assistant sidebar mounted once by the shell. The panel and its
// toggle live outside `<main>` so route switches only replace the page view
// and never destroy the conversation or an active stream.
//
// All state, persistence and cancellation logic lives in
// `../lib/assistantState.js`; this module only builds/syncs the DOM and
// dispatches the draft-created browser event for the AI drafts page.

import { aiErrorText, formatToolName } from '../lib/ai.js';
import { badge, clear, errorBox, h } from '../lib/dom.js';
import { validateChatMessage } from '../lib/aiStream.js';
import {
  ASSISTANT_DRAFT_CREATED_EVENT,
  assistantActivity,
  assistantMessageDraftLinks,
  createAssistantController,
} from '../lib/assistantState.js';

export { ASSISTANT_DRAFT_CREATED_EVENT };

const PANEL_ID = 'ai-assistant-panel';
const DEFAULT_PLACEHOLDER = '描述问题，Ctrl/⌘ + Enter 发送';

const ACTION_STATUS_LABELS = Object.freeze({
  pending: '待执行',
  done: '已完成',
  success: '已完成',
  failed: '失败',
  error: '失败',
  skipped: '已跳过',
});

function actionStatusTone(status) {
  if (status === 'failed' || status === 'error') return 'danger';
  if (status === 'skipped') return 'muted';
  if (status === 'done' || status === 'success') return 'success';
  return 'warn';
}

function defaultStorage() {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

/**
 * Dispatch `fugare:ai-draft-created` with `{ detail: { draft_id } }`.
 * Exported so task wiring/tests can reuse the exact event shape.
 */
export function dispatchDraftCreated(draftId, target = typeof window !== 'undefined' ? window : null) {
  const id = typeof draftId === 'string' ? draftId.trim() : '';
  if (!id || !target || typeof target.dispatchEvent !== 'function') return false;
  let event;
  try {
    event = new CustomEvent(ASSISTANT_DRAFT_CREATED_EVENT, { detail: { draft_id: id } });
  } catch {
    try {
      event = new Event(ASSISTANT_DRAFT_CREATED_EVENT);
      Object.defineProperty(event, 'detail', { value: { draft_id: id } });
    } catch {
      return false;
    }
  }
  try {
    target.dispatchEvent(event);
  } catch {
    return false;
  }
  return true;
}

function draftLinkElement(link) {
  return h(
    'a',
    {
      class: 'assistant-draft-link',
      href: link.href,
      dataset: { draftId: link.draftId },
    },
    link.label,
  );
}

function toolCardElement(tool) {
  const label = tool.label || formatToolName(tool.name);
  const children = [
    h(
      'div',
      { class: 'assistant-card-head' },
      badge(label, 'info'),
    ),
  ];
  if (tool.resultSummary) {
    children.push(h('p', { class: 'assistant-card-text' }, tool.resultSummary));
  } else {
    children.push(h('p', { class: 'muted small' }, '无摘要'));
  }
  if (tool.argumentsText) {
    children.push(
      h(
        'details',
        { class: 'assistant-details' },
        h('summary', {}, '查看调用参数'),
        h('pre', { class: 'code-block code-multiline' }, tool.argumentsText),
      ),
    );
  }
  return h(
    'div',
    { class: 'assistant-card assistant-tool-card', dataset: { tool: tool.name || '' } },
    children,
  );
}

function actionCardElement(card) {
  const status = card.status || 'pending';
  const statusText = ACTION_STATUS_LABELS[status] || status;
  let paramsText = '{}';
  try {
    paramsText = JSON.stringify(card.params || {}, null, 2);
  } catch {
    paramsText = '{}';
  }
  return h(
    'div',
    {
      class: 'assistant-card assistant-action-card',
      dataset: { action: card.action || '', actionStatus: status },
    },
    h(
      'div',
      { class: 'assistant-card-head' },
      badge(`动作 · ${card.action || '未知动作'}`, 'info'),
      badge(statusText, actionStatusTone(status)),
    ),
    card.description ? h('p', { class: 'assistant-card-text' }, card.description) : null,
    card.error ? h('p', { class: 'assistant-card-text muted small' }, card.error) : null,
    h(
      'details',
      { class: 'assistant-details' },
      h('summary', {}, '查看动作参数'),
      h('pre', { class: 'code-block code-multiline' }, paramsText),
    ),
  );
}

function messageElement(message, refs = null) {
  if (message.role === 'user') {
    return h(
      'div',
      { class: 'assistant-msg assistant-msg-user' },
      h('div', { class: 'assistant-bubble' }, message.text),
    );
  }
  const children = [];
  if (message.text) {
    const textEl = h('p', { class: 'assistant-reply' }, message.text);
    if (refs) refs.textEl = textEl;
    children.push(textEl);
  } else if (message.status === 'streaming') {
    const textEl = h('p', { class: 'assistant-reply assistant-pending' }, '正在生成…');
    if (refs) refs.textEl = textEl;
    children.push(textEl);
  }
  if (Array.isArray(message.tools) && message.tools.length) {
    children.push(
      h('div', { class: 'assistant-tools' }, message.tools.map((tool) => toolCardElement(tool))),
    );
  }
  if (Array.isArray(message.actions) && message.actions.length) {
    children.push(
      h(
        'div',
        { class: 'assistant-action-list' },
        message.actions.map((card) => actionCardElement(card)),
      ),
    );
  }
  const links = assistantMessageDraftLinks(message);
  if (links.length) {
    children.push(
      h('div', { class: 'assistant-draft-links' }, links.map((link) => draftLinkElement(link))),
    );
  }
  if (message.error) {
    children.push(
      h(
        'div',
        { class: 'assistant-error error-box', role: 'alert' },
        aiErrorText(message.error),
      ),
    );
  } else if (message.status === 'cancelled') {
    children.push(h('p', { class: 'assistant-state-note muted small' }, '已停止生成。'));
  } else if (message.interrupted && message.status !== 'done') {
    children.push(h('p', { class: 'assistant-state-note muted small' }, '回答被中断。'));
  }
  return h(
    'div',
    {
      class: 'assistant-msg assistant-msg-assistant',
      dataset: { status: message.status || '' },
    },
    h('div', { class: 'assistant-bubble' }, children),
  );
}

/**
 * Build the persistent assistant panel, toggle button and narrow-screen
 * backdrop. Returns the DOM elements to mount directly under the shell's
 * `.layout` (outside `main`) plus the controller facade used by `app.js`.
 */
export function createAssistant(options = {}) {
  const controller = createAssistantController({
    storage: options.storage !== undefined ? options.storage : defaultStorage(),
    streamChat: options.streamChat,
    parseStream: options.parseStream,
    getPageSnapshot: options.getPageSnapshot,
    pageBridge: options.pageBridge,
    onDraftCreated(draftId) {
      dispatchDraftCreated(draftId, options.eventTarget);
      if (typeof options.onDraftCreated === 'function') options.onDraftCreated(draftId);
    },
  });

  const statusText = h('span', { class: 'assistant-status muted small' });
  const closeButton = h(
    'button',
    {
      class: 'btn btn-small assistant-close',
      type: 'button',
      'aria-label': '关闭 AI 助手',
      onClick: () => controller.close(),
    },
    '关闭',
  );
  const header = h(
    'div',
    { class: 'assistant-header' },
    h(
      'div',
      { class: 'assistant-heading' },
      h('h2', { class: 'assistant-title' }, 'AI 助手'),
      statusText,
    ),
    closeButton,
  );

  const messagesEl = h('div', {
    class: 'assistant-messages',
    role: 'log',
    'aria-live': 'polite',
    'aria-label': 'AI 对话',
  });
  const noticeSlot = h('div', { class: 'assistant-notice' });

  const input = h('textarea', {
    class: 'input assistant-input',
    rows: '3',
    placeholder: DEFAULT_PLACEHOLDER,
    'aria-label': '发送给 AI 助手',
  });
  const sendButton = h(
    'button',
    { class: 'btn btn-primary assistant-send', type: 'submit' },
    '发送',
  );
  const stopButton = h(
    'button',
    {
      class: 'btn btn-danger assistant-stop',
      type: 'button',
      hidden: true,
    },
    '停止',
  );
  const form = h(
    'form',
    {
      class: 'assistant-form',
      onSubmit(event) {
        event.preventDefault();
        submitMessage();
      },
    },
    input,
    h(
      'div',
      { class: 'assistant-form-footer' },
      h('span', { class: 'muted small' }, 'AI 只能查看数据并创建待审批草案，写操作需人工确认。'),
      h('div', { class: 'assistant-form-buttons' }, stopButton, sendButton),
    ),
  );

  const panel = h(
    'aside',
    {
      class: 'assistant-panel',
      id: PANEL_ID,
      'aria-label': 'AI 助手',
      hidden: true,
    },
    header,
    messagesEl,
    noticeSlot,
    form,
  );

  const toggleLabel = h('span', { class: 'assistant-toggle-label' }, 'AI 助手');
  const toggleActivityText = h('span', { class: 'assistant-toggle-activity-text' });
  const toggleActivity = h(
    'span',
    { class: 'assistant-toggle-activity', hidden: true },
    h('span', { class: 'assistant-toggle-dot', 'aria-hidden': 'true' }),
    toggleActivityText,
  );
  const toggle = h(
    'button',
    {
      class: 'assistant-toggle',
      type: 'button',
      'aria-controls': PANEL_ID,
      'aria-expanded': 'false',
      hidden: true,
      onClick: () => controller.open(),
    },
    toggleLabel,
    toggleActivity,
  );

  const backdrop = h('div', {
    class: 'assistant-backdrop',
    hidden: true,
    onClick: () => controller.close(),
  });

  let lastMessageSignature = '';
  let lastScrollSignature = '';
  let renderedMessages = [];

  function messageStructureSignature(messages, streaming) {
    const lastIndex = messages.length - 1;
    return JSON.stringify(
      messages.map((message, index) => {
        const isStreamingLast =
          index === lastIndex &&
          message &&
          message.role === 'assistant' &&
          (streaming || message.status === 'streaming');
        return {
          id: message && typeof message.id === 'string' ? message.id : '',
          role: message && message.role ? message.role : '',
          status: message && message.status ? message.status : '',
          text: isStreamingLast ? '' : (message && typeof message.text === 'string' ? message.text : ''),
          error: message && message.error ? message.error : null,
          interrupted: Boolean(message && message.interrupted),
          tools: message && Array.isArray(message.tools) ? message.tools : [],
          actions: message && Array.isArray(message.actions) ? message.actions : [],
          draftId: message && typeof message.draftId === 'string' ? message.draftId : '',
          draftIds: message && Array.isArray(message.draftIds) ? message.draftIds : [],
        };
      }),
    );
  }

  function renderMessages(snapshot) {
    const messages = snapshot.chat.messages || [];
    if (!messages.length) {
      clear(messagesEl);
      messagesEl.appendChild(
        h(
          'p',
          { class: 'assistant-empty muted small' },
          '还没有对话。可以询问服务器状态、最近封禁决策或事件，或让 AI 起草规则草案。',
        ),
      );
      lastMessageSignature = '';
      lastScrollSignature = '';
      renderedMessages = [];
      return;
    }
    const structure = messageStructureSignature(messages, Boolean(snapshot.chat.streaming));
    const lastIndex = messages.length - 1;
    if (structure === lastMessageSignature && renderedMessages.length === messages.length) {
      // Streaming deltas only change the last assistant text; update that text
      // node in place instead of rebuilding the whole message list.
      const message = messages[lastIndex];
      const refs = renderedMessages[lastIndex];
      if (message && message.role === 'assistant' && refs && refs.textEl) {
        const pending = !message.text && message.status === 'streaming';
        refs.textEl.textContent = message.text || (pending ? '正在生成…' : '');
        refs.textEl.classList.toggle('assistant-pending', pending);
      }
    } else {
      clear(messagesEl);
      renderedMessages = [];
      for (const message of messages) {
        const refs = {};
        messagesEl.appendChild(messageElement(message, refs));
        renderedMessages.push(refs);
      }
      lastMessageSignature = structure;
    }
    const lastMessage = messages[lastIndex];
    const textLength = lastMessage && typeof lastMessage.text === 'string' ? lastMessage.text.length : 0;
    const scrollSignature = `${messages.length}:${snapshot.chat.streaming ? '1' : '0'}:${textLength}`;
    if (scrollSignature !== lastScrollSignature) {
      lastScrollSignature = scrollSignature;
      messagesEl.scrollTop = messagesEl.scrollHeight;
    }
  }

  function render(snapshot) {
    const activity = assistantActivity({
      streaming: snapshot.streaming,
      expanded: snapshot.expanded,
    });

    const showPanel = Boolean(snapshot.visible && snapshot.expanded);
    panel.hidden = !showPanel;
    backdrop.hidden = !showPanel;
    panel.classList.toggle('is-open', showPanel);

    const showToggle = Boolean(snapshot.visible && !snapshot.expanded);
    toggle.hidden = !showToggle;
    toggle.classList.toggle('is-active', activity.showToggleActivity);
    toggle.setAttribute('aria-expanded', snapshot.expanded ? 'true' : 'false');
    toggle.setAttribute('aria-label', activity.toggleLabel);
    toggle.title = activity.toggleLabel;
    toggleActivity.hidden = !activity.showToggleActivity;
    toggleActivityText.textContent = activity.toggleActivityText;

    statusText.textContent = activity.panelStatus;
    sendButton.hidden = activity.showStop;
    sendButton.disabled = !activity.canSend;
    stopButton.hidden = !activity.showStop;
    stopButton.disabled = !activity.showStop;
    input.disabled = !snapshot.visible;
    input.placeholder = activity.showStop ? 'AI 正在回复，可点击停止…' : DEFAULT_PLACEHOLDER;

    clear(noticeSlot);
    if (snapshot.notice) {
      noticeSlot.appendChild(
        errorBox(snapshot.notice.message || snapshot.notice.code || '操作失败'),
      );
    }

    renderMessages(snapshot);
  }

  function submitMessage() {
    const snapshot = controller.getSnapshot();
    if (!snapshot.visible || snapshot.streaming) return;
    const text = input.value;
    const check = validateChatMessage(text);
    if (check.ok) input.value = '';
    controller.send(text).catch(() => {});
  }

  input.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      event.preventDefault();
      submitMessage();
    }
  });
  input.addEventListener('input', () => controller.clearNotice());
  stopButton.addEventListener('click', () => {
    controller.stop();
    try {
      input.focus();
    } catch {
      // Focus is best-effort.
    }
  });

  controller.subscribe(render);
  render(controller.getSnapshot());

  function open() {
    const opened = controller.open();
    if (opened) {
      try {
        input.focus({ preventScroll: true });
      } catch {
        try {
          input.focus();
        } catch {
          // Focus is best-effort.
        }
      }
    }
    return opened;
  }

  return {
    elements: [panel, toggle, backdrop],
    panel,
    toggle,
    backdrop,
    controller,
    open,
    close: () => controller.close(),
    togglePanel: () => controller.toggle(),
    setUser: (user) => controller.syncUser(user),
    clearForLogout: () => controller.clearForLogout(),
    getSnapshot: () => controller.getSnapshot(),
    setPageBridge: (bridge) => {
      controller.setPageBridge(bridge);
      return bridge;
    },
  };
}
