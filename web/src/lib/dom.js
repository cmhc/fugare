// Tiny DOM construction helpers shared by the panel pages. All dynamic text
// goes through text nodes (never innerHTML), so server-controlled values (IPs,
// hostnames, log lines) are rendered safely.

/**
 * Create an element.
 *
 * Props:
 * - class: className
 * - dataset: assigned to el.dataset
 * - style: object assigned to el.style
 * - on<Event>: event listener function (for example onClick, onSubmit)
 * - value/checked/disabled/selected/hidden: assigned as DOM properties
 * - any other key: setAttribute(key, value), with true rendered as ""
 *
 * Children may be strings, numbers, Nodes, arrays, or null/undefined/false
 * (skipped).
 */
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') {
      el.className = value;
    } else if (key === 'dataset') {
      Object.assign(el.dataset, value);
    } else if (key === 'style' && typeof value === 'object') {
      Object.assign(el.style, value);
    } else if (key.startsWith('on') && typeof value === 'function') {
      el.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (key === 'value' || key === 'checked' || key === 'disabled' || key === 'selected' || key === 'hidden') {
      el[key] = value;
    } else {
      el.setAttribute(key, value === true ? '' : String(value));
    }
  }
  appendChildren(el, children);
  return el;
}

export function appendChildren(parent, children) {
  for (const child of children) {
    if (child === undefined || child === null || child === false || child === true) continue;
    if (Array.isArray(child)) {
      appendChildren(parent, child);
    } else if (child instanceof Node) {
      parent.appendChild(child);
    } else {
      parent.appendChild(document.createTextNode(String(child)));
    }
  }
  return parent;
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

/** Render an empty-state block. */
export function emptyState(message, hint) {
  return h('div', { class: 'empty-state' }, h('p', { class: 'empty-title' }, message), hint ? h('p', { class: 'muted' }, hint) : null);
}

/** Render an inline error box with an optional retry button. */
export function errorBox(message, { onRetry, retryLabel = '重试' } = {}) {
  return h(
    'div',
    { class: 'error-box', role: 'alert' },
    h('span', {}, message || '操作失败'),
    onRetry ? h('button', { type: 'button', class: 'btn btn-small', onClick: onRetry }, retryLabel) : null,
  );
}

/** Render a status badge span. */
export function badge(label, tone = 'neutral') {
  return h('span', { class: `badge badge-${tone}` }, label);
}

/** Button that temporarily changes its label while awaiting an async action. */
export function setBusy(button, busy, busyLabel) {
  if (!button) return;
  if (busy) {
    if (button.dataset.idleLabel === undefined) button.dataset.idleLabel = button.textContent;
    button.disabled = true;
    if (busyLabel) button.textContent = busyLabel;
  } else {
    button.disabled = false;
    if (button.dataset.idleLabel !== undefined) {
      button.textContent = button.dataset.idleLabel;
      delete button.dataset.idleLabel;
    }
  }
}
