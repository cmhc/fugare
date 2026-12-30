// Shared fake DOM and page-test helpers.
//
// Rules and settings page tests each used to carry their own slightly
// different copy of these classes and lookup/event helpers. Keeping one
// implementation here avoids drift between page tests when DOM behavior
// (select value sync, event dispatch/preventDefault, attribute handling)
// changes.
import assert from 'node:assert/strict';

export class FakeNode {
  constructor() {
    this.parentNode = null;
    this.childNodes = [];
  }
}

export class FakeText extends FakeNode {
  constructor(text) {
    super();
    this._text = String(text);
  }

  get textContent() {
    return this._text;
  }

  set textContent(value) {
    this._text = String(value);
  }
}

export class FakeElement extends FakeNode {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.attributes = {};
    this.listeners = new Map();
    this.style = {};
    this.dataset = {};
    this.className = '';
    this.value = '';
    this.disabled = false;
    this.selected = false;
    this.hidden = false;
    this.checked = false;
  }

  get textContent() {
    return this.childNodes.map((child) => child.textContent).join('');
  }

  set textContent(value) {
    this.childNodes = [];
    const text = String(value ?? '');
    if (text !== '') this.appendChild(new FakeText(text));
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
  }

  addEventListener(type, handler) {
    const list = this.listeners.get(type) || [];
    list.push(handler);
    this.listeners.set(type, list);
  }

  appendChild(child) {
    if (child.parentNode) {
      const index = child.parentNode.childNodes.indexOf(child);
      if (index >= 0) child.parentNode.childNodes.splice(index, 1);
    }
    child.parentNode = this;
    this.childNodes.push(child);
    if (this.tagName === 'SELECT' && child.tagName === 'OPTION') {
      if (child.selected) this.value = child.value;
      else if (this.childNodes.length === 1) this.value = child.value;
    }
    return child;
  }

  replaceChildren(...children) {
    for (const child of this.childNodes) child.parentNode = null;
    this.childNodes = [];
    for (const child of children) this.appendChild(child);
  }

  remove() {
    if (!this.parentNode) return;
    const index = this.parentNode.childNodes.indexOf(this);
    if (index >= 0) this.parentNode.childNodes.splice(index, 1);
    this.parentNode = null;
  }

  async dispatch(type, extra = {}) {
    const event = {
      type,
      target: this,
      currentTarget: this,
      defaultPrevented: false,
      preventDefault() {
        this.defaultPrevented = true;
      },
      stopPropagation() {},
      ...extra,
    };
    const results = [];
    for (const handler of this.listeners.get(type) || []) results.push(handler(event));
    for (const result of results) await result;
    return event;
  }

  async click() {
    return this.dispatch('click');
  }
}

export function createFakeDocument() {
  return {
    body: new FakeElement('body'),
    createElement(tag) {
      return new FakeElement(tag);
    },
    createTextNode(text) {
      return new FakeText(text);
    },
  };
}

export function findAll(root, predicate) {
  const out = [];
  const visit = (node) => {
    if (node instanceof FakeElement) {
      if (predicate(node)) out.push(node);
      for (const child of node.childNodes) visit(child);
    }
  };
  visit(root);
  return out;
}

export function byId(root, id) {
  const matches = findAll(root, (el) => el.getAttribute('id') === id);
  assert.ok(matches.length > 0, `expected element #${id}`);
  return matches[0];
}

export function findButton(root, text) {
  const matches = findAll(
    root,
    (el) => el.tagName === 'BUTTON' && el.textContent.trim() === text,
  );
  assert.ok(matches.length > 0, `expected button ${JSON.stringify(text)}`);
  return matches[0];
}

export function closestForm(node) {
  let current = node.parentNode;
  while (current) {
    if (current instanceof FakeElement && current.tagName === 'FORM') return current;
    current = current.parentNode;
  }
  throw new Error('no ancestor form');
}

export async function flushPromises(iterations = 20) {
  for (let i = 0; i < iterations; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

export function fakeResponse(status, body) {
  const text = body === undefined ? '' : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    async text() {
      return text;
    },
    async json() {
      return body;
    },
  };
}

// Install temporary globals and return a restore function that puts back the
// previous property descriptors (or deletes keys that did not exist).
export function installGlobals(values) {
  const saved = {};
  for (const key of Object.keys(values)) {
    saved[key] = Object.getOwnPropertyDescriptor(globalThis, key);
  }
  const define = (key, value) =>
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  for (const key of Object.keys(values)) define(key, values[key]);
  return function restoreGlobals() {
    for (const [key, descriptor] of Object.entries(saved)) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor);
      else delete globalThis[key];
    }
  };
}

export async function withFakeDom(fn) {
  const restore = installGlobals({
    Node: FakeNode,
    document: createFakeDocument(),
  });
  try {
    return await fn();
  } finally {
    restore();
  }
}
