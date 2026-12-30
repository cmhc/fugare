import { fetchMe, formatApiError, logout, onUnauthorized } from './api.js';
import { createAssistant } from './components/assistant.js';
import { createPanelUpdateCenter } from './components/updateCenter.js';
import { createUpdateBanner } from './components/updateBanner.js';
import { clearAssistantStorage } from './lib/assistantState.js';
import { clear, errorBox, h } from './lib/dom.js';
import { createPageBridge } from './lib/pageBridge.js';
import { PAGE_TITLES } from './lib/pageSnapshot.js';

// Pages are code-split with dynamic import and loaded on first navigation, so
// the login screen does not download every page module up front.
const PAGE_LOADERS = Object.freeze({
  login: () => import('./pages/login.js'),
  overview: () => import('./pages/overview.js'),
  servers: () => import('./pages/servers.js'),
  decisions: () => import('./pages/decisions.js'),
  rules: () => import('./pages/rules.js'),
  events: () => import('./pages/events.js'),
  ai: () => import('./pages/ai.js'),
  audit: () => import('./pages/audit.js'),
  settings: () => import('./pages/settings.js'),
});

// Sidebar navigation: 登录/总览/服务器/封禁/规则/事件/AI/审计/设置.
const NAV_ITEMS = Object.freeze([
  { key: 'login', label: '登录', hash: '#/login', publicOnly: true },
  { key: 'overview', label: '总览', hash: '#/overview' },
  { key: 'servers', label: '服务器', hash: '#/servers' },
  { key: 'decisions', label: '封禁', hash: '#/decisions' },
  { key: 'rules', label: '规则', hash: '#/rules' },
  { key: 'events', label: '事件', hash: '#/events' },
  { key: 'ai', label: 'AI 草案', hash: '#/ai' },
  { key: 'audit', label: '审计', hash: '#/audit' },
  { key: 'settings', label: '设置', hash: '#/settings' },
]);

const state = {
  session: null, // { user } when logged in, null otherwise
};

// Shared update controller: polls /api/update/status while logged in, shows the
// global banner, and drives the "系统更新" card in settings.
const updates = createPanelUpdateCenter();

let shell = null;
let renderGeneration = 0;
let booting = true;

function notifyBootReady() {
  if (typeof window === 'undefined' || typeof window.__fugareBootOk !== 'function') return;
  try {
    window.__fugareBootOk();
  } catch {
    // Boot notifications are best-effort and must never block the panel.
  }
}

function notifyBootFailed(err) {
  if (typeof window === 'undefined' || typeof window.__fugareBootFail !== 'function') return;
  const detail = err && err.message ? String(err.message) : '';
  try {
    window.__fugareBootFail(detail ? `面板初始化失败：${detail}` : '');
  } catch {
    // The fallback UI is best-effort; leave the original boot screen in place.
  }
}

// Page context bridge: every route render starts a new generation, pages
// register their restricted snapshot provider through ctx, and the assistant
// reads the current snapshot before every chat request.
const pageBridge = createPageBridge({
  navigate: (hash, info) => navigate(hash, info),
});

function parseRoute() {
  const raw = window.location.hash.replace(/^#\/?/, '');
  const [pathPart, queryPart = ''] = raw.split('?');
  const segments = pathPart
    .split('/')
    .filter(Boolean)
    .map((segment) => {
      try {
        return decodeURIComponent(segment);
      } catch {
        return segment;
      }
    });
  const query = Object.fromEntries(new URLSearchParams(queryPart).entries());
  return { segments, query, name: segments[0] || '' };
}

function navigate(hash) {
  if (window.location.hash === hash) {
    renderRoute();
  } else {
    window.location.hash = hash;
  }
}

function replaceHash(hash) {
  const url = `${window.location.pathname}${window.location.search}${hash}`;
  window.history.replaceState(null, '', url);
}

function createShell(root) {
  const navLinks = new Map();
  const nav = h(
    'nav',
    { class: 'nav', 'aria-label': '主导航' },
    NAV_ITEMS.map((item) => {
      const link = h('a', { class: 'nav-link', href: item.hash, dataset: { nav: item.key } }, item.label);
      navLinks.set(item.key, link);
      return link;
    }),
  );
  const sessionBox = h('div', { class: 'sidebar-session' });
  const main = h('main', { class: 'main', id: 'main' });
  const sidebar = h(
    'aside',
    { class: 'sidebar' },
    h(
      'a',
      { class: 'brand', href: '#/overview' },
      h('span', { class: 'brand-mark', 'aria-hidden': 'true' }, 'a'),
      h('span', { class: 'brand-name' }, 'fugare'),
    ),
    h('div', { class: 'brand-sub' }, 'SSH / Nginx 暴力破解防护'),
    nav,
    sessionBox,
  );
  const assistant = createAssistant();
  assistant.setPageBridge(pageBridge);
  const updateBanner = createUpdateBanner(updates);
  const layout = h('div', { class: 'layout' }, sidebar, main, assistant.elements);
  root.replaceChildren(layout);
  return { layout, nav, navLinks, sessionBox, main, assistant, updateBanner };
}

// Stable helper exposed as ctx.openAssistant() on every rendered page so
// pages can open the persistent shell sidebar without knowing its DOM.
function openAssistant() {
  if (!shell || !shell.assistant || shell.layout.classList.contains('layout-standalone')) return false;
  return shell.assistant.open();
}

function refreshChrome() {
  if (!shell) return;
  if (state.session && state.session.user) {
    updates.startSession();
  } else {
    updates.stopSession();
  }
  if (shell.assistant) {
    shell.assistant.setUser(state.session && state.session.user ? state.session.user : null);
  }
  for (const item of NAV_ITEMS) {
    const link = shell.navLinks.get(item.key);
    if (!link) continue;
    link.hidden = Boolean(item.publicOnly && state.session);
  }
  clear(shell.sessionBox);
  if (state.session && state.session.user) {
    const username = state.session.user.username || 'admin';
    const logoutButton = h('button', { class: 'btn btn-small btn-sidebar', type: 'button' }, '退出登录');
    logoutButton.addEventListener('click', async () => {
      setBusyLogout(logoutButton, true);
      try {
        await logout();
      } catch (err) {
        const expired = err && (err.status === 401 || err.code === 'UNAUTHENTICATED');
        if (!expired) {
          setBusyLogout(logoutButton, false);
          logoutButton.textContent = '退出失败，重试';
          if (typeof window !== 'undefined' && typeof window.alert === 'function') {
            window.alert(formatApiError(err));
          }
          return;
        }
      }
      if (shell.assistant) shell.assistant.clearForLogout();
      state.session = null;
      refreshChrome();
      if (window.location.hash === '#/login') {
        renderRoute();
      } else {
        replaceHash('#/login');
        renderRoute();
      }
    });
    shell.sessionBox.append(h('div', { class: 'session-user' }, h('span', { class: 'session-dot', 'aria-hidden': 'true' }), h('span', { class: 'session-name' }, username)), logoutButton);
  } else {
    shell.sessionBox.append(h('div', { class: 'session-guest muted small' }, '未登录'));
  }
}

function setBusyLogout(button, busy) {
  button.disabled = busy;
  button.textContent = busy ? '退出中…' : '退出登录';
}

function updateNav(activeKey) {
  if (!shell) return;
  for (const item of NAV_ITEMS) {
    const link = shell.navLinks.get(item.key);
    if (!link) continue;
    const active = item.key === activeKey;
    link.classList.toggle('active', active);
    if (active) {
      link.setAttribute('aria-current', 'page');
    } else {
      link.removeAttribute('aria-current');
    }
  }
}

function renderNotFound(container, route) {
  const targetHash = state.session ? '#/overview' : '#/login';
  container.appendChild(
    h(
      'section',
      { class: 'page' },
      h('header', { class: 'page-header' }, h('div', {}, h('h1', { class: 'page-title' }, '页面不存在'))),
      h(
        'div',
        { class: 'card' },
        h('p', { class: 'muted' }, `没有找到路由 “#/${route.segments.join('/')}”。`),
        h('a', { class: 'btn btn-primary', href: targetHash }, state.session ? '返回总览' : '前往登录'),
      ),
    ),
  );
}

async function renderRoute() {
  if (!shell) return;
  const generation = ++renderGeneration;
  const route = parseRoute();

  let name = route.name || (state.session ? 'overview' : 'login');
  if (!state.session && name !== 'login') {
    replaceHash('#/login');
    name = 'login';
  } else if (state.session && name === 'login') {
    replaceHash('#/overview');
    name = 'overview';
  }

  // Login is an independent full-screen page: hide the sidebar navigation
  // and the global AI assistant, and let main fill the viewport.
  shell.layout.classList.toggle('layout-standalone', name === 'login');

  if (!Object.prototype.hasOwnProperty.call(PAGE_LOADERS, name)) {
    pageBridge.startRoute({ generation, key: name, title: '页面不存在', route });
    updateNav('');
    const view = h('div', { class: 'page-view', dataset: { page: 'not-found' } });
    if (shell.updateBanner) view.appendChild(shell.updateBanner.element);
    shell.main.replaceChildren(view);
    document.title = '页面不存在 · fugare 管理面板';
    renderNotFound(view, route);
    pageBridge.completeRoute(generation);
    return;
  }

  const isServerDetail = name === 'servers' && route.segments.length > 1;
  const pageTitle = isServerDetail ? '服务器详情' : name === 'login' ? '登录' : PAGE_TITLES[name] || name;
  pageBridge.startRoute({ generation, key: name, title: pageTitle, route });
  updateNav(name);
  document.title = `${pageTitle} · fugare 管理面板`;

  const view = h('div', { class: 'page-view', dataset: { page: name } });
  if (shell.updateBanner) view.appendChild(shell.updateBanner.element);
  shell.main.replaceChildren(view);
  shell.main.scrollTop = 0;

  const ctx = {
    route,
    query: route.query,
    session: state.session,
    navigate,
    openAssistant,
    setSession(result) {
      state.session = { user: result && result.user ? result.user : null };
      refreshChrome();
    },
    clearSession() {
      state.session = null;
      refreshChrome();
    },
    updates,
    registerAssistantPage(provider) {
      return pageBridge.registerPage(generation, provider);
    },
    isCurrent: () => generation === renderGeneration,
  };

  try {
    const page = await PAGE_LOADERS[name]();
    if (generation !== renderGeneration) return;
    if (isServerDetail) {
      await page.renderDetail(view, ctx, route.segments[1]);
    } else {
      await page.render(view, ctx);
    }
    if (generation === renderGeneration) pageBridge.completeRoute(generation);
  } catch (err) {
    if (generation === renderGeneration) {
      pageBridge.completeRoute(generation, { failed: true });
      clear(view);
      if (shell.updateBanner) view.appendChild(shell.updateBanner.element);
      view.appendChild(
        h('div', { class: 'page' }, h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: () => renderRoute() }))),
      );
    }
  }
}

async function start() {
  const root = document.getElementById('app');
  if (!root) return;

  // 先探测会话，再把启动屏替换成壳层，避免未登录时侧边栏在登录页出现后忽然消失。
  onUnauthorized(() => {
    if (shell && shell.assistant) {
      shell.assistant.clearForLogout();
    } else if (typeof window !== 'undefined' && window.sessionStorage) {
      clearAssistantStorage(window.sessionStorage);
    }
    state.session = null;
    if (shell) refreshChrome();
    if (booting) return;
    if (parseRoute().name !== 'login') {
      replaceHash('#/login');
      renderRoute();
    }
  });

  try {
    const result = await fetchMe();
    state.session = { user: result && result.user ? result.user : null };
  } catch {
    // Any failure during session probe (including 401) leaves the panel
    // unauthenticated; the login page surfaces errors when submitting.
    state.session = null;
  }
  booting = false;

  shell = createShell(root);
  refreshChrome();
  notifyBootReady();

  window.addEventListener('hashchange', () => renderRoute());

  const route = parseRoute();
  if (!route.name) {
    const target = state.session ? '#/overview' : '#/login';
    replaceHash(target);
  } else if (!state.session && route.name !== 'login') {
    replaceHash('#/login');
  } else if (state.session && route.name === 'login') {
    replaceHash('#/overview');
  }
  await renderRoute();
}

start().catch((err) => {
  notifyBootFailed(err);
});
