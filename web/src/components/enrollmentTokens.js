// Shared enrollment token management card used by the servers and settings
// pages: token list, one-time plaintext token and installation command, copy
// buttons, TTL selection, creation and revocation.

import { api, formatApiError } from '../api.js';
import { badge, clear, emptyState, errorBox, h, setBusy } from '../lib/dom.js';
import { formatTime, formatTimeShort, formatTokenStatus } from '../lib/format.js';
import { buildInstallCommand } from '../lib/installCommand.js';
import {
  DEFAULT_TOKEN_TTL_SECONDS,
  TOKEN_TTL_OPTIONS,
  copyButton,
  isNeverExpiringToken,
  isTokenRevokable,
  tokenExpiresDetail,
  tokenExpiresShort,
  tokenStatusTone,
  tokenUsageText,
} from '../lib/tokens.js';

const TOKEN_LIST_TABS = [
  { key: 'unrevoked', label: '未吊销' },
  { key: 'revoked', label: '已吊销' },
];

function tokensInTab(tokens, tab) {
  if (tab === 'revoked') {
    return tokens.filter((token) => token?.status === 'revoked');
  }
  return tokens.filter((token) => token?.status !== 'revoked');
}

function renderTokensList(tokens, onRevoke, activeTab, onSelectTab) {
  const visibleTokens = tokensInTab(tokens, activeTab);
  const tabs = h(
    'div',
    { class: 'tabs', role: 'tablist', 'aria-label': '注册 Token 状态筛选' },
    TOKEN_LIST_TABS.map((tab) => {
      const selected = tab.key === activeTab;
      return h(
        'button',
        {
          class: `tab${selected ? ' is-active' : ''}`,
          type: 'button',
          role: 'tab',
          'aria-selected': selected ? 'true' : 'false',
          onClick: () => onSelectTab(tab.key),
        },
        tab.label,
      );
    }),
  );

  if (!visibleTokens.length) {
    const empty =
      activeTab === 'revoked'
        ? emptyState('还没有已吊销的 Token', '吊销后的注册 Token 会显示在这里。')
        : emptyState('还没有注册 Token', '创建一个一次性注册 Token，用于在 Linux 主机上接入 agent。');
    return h('div', { class: 'token-list' }, tabs, empty);
  }

  const rows = visibleTokens.map((token) => {
    const revokable = isTokenRevokable(token);
    const neverExpires = isNeverExpiringToken(token);
    const revokeButton = revokable
      ? h('button', { class: 'btn btn-small btn-danger', type: 'button' }, '吊销')
      : h('span', { class: 'muted small' }, '—');
    if (revokable) {
      revokeButton.addEventListener('click', () => onRevoke(token, revokeButton));
    }
    return h(
      'tr',
      {},
      h('td', { class: 'mono' }, token.id || '—'),
      h('td', {}, badge(formatTokenStatus(token.status), tokenStatusTone(token.status))),
      h('td', {}, token.created_by || '—'),
      h('td', { title: formatTime(token.created_at) }, formatTimeShort(token.created_at)),
      h(
        'td',
        { title: neverExpires ? '永不过期' : formatTime(token.expires_at) },
        tokenExpiresShort(token.expires_at),
        neverExpires ? null : h('div', { class: 'muted small' }, tokenExpiresDetail(token.expires_at)),
      ),
      h('td', { class: 'small' }, tokenUsageText(token)),
      h('td', {}, revokeButton),
    );
  });

  return h(
    'div',
    { class: 'token-list' },
    tabs,
    h(
      'div',
      { class: 'table-wrap' },
      h(
        'table',
        { class: 'table' },
        h(
          'thead',
          {},
          h(
            'tr',
            {},
            h('th', {}, 'ID'),
            h('th', {}, '状态'),
            h('th', {}, '创建者'),
            h('th', {}, '创建时间'),
            h('th', {}, '到期时间'),
            h('th', {}, '使用情况'),
            h('th', {}, '操作'),
          ),
        ),
        h('tbody', {}, rows),
      ),
    ),
  );
}

/**
 * Build the enrollment token card.
 *
 * @param {{
 *   title: string,
 *   description: string,
 *   issuedTitle: string,
 *   issuedCommandLabel: string,
 *   issuedHint: string,
 *   isActive?: () => boolean,
 * }} options
 * @returns {{ element: HTMLElement, loadTokens: () => Promise<void> }}
 */
export function createEnrollmentTokensCard(options) {
  const isActive = typeof options.isActive === 'function' ? options.isActive : () => true;

  const issuedSlot = h('div', { class: 'issued-slot' });
  const createErrorSlot = h('div', { class: 'form-error-slot' });
  const tokenActionErrorSlot = h('div', { class: 'form-error-slot' });
  const tokenListBox = h('div', {});

  const ttlSelect = h(
    'select',
    { class: 'input input-inline', 'aria-label': '注册 Token 有效期' },
    TOKEN_TTL_OPTIONS.map((option) =>
      h('option', { value: String(option.value), selected: option.value === DEFAULT_TOKEN_TTL_SECONDS }, option.label),
    ),
  );
  const createButton = h('button', { class: 'btn btn-primary', type: 'button' }, '创建注册 Token');
  let issued = null;
  let tokenListLoading = false;
  let tokenList = [];
  let tokenTab = 'unrevoked';

  function renderTokenList() {
    clear(tokenListBox).appendChild(
      renderTokensList(tokenList, revokeToken, tokenTab, (tab) => {
        if (tab === tokenTab) return;
        tokenTab = tab;
        renderTokenList();
      }),
    );
  }

  function renderIssued() {
    clear(issuedSlot);
    if (!issued) return;
    const command = buildInstallCommand(issued);
    const expiresText = isNeverExpiringToken(issued)
      ? '永不过期'
      : `${formatTime(issued.expires_at)} 到期（${tokenExpiresDetail(issued.expires_at)}）`;
    issuedSlot.appendChild(
      h(
        'div',
        { class: 'token-issued' },
        h('div', { class: 'token-issued-head' }, h('h3', {}, options.issuedTitle), badge('仅显示一次', 'warn')),
        h(
          'p',
          { class: 'muted small' },
          `创建于 ${formatTime(issued.created_at)}，${expiresText}。刷新或离开页面后明文 token 不再显示。`,
        ),
        h('div', { class: 'field-label' }, '注册 Token'),
        h(
          'div',
          { class: 'code-row' },
          h('code', { class: 'code-block' }, issued.token || ''),
          copyButton(() => issued.token || '', '复制 Token'),
        ),
        h('div', { class: 'field-label' }, options.issuedCommandLabel),
        h(
          'div',
          { class: 'code-row code-row-top' },
          h('pre', { class: 'code-block code-multiline' }, command),
          copyButton(() => buildInstallCommand(issued), '复制命令'),
        ),
        h('p', { class: 'muted small' }, options.issuedHint),
      ),
    );
  }

  async function loadTokens() {
    if (tokenListLoading) return;
    tokenListLoading = true;
    clear(tokenListBox).appendChild(h('p', { class: 'muted' }, '正在加载注册 Token…'));
    try {
      const data = await api.get('/api/enrollment-tokens');
      if (!isActive()) return;
      tokenList = Array.isArray(data?.tokens) ? data.tokens : [];
      renderTokenList();
    } catch (err) {
      if (!isActive()) return;
      clear(tokenListBox).appendChild(errorBox(formatApiError(err), { onRetry: loadTokens }));
    } finally {
      tokenListLoading = false;
    }
  }

  async function revokeToken(token, button) {
    clear(tokenActionErrorSlot);
    if (
      typeof window !== 'undefined' &&
      typeof window.confirm === 'function' &&
      !window.confirm('确定吊销该注册 Token？未使用的 Token 将立即失效。')
    ) {
      return;
    }
    setBusy(button, true, '吊销中…');
    try {
      await api.del(`/api/enrollment-tokens/${encodeURIComponent(token.id)}`);
      if (!isActive()) return;
      await loadTokens();
    } catch (err) {
      if (!isActive()) return;
      tokenActionErrorSlot.replaceChildren(errorBox(formatApiError(err)));
      setBusy(button, false);
    }
  }

  async function createToken() {
    clear(createErrorSlot);
    setBusy(createButton, true, '创建中…');
    try {
      const result = await api.post('/api/enrollment-tokens', { ttl_seconds: Number(ttlSelect.value) });
      if (!isActive()) return;
      issued = result;
      renderIssued();
      await loadTokens();
    } catch (err) {
      if (!isActive()) return;
      createErrorSlot.replaceChildren(errorBox(formatApiError(err)));
    } finally {
      setBusy(createButton, false);
    }
  }

  createButton.addEventListener('click', createToken);

  const element = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, options.title),
      h('button', { class: 'btn btn-small', type: 'button', onClick: () => loadTokens() }, '刷新 Token'),
    ),
    h('p', { class: 'muted small' }, options.description),
    h('div', { class: 'inline-form' }, h('label', { class: 'field-inline-label' }, '有效期', ttlSelect), createButton),
    createErrorSlot,
    issuedSlot,
    tokenActionErrorSlot,
    tokenListBox,
  );

  return { element, loadTokens };
}
