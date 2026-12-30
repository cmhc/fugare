// Shared enrollment token helpers: TTL options, status presentation, usage
// text, and clipboard copy with a non-secure-context fallback. Pure helpers
// avoid DOM access at module load so the module can be imported by node --test.

import { h } from './dom.js';
import { formatExpiry, formatTime, formatTimeShort } from './format.js';

export const DEFAULT_TOKEN_TTL_SECONDS = 86400;

export const TOKEN_TTL_OPTIONS = [
  { value: 3600, label: '1 小时' },
  { value: DEFAULT_TOKEN_TTL_SECONDS, label: '24 小时（默认）' },
  { value: 604800, label: '7 天' },
  { value: 2592000, label: '30 天' },
  { value: 0, label: '永不过期' },
];

function isNeverExpiresTimestamp(ms) {
  return ms === 0 || ms === '0';
}

/** Whether an enrollment token never expires (expires_at = 0). */
export function isNeverExpiringToken(token) {
  return Boolean(token) && isNeverExpiresTimestamp(token.expires_at);
}

/** Short expiry column text for an enrollment token expiration timestamp. */
export function tokenExpiresShort(ms) {
  return isNeverExpiresTimestamp(ms) ? '永不过期' : formatTimeShort(ms);
}

/** Detailed expiry text for an enrollment token expiration timestamp. */
export function tokenExpiresDetail(ms) {
  return isNeverExpiresTimestamp(ms) ? '永不过期' : formatExpiry(ms);
}

/** Badge tone for an enrollment token status. */
export function tokenStatusTone(status) {
  if (status === 'active') return 'success';
  if (status === 'expired') return 'warn';
  return 'muted';
}

/** Only active tokens may be revoked. */
export function isTokenRevokable(token) {
  return Boolean(token) && token.status === 'active';
}

/** Usage column text for an enrollment token. */
export function tokenUsageText(token) {
  if (!token) return '—';
  if (token.used_by_server_id) return `服务器 ${token.used_by_server_id}`;
  if (token.used_at) return formatTime(token.used_at);
  return '—';
}

/** Copy text with the async Clipboard API, falling back to execCommand. */
export async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return true;
  }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.top = '-1000px';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } finally {
    area.remove();
  }
  return ok;
}

/** Button that copies text supplied by getText and briefly reports the result. */
export function copyButton(getText, label = '复制') {
  const button = h('button', { class: 'btn btn-small', type: 'button' }, label);
  button.addEventListener('click', async () => {
    try {
      const ok = await copyText(getText());
      button.textContent = ok ? '已复制' : '复制失败';
    } catch {
      button.textContent = '复制失败';
    }
    setTimeout(() => {
      if (button.isConnected) button.textContent = label;
    }, 1500);
  });
  return button;
}
