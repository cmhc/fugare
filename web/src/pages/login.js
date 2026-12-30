import { fetchCaptcha, formatApiError, login } from '../api.js';
import { errorBox, h, setBusy } from '../lib/dom.js';
import { LOGIN_NOTICE_STORAGE_KEY } from '../lib/password.js';

export const title = '登录';

function loginErrorMessage(err) {
  if (err && err.code === 'CAPTCHA_INVALID') {
    return '验证码错误或已过期，请点击“换一张”后重试（CAPTCHA_INVALID）';
  }
  if (err && err.code === 'UNAUTHENTICATED' && err.status === 401) {
    return '用户名或密码错误（UNAUTHENTICATED）';
  }
  if (err && err.code === 'VALIDATION_ERROR') {
    return '请输入用户名、密码与验证码（VALIDATION_ERROR）';
  }
  return formatApiError(err);
}

function consumeLoginNotice() {
  try {
    const notice = window.sessionStorage.getItem(LOGIN_NOTICE_STORAGE_KEY) || '';
    window.sessionStorage.removeItem(LOGIN_NOTICE_STORAGE_KEY);
    return notice;
  } catch {
    return '';
  }
}

export function render(container, ctx) {
  const errorSlot = h('div', { class: 'form-error-slot' });
  const notice = consumeLoginNotice();

  const usernameInput = h('input', {
    class: 'input',
    id: 'login-username',
    name: 'username',
    type: 'text',
    autocomplete: 'username',
    required: true,
    placeholder: 'admin',
  });
  const passwordInput = h('input', {
    class: 'input',
    id: 'login-password',
    name: 'password',
    type: 'password',
    autocomplete: 'current-password',
    required: true,
    placeholder: '管理员密码',
  });

  const captchaImage = h('img', {
    class: 'captcha-image',
    alt: '登录验证码',
    width: '150',
    height: '52',
    hidden: true,
  });
  const captchaRefreshButton = h('button', { class: 'btn btn-small captcha-refresh', type: 'button', title: '刷新验证码' }, '换一张');
  const captchaInput = h('input', {
    class: 'input',
    id: 'login-captcha',
    name: 'captcha_code',
    type: 'text',
    inputmode: 'text',
    autocomplete: 'off',
    autocapitalize: 'characters',
    spellcheck: 'false',
    maxlength: '8',
    required: true,
    placeholder: '输入图中字符',
  });
  let captchaId = '';
  let captchaRequestSeq = 0;

  async function refreshCaptcha({ quiet = false } = {}) {
    const seq = ++captchaRequestSeq;
    captchaId = '';
    captchaInput.value = '';
    captchaImage.hidden = true;
    captchaImage.removeAttribute('src');
    captchaRefreshButton.disabled = true;
    captchaRefreshButton.textContent = '加载中…';
    try {
      const challenge = await fetchCaptcha();
      if (seq !== captchaRequestSeq) return;
      if (!challenge || !challenge.captcha_id || !challenge.image) {
        throw new Error('invalid captcha response');
      }
      captchaId = challenge.captcha_id;
      captchaImage.src = challenge.image;
      captchaImage.hidden = false;
    } catch (err) {
      if (seq !== captchaRequestSeq) return;
      captchaId = '';
      captchaImage.hidden = true;
      if (!quiet) {
        errorSlot.replaceChildren(errorBox('验证码加载失败，请点击“换一张”重试'));
      }
    } finally {
      if (seq === captchaRequestSeq) {
        captchaRefreshButton.disabled = false;
        captchaRefreshButton.textContent = '换一张';
      }
    }
  }
  captchaRefreshButton.addEventListener('click', () => {
    refreshCaptcha();
    captchaInput.focus();
  });
  captchaImage.addEventListener('load', () => {
    if (captchaId) captchaImage.hidden = false;
  });

  const submitButton = h('button', { class: 'btn btn-primary btn-block', type: 'submit' }, '登录');

  const form = h(
    'form',
    {
      class: 'login-form',
      onSubmit: async (event) => {
        event.preventDefault();
        errorSlot.replaceChildren();
        const username = usernameInput.value.trim();
        const password = passwordInput.value;
        const captchaCode = captchaInput.value.trim();
        if (!username || !password) {
          errorSlot.replaceChildren(errorBox('请输入用户名和密码'));
          return;
        }
        if (!captchaId) {
          errorSlot.replaceChildren(errorBox('验证码尚未加载，请点击“换一张”重试'));
          refreshCaptcha();
          return;
        }
        if (!captchaCode) {
          errorSlot.replaceChildren(errorBox('请输入验证码'));
          captchaInput.focus();
          return;
        }
        setBusy(submitButton, true, '登录中…');
        try {
          const result = await login(username, password, captchaId, captchaCode);
          ctx.setSession(result);
          ctx.navigate('#/overview');
        } catch (err) {
          errorSlot.replaceChildren(errorBox(loginErrorMessage(err)));
          setBusy(submitButton, false);
          // Every login attempt consumes the captcha server-side (including a
          // wrong password), so always issue a fresh challenge and clear the
          // previous answer.
          refreshCaptcha({ quiet: true });
          captchaInput.value = '';
          captchaInput.focus();
        }
      },
    },
    notice ? h('div', { class: 'notice notice-success', role: 'status' }, notice) : null,
    h('div', { class: 'field' }, h('label', { for: 'login-username' }, '用户名'), usernameInput),
    h('div', { class: 'field' }, h('label', { for: 'login-password' }, '密码'), passwordInput),
    h(
      'div',
      { class: 'field' },
      h('label', { for: 'login-captcha' }, '验证码'),
      h(
        'div',
        { class: 'captcha-row' },
        captchaImage,
        captchaRefreshButton,
      ),
      captchaInput,
      h('p', { class: 'form-hint' }, '请输入图中字符（不区分大小写）；验证码一次性有效，5 分钟内完成登录。'),
    ),
    errorSlot,
    submitButton,
  );

  const card = h(
    'section',
    { class: 'login-card' },
    h('div', { class: 'login-header' }, h('h1', {}, 'fugare 管理面板'), h('p', { class: 'muted' }, '使用管理员账号登录 center')),
    form,
    h('p', { class: 'muted small login-hint' }, '会话通过 HttpOnly、SameSite=Strict 的 fugare_session Cookie 保持；变更请求自动携带 X-CSRF-Token。'),
  );

  container.appendChild(h('div', { class: 'login-wrap' }, card));
  usernameInput.focus();
  refreshCaptcha();
}
