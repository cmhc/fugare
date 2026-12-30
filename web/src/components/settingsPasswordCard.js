// "管理员密码" settings card: current/new password validation, password
// change request and forced re-login after success.

import { changePassword, formatApiError, setCsrfToken } from '../api.js';
import { badge, clear, errorBox, h, setBusy } from '../lib/dom.js';
import { LOGIN_NOTICE_STORAGE_KEY, validatePasswordForm } from '../lib/password.js';

export function buildPasswordCard({ isActive, ctx }) {
  const currentInput = h('input', {
    class: 'input',
    id: 'password-current',
    name: 'current_password',
    type: 'password',
    autocomplete: 'current-password',
    required: true,
    placeholder: '当前管理员密码',
  });
  const newInput = h('input', {
    class: 'input',
    id: 'password-new',
    name: 'new_password',
    type: 'password',
    autocomplete: 'new-password',
    required: true,
    placeholder: '至少 8 个字符',
  });
  const confirmInput = h('input', {
    class: 'input',
    id: 'password-confirm',
    name: 'confirm_password',
    type: 'password',
    autocomplete: 'new-password',
    required: true,
    placeholder: '再次输入新密码',
  });
  const messageSlot = h('div', { class: 'form-error-slot' });
  const submitButton = h('button', { class: 'btn btn-primary', type: 'submit' }, '修改密码');

  function passwordErrorMessage(err) {
    if (err && err.code === 'CURRENT_PASSWORD_INVALID') {
      return '当前密码不正确，请重新输入（CURRENT_PASSWORD_INVALID）';
    }
    return formatApiError(err);
  }

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (event) => {
        event.preventDefault();
        clear(messageSlot);
        const validation = validatePasswordForm({
          current_password: currentInput.value,
          new_password: newInput.value,
          confirm_password: confirmInput.value,
        });
        if (!validation.ok) {
          messageSlot.replaceChildren(errorBox(validation.errors.map((item) => item.message).join('；')));
          return;
        }
        setBusy(submitButton, true, '保存中…');
        try {
          await changePassword(validation.payload.current_password, validation.payload.new_password);
          setCsrfToken('');
          try {
            window.sessionStorage.setItem(LOGIN_NOTICE_STORAGE_KEY, '管理员密码已修改，请使用新密码重新登录。');
          } catch {
            // Session storage may be unavailable; the login page still works.
          }
          currentInput.value = '';
          newInput.value = '';
          confirmInput.value = '';
          if (ctx && typeof ctx.clearSession === 'function') ctx.clearSession();
          if (ctx && typeof ctx.navigate === 'function') {
            ctx.navigate('#/login');
          } else {
            window.location.hash = '#/login';
          }
        } catch (err) {
          if (!isActive()) return;
          messageSlot.replaceChildren(errorBox(passwordErrorMessage(err)));
          setBusy(submitButton, false);
        }
      },
    },
    h(
      'div',
      { class: 'form-grid' },
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'password-current' }, '当前密码'),
        currentInput,
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'password-new' }, '新密码'),
        newInput,
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'password-confirm' }, '确认新密码'),
        confirmInput,
      ),
    ),
    h(
      'p',
      { class: 'form-hint' },
      '新密码长度为 8–256 个字符且不能与当前密码相同；修改成功后所有已登录会话立即失效，需要使用新密码重新登录。',
    ),
    messageSlot,
    h('div', { class: 'form-actions' }, submitButton),
  );

  return h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, '管理员密码'),
      badge('修改后强制重新登录', 'warn'),
    ),
    form,
  );
}
