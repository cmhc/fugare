// Pure validation helpers for the administrator password change form. No DOM
// access so the module can be imported directly by `node --test`.

export const PASSWORD_MIN_LENGTH = 8;
export const PASSWORD_MAX_LENGTH = 256;
export const LOGIN_NOTICE_STORAGE_KEY = 'fugare.login.notice';

function codePointLength(value) {
  return [...value].length;
}

/**
 * Validate the change-password form. Password values are never trimmed; the
 * server uses the same min/max lengths counted in Unicode code points.
 *
 * @param {{ current_password?: string, new_password?: string, confirm_password?: string }} form
 * @returns {{ ok: boolean, errors: Array<{ field: string, message: string }>, payload: { current_password: string, new_password: string } | null }}
 */
export function validatePasswordForm(form = {}) {
  const source = form && typeof form === 'object' ? form : {};
  const current = source.current_password != null ? String(source.current_password) : '';
  const next = source.new_password != null ? String(source.new_password) : '';
  const confirm = source.confirm_password != null ? String(source.confirm_password) : '';
  const errors = [];
  const addError = (field, message) => errors.push({ field, message });

  if (!current) addError('current_password', '请输入当前密码');
  if (!next) {
    addError('new_password', '请输入新密码');
  } else if (codePointLength(next) < PASSWORD_MIN_LENGTH) {
    addError('new_password', `新密码至少需要 ${PASSWORD_MIN_LENGTH} 个字符`);
  } else if (codePointLength(next) > PASSWORD_MAX_LENGTH) {
    addError('new_password', `新密码不能超过 ${PASSWORD_MAX_LENGTH} 个字符`);
  } else if (current && next === current) {
    addError('new_password', '新密码不能与当前密码相同');
  }
  if (!confirm) {
    addError('confirm_password', '请再次输入新密码');
  } else if (confirm !== next) {
    addError('confirm_password', '两次输入的新密码不一致');
  }

  const ok = errors.length === 0;
  return {
    ok,
    errors,
    payload: ok ? { current_password: current, new_password: next } : null,
  };
}
