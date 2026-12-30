import assert from 'node:assert/strict';
import test from 'node:test';

import {
  PASSWORD_MAX_LENGTH,
  PASSWORD_MIN_LENGTH,
  validatePasswordForm,
} from '../src/lib/password.js';

function fields(result) {
  return result.errors.map((item) => item.field);
}

test('validatePasswordForm returns the API payload for a valid change', () => {
  const result = validatePasswordForm({
    current_password: 'old-password',
    new_password: 'new-password',
    confirm_password: 'new-password',
  });
  assert.equal(result.ok, true);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.payload, {
    current_password: 'old-password',
    new_password: 'new-password',
  });
});

test('validatePasswordForm enforces required fields, lengths, mismatch, and difference', () => {
  const base = {
    current_password: 'old-password',
    new_password: 'new-password',
    confirm_password: 'new-password',
  };
  const cases = [
    [{ ...base, current_password: '' }, 'current_password'],
    [{ ...base, new_password: '', confirm_password: '' }, 'new_password'],
    [{ ...base, new_password: 'a'.repeat(PASSWORD_MIN_LENGTH - 1), confirm_password: 'a'.repeat(PASSWORD_MIN_LENGTH - 1) }, 'new_password'],
    [{ ...base, new_password: 'a'.repeat(PASSWORD_MAX_LENGTH + 1), confirm_password: 'a'.repeat(PASSWORD_MAX_LENGTH + 1) }, 'new_password'],
    [{ ...base, new_password: base.current_password, confirm_password: base.current_password }, 'new_password'],
    [{ ...base, confirm_password: '' }, 'confirm_password'],
    [{ ...base, confirm_password: 'different-password' }, 'confirm_password'],
  ];
  for (const [form, expectedField] of cases) {
    const result = validatePasswordForm(form);
    assert.equal(result.ok, false, `expected invalid for ${JSON.stringify(form)}`);
    assert.equal(result.payload, null);
    assert.ok(fields(result).includes(expectedField), `expected ${expectedField}, got ${JSON.stringify(fields(result))}`);
  }
});

test('validatePasswordForm accepts exactly the min and max lengths and keeps spaces', () => {
  const min = validatePasswordForm({
    current_password: 'old-password',
    new_password: 'a'.repeat(PASSWORD_MIN_LENGTH),
    confirm_password: 'a'.repeat(PASSWORD_MIN_LENGTH),
  });
  assert.equal(min.ok, true);
  const max = validatePasswordForm({
    current_password: 'old-password',
    new_password: '密'.repeat(PASSWORD_MAX_LENGTH),
    confirm_password: '密'.repeat(PASSWORD_MAX_LENGTH),
  });
  assert.equal(max.ok, true);
  const spaced = validatePasswordForm({
    current_password: ' old ',
    new_password: '  new pass  ',
    confirm_password: '  new pass  ',
  });
  assert.equal(spaced.ok, true);
  assert.deepEqual(spaced.payload, { current_password: ' old ', new_password: '  new pass  ' });
});
