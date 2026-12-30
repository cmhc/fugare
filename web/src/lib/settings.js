// Center settings form helpers (retention validation).

import { parseStrictInteger } from './numbers.js';

export const RETENTION_DAYS_MIN = 1;
export const RETENTION_DAYS_MAX = 3650;

/** Validate retention_days (1–3650 integer). */
export function validateRetentionDays(value) {
  const parsed = parseStrictInteger(value);
  if (parsed === null || parsed < RETENTION_DAYS_MIN || parsed > RETENTION_DAYS_MAX) {
    return {
      ok: false,
      value: null,
      error: `保留天数必须是 ${RETENTION_DAYS_MIN}–${RETENTION_DAYS_MAX} 之间的整数`,
    };
  }
  return { ok: true, value: parsed, error: '' };
}
