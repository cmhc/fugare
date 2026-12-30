// Numeric parsing helpers shared by rule, settings, and LLM form validation.

export function parseStrictInteger(value) {
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value) || !Number.isSafeInteger(value)) return null;
    return value;
  }
  if (typeof value === 'string') {
    const text = value.trim();
    if (!/^-?\d+$/.test(text)) return null;
    const parsed = Number(text);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}
