// IP/CIDR parsing and whitelist textarea helpers (pure; no DOM access).

function isValidIPv4(value) {
  if (typeof value !== 'string') return false;
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function isValidIPv6(value) {
  if (typeof value !== 'string' || value === '') return false;
  let text = value;
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon < 0) return false;
    const v4 = text.slice(lastColon + 1);
    if (!isValidIPv4(v4)) return false;
    const octets = v4.split('.').map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    text = `${text.slice(0, lastColon + 1)}${high}:${low}`;
  }
  const doubleColonMatches = text.match(/::/g);
  const doubleColonCount = doubleColonMatches ? doubleColonMatches.length : 0;
  if (doubleColonCount > 1) return false;

  let groups;
  if (doubleColonCount === 1) {
    const [left, right] = text.split('::');
    const leftGroups = left === '' ? [] : left.split(':');
    const rightGroups = right === '' ? [] : right.split(':');
    if (leftGroups.some((group) => group === '') || rightGroups.some((group) => group === '')) return false;
    groups = [...leftGroups, ...rightGroups];
    // "::" must stand for at least one 16-bit group.
    if (groups.length > 7) return false;
  } else {
    groups = text.split(':');
    if (groups.length !== 8) return false;
  }
  return groups.every((group) => /^[0-9a-fA-F]{1,4}$/.test(group));
}

/** Strict IPv4 or IPv6 address check (no zone, no whitespace, no CIDR). */
export function isValidIP(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (!text || /\s/.test(text) || text.includes('%') || text.includes('/')) return false;
  return isValidIPv4(text) || isValidIPv6(text);
}

/** Strict single IP or CIDR prefix check (IPv4 and IPv6). */
export function isValidIPOrCIDR(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (!text || /\s/.test(text) || text.includes('%')) return false;
  const slash = text.indexOf('/');
  if (slash === -1) return isValidIPv4(text) || isValidIPv6(text);
  if (text.indexOf('/', slash + 1) !== -1) return false;
  const address = text.slice(0, slash);
  const prefixText = text.slice(slash + 1);
  if (!/^(0|[1-9]\d{0,2})$/.test(prefixText)) return false;
  const prefix = Number(prefixText);
  if (isValidIPv4(address)) return prefix >= 0 && prefix <= 32;
  if (isValidIPv6(address)) return prefix >= 0 && prefix <= 128;
  return false;
}

export { isValidIPv4, isValidIPv6 };

/**
 * Parse a multiline whitelist textarea. Each non-empty line holds one IP or
 * CIDR; blank lines and `#` comments are ignored, duplicates are dropped while
 * preserving order. Returns `{ ok, entries, errors }` with 1-based line
 * numbers in errors.
 */
export function parseWhitelistText(text) {
  const entries = [];
  const errors = [];
  const seen = new Set();
  const lines = String(text == null ? '' : text).split(/\r?\n/);
  lines.forEach((rawLine, index) => {
    const lineNumber = index + 1;
    const hashIndex = rawLine.indexOf('#');
    const content = hashIndex >= 0 ? rawLine.slice(0, hashIndex) : rawLine;
    const entry = content.trim();
    if (!entry) return;
    if (!isValidIPOrCIDR(entry)) {
      errors.push({
        line: lineNumber,
        value: entry,
        message: `第 ${lineNumber} 行无效：${entry} 不是合法的 IP 或 CIDR`,
      });
      return;
    }
    if (seen.has(entry)) return;
    seen.add(entry);
    entries.push(entry);
  });
  return { ok: errors.length === 0, entries, errors };
}

/** Serialize whitelist entries back into multiline textarea text. */
export function formatWhitelistText(entries) {
  if (!Array.isArray(entries)) return '';
  return entries
    .filter((entry) => typeof entry === 'string' && entry.trim() !== '')
    .map((entry) => entry.trim())
    .join('\n');
}

