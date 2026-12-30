// Path cleaning, Go-compatible glob matching, and log source draft helpers.

import { asString, numericRevision } from './logSourceStatus.js';

// --- Path cleaning and Go-compatible glob matching ---

/**
 * Clean a Unix slash path the same way Go's path.Clean/filepath.Clean does.
 */
export function cleanPath(value) {
  const raw = asString(value);
  if (!raw) return '.';
  const rooted = raw.startsWith('/');
  const stack = [];
  for (const segment of raw.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!rooted) {
        stack.push('..');
      }
      continue;
    }
    stack.push(segment);
  }
  const joined = stack.join('/');
  if (rooted) return `/${joined}`;
  return joined || '.';
}

/** Same as Go source.IsGlobPattern: contains any of *, ? or [. */
export function isGlobPattern(path) {
  return typeof path === 'string' && /[*?[]/.test(path);
}

function parseGlobPattern(pattern) {
  const chars = Array.from(pattern);
  const tokens = [];
  let i = 0;
  while (i < chars.length) {
    const ch = chars[i];
    if (ch === '*') {
      if (!tokens.length || tokens[tokens.length - 1].type !== 'star') tokens.push({ type: 'star' });
      i++;
      continue;
    }
    if (ch === '?') {
      tokens.push({ type: 'any' });
      i++;
      continue;
    }
    if (ch === '\\') {
      i++;
      if (i >= chars.length) return { error: 'syntax error in pattern' };
      tokens.push({ type: 'lit', ch: chars[i] });
      i++;
      continue;
    }
    if (ch === '[') {
      i++;
      let negated = false;
      if (chars[i] === '^') {
        negated = true;
        i++;
      }
      const ranges = [];
      let closed = false;
      while (i < chars.length) {
        if (chars[i] === ']' && ranges.length > 0) {
          closed = true;
          i++;
          break;
        }
        if (i >= chars.length || chars[i] === '-' || chars[i] === ']') {
          return { error: 'syntax error in pattern' };
        }
        let lo;
        if (chars[i] === '\\') {
          i++;
          if (i >= chars.length) return { error: 'syntax error in pattern' };
          lo = chars[i];
          i++;
        } else {
          lo = chars[i];
          i++;
        }
        if (i >= chars.length) return { error: 'syntax error in pattern' };
        let hi = lo;
        if (chars[i] === '-') {
          i++;
          if (i >= chars.length || chars[i] === '-' || chars[i] === ']') {
            return { error: 'syntax error in pattern' };
          }
          if (chars[i] === '\\') {
            i++;
            if (i >= chars.length) return { error: 'syntax error in pattern' };
            hi = chars[i];
            i++;
          } else {
            hi = chars[i];
            i++;
          }
          if (i >= chars.length) return { error: 'syntax error in pattern' };
        }
        ranges.push({ lo: lo.codePointAt(0), hi: hi.codePointAt(0) });
      }
      if (!closed) return { error: 'syntax error in pattern' };
      tokens.push({ type: 'class', negated, ranges });
      continue;
    }
    tokens.push({ type: 'lit', ch });
    i++;
  }
  return { tokens };
}

function matchGlobTokens(tokens, nameChars) {
  const memo = new Map();
  function matchFrom(ti, ni) {
    const key = `${ti}:${ni}`;
    if (memo.has(key)) return memo.get(key);
    let tokenIndex = ti;
    let nameIndex = ni;
    let result = false;
    while (tokenIndex < tokens.length) {
      const token = tokens[tokenIndex];
      if (token.type === 'star') {
        let nextToken = tokenIndex + 1;
        while (nextToken < tokens.length && tokens[nextToken].type === 'star') nextToken++;
        if (nextToken >= tokens.length) {
          result = !nameChars.slice(nameIndex).includes('/');
          memo.set(key, result);
          return result;
        }
        for (let skip = nameIndex; skip <= nameChars.length; skip++) {
          if (matchFrom(nextToken, skip)) {
            result = true;
            memo.set(key, result);
            return result;
          }
          if (skip < nameChars.length && nameChars[skip] === '/') break;
        }
        result = false;
        memo.set(key, result);
        return result;
      }
      if (nameIndex >= nameChars.length) {
        result = false;
        memo.set(key, result);
        return result;
      }
      const ch = nameChars[nameIndex];
      if (token.type === 'any') {
        if (ch === '/') {
          result = false;
          memo.set(key, result);
          return result;
        }
        tokenIndex++;
        nameIndex++;
        continue;
      }
      if (token.type === 'lit') {
        if (ch !== token.ch) {
          result = false;
          memo.set(key, result);
          return result;
        }
        tokenIndex++;
        nameIndex++;
        continue;
      }
      if (token.type === 'class') {
        const cp = ch.codePointAt(0);
        let matched = token.ranges.some((range) => range.lo <= cp && cp <= range.hi);
        if (token.negated) matched = !matched;
        if (!matched) {
          result = false;
          memo.set(key, result);
          return result;
        }
        tokenIndex++;
        nameIndex++;
        continue;
      }
      result = false;
      memo.set(key, result);
      return result;
    }
    result = nameIndex === nameChars.length;
    memo.set(key, result);
    return result;
  }
  return matchFrom(0, 0);
}

/**
 * Go filepath.Match equivalent on Unix. Returns false for malformed patterns.
 */
export function globMatches(pattern, name) {
  if (typeof pattern !== 'string' || typeof name !== 'string') return false;
  const parsed = parseGlobPattern(pattern);
  if (parsed.error) return false;
  return matchGlobTokens(parsed.tokens, Array.from(name));
}

export function isValidGlobPattern(pattern) {
  if (typeof pattern !== 'string') return false;
  return !parseGlobPattern(pattern).error;
}

/**
 * Same as Go source.IsExcluded: cleaned exact match, filepath.Match match, or
 * a cleaned-pattern Match match. Invalid patterns never match.
 */
export function isExcluded(path, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) return false;
  const cleaned = cleanPath(path);
  for (const raw of patterns) {
    const pattern = asString(raw).trim();
    if (!pattern) continue;
    const cleanedPattern = cleanPath(pattern);
    if (cleaned === cleanedPattern) return true;
    if (globMatches(pattern, cleaned)) return true;
    if (cleanedPattern !== pattern && globMatches(cleanedPattern, cleaned)) return true;
  }
  return false;
}

// --- Editor form conversion and serialization ---

/**
 * Convert an API LogSource (or an editor source) into the panel editor form.
 * API glob sources arrive as type=file with glob metacharacters in path, so
 * the editor type is derived from the path; editor "glob" is preserved.
 */
export function logSourceToForm(source) {
  const src = source && typeof source === 'object' ? source : {};
  const rawType = typeof src.type === 'string' ? src.type : '';
  const path = asString(src.path);
  const unit = asString(src.unit);
  const rawFormat = asString(src.format);
  let exclude = [];
  if (Array.isArray(src.exclude)) exclude = src.exclude.map((item) => asString(item));
  else if (src.exclude !== undefined && src.exclude !== null) exclude = [asString(src.exclude)];

  if (rawType === 'journald') {
    return { type: 'journald', path, unit, format: rawFormat, exclude };
  }
  if (rawType === 'glob') {
    return {
      type: 'glob',
      path,
      unit,
      format: rawFormat === '' ? 'auto' : rawFormat,
      exclude,
    };
  }
  if (rawType === 'file' || rawType === '') {
    return {
      type: isGlobPattern(path) ? 'glob' : 'file',
      path,
      unit,
      format: rawFormat === '' ? 'auto' : rawFormat,
      exclude,
    };
  }
  return { type: rawType, path, unit, format: rawFormat, exclude };
}

export function normalizeLogSource(source) {
  return logSourceToForm(source);
}

export function normalizeLogSources(sources) {
  if (!Array.isArray(sources)) return [];
  return sources.map((source) => normalizeLogSource(source));
}

/**
 * Apply a path/glob input edit to an editor source. The editor type follows
 * the path (glob metacharacters -> "glob", otherwise "file"), and excludes are
 * dropped when the path is no longer a glob so a hidden field cannot keep a
 * row permanently invalid.
 */
export function updateLogSourcePath(source, path) {
  const form = normalizeLogSource(source);
  const value = asString(path);
  const nextType = isGlobPattern(value) ? 'glob' : 'file';
  return {
    ...form,
    type: nextType,
    path: value,
    exclude: nextType === 'glob' ? form.exclude : [],
  };
}

/**
 * Serialize an editor source to the API LogSource shape. The "glob" editor
 * type is always serialized as type=file with the glob in path; excludes are
 * only emitted for glob paths.
 */
export function serializeLogSource(source) {
  const form = normalizeLogSource(source);
  if (form.type === 'journald') {
    return { type: 'journald', unit: form.unit };
  }
  if (form.type !== 'file' && form.type !== 'glob') {
    const out = { type: form.type };
    if (form.path) out.path = form.path;
    if (form.unit) out.unit = form.unit;
    if (form.format) out.format = form.format;
    if (form.exclude.length) out.exclude = form.exclude.slice();
    return out;
  }
  const out = { type: 'file', path: form.path };
  const format = form.format === '' ? 'auto' : form.format;
  if (format) out.format = format;
  if (form.unit) out.unit = form.unit;
  if (isGlobPattern(form.path) && form.exclude.length) out.exclude = form.exclude.slice();
  return out;
}

export function logSourcesPayload(sources) {
  return { sources: normalizeLogSources(sources).map((source) => serializeLogSource(source)) };
}

/** Create a new editable source with the fixed default format=auto. */
export function createLogSource(type = 'file') {
  if (type === 'journald') {
    return { type: 'journald', path: '', unit: '', format: '', exclude: [] };
  }
  if (type === 'glob') {
    return { type: 'glob', path: '', unit: '', format: 'auto', exclude: [] };
  }
  return { type: 'file', path: '', unit: '', format: 'auto', exclude: [] };
}

export function addLogSource(sources, type = 'file') {
  return [...normalizeLogSources(sources), createLogSource(type)];
}

export function removeLogSource(sources, index) {
  const list = normalizeLogSources(sources);
  const target = Number(index);
  if (!Number.isInteger(target) || target < 0 || target >= list.length) return list;
  return list.filter((_, i) => i !== target);
}

/** Sources used as the current panel target (desired once managed, else effective). */
export function targetLogSources(view) {
  if (!view || typeof view !== 'object') return [];
  if (numericRevision(view.desired_revision) > 0) return normalizeLogSources(view.desired_sources);
  return normalizeLogSources(view.effective_sources);
}

/** Initial editable draft: desired config once managed, effective config before. */
export function initialLogSourcesDraft(view) {
  return targetLogSources(view);
}
