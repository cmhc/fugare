// Managed log source validation, matching, attach/detach, and display helpers.

import {
  FILE_ALLOWED_FORMATS,
  LOG_SOURCE_UNSUPPORTED_MESSAGE,
  MANAGED_LOG_PREFIXES,
  MAX_LOG_SOURCES,
  MAX_LOG_SOURCE_EXCLUDES,
  MAX_LOG_SOURCE_PATH_BYTES,
  asString,
  deriveLogSourcesState,
  hasControlCharacter,
  hasLoneSurrogate,
  isLogSourcesSupported,
  startsWithAny,
  utf8ByteLength,
} from './logSourceStatus.js';
import {
  cleanPath,
  globMatches,
  isExcluded,
  isGlobPattern,
  isValidGlobPattern,
  normalizeLogSource,
  normalizeLogSources,
  targetLogSources,
} from './logSourcePaths.js';

// --- Managed whitelist validation (mirrors protocol ValidateManaged) ---

/**
 * Validate the base path pattern rules (non-empty, UTF-8, no controls, valid
 * Go glob pattern, bounded bytes).
 */
export function validateLogSourcePath(value) {
  const path = asString(value);
  if (path.trim() === '') return { valid: false, error: '路径不能为空' };
  if (utf8ByteLength(path) > MAX_LOG_SOURCE_PATH_BYTES) {
    return { valid: false, error: `路径长度超过 ${MAX_LOG_SOURCE_PATH_BYTES} 字节` };
  }
  if (hasLoneSurrogate(path)) return { valid: false, error: '路径不是有效的 UTF-8' };
  if (hasControlCharacter(path)) return { valid: false, error: '路径不能包含控制字符' };
  if (!isValidGlobPattern(path)) return { valid: false, error: '路径包含非法 glob 模式' };
  return { valid: true, error: '' };
}

/**
 * Validate a center-managed path: clean absolute pattern under one of the
 * allowed log directories, with no . or .. segments, and a valid glob pattern.
 */
export function validateManagedLogPath(value) {
  const path = asString(value);
  const base = validateLogSourcePath(path);
  if (!base.valid) return base;
  if (!path.startsWith('/')) {
    return { valid: false, error: '路径必须是绝对路径' };
  }
  for (const segment of path.split('/')) {
    if (segment === '.' || segment === '..') {
      return { valid: false, error: '路径不能包含 "." 或 ".." 段' };
    }
  }
  if (cleanPath(path) !== path) {
    return { valid: false, error: '路径必须规范化（不能包含重复斜杠或多余分段）' };
  }
  let prefix = path;
  const metaIndex = path.search(/[*?[]/);
  if (metaIndex >= 0) prefix = path.slice(0, metaIndex);
  if (!startsWithAny(prefix, MANAGED_LOG_PREFIXES)) {
    return {
      valid: false,
      error: `不在允许目录（仅允许 ${MANAGED_LOG_PREFIXES.join('、')} 下），需移除后才能保存`,
    };
  }
  return { valid: true, error: '' };
}

export function validateJournaldUnit(value) {
  const unit = asString(value);
  if (!unit) return { valid: false, error: 'journald unit 不能为空' };
  if (utf8ByteLength(unit) > 128) {
    return { valid: false, error: 'journald unit 超过 128 字节' };
  }
  for (let i = 0; i < unit.length; i++) {
    const c = unit.charCodeAt(i);
    const alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
    if (i === 0) {
      if (!alnum) return { valid: false, error: `journald unit "${unit}" 不合法` };
      continue;
    }
    if (!alnum && c !== 95 && c !== 46 && c !== 64 && c !== 45) {
      return { valid: false, error: `journald unit "${unit}" 不合法` };
    }
  }
  return { valid: true, error: '' };
}

function isFileFormType(type) {
  return type === 'file' || type === 'glob';
}

/** Validate one source against the center's managed LogSource rules. */
export function validateManagedLogSource(source) {
  const form = normalizeLogSource(source);
  if (isFileFormType(form.type)) {
    if (form.unit !== '') return { valid: false, error: 'file 源不允许设置 unit' };
    const pathResult = validateManagedLogPath(form.path);
    if (!pathResult.valid) return pathResult;
    if (form.exclude.length > 0) {
      if (!isGlobPattern(form.path)) {
        return { valid: false, error: 'exclude 仅允许用于 glob 文件源' };
      }
      if (form.exclude.length > MAX_LOG_SOURCE_EXCLUDES) {
        return { valid: false, error: `exclude 数量超过上限 ${MAX_LOG_SOURCE_EXCLUDES}` };
      }
      for (const pattern of form.exclude) {
        const excludeResult = validateManagedLogPath(pattern);
        if (!excludeResult.valid) {
          return { valid: false, error: `exclude 不合法：${excludeResult.error}` };
        }
      }
    }
    if (!FILE_ALLOWED_FORMATS.includes(form.format)) {
      return { valid: false, error: `不支持的日志格式 "${form.format}"` };
    }
    return { valid: true, error: '' };
  }
  if (form.type === 'journald') {
    if (form.path !== '') return { valid: false, error: 'journald 源不允许设置 path' };
    if (form.exclude.length > 0) return { valid: false, error: 'journald 源不允许设置 exclude' };
    const unitResult = validateJournaldUnit(form.unit);
    if (!unitResult.valid) return unitResult;
    if (form.format !== '') return { valid: false, error: 'journald 源不允许设置 format' };
    return { valid: true, error: '' };
  }
  return { valid: false, error: `不支持的日志源类型 "${form.type}"` };
}

/**
 * Validate a whole draft/list with duplicate detection and max count. Each
 * issue carries its source index so the editor can mark the exact row.
 */
export function validateLogSources(sources) {
  const errors = [];
  const issues = [];
  if (!Array.isArray(sources)) {
    return { valid: false, issues, errors: ['日志源必须是数组'] };
  }
  const forms = normalizeLogSources(sources);
  if (forms.length > MAX_LOG_SOURCES) {
    errors.push(`日志源数量超过上限 ${MAX_LOG_SOURCES}`);
  }
  const seen = new Map();
  forms.forEach((form, index) => {
    const errorsForRow = [];
    const result = validateManagedLogSource(form);
    if (!result.valid) errorsForRow.push(result.error);
    let identity = '';
    if (form.type === 'journald') identity = `journald:${form.unit}`;
    else if (isFileFormType(form.type)) identity = `file:${form.path}`;
    if (identity) {
      if (seen.has(identity)) {
        errorsForRow.push(`重复的日志源 "${form.type === 'journald' ? form.unit : form.path}"`);
      } else {
        seen.set(identity, index);
      }
    }
    if (errorsForRow.length) {
      issues.push({
        index,
        type: form.type,
        path: form.path,
        unit: form.unit,
        errors: errorsForRow,
        message: errorsForRow.join('；'),
      });
    }
  });
  return { valid: errors.length === 0 && issues.length === 0, issues, errors };
}

/** Whether one path may be attached through the panel. */
export function validateAttachLogPath(path) {
  return validateManagedLogPath(path);
}

/** Whether a path can be attached (boolean convenience helper). */
export function canAttachLogPath(path) {
  return validateManagedLogPath(path).valid;
}

// --- Coverage, exclusions, and attach/detach operations ---

function isFileSource(source) {
  return Boolean(source) && (source.type === 'file' || source.type === 'glob');
}

function sourceExcludes(source) {
  const exclude = source && source.exclude;
  if (Array.isArray(exclude)) return exclude;
  if (exclude === undefined || exclude === null) return [];
  return [exclude];
}

/** Whether a source's path pattern matches this path (ignoring excludes). */
export function sourceMatchesPath(source, path) {
  if (!isFileSource(source)) return false;
  const sourcePath = asString(source.path);
  const targetPath = asString(path);
  if (!sourcePath || !targetPath) return false;
  const cleanedTarget = cleanPath(targetPath);
  if (isGlobPattern(sourcePath)) return globMatches(sourcePath, cleanedTarget);
  return cleanPath(sourcePath) === cleanedTarget;
}

/** Whether a source currently reads the path, respecting glob excludes. */
export function sourceCoversPath(source, path) {
  if (!isFileSource(source)) return false;
  if (!sourceMatchesPath(source, path)) return false;
  if (isGlobPattern(asString(source.path)) && isExcluded(path, sourceExcludes(source))) {
    return false;
  }
  return true;
}

/** Whether a path is covered by at least one source. */
export function isPathCovered(sources, path) {
  if (!Array.isArray(sources)) return false;
  return sources.some((source) => sourceCoversPath(source, path));
}

/** Whether a glob source matches the path but excludes it. */
export function isPathExcludedBySources(sources, path) {
  if (!Array.isArray(sources)) return false;
  return sources.some(
    (source) =>
      isFileSource(source) &&
      isGlobPattern(asString(source.path)) &&
      sourceMatchesPath(source, path) &&
      isExcluded(path, sourceExcludes(source)),
  );
}

/** Exclude editing is only available for glob file sources. */
export function sourceExcludeEditable(source) {
  return Boolean(source) && isFileSource(source) && isGlobPattern(asString(source.path));
}

function isExactExcludePath(entry, path) {
  const value = asString(entry).trim();
  if (!value || isGlobPattern(value)) return false;
  return cleanPath(value) === cleanPath(path);
}

/**
 * Attach one path to the desired sources.
 *
 * If a matching glob source exists, exact-path excludes for it are removed
 * from every matching glob source. If the path is still not covered (for
 * example a broader exclude pattern remains, or no glob matched), a literal
 * file source with format=auto is appended. Idempotent.
 */
export function attachLogPath(sources, path) {
  const list = normalizeLogSources(sources);
  const target = asString(path);
  if (!target) return list;
  if (isPathCovered(list, target)) return list;
  const cleanedTarget = cleanPath(target);
  const matchesTargetGlob = (source) =>
    isFileSource(source) &&
    isGlobPattern(asString(source.path)) &&
    globMatches(asString(source.path), cleanedTarget);

  const anyGlobMatch = list.some(matchesTargetGlob);
  let updated = list;
  if (anyGlobMatch) {
    updated = list.map((source) => {
      if (!matchesTargetGlob(source)) return source;
      const nextExclude = source.exclude.filter((entry) => !isExactExcludePath(entry, target));
      if (nextExclude.length === source.exclude.length) return source;
      return { ...source, exclude: nextExclude };
    });
  }
  if (isPathCovered(updated, target)) return updated;
  return [
    ...updated,
    { type: 'file', path: target, unit: '', format: 'auto', exclude: [] },
  ];
}

/**
 * Detach one path from the desired sources.
 *
 * Literal file sources for the path are removed and every matching glob
 * source receives the exact path as an exclude (if not already present).
 * Idempotent.
 */
export function detachLogPath(sources, path) {
  const list = normalizeLogSources(sources);
  const target = asString(path);
  if (!target) return list;
  const cleanedTarget = cleanPath(target);
  const result = [];
  for (const source of list) {
    if (
      isFileSource(source) &&
      !isGlobPattern(asString(source.path)) &&
      cleanPath(asString(source.path)) === cleanedTarget
    ) {
      continue;
    }
    if (
      isFileSource(source) &&
      isGlobPattern(asString(source.path)) &&
      globMatches(asString(source.path), cleanedTarget)
    ) {
      if (!source.exclude.some((entry) => isExactExcludePath(entry, target))) {
        result.push({ ...source, exclude: [...source.exclude, target] });
        continue;
      }
    }
    result.push(source);
  }
  return result;
}

/** Toggle attach/detach based on whether the path is currently covered. */
export function toggleLogPath(sources, path) {
  if (isPathCovered(sources, path)) return detachLogPath(sources, path);
  return attachLogPath(sources, path);
}

// --- Nginx detection row action state ---

/**
 * Derive action/status presentation for one discovered nginx log path.
 * Actual monitoring status stays the agent's item.tailed; the panel target is
 * computed from the current desired (or effective before first save) sources.
 */
export function nginxLogActionView(logView, item, actualTailedOverride) {
  const path = typeof item === 'string' ? item : asString(item && item.path);
  const actualTailed =
    actualTailedOverride !== undefined
      ? actualTailedOverride === true
      : Boolean(item && item.tailed === true);
  const supported = isLogSourcesSupported(logView);
  const state = deriveLogSourcesState(logView);
  const allowed = validateManagedLogPath(path);
  const targetCovered = isPathCovered(targetLogSources(logView), path);
  const action = targetCovered ? 'detach' : 'attach';
  const pending = targetCovered !== actualTailed;
  let disabled = false;
  let reason = '';
  if (!supported) {
    disabled = true;
    reason = LOG_SOURCE_UNSUPPORTED_MESSAGE;
  } else if (action === 'attach' && !allowed.valid) {
    disabled = true;
    reason = `${allowed.error}，无法从面板接入`;
  }
  let pendingNotice = '';
  if (pending && supported) {
    const offline = logView && logView.online !== true;
    pendingNotice = `面板目标：${targetCovered ? '接入' : '取消接入'}（待生效${offline ? '，等待 Agent 上线' : ''}）`;
  }
  return {
    path,
    state,
    supported,
    allowed: allowed.valid,
    allowedError: allowed.error,
    actualTailed,
    targetCovered,
    pending,
    pendingNotice,
    action,
    label: action === 'detach' ? '取消接入' : '接入',
    disabled,
    reason,
  };
}

/** Short display type for a source row: file, glob or journald. */
export function formatLogSourceType(source) {
  const form = normalizeLogSource(source);
  if (form.type === 'journald') return 'journald';
  if (isGlobPattern(form.path)) return 'glob';
  return form.type === 'glob' ? 'glob' : 'file';
}
