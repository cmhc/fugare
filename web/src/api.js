// JSON API client for fugare-center.
//
// - Sends the HttpOnly session cookie (credentials: "same-origin").
// - Attaches X-CSRF-Token on mutating requests (POST/PUT/PATCH/DELETE).
// - Parses the standard error envelope {"error":{"code","message"}} into an
//   ApiError with code/message/status.
// - Calls the registered unauthorized handler on 401 responses so the app can
//   jump back to the login view; login failures themselves are surfaced to the
//   caller instead of redirecting.

export const CSRF_HEADER = 'X-CSRF-Token';
export const LOGIN_PATH = '/api/auth/login';
export const CAPTCHA_PATH = '/api/auth/captcha';
export const CHANGE_PASSWORD_PATH = '/api/auth/password';
export const CHAT_STREAM_PATH = '/api/ai/chat/stream';

export const ERROR_MESSAGES = Object.freeze({
  UNAUTHENTICATED: '未登录或会话已过期，请重新登录',
  CSRF_INVALID: 'CSRF 校验失败，请刷新页面后重试',
  CAPTCHA_INVALID: '验证码错误或已过期，请点击“换一张”后重试',
  CURRENT_PASSWORD_INVALID: '当前密码不正确',
  FORBIDDEN: '没有权限执行该操作',
  VALIDATION_ERROR: '请求参数无效',
  NOT_FOUND: '请求的资源不存在',
  CONFLICT: '操作冲突，请刷新后重试',
  WHITELIST_PROTECTED: '该 IP 受白名单保护，无法封禁',
  LLM_NOT_CONFIGURED: '尚未配置 LLM，AI 助手不可用；其他功能不受影响',
  LLM_ERROR: 'LLM 服务调用失败，请检查配置或稍后重试',
  AGENT_OFFLINE: '目标服务器当前离线，无法执行该操作',
  LOG_SOURCES_UNSUPPORTED: '该 Agent 版本不支持面板控制日志读取，请先升级 Agent',
  METHOD_NOT_ALLOWED: '请求方法不允许',
  ENROLL_TOKEN_INVALID: '注册 token 无效',
  ENROLL_TOKEN_EXPIRED: '注册 token 已过期',
  ENROLL_TOKEN_USED: '注册 token 已被使用',
  AGENT_AUTH_FAILED: 'Agent 鉴权失败',
  DOWNLOAD_NOT_BUILT: '该下载资源尚未构建',
  UPDATE_NOT_AVAILABLE: '当前没有可用更新（可能已是最新版本或未配置更新源）',
  UPDATE_IN_PROGRESS: '已有更新正在进行，请稍候',
  UPDATE_FAILED: '启动更新服务失败，请检查服务器上的 fugare-update.service',
  SQLITE_BUSY: '数据库繁忙，请稍后重试',
  INTERNAL: '服务器内部错误',
  NETWORK_ERROR: '无法连接到 center 服务',
  INVALID_RESPONSE: '服务器返回了无法解析的响应',
});

const STATUS_FALLBACK_CODES = Object.freeze({
  400: 'VALIDATION_ERROR',
  401: 'UNAUTHENTICATED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  409: 'CONFLICT',
  422: 'WHITELIST_PROTECTED',
});

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export class ApiError extends Error {
  /**
   * @param {string} code
   * @param {string} message server-provided message or fallback
   * @param {number} status HTTP status (0 for network failures)
   * @param {string} path request path
   */
  constructor(code, message, status = 0, path = '') {
    super(message || code || 'request failed');
    this.name = 'ApiError';
    this.code = code || 'INTERNAL';
    this.status = status;
    this.path = path;
  }
}

let csrfToken = '';
let unauthorizedHandler = null;

export function setCsrfToken(token) {
  csrfToken = typeof token === 'string' ? token : '';
}

export function getCsrfToken() {
  return csrfToken;
}

/** Register the callback invoked on 401 responses (except login). */
export function onUnauthorized(handler) {
  unauthorizedHandler = handler;
}

/** Return the friendly Chinese message for a known error code. */
export function describeErrorCode(code, fallback = '') {
  if (!code) return fallback || '操作失败';
  if (Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code)) return ERROR_MESSAGES[code];
  return fallback || String(code);
}

/**
 * Format an error (ApiError, Error, plain code string) for display, keeping
 * the machine error code visible, e.g. "该 IP 受白名单保护，无法封禁（WHITELIST_PROTECTED）".
 */
export function formatApiError(err) {
  if (!err) return '操作失败';
  if (typeof err === 'string') {
    return describeErrorCode(err, err);
  }
  const code = typeof err.code === 'string' ? err.code : '';
  const friendly = code && Object.prototype.hasOwnProperty.call(ERROR_MESSAGES, code) ? ERROR_MESSAGES[code] : '';
  const base = friendly || err.message || '操作失败';
  if (code && !base.includes(code)) return `${base}（${code}）`;
  return base;
}

function handleUnauthorized(status, path) {
  if (status !== 401 || path === LOGIN_PATH) return;
  csrfToken = '';
  if (typeof unauthorizedHandler === 'function') {
    try {
      unauthorizedHandler();
    } catch {
      // A failing handler must not hide the API error from the caller.
    }
  }
}

function parseJsonText(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function errorFromResponse(response, path, text) {
  const data = parseJsonText(text);
  const errorDetail = data && typeof data === 'object' && data.error ? data.error : null;
  const code =
    (errorDetail && typeof errorDetail.code === 'string' && errorDetail.code) ||
    STATUS_FALLBACK_CODES[response.status] ||
    (response.status === 401 ? 'UNAUTHENTICATED' : 'INTERNAL');
  const message =
    (errorDetail && typeof errorDetail.message === 'string' && errorDetail.message) ||
    response.statusText ||
    `HTTP ${response.status}`;
  handleUnauthorized(response.status, path);
  return new ApiError(code, message, response.status, path);
}

/**
 * Perform a JSON request against the center API.
 *
 * @param {string} method
 * @param {string} path
 * @param {{ body?: unknown, headers?: Record<string, string>, signal?: AbortSignal }} [options]
 */
export async function request(method, path, options = {}) {
  const upperMethod = String(method || 'GET').toUpperCase();
  const { body, headers: extraHeaders, signal } = options;
  const headers = { Accept: 'application/json', ...(extraHeaders || {}) };
  let requestBody;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    requestBody = JSON.stringify(body);
  }
  if (MUTATING_METHODS.has(upperMethod) && csrfToken) {
    headers[CSRF_HEADER] = csrfToken;
  }

  let response;
  try {
    response = await fetch(path, {
      method: upperMethod,
      credentials: 'same-origin',
      headers,
      body: requestBody,
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    throw new ApiError('NETWORK_ERROR', err instanceof Error ? err.message : 'network error', 0, path);
  }

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      if (response.ok) {
        throw new ApiError('INVALID_RESPONSE', '服务器返回了无法解析的响应', response.status, path);
      }
      data = null;
    }
  }

  if (!response.ok) {
    throw errorFromResponse(response, path, text);
  }

  return data;
}

/**
 * Perform a cancellable streaming POST/GET request against the center API.
 *
 * Returns the fetch Response with its body still unread so callers can feed
 * `response.body` into an SSE parser. Same-origin cookies, the X-CSRF-Token
 * header for mutating methods, 401 session cleanup and pre-stream JSON error
 * envelopes are handled the same way as `request`.
 *
 * @param {string} method
 * @param {string} path
 * @param {{ body?: unknown, headers?: Record<string, string>, signal?: AbortSignal }} [options]
 * @returns {Promise<Response>}
 */
export async function requestStream(method, path, options = {}) {
  const upperMethod = String(method || 'GET').toUpperCase();
  const { body, headers: extraHeaders, signal } = options;
  const headers = { Accept: 'text/event-stream', ...(extraHeaders || {}) };
  let requestBody;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    requestBody = JSON.stringify(body);
  }
  if (MUTATING_METHODS.has(upperMethod) && csrfToken) {
    headers[CSRF_HEADER] = csrfToken;
  }

  let response;
  try {
    response = await fetch(path, {
      method: upperMethod,
      credentials: 'same-origin',
      headers,
      body: requestBody,
      signal,
    });
  } catch (err) {
    if (err && err.name === 'AbortError') throw err;
    throw new ApiError('NETWORK_ERROR', err instanceof Error ? err.message : 'network error', 0, path);
  }

  if (!response.ok) {
    let text = '';
    try {
      text = await response.text();
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
    }
    throw errorFromResponse(response, path, text);
  }

  const contentType =
    response.headers && typeof response.headers.get === 'function'
      ? String(response.headers.get('Content-Type') || '')
      : '';
  if (contentType && !contentType.toLowerCase().includes('text/event-stream')) {
    let text = '';
    try {
      text = await response.text();
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
    }
    const data = parseJsonText(text);
    if (data && typeof data === 'object' && data.error) {
      throw errorFromResponse(response, path, text);
    }
    throw new ApiError('INVALID_RESPONSE', '服务器返回了无法解析的响应', response.status, path);
  }
  if (!response.body) {
    throw new ApiError('INVALID_RESPONSE', '服务器返回了无法解析的响应', response.status, path);
  }

  return response;
}

/** Open the AI chat SSE stream. Cancellation is controlled via `signal`. */
export function streamChat(body, options = {}) {
  return requestStream('POST', CHAT_STREAM_PATH, { ...options, body });
}

export const api = {
  request,
  get(path, options) {
    return request('GET', path, options);
  },
  post(path, body, options = {}) {
    return request('POST', path, { ...options, body });
  },
  put(path, body, options = {}) {
    return request('PUT', path, { ...options, body });
  },
  del(path, options) {
    return request('DELETE', path, options);
  },
  streamRequest: requestStream,
  streamPost(path, body, options = {}) {
    return requestStream('POST', path, { ...options, body });
  },
  streamChat,
};

/** Fetch a one-time login captcha challenge (public endpoint). */
export async function fetchCaptcha() {
  return request('GET', CAPTCHA_PATH);
}

/** Log in and store the returned CSRF token for subsequent mutations. */
export async function login(username, password, captchaId, captchaCode) {
  const result = await request('POST', LOGIN_PATH, {
    body: {
      username,
      password,
      captcha_id: captchaId,
      captcha_code: captchaCode,
    },
  });
  setCsrfToken(result && result.csrf_token);
  return result;
}

/** Change the administrator password; the server invalidates all sessions. */
export async function changePassword(currentPassword, newPassword) {
  return request('POST', CHANGE_PASSWORD_PATH, {
    body: { current_password: currentPassword, new_password: newPassword },
  });
}

/** Fetch the current session and refresh the CSRF token. */
export async function fetchMe() {
  const result = await request('GET', '/api/auth/me');
  setCsrfToken(result && result.csrf_token);
  return result;
}

/** Log out and clear the local CSRF token after server confirmation. */
export async function logout() {
  try {
    const result = await request('POST', '/api/auth/logout', { body: {} });
    setCsrfToken('');
    return result;
  } catch (err) {
    if (err && (err.status === 401 || err.code === 'UNAUTHENTICATED')) {
      setCsrfToken('');
    }
    throw err;
  }
}

