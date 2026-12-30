// LLM provider presets, settings/model-request validation, and display helpers.

import { parseStrictInteger } from './numbers.js';
import { isValidIPv4 } from './whitelist.js';

export const LLM_TIMEOUT_MIN = 1;
export const LLM_TIMEOUT_MAX = 600;

/**
 * Built-in OpenAI-compatible LLM providers. Picking one fixes Base URL to
 * `baseUrl`; only the `custom` entry shows an editable Base URL input.
 */
export const LLM_PROVIDERS = Object.freeze([
  Object.freeze({ value: 'openai', label: 'OpenAI', baseUrl: 'https://api.openai.com/v1' }),
  Object.freeze({ value: 'deepseek', label: 'DeepSeek', baseUrl: 'https://api.deepseek.com/v1' }),
  Object.freeze({ value: 'openrouter', label: 'OpenRouter', baseUrl: 'https://openrouter.ai/api/v1' }),
  Object.freeze({ value: 'siliconflow', label: '硅基流动', baseUrl: 'https://api.siliconflow.cn/v1' }),
  Object.freeze({
    value: 'qwen',
    label: '通义千问',
    baseUrl: 'https://dashscope.aliyuncs.com/compatible-mode/v1',
  }),
  Object.freeze({ value: 'zhipu', label: '智谱', baseUrl: 'https://open.bigmodel.cn/api/paas/v4' }),
  Object.freeze({ value: 'moonshot', label: 'Moonshot', baseUrl: 'https://api.moonshot.cn/v1' }),
  Object.freeze({
    value: 'opencode-go',
    label: 'OpenCode Go',
    baseUrl: 'https://opencode.ai/inference/go/openai/v1',
  }),
  Object.freeze({
    value: 'command-code',
    label: 'Command Code',
    baseUrl: 'https://api.commandcode.ai/provider/v1',
  }),
  Object.freeze({ value: 'ollama', label: 'Ollama', baseUrl: 'http://127.0.0.1:11434/v1' }),
  Object.freeze({ value: 'custom', label: '自定义', baseUrl: '' }),
]);

const LLM_PROVIDER_VALUES = new Set(LLM_PROVIDERS.map((item) => item.value));
const LLM_CUSTOM_PROVIDER = 'custom';
const LLM_DEFAULT_PROVIDER = 'openai';

/** Trim a Base URL and drop trailing slashes for provider comparison. */
function normalizeLLMBaseUrl(value) {
  const text = value == null ? '' : String(value).trim();
  return text.replace(/\/+$/, '');
}

/** True when value is an http:// or https:// URL with a non-empty host. */
export function isValidHttpUrl(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (!text || /\s/.test(text)) return false;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return false;
  }
  if (!/^https?:\/\/[^\s\/?#\\]/i.test(text)) return false;
  if (text.includes('\\')) return false;
  if (/%(?![0-9a-f]{2})/i.test(text)) return false;
  if (text.includes('?') || text.includes('#')) return false;
  const authorityStart = text.indexOf('://') + 3;
  let authority = text.slice(authorityStart);
  const end = authority.search(/[/?#]/);
  if (end >= 0) authority = authority.slice(0, end);
  const at = authority.lastIndexOf('@');
  if (at >= 0) authority = authority.slice(at + 1);
  if (authority.endsWith(':')) return false;
  let host = authority;
  let portText = '';
  if (host.startsWith('[')) {
    const close = host.indexOf(']');
    if (close < 0) return false;
    const rest = host.slice(close + 1);
    if (rest) {
      if (!rest.startsWith(':')) return false;
      portText = rest.slice(1);
    }
    host = host.slice(1, close);
    if (!host || host.includes('%')) return false;
  } else {
    const colon = host.lastIndexOf(':');
    if (colon >= 0) {
      portText = host.slice(colon + 1);
      host = host.slice(0, colon);
    }
    if (!host || host.includes('%')) return false;
    if (/^[0-9.]+$/.test(host) && !isValidIPv4(host)) return false;
  }
  if (portText !== '') {
    if (!/^\d{1,5}$/.test(portText) || (portText.length > 1 && portText.startsWith('0'))) return false;
    const port = Number(portText);
    if (port < 1 || port > 65535) return false;
  }
  try {
    const parsed = new URL(text);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (!parsed.hostname) return false;
    return true;
  } catch {
    return false;
  }
}

/** Find a built-in LLM provider definition by its stable value. */
export function findLLMProvider(provider) {
  if (typeof provider !== 'string') return null;
  const value = provider.trim();
  return LLM_PROVIDERS.find((item) => item.value === value) || null;
}

/**
 * Map a saved base_url to a provider value. Empty URLs default to OpenAI;
 * unknown URLs are treated as "custom" so existing manual configs stay intact.
 */
export function detectLLMProvider(baseUrl) {
  const normalized = normalizeLLMBaseUrl(baseUrl);
  if (!normalized) return LLM_DEFAULT_PROVIDER;
  const match = LLM_PROVIDERS.find(
    (item) =>
      item.value !== LLM_CUSTOM_PROVIDER && normalizeLLMBaseUrl(item.baseUrl) === normalized,
  );
  return match ? match.value : LLM_CUSTOM_PROVIDER;
}

/**
 * Resolve the Base URL that should be saved/fetched for a provider. Built-in
 * providers always use their fixed URL; custom providers (or unknown provider
 * values) fall back to the supplied base_url.
 */
export function resolveLLMBaseUrl(provider, baseUrl) {
  const match = findLLMProvider(provider);
  if (match && match.value !== LLM_CUSTOM_PROVIDER) return match.baseUrl;
  return baseUrl != null ? String(baseUrl).trim() : '';
}

/**
 * Validate the LLM config form and build the PUT /api/settings `llm` payload.
 * A blank api_key is omitted so the stored key remains unchanged. Passing a
 * provider resolves built-in providers to their fixed Base URL.
 */
export function validateLLMForm(form = {}) {
  const source = form && typeof form === 'object' ? form : {};
  const errors = [];
  const providerText = source.provider != null ? String(source.provider).trim() : '';
  if (providerText && !LLM_PROVIDER_VALUES.has(providerText)) {
    errors.push({ field: 'provider', message: '服务商必须是内置服务商或自定义' });
  }
  const baseUrl = providerText
    ? resolveLLMBaseUrl(providerText, source.base_url)
    : source.base_url != null
      ? String(source.base_url).trim()
      : '';
  const model = source.model != null ? String(source.model).trim() : '';
  const timeout = parseStrictInteger(source.timeout_seconds);
  if (timeout === null || timeout < LLM_TIMEOUT_MIN || timeout > LLM_TIMEOUT_MAX) {
    errors.push({
      field: 'timeout_seconds',
      message: `超时时间必须是 ${LLM_TIMEOUT_MIN}–${LLM_TIMEOUT_MAX} 之间的整数（秒）`,
    });
  }
  if (providerText === 'custom' && !baseUrl) {
    errors.push({ field: 'base_url', message: '自定义服务商需要填写 Base URL' });
  } else if (baseUrl && !isValidHttpUrl(baseUrl)) {
    errors.push({ field: 'base_url', message: 'Base URL 必须是包含主机名的 http:// 或 https:// 地址且不能包含空白字符' });
  }
  const apiKey = source.api_key != null ? String(source.api_key).trim() : '';
  const ok = errors.length === 0;
  let payload = null;
  if (ok) {
    payload = { base_url: baseUrl, model, timeout_seconds: timeout };
    if (apiKey) payload.api_key = apiKey;
  }
  return { ok, errors, payload };
}

/**
 * Validate and build the POST /api/settings/llm/models request body. Built-in
 * providers resolve their fixed Base URL; custom requires a valid http(s) URL.
 * A blank api_key is omitted so the backend reuses the saved key.
 */
export function validateLLMModelsRequest(form = {}) {
  const source = form && typeof form === 'object' ? form : {};
  const errors = [];
  const providerText = source.provider != null ? String(source.provider).trim() : '';
  const provider = providerText || LLM_CUSTOM_PROVIDER;
  if (!LLM_PROVIDER_VALUES.has(provider)) {
    errors.push({ field: 'provider', message: '服务商必须是内置服务商或自定义' });
  }
  const baseUrl = resolveLLMBaseUrl(provider, source.base_url);
  if (!baseUrl) {
    errors.push({ field: 'base_url', message: 'Base URL 不能为空，请先填写服务商地址' });
  } else if (!isValidHttpUrl(baseUrl)) {
    errors.push({ field: 'base_url', message: 'Base URL 必须是包含主机名的 http:// 或 https:// 地址且不能包含空白字符' });
  }
  const apiKey = source.api_key != null ? String(source.api_key).trim() : '';
  const ok = errors.length === 0;
  let payload = null;
  if (ok) {
    payload = { provider, base_url: baseUrl };
    if (apiKey) payload.api_key = apiKey;
  }
  return { ok, errors, payload };
}

/** Mask an API key like the center API: "****" plus the last 4 characters. */
export function maskApiKey(apiKey) {
  const text = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (!text) return '';
  if (text.length < 8) return '****';
  return `****${text.slice(-4)}`;
}

/**
 * Build the display model for the LLM settings response. Never exposes a
 * plaintext api_key and clearly states when AI features are unavailable while
 * the rest of the panel keeps working.
 */
export function formatLLMConfig(llm) {
  const raw = llm && typeof llm === 'object' ? llm : {};
  const baseUrl = typeof raw.base_url === 'string' ? raw.base_url.trim() : '';
  const model = typeof raw.model === 'string' ? raw.model.trim() : '';
  const timeoutNumber = Number(raw.timeout_seconds);
  const timeoutSeconds =
    Number.isFinite(timeoutNumber) && timeoutNumber > 0 ? Math.floor(timeoutNumber) : 0;
  const configured = raw.configured === true;

  let apiKeyDisplay = '未设置';
  if (typeof raw.api_key_masked === 'string' && raw.api_key_masked.trim() !== '') {
    apiKeyDisplay = raw.api_key_masked.trim();
  } else if (typeof raw.api_key === 'string' && raw.api_key.trim() !== '') {
    apiKeyDisplay = maskApiKey(raw.api_key);
  } else if (raw.api_key_configured === true) {
    apiKeyDisplay = '已配置（已掩码）';
  }
  const apiKeyConfigured = raw.api_key_configured === true || apiKeyDisplay !== '未设置';

  const provider = detectLLMProvider(baseUrl);
  const providerMeta = findLLMProvider(provider);
  const providerLabel = providerMeta ? providerMeta.label : provider;
  const isCustomProvider = provider === LLM_CUSTOM_PROVIDER;

  const missingFields = [];
  if (!baseUrl) missingFields.push('base_url');
  if (!model) missingFields.push('model');

  const statusLabel = configured ? '已配置' : '未配置';
  const statusTone = configured ? 'success' : 'warn';
  let notice;
  if (configured) {
    notice = 'LLM 已配置：使用 OpenAI 兼容 Chat Completions，AI 助手可正常使用。';
  } else {
    const missingText = missingFields.length ? `缺少 ${missingFields.join('、')}；` : '';
    notice = `尚未配置 LLM：${missingText}AI 助手接口将返回 503 LLM_NOT_CONFIGURED，但规则、封禁、事件、审计等其余功能不受影响。`;
  }

  return {
    configured,
    available: configured,
    statusLabel,
    statusTone,
    apiKeyConfigured,
    apiKeyDisplay,
    provider,
    providerLabel,
    isCustomProvider,
    baseUrl,
    baseUrlDisplay: baseUrl || '未设置',
    model,
    modelDisplay: model || '未设置',
    timeoutSeconds,
    timeoutDisplay: timeoutSeconds > 0 ? `${timeoutSeconds} 秒` : '—',
    missingFields,
    notice,
  };
}

