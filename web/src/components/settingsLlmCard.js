// "LLM 配置" settings card: provider/model editing, model list fetch,
// API key rotation/clear and inline validation/error feedback.

import { api, formatApiError } from '../api.js';
import { badge, clear, errorBox, h, setBusy } from '../lib/dom.js';
import {
  findLLMProvider,
  formatLLMConfig,
  LLM_PROVIDERS,
  resolveLLMBaseUrl,
  validateLLMForm,
  validateLLMModelsRequest,
} from '../lib/llm.js';

function detailItem(label, value) {
  return h('div', { class: 'detail-item' }, h('dt', { class: 'detail-label muted' }, label), h('dd', { class: 'detail-value' }, value));
}

export function buildLLMCard(settings, { flashMessage, isActive, onUpdated, onStateReader, onApplyForm }) {
  const llm = settings && settings.llm && typeof settings.llm === 'object' ? settings.llm : {};
  const view = formatLLMConfig(llm);
  const savedBaseUrl = String(view.baseUrl || '').trim().replace(/\/+$/, '');
  const savedKeyConfigured = view.apiKeyConfigured === true;

  const providerSelect = h(
    'select',
    { class: 'input', id: 'llm-provider', name: 'llm_provider' },
    LLM_PROVIDERS.map((item) =>
      h('option', { value: item.value, selected: item.value === view.provider }, item.label),
    ),
  );
  const providerHint = h('p', { class: 'form-hint' });

  const baseUrlInput = h('input', {
    class: 'input',
    id: 'llm-base-url',
    type: 'text',
    value: view.baseUrl,
    placeholder: 'https://api.example.com/v1 或 http://127.0.0.1:11434/v1',
    autocomplete: 'off',
  });
  const baseUrlField = h(
    'div',
    { class: 'field field-span-2', id: 'llm-base-url-field' },
    h('label', { for: 'llm-base-url' }, 'Base URL（OpenAI 兼容 /v1 地址）'),
    baseUrlInput,
    h(
      'p',
      { class: 'form-hint' },
      '仅自定义服务商需要填写 Base URL；内置服务商自动使用默认地址。',
    ),
  );

  const modelInput = h('input', {
    class: 'input',
    id: 'llm-model',
    type: 'text',
    value: view.model,
    placeholder: '例如 gpt-4o-mini / deepseek-chat / llama3.1',
    autocomplete: 'off',
  });
  const modelSelect = h('select', {
    class: 'input',
    id: 'llm-model-select',
    'aria-label': '可用模型列表',
    hidden: true,
  });
  const fetchModelsButton = h('button', { class: 'btn', type: 'button' }, '获取模型');
  const modelMessageSlot = h('div', { class: 'form-error-slot' });
  const timeoutInput = h('input', {
    class: 'input',
    id: 'llm-timeout',
    type: 'number',
    min: '1',
    max: '600',
    step: '1',
    value: String(view.timeoutSeconds || 30),
  });
  const apiKeyInput = h('input', {
    class: 'input',
    id: 'llm-api-key',
    type: 'password',
    value: '',
    autocomplete: 'new-password',
    placeholder: view.apiKeyConfigured ? '留空表示保持不变' : '未设置；Ollama 等本地服务可留空',
  });
  const apiKeyHint = h('p', { class: 'form-hint' });
  const messageSlot = h('div', { class: 'form-error-slot' });
  if (flashMessage) {
    messageSlot.appendChild(h('div', { class: 'notice notice-success', role: 'status' }, flashMessage));
  }
  const saveButton = h('button', { class: 'btn btn-primary', type: 'submit' }, '保存 LLM 配置');
  let modelFetchSeq = 0;

  function syncProviderUI() {
    const meta = findLLMProvider(providerSelect.value) || findLLMProvider('custom');
    const isCustom = meta.value === 'custom';
    baseUrlField.hidden = !isCustom;
    if (isCustom) {
      providerHint.textContent = '自定义服务商需要手动填写 Base URL（OpenAI 兼容地址，通常以 /v1 结尾）。';
    } else {
      const ollamaNote = meta.value === 'ollama' ? '；本地 Ollama 通常无需 API Key' : '';
      providerHint.textContent = `Base URL 自动使用 ${meta.label} 默认地址：${meta.baseUrl}${ollamaNote}。`;
    }
  }

  function needsFreshAPIKey() {
    if (!savedKeyConfigured) return false;
    const selectedBaseUrl = resolveLLMBaseUrl(providerSelect.value, baseUrlInput.value)
      .trim()
      .replace(/\/+$/, '');
    return selectedBaseUrl === '' || selectedBaseUrl !== savedBaseUrl;
  }

  function syncAPIKeyUI() {
    const fresh = needsFreshAPIKey();
    let placeholder;
    if (!savedKeyConfigured) {
      placeholder = '未设置；Ollama 等本地服务可留空';
    } else if (fresh) {
      placeholder = '已切换服务商或 Base URL，请重新输入 API Key';
    } else {
      placeholder = '留空表示保持不变';
    }
    apiKeyInput.setAttribute('placeholder', placeholder);
    if (!savedKeyConfigured) {
      apiKeyHint.textContent =
        '尚未设置 API Key；留空保存表示不写入，获取模型时会使用此输入框中的 Key。服务端永不回显 api_key 明文。';
    } else if (fresh) {
      apiKeyHint.textContent = `当前 API Key：${view.apiKeyDisplay}。已切换服务商或修改 Base URL，获取模型时不会复用已保存的 Key，请重新输入 API Key。`;
    } else {
      apiKeyHint.textContent = `当前 API Key：${view.apiKeyDisplay}。留空保存或获取模型表示保持使用已保存的 Key；服务端永不回显 api_key 明文。`;
    }
  }

  function resetFetchedModels() {
    modelFetchSeq += 1;
    modelSelect.replaceChildren(h('option', { value: '' }, '选择模型'));
    modelSelect.hidden = true;
    clear(modelMessageSlot);
    setBusy(fetchModelsButton, false);
  }

  syncProviderUI();
  syncAPIKeyUI();

  if (typeof onStateReader === 'function') {
    onStateReader(() => ({
      provider: providerSelect.value,
      base_url: baseUrlInput.value,
      model: modelInput.value,
      timeout_seconds: timeoutInput.value,
      key_configured: savedKeyConfigured,
      key_input_present: apiKeyInput.value.trim() !== '',
    }));
  }
  if (typeof onApplyForm === 'function') {
    onApplyForm((params) => {
      providerSelect.value = params.provider;
      baseUrlInput.value = params.base_url || '';
      modelInput.value = params.model || '';
      timeoutInput.value = String(params.timeout_seconds);
      clear(messageSlot);
      syncProviderUI();
      syncAPIKeyUI();
      resetFetchedModels();
    });
  }

  providerSelect.addEventListener('change', () => {
    syncProviderUI();
    syncAPIKeyUI();
    resetFetchedModels();
  });
  baseUrlInput.addEventListener('input', () => {
    syncAPIKeyUI();
    resetFetchedModels();
  });
  modelSelect.addEventListener('change', () => {
    if (modelSelect.value) modelInput.value = modelSelect.value;
  });
  fetchModelsButton.addEventListener('click', async () => {
    clear(modelMessageSlot);
    const request = validateLLMModelsRequest({
      provider: providerSelect.value,
      base_url: baseUrlInput.value,
      api_key: apiKeyInput.value,
    });
    if (!request.ok) {
      modelSelect.hidden = true;
      modelMessageSlot.replaceChildren(
        errorBox(request.errors.map((item) => item.message).join('；')),
      );
      return;
    }
    if (needsFreshAPIKey() && apiKeyInput.value.trim() === '') {
      modelSelect.hidden = true;
      modelMessageSlot.replaceChildren(
        errorBox('已切换服务商或修改 Base URL，请重新输入 API Key 后再获取模型。'),
      );
      return;
    }
    const fetchSeq = ++modelFetchSeq;
    const fetchProvider = providerSelect.value;
    const fetchBaseUrl = baseUrlInput.value;
    setBusy(fetchModelsButton, true, '获取中…');
    try {
      const result = await api.post('/api/settings/llm/models', request.payload);
      if (!isActive() || fetchSeq !== modelFetchSeq ||
          providerSelect.value !== fetchProvider || baseUrlInput.value !== fetchBaseUrl) {
        return;
      }
      const models = Array.isArray(result && result.models)
        ? result.models.filter((item) => typeof item === 'string' && item.trim() !== '')
        : [];
      if (!models.length) {
        modelSelect.hidden = true;
        modelMessageSlot.replaceChildren(
          h(
            'div',
            { class: 'notice notice-warn', role: 'status' },
            '服务商未返回可用模型，请手动填写 Model 或检查 API Key。',
          ),
        );
        return;
      }
      modelSelect.replaceChildren(
        h('option', { value: '' }, `从 ${models.length} 个模型中选择`),
        ...models.map((id) => h('option', { value: id }, id)),
      );
      modelSelect.hidden = false;
      const currentModel = modelInput.value.trim();
      if (models.includes(currentModel)) modelSelect.value = currentModel;
      modelMessageSlot.replaceChildren(
        h('div', { class: 'notice notice-success', role: 'status' }, `已获取 ${models.length} 个模型`),
      );
    } catch (err) {
      if (!isActive() || fetchSeq !== modelFetchSeq ||
          providerSelect.value !== fetchProvider || baseUrlInput.value !== fetchBaseUrl) {
        return;
      }
      modelSelect.hidden = true;
      modelMessageSlot.replaceChildren(errorBox(formatApiError(err)));
    } finally {
      if (fetchSeq === modelFetchSeq) setBusy(fetchModelsButton, false);
    }
  });

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (event) => {
        event.preventDefault();
        clear(messageSlot);
        const validation = validateLLMForm({
          provider: providerSelect.value,
          base_url: baseUrlInput.value,
          model: modelInput.value,
          timeout_seconds: timeoutInput.value,
          api_key: apiKeyInput.value,
        });
        if (!validation.ok) {
          messageSlot.replaceChildren(errorBox(validation.errors.map((item) => item.message).join('；')));
          return;
        }
        if (needsFreshAPIKey() && apiKeyInput.value.trim() === '') {
          messageSlot.replaceChildren(
            errorBox('已切换服务商或修改 Base URL，请重新输入 API Key 后再保存；或先清除已保存的 API Key。'),
          );
          return;
        }
        setBusy(saveButton, true, '保存中…');
        try {
          const updated = await api.put('/api/settings', { llm: validation.payload });
          if (!isActive()) return;
          onUpdated(updated, 'LLM 配置已保存');
        } catch (err) {
          if (!isActive()) return;
          messageSlot.replaceChildren(errorBox(formatApiError(err)));
          setBusy(saveButton, false);
        }
      },
    },
    h(
      'div',
      { class: 'form-grid' },
      h(
        'div',
        { class: 'field field-span-2' },
        h('label', { for: 'llm-provider' }, '服务商'),
        providerSelect,
        providerHint,
      ),
      baseUrlField,
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'llm-model' }, 'Model'),
        h('div', { class: 'code-row' }, modelInput, fetchModelsButton),
        modelSelect,
        modelMessageSlot,
        h(
          'p',
          { class: 'form-hint' },
          '可点击“获取模型”从服务商拉取可用列表后选择，也可手动填写 Chat Completions 模型名。',
        ),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'llm-timeout' }, '超时 timeout_seconds（秒）'),
        timeoutInput,
        h('p', { class: 'form-hint' }, '范围 1–600 秒。'),
      ),
      h(
        'div',
        { class: 'field field-span-2' },
        h('label', { for: 'llm-api-key' }, 'API Key'),
        h('div', { class: 'code-row' }, apiKeyInput),
        apiKeyHint,
      ),
    ),
    messageSlot,
    h(
      'div',
      { class: 'form-actions' },
      view.apiKeyConfigured
        ? h(
            'button',
            {
              class: 'btn btn-danger',
              type: 'button',
              onClick: async (event) => {
                const button = event.currentTarget;
                if (
                  typeof window !== 'undefined' &&
                  typeof window.confirm === 'function' &&
                  !window.confirm('确定清除已保存的 LLM API Key？清除后需重新配置密钥或改用无密钥服务。')
                ) {
                  return;
                }
                clear(messageSlot);
                setBusy(button, true, '清除中…');
                try {
                  const updated = await api.put('/api/settings', { clear_api_key: true });
                  if (!isActive()) return;
                  onUpdated(updated, '已清除 LLM API Key');
                } catch (err) {
                  if (!isActive()) return;
                  messageSlot.replaceChildren(errorBox(formatApiError(err)));
                  setBusy(button, false);
                }
              },
            },
            '清除 API Key',
          )
        : null,
      saveButton,
    ),
  );

  return h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, 'LLM 配置'),
      badge(view.statusLabel, view.statusTone),
    ),
    h('div', { class: view.configured ? 'notice' : 'notice notice-warn', role: view.configured ? undefined : 'note' }, view.notice),
    h(
      'dl',
      { class: 'detail-grid llm-status-grid' },
      detailItem('状态', view.statusLabel),
      detailItem('Base URL', h('span', { class: 'mono' }, view.baseUrlDisplay)),
      detailItem('Model', h('span', { class: 'mono' }, view.modelDisplay)),
      detailItem('超时', view.timeoutDisplay),
      detailItem('API Key', h('span', { class: 'mono' }, view.apiKeyDisplay)),
    ),
    h(
      'p',
      { class: 'form-hint llm-status-hint' },
      'API Key 仅写入不回显，页面只展示掩码（如 ****1234）；api_key 省略表示保持不变，也可使用 clear_api_key 清除。',
    ),
    form,
  );
}
