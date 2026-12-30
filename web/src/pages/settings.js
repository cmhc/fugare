import { api, formatApiError } from '../api.js';
import { createEnrollmentTokensCard } from '../components/enrollmentTokens.js';
import { buildGeneralCard } from '../components/settingsGeneralCard.js';
import { buildLLMCard } from '../components/settingsLlmCard.js';
import { buildPasswordCard } from '../components/settingsPasswordCard.js';
import { createPanelUpdateCenter } from '../components/updateCenter.js';
import { createUpdateCard } from '../components/updateCard.js';
import { clear, errorBox, h } from '../lib/dom.js';
import { PAGE_ACTION_CAPABILITIES } from '../lib/pageActions.js';
import { validateForPage } from '../lib/pageBridge.js';

export const title = '设置';
export const ASSISTANT_CAPABILITIES = PAGE_ACTION_CAPABILITIES.settings;

export function render(container, ctx) {
  const settingsSlot = h('div', { class: 'stack' });
  const llmSlot = h('div', {});

  let currentSettings = null;
  let settingsLoaded = false;
  let settingsFailed = false;
  let generalStateReader = null;
  let llmStateReader = null;
  let llmApplyForm = null;
  let settingsReady = Promise.resolve();
  let loadSeq = 0;
  let renderToken = 0;

  const isActive = () => !ctx || typeof ctx.isCurrent !== 'function' || ctx.isCurrent();
  const updates = ctx && ctx.updates ? ctx.updates : createPanelUpdateCenter();
  const updateCard = createUpdateCard({ updates, isActive });

  async function executeAssistantAction(action, params, context = {}) {
    const validated = validateForPage('settings', ASSISTANT_CAPABILITIES, action, params, context);
    if (!validated.ok) return { ok: false, error: validated.error };
    if (action !== 'prefill_llm') {
      return { ok: false, error: `当前页面 settings 不支持动作 ${String(action || '')}` };
    }
    if (!settingsLoaded || typeof llmApplyForm !== 'function') {
      await settingsReady;
    }
    if (!settingsLoaded || typeof llmApplyForm !== 'function') {
      return { ok: false, error: 'LLM 配置表单尚未加载' };
    }
    try {
      llmApplyForm(validated.params);
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        error: `预填 LLM 配置失败：${err && err.message ? err.message : String(err || '未知错误')}`,
      };
    }
  }

  if (ctx && typeof ctx.registerAssistantPage === 'function') {
    ctx.registerAssistantPage({
      key: 'settings',
      getState: () => {
        let general = {};
        let llm = {};
        try {
          if (typeof generalStateReader === 'function') general = generalStateReader() || {};
        } catch {
          general = {};
        }
        try {
          if (typeof llmStateReader === 'function') llm = llmStateReader() || {};
        } catch {
          llm = {};
        }
        return {
          loaded: settingsLoaded,
          load_failed: settingsFailed,
          general,
          llm,
        };
      },
      capabilities: ASSISTANT_CAPABILITIES,
      executeAction: executeAssistantAction,
    });
  }

  function renderLLMSection(settings, flashMessage, token) {
    clear(llmSlot).appendChild(
      buildLLMCard(settings, {
        flashMessage,
        isActive,
        onStateReader: (reader) => {
          llmStateReader = reader;
        },
        onApplyForm: (apply) => {
          llmApplyForm = apply;
        },
        onUpdated(updated, message) {
          currentSettings = updated && typeof updated === 'object' ? updated : currentSettings;
          if (!settingsLoaded || token !== renderToken) {
            loadSettings();
            return;
          }
          loadSeq += 1;
          renderLLMSection(currentSettings, message, token);
        },
      }),
    );
  }

  function renderSettings(settings) {
    const token = ++renderToken;
    clear(settingsSlot).appendChild(
      h(
        'div',
        { class: 'stack' },
        buildGeneralCard(settings, {
          onStateReader: (reader) => {
            generalStateReader = reader;
          },
          onSaved(updated) {
            currentSettings = { ...(currentSettings || {}), ...updated };
            if (!settingsLoaded || token !== renderToken) {
              loadSettings();
            }
          },
        }),
        llmSlot,
      ),
    );
    renderLLMSection(settings, undefined, token);
  }

  async function loadSettings() {
    const seq = ++loadSeq;
    renderToken += 1;
    settingsLoaded = false;
    settingsFailed = false;
    generalStateReader = null;
    llmStateReader = null;
    llmApplyForm = null;
    let settleSettingsReady;
    settingsReady = new Promise((resolve) => {
      settleSettingsReady = resolve;
    });
    clear(settingsSlot).appendChild(h('div', { class: 'card' }, h('p', { class: 'muted' }, '正在加载设置…')));
    try {
      const settings = await api.get('/api/settings');
      if (seq !== loadSeq || !isActive()) {
        settleSettingsReady();
        return;
      }
      currentSettings = settings && typeof settings === 'object' ? settings : {};
      settingsLoaded = true;
      settingsFailed = false;
      renderSettings(currentSettings);
      settleSettingsReady();
    } catch (err) {
      if (seq !== loadSeq || !isActive()) {
        settleSettingsReady();
        return;
      }
      settingsFailed = true;
      clear(settingsSlot).appendChild(
        h('div', { class: 'card' }, errorBox(formatApiError(err), { onRetry: () => loadSettings() })),
      );
      settleSettingsReady();
    }
  }

  const passwordCard = buildPasswordCard({ isActive, ctx });

  // --- Enrollment token card ---

  const { element: tokensCard, loadTokens } = createEnrollmentTokensCard({
    isActive,
    title: '注册 Token 与安装命令',
    description:
      '一次性注册 token 默认 24 小时有效，仅存哈希；创建后明文与完整安装命令只显示一次，用于在 Linux 主机上接入 agent。',
    issuedTitle: '一次性注册 Token 与安装命令',
    issuedCommandLabel: '完整安装命令（在目标 Linux 主机以 root 执行）',
    issuedHint:
      '命令通过 center 的 /install.sh 下载对应架构 agent 并注册；若尚未构建下载产物会返回 404 DOWNLOAD_NOT_BUILT，请先在 center 侧执行 make center。',
  });

  container.appendChild(
    h(
      'div',
      { class: 'page' },
      h(
        'header',
        { class: 'page-header' },
        h(
          'div',
          {},
          h('h1', { class: 'page-title' }, '设置'),
          h('p', { class: 'page-subtitle muted' }, '保留天数、全局白名单、LLM 配置、系统更新、管理员密码与注册 Token / 安装命令'),
        ),
        h(
          'div',
          { class: 'actions' },
          h(
            'button',
            {
              class: 'btn',
              type: 'button',
              onClick: () => {
                loadSettings();
                loadTokens();
                updateCard.refresh(true);
              },
            },
            '全部刷新',
          ),
        ),
      ),
      h('div', { class: 'stack' }, settingsSlot, updateCard.element, passwordCard, tokensCard),
    ),
  );

  loadSettings();
  loadTokens();
  updateCard.refresh(false);
}
