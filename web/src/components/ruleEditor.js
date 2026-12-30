// Rule create/edit form. Owns the form fields, condition rows, preset
// templates, validation and save request. Page state and callbacks stay in
// pages/rules.js and arrive through explicit parameters.

import { api, formatApiError } from '../api.js';
import { clear, errorBox, h, setBusy } from '../lib/dom.js';
import {
  RULE_OPERATORS,
  RULE_PARSERS,
  RULE_SCOPES,
  createEmptyCondition,
  createEmptyRuleForm,
  parserFieldOptions,
  presetRuleToForm,
  presetRules,
  ruleToForm,
  validateRuleForm,
} from '../lib/rules.js';
import { optionElement } from './rulesViews.js';

/**
 * Create the rule editor form.
 *
 * @param {{
 *   isEdit: boolean,
 *   rule: object | null,
 *   isActive?: () => boolean,
 *   onSaved?: (result: { saved: object | null, payload: object, savedName: string, isEdit: boolean }) => unknown,
 *   onCancel?: () => void,
 * }} input
 * @returns {{
 *   element: HTMLElement,
 *   fill: (nextState: object) => void,
 *   read: () => object,
 * }}
 */
export function createRuleEditor({
  isEdit = false,
  rule = null,
  isActive = () => true,
  onSaved,
  onCancel,
} = {}) {
  const editing = Boolean(isEdit);
  const sourceRule = rule && typeof rule === 'object' ? rule : {};
  const ruleId = editing ? sourceRule.id : '';
  const formState = editing ? ruleToForm(sourceRule) : createEmptyRuleForm();

  const nameInput = h('input', {
    class: 'input',
    id: 'rule-name',
    type: 'text',
    value: formState.name,
    placeholder: '例如：SSH 暴力破解封禁',
    maxlength: '200',
  });
  const parserSelect = h(
    'select',
    { class: 'input', id: 'rule-parser' },
    RULE_PARSERS.map((item) => optionElement(item.value, item.label, item.value === formState.parser)),
  );
  const scopeSelect = h(
    'select',
    { class: 'input', id: 'rule-scope' },
    RULE_SCOPES.map((item) => optionElement(item.value, item.label, item.value === formState.scope)),
  );
  const enabledInput = h('input', { type: 'checkbox', id: 'rule-enabled', checked: formState.enabled !== false });
  const thresholdInput = h('input', {
    class: 'input',
    id: 'rule-threshold',
    type: 'number',
    min: '1',
    step: '1',
    value: formState.threshold,
  });
  const windowInput = h('input', {
    class: 'input',
    id: 'rule-window',
    type: 'number',
    min: '1',
    step: '1',
    value: formState.window_seconds,
  });
  const banInput = h('input', {
    class: 'input',
    id: 'rule-ban',
    type: 'number',
    min: '1',
    step: '1',
    value: formState.ban_seconds,
  });
  const maxBansInput = h('input', {
    class: 'input',
    id: 'rule-max-bans',
    type: 'number',
    min: '1',
    step: '1',
    value: formState.max_bans_per_minute,
  });

  const fieldDatalist = h('datalist', { id: 'rule-condition-fields' });
  function updateFieldOptions() {
    clear(fieldDatalist);
    for (const field of parserFieldOptions(parserSelect.value)) {
      fieldDatalist.appendChild(h('option', { value: field }));
    }
  }
  parserSelect.addEventListener('change', updateFieldOptions);
  updateFieldOptions();

  const conditionsList = h('div', { class: 'conditions-list' });
  const conditionRows = [];

  function updateRemoveButtons() {
    const onlyOne = conditionRows.length <= 1;
    for (const row of conditionRows) row.removeButton.disabled = onlyOne;
  }

  function addConditionRow(condition) {
    const initial = condition || createEmptyCondition();
    const fieldInput = h('input', {
      class: 'input',
      type: 'text',
      list: 'rule-condition-fields',
      value: initial.field != null ? String(initial.field) : '',
      placeholder: '字段，如 result',
      'aria-label': '条件字段',
    });
    const operatorSelect = h(
      'select',
      { class: 'input', 'aria-label': '条件操作符' },
      RULE_OPERATORS.map((item) => optionElement(item.value, item.label, item.value === (initial.operator || 'eq'))),
    );
    const valueInput = h('input', {
      class: 'input',
      type: 'text',
      value: initial.value != null ? String(initial.value) : '',
      placeholder: operatorSelect.value === 'in' ? '多个值用逗号分隔，如 root,admin' : '值，如 failed',
      'aria-label': '条件值',
    });
    operatorSelect.addEventListener('change', () => {
      valueInput.placeholder = operatorSelect.value === 'in' ? '多个值用逗号分隔，如 root,admin' : '值，如 failed';
    });
    const removeButton = h('button', { class: 'btn btn-small btn-danger', type: 'button' }, '删除');
    const rowElement = h('div', { class: 'condition-row' }, fieldInput, operatorSelect, valueInput, removeButton);
    const row = { fieldInput, operatorSelect, valueInput, removeButton, element: rowElement };
    removeButton.addEventListener('click', () => {
      const index = conditionRows.indexOf(row);
      if (index >= 0) conditionRows.splice(index, 1);
      rowElement.remove();
      updateRemoveButtons();
    });
    conditionRows.push(row);
    conditionsList.appendChild(rowElement);
    updateRemoveButtons();
    return row;
  }

  for (const condition of formState.conditions) addConditionRow(condition);

  function applyFormState(nextState) {
    nameInput.value = nextState.name;
    enabledInput.checked = nextState.enabled !== false;
    parserSelect.value = nextState.parser;
    scopeSelect.value = nextState.scope;
    thresholdInput.value = nextState.threshold;
    windowInput.value = nextState.window_seconds;
    banInput.value = nextState.ban_seconds;
    maxBansInput.value = nextState.max_bans_per_minute;
    updateFieldOptions();
    conditionRows.length = 0;
    clear(conditionsList);
    for (const condition of nextState.conditions) addConditionRow(condition);
  }

  let presetField = null;
  if (!editing) {
    const presetSelect = h(
      'select',
      { class: 'input', id: 'rule-preset' },
      [
        optionElement('', '不使用模板，手动填写', true),
        ...presetRules.map((preset) => optionElement(preset.key, preset.name, false)),
      ],
    );
    presetSelect.addEventListener('change', () => {
      if (!presetSelect.value) return;
      applyFormState(presetRuleToForm(presetSelect.value));
    });
    presetField = h(
      'div',
      { class: 'field field-span-2' },
      h('label', { for: 'rule-preset' }, '常用模板'),
      presetSelect,
      h('p', { class: 'form-hint' }, '选择内置模板会填充下方字段和条件，仍可修改后再创建'),
    );
  }

  function collectForm() {
    return {
      name: nameInput.value,
      enabled: enabledInput.checked,
      parser: parserSelect.value,
      conditions: conditionRows.map((row) => ({
        field: row.fieldInput.value,
        operator: row.operatorSelect.value,
        value: row.valueInput.value,
      })),
      threshold: thresholdInput.value,
      window_seconds: windowInput.value,
      ban_seconds: banInput.value,
      scope: scopeSelect.value,
      max_bans_per_minute: maxBansInput.value,
    };
  }

  function read() {
    const form = collectForm();
    return {
      mode: editing ? 'edit' : 'create',
      rule_id: ruleId || '',
      name: form.name,
      enabled: form.enabled,
      parser: form.parser,
      scope: form.scope,
      threshold: form.threshold,
      window_seconds: form.window_seconds,
      ban_seconds: form.ban_seconds,
      max_bans_per_minute: form.max_bans_per_minute,
      conditions: form.conditions.slice(0, 16),
    };
  }

  const errorSlot = h('div', { class: 'form-error-slot' });
  const saveButton = h('button', { class: 'btn btn-primary', type: 'submit' }, editing ? '保存修改' : '创建规则');
  const cancelButton = h('button', { class: 'btn', type: 'button' }, '取消');
  cancelButton.addEventListener('click', () => {
    if (typeof onCancel === 'function') onCancel();
  });

  const form = h(
    'form',
    {
      class: 'stack',
      onSubmit: async (event) => {
        event.preventDefault();
        clear(errorSlot);
        const validation = validateRuleForm(collectForm());
        if (!validation.ok) {
          errorSlot.replaceChildren(errorBox(validation.errors.map((item) => item.message).join('；')));
          return;
        }
        const editingId = editing ? ruleId : null;
        setBusy(saveButton, true, '保存中…');
        try {
          let saved;
          if (editing) {
            const payload = { ...validation.payload };
            if (sourceRule.version !== undefined && sourceRule.version !== null) payload.expected_version = sourceRule.version;
            saved = await api.put(`/api/rules/${encodeURIComponent(editingId)}`, payload);
          } else {
            saved = await api.post('/api/rules', validation.payload);
          }
          if (!isActive()) return;
          const savedName = (saved && saved.name) || validation.payload.name;
          if (typeof onSaved === 'function') {
            await onSaved({ saved, payload: validation.payload, savedName, isEdit: editing });
          }
        } catch (err) {
          if (!isActive()) return;
          errorSlot.replaceChildren(errorBox(formatApiError(err)));
          setBusy(saveButton, false);
        }
      },
    },
    h(
      'div',
      { class: 'form-grid' },
      presetField,
      h('div', { class: 'field field-span-2' }, h('label', { for: 'rule-name' }, '名称'), nameInput),
      h('div', { class: 'field' }, h('label', { for: 'rule-parser' }, 'Parser'), parserSelect),
      h('div', { class: 'field' }, h('label', { for: 'rule-scope' }, '作用域 scope'), scopeSelect),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'rule-threshold' }, '阈值 threshold'),
        thresholdInput,
        h('p', { class: 'form-hint' }, '统计窗口内命中达到该次数后触发封禁'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'rule-window' }, '窗口 window_seconds（秒）'),
        windowInput,
        h('p', { class: 'form-hint' }, '按 IP 统计命中次数的滑动窗口秒数'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'rule-ban' }, '封禁时长 ban_seconds（秒）'),
        banInput,
        h('p', { class: 'form-hint' }, '每次封禁的持续秒数，如 3600 表示 1 小时'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'rule-max-bans' }, '熔断阈值 max_bans_per_minute'),
        maxBansInput,
        h('p', { class: 'form-hint' }, '单规则 60 秒内封禁数超过该值时自动暂停并上报'),
      ),
      h(
        'div',
        { class: 'field field-span-2' },
        h('label', { class: 'inline-check', for: 'rule-enabled' }, enabledInput, '启用该规则'),
      ),
    ),
    h(
      'div',
      { class: 'field' },
      h(
        'div',
        { class: 'section-head' },
        h('span', { class: 'field-label' }, '匹配条件 conditions（全部满足才计入命中）'),
        h('button', { class: 'btn btn-small', type: 'button', onClick: () => addConditionRow() }, '+ 添加条件'),
      ),
      fieldDatalist,
      conditionsList,
      h('p', { class: 'form-hint' }, '字段可从当前 parser 提取出的字段中选择或直接输入；in 的值用逗号分隔多个值。'),
    ),
    errorSlot,
    h('div', { class: 'form-actions' }, cancelButton, saveButton),
  );

  const element = h(
    'section',
    { class: 'card' },
    h(
      'div',
      { class: 'card-header' },
      h(
        'h2',
        { class: 'card-title' },
        editing ? `编辑规则 · ${sourceRule.name || ruleId}` : '新建规则',
        editing && sourceRule.version !== undefined ? h('span', { class: 'muted small' }, ` (v${sourceRule.version})`) : null,
      ),
    ),
    form,
  );

  return { element, fill: applyFormState, read };
}
