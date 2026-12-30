import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createRuleEditor } from '../src/components/ruleEditor.js';
import { buildInstallCommand, shellQuote } from '../src/lib/installCommand.js';
import {
  detectLLMProvider,
  findLLMProvider,
  formatLLMConfig,
  LLM_PROVIDERS,
  maskApiKey,
  resolveLLMBaseUrl,
  validateLLMForm,
  validateLLMModelsRequest,
} from '../src/lib/llm.js';
import {
  buildRulePayload,
  createEmptyCondition,
  createEmptyRuleForm,
  findPresetRule,
  formatCondition,
  parserFieldOptions,
  presetRuleToForm,
  presetRules,
  ruleToForm,
  summarizeConditions,
  validateRuleForm,
} from '../src/lib/rules.js';
import { validateRetentionDays } from '../src/lib/settings.js';
import {
  formatWhitelistText,
  isValidIP,
  isValidIPOrCIDR,
  isValidIPv4,
  isValidIPv6,
  parseWhitelistText,
} from '../src/lib/whitelist.js';
import {
  FakeElement,
  FakeNode,
  byId as rulesById,
  closestForm as rulesClosestForm,
  createFakeDocument,
  fakeResponse as rulesFakeResponse,
  findButton as rulesFindButton,
  flushPromises as rulesFlushPromises,
  installGlobals,
} from './helpers/fakeDom.mjs';

function validRuleForm(overrides = {}) {
  return {
    name: ' SSH 暴力破解 ',
    enabled: true,
    parser: 'sshd',
    conditions: [
      { field: ' result ', operator: 'eq', value: ' failed ' },
      { field: 'user', operator: 'in', value: ' root , admin ' },
    ],
    threshold: '10',
    window_seconds: 60,
    ban_seconds: '3600',
    scope: 'local',
    max_bans_per_minute: '30',
    ...overrides,
  };
}

function errorFields(result) {
  return result.errors.map((item) => item.field);
}

test('validateRuleForm builds the exact API payload shape', () => {
  const result = validateRuleForm(validRuleForm());
  assert.equal(result.ok, true);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.payload, {
    name: 'SSH 暴力破解',
    enabled: true,
    parser: 'sshd',
    conditions: [
      { field: 'result', operator: 'eq', value: 'failed' },
      { field: 'user', operator: 'in', value: 'root,admin' },
    ],
    threshold: 10,
    window_seconds: 60,
    ban_seconds: 3600,
    scope: 'local',
    max_bans_per_minute: 30,
  });
  assert.deepEqual(Object.keys(result.payload).sort(), [
    'ban_seconds',
    'conditions',
    'enabled',
    'max_bans_per_minute',
    'name',
    'parser',
    'scope',
    'threshold',
    'window_seconds',
  ]);
  assert.deepEqual(buildRulePayload(validRuleForm()), result.payload);
  assert.deepEqual(buildRulePayload(validRuleForm()), result.payload);
});

test('validateRuleForm covers invalid fields, boundaries, and in-list values', () => {
  const cases = [
    [{ name: '   ' }, 'name'],
    [{ parser: 'apache' }, 'parser'],
    [{ conditions: [] }, 'conditions'],
    [{ conditions: [{ field: '', operator: 'eq', value: 'x' }] }, 'conditions.0.field'],
    [{ conditions: [{ field: 'user', operator: 'like', value: 'x' }] }, 'conditions.0.operator'],
    [{ conditions: [{ field: 'user', operator: 'eq', value: '   ' }] }, 'conditions.0.value'],
    [{ conditions: [{ field: 'user', operator: 'in', value: 'root,,admin' }] }, 'conditions.0.value'],
    [{ conditions: [{ field: 'user', operator: 'in', value: 'root,  ,admin' }] }, 'conditions.0.value'],
    [{ threshold: 0 }, 'threshold'],
    [{ threshold: '-1' }, 'threshold'],
    [{ threshold: '1.5' }, 'threshold'],
    [{ threshold: 'abc' }, 'threshold'],
    [{ window_seconds: 0 }, 'window_seconds'],
    [{ ban_seconds: '0' }, 'ban_seconds'],
    [{ ban_seconds: '' }, 'ban_seconds'],
    [{ max_bans_per_minute: 0 }, 'max_bans_per_minute'],
    [{ scope: 'tenant' }, 'scope'],
  ];
  for (const [overrides, expectedField] of cases) {
    const result = validateRuleForm(validRuleForm(overrides));
    assert.equal(result.ok, false, `expected invalid for ${JSON.stringify(overrides)}`);
    assert.equal(result.payload, null);
    assert.ok(
      errorFields(result).includes(expectedField),
      `expected error field ${expectedField}, got ${JSON.stringify(errorFields(result))}`,
    );
  }

  const multiple = validateRuleForm(
    validRuleForm({
      name: '',
      parser: 'other',
      scope: 'global-only',
      conditions: [
        { field: '', operator: 'bad', value: '' },
        { field: 'user', operator: 'in', value: 'root,,admin' },
      ],
      threshold: 0,
      window_seconds: -1,
      ban_seconds: 'x',
      max_bans_per_minute: 0,
    }),
  );
  assert.equal(multiple.ok, false);
  assert.deepEqual(errorFields(multiple).sort(), [
    'ban_seconds',
    'conditions.0.field',
    'conditions.0.operator',
    'conditions.0.value',
    'conditions.1.value',
    'max_bans_per_minute',
    'name',
    'parser',
    'scope',
    'threshold',
    'window_seconds',
  ]);

  let thrown = null;
  try {
    buildRulePayload(validRuleForm({ name: '' }));
  } catch (err) {
    thrown = err;
  }
  assert.ok(thrown, 'expected buildRulePayload to throw');
  assert.equal(thrown.name, 'RuleValidationError');
  assert.match(thrown.message, /规则名称不能为空/);
  assert.ok(Array.isArray(thrown.errors));
  assert.equal(thrown.errors[0].field, 'name');
});

test('rule form preserves disabled state and round-trips API rules', () => {
  const disabled = validateRuleForm(validRuleForm({ enabled: false, conditions: [{ field: 'result', operator: 'ne', value: 'success' }] }));
  assert.equal(disabled.ok, true);
  assert.equal(disabled.payload.enabled, false);
  assert.deepEqual(disabled.payload.conditions, [{ field: 'result', operator: 'ne', value: 'success' }]);

  const defaultEnabled = validateRuleForm(validRuleForm({ enabled: undefined }));
  assert.equal(defaultEnabled.payload.enabled, true);

  const apiRule = {
    id: 'rule-1',
    name: 'SSH brute force',
    enabled: true,
    version: 3,
    parser: 'sshd',
    conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
    threshold: 5,
    window_seconds: 60,
    ban_seconds: 3600,
    scope: 'global',
    max_bans_per_minute: 20,
  };
  const form = ruleToForm(apiRule);
  assert.equal(form.name, 'SSH brute force');
  assert.equal(form.parser, 'sshd');
  assert.equal(form.scope, 'global');
  assert.equal(form.threshold, '5');
  assert.equal(form.conditions.length, 1);
  assert.deepEqual(validateRuleForm(form).payload, {
    name: apiRule.name,
    enabled: apiRule.enabled,
    parser: apiRule.parser,
    conditions: apiRule.conditions,
    threshold: apiRule.threshold,
    window_seconds: apiRule.window_seconds,
    ban_seconds: apiRule.ban_seconds,
    scope: apiRule.scope,
    max_bans_per_minute: apiRule.max_bans_per_minute,
  });

  const empty = createEmptyRuleForm();
  assert.equal(empty.enabled, true);
  assert.equal(empty.parser, 'sshd');
  assert.ok(Array.isArray(empty.conditions) && empty.conditions.length === 1);
  assert.deepEqual(createEmptyCondition({ field: 'user' }), { field: 'user', operator: 'eq', value: '' });
  const emptyValidation = validateRuleForm(empty);
  assert.equal(emptyValidation.ok, false);
  assert.ok(errorFields(emptyValidation).includes('conditions.0.field'));
  assert.ok(errorFields(emptyValidation).includes('conditions.0.value'));
});

test('presetRules exposes valid read-only built-in ban rule templates', () => {
  assert.ok(Array.isArray(presetRules) && presetRules.length > 0, 'presetRules should be non-empty');
  assert.equal(Object.isFrozen(presetRules), true);
  const keys = new Set();
  const parsers = new Set();
  for (const preset of presetRules) {
    assert.equal(typeof preset.key, 'string');
    assert.ok(preset.key.length > 0, 'preset key should be non-empty');
    assert.equal(keys.has(preset.key), false, `duplicate preset key ${preset.key}`);
    keys.add(preset.key);
    assert.equal(typeof preset.name, 'string');
    assert.ok(preset.name.trim().length > 0, `preset ${preset.key} should have a display name`);
    assert.equal(Object.isFrozen(preset), true, `preset ${preset.key} should be frozen`);
    assert.equal(Object.isFrozen(preset.conditions), true, `preset ${preset.key} conditions should be frozen`);

    const validation = validateRuleForm(preset);
    assert.equal(validation.ok, true, `preset ${preset.key} should validate: ${JSON.stringify(validation.errors)}`);
    parsers.add(preset.parser);

    const allowedFields = new Set(parserFieldOptions(preset.parser));
    assert.ok(preset.conditions.length > 0, `preset ${preset.key} should have conditions`);
    for (const condition of preset.conditions) {
      assert.ok(allowedFields.has(condition.field), `preset ${preset.key} uses unsupported field ${condition.field}`);
    }

    const form = presetRuleToForm(preset.key);
    assert.equal(form.name, preset.name);
    assert.equal(form.enabled, true);
    assert.equal(form.parser, preset.parser);
    assert.equal(form.scope, preset.scope);
    assert.equal(form.threshold, preset.threshold);
    assert.equal(form.window_seconds, preset.window_seconds);
    assert.equal(form.ban_seconds, preset.ban_seconds);
    assert.equal(form.max_bans_per_minute, preset.max_bans_per_minute);
    assert.deepEqual(form.conditions, preset.conditions);
    assert.equal(validateRuleForm(form).ok, true, `form from ${preset.key} should validate`);
  }
  assert.ok(parsers.has('sshd'), 'presets should cover sshd');
  assert.ok(parsers.has('nginx'), 'presets should cover nginx');
});

test('presetRuleToForm fills expected parser and conditions without sharing state', () => {
  const ssh = presetRuleToForm('ssh-brute-force');
  assert.equal(ssh.parser, 'sshd');
  assert.deepEqual(ssh.conditions, [{ field: 'result', operator: 'eq', value: 'failed' }]);
  assert.equal(ssh.threshold, '5');
  assert.equal(ssh.window_seconds, '60');
  assert.equal(ssh.ban_seconds, '3600');
  assert.equal(ssh.scope, 'local');

  const nginx = presetRuleToForm('nginx-sensitive-path');
  assert.equal(nginx.parser, 'nginx');
  assert.equal(nginx.conditions.length, 1);
  assert.equal(nginx.conditions[0].field, 'path');
  assert.equal(nginx.conditions[0].operator, 'in');
  assert.ok(nginx.conditions[0].value.split(',').includes('/.env'));

  const sshInvalid = presetRuleToForm('ssh-invalid-user');
  assert.equal(sshInvalid.parser, 'sshd');
  assert.ok(sshInvalid.conditions.some((item) => item.field === 'user' && item.operator === 'in'));
  const validation = validateRuleForm(sshInvalid);
  assert.equal(validation.ok, true);
  assert.ok(validation.payload.conditions.some((item) => item.field === 'user' && item.value.includes('root')));

  // Returned forms are mutable copies; the shared templates stay untouched.
  ssh.conditions[0].value = 'changed';
  ssh.name = 'changed';
  assert.notEqual(presetRuleToForm('ssh-brute-force').name, 'changed');
  assert.equal(presetRuleToForm('ssh-brute-force').conditions[0].value, 'failed');

  const fallback = presetRuleToForm('unknown-key');
  assert.equal(fallback.name, '');
  assert.equal(fallback.parser, 'sshd');
  assert.equal(fallback.conditions.length, 1);
  assert.equal(validateRuleForm(fallback).ok, false);
});

test('ssh-invalid-user preset matches normalized invalid_user results and skips failed', () => {
  // Normalized fields produced by internal/parser/sshd.go for real sshd log
  // lines: both "Failed ... for invalid user ..." and "Invalid user ..."
  // emit result=invalid_user (see internal/parser/parser.go), while an
  // ordinary failed login for a valid user emits result=failed.
  const matchConditions = (conditions, fields) =>
    conditions.every((condition) => {
      if (!Object.prototype.hasOwnProperty.call(fields, condition.field)) return false;
      const actual = fields[condition.field];
      if (condition.operator === 'eq') return actual === condition.value;
      if (condition.operator === 'ne') return actual !== condition.value;
      if (condition.operator === 'in') {
        return condition.value.split(',').map((item) => item.trim()).includes(actual);
      }
      return false;
    });

  const samples = [
    {
      line: 'Dec 21 01:02:03 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.20 port 51000 ssh2',
      fields: { src_ip: '203.0.113.20', user: 'admin', port: '51000', result: 'invalid_user' },
      expectedInvalidUser: true,
    },
    {
      line: 'Dec 21 01:02:03 web01 sshd[1234]: Invalid user root from 198.51.100.8 port 50000',
      fields: { src_ip: '198.51.100.8', user: 'root', port: '50000', result: 'invalid_user' },
      expectedInvalidUser: true,
    },
    {
      line: 'Dec 21 01:02:03 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 51234 ssh2',
      fields: { src_ip: '203.0.113.5', user: 'root', port: '51234', result: 'failed' },
      expectedInvalidUser: false,
    },
  ];

  const invalidUserPreset = findPresetRule('ssh-invalid-user');
  assert.ok(invalidUserPreset, 'ssh-invalid-user preset should exist');
  assert.deepEqual(invalidUserPreset.conditions, [
    { field: 'result', operator: 'eq', value: 'invalid_user' },
    { field: 'user', operator: 'in', value: 'root,admin,test,guest,oracle,postgres,ubuntu' },
  ]);

  const bruteForcePreset = findPresetRule('ssh-brute-force');
  assert.ok(bruteForcePreset, 'ssh-brute-force preset should exist');

  for (const sample of samples) {
    assert.equal(
      matchConditions(invalidUserPreset.conditions, sample.fields),
      sample.expectedInvalidUser,
      `ssh-invalid-user match for ${sample.line}`,
    );
    assert.equal(
      matchConditions(bruteForcePreset.conditions, sample.fields),
      sample.fields.result === 'failed',
      `ssh-brute-force match for ${sample.line}`,
    );
  }
});

test('formatCondition and summarizeConditions render condition summaries', () => {
  assert.equal(formatCondition({ field: 'result', operator: 'eq', value: 'failed' }), 'result eq failed');
  assert.equal(
    summarizeConditions([
      { field: 'result', operator: 'eq', value: 'failed' },
      { field: 'user', operator: 'in', value: 'root,admin' },
    ]),
    'result eq failed 且 user in root,admin',
  );
  assert.equal(formatCondition(null), '');
  assert.equal(summarizeConditions(null), '');
});

test('parseWhitelistText parses multiline IP/CIDR lists with comments and duplicates', () => {
  const text = [
    '# global whitelist',
    '',
    '  10.0.0.0/8  ',
    '203.0.113.5 # single host',
    '2001:db8::/32',
    '::1',
    '2001:db8::1',
    '203.0.113.5',
    '10.0.0.0/8',
    '\t# trailing comment',
  ].join('\n');
  const parsed = parseWhitelistText(text);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.errors, []);
  assert.deepEqual(parsed.entries, [
    '10.0.0.0/8',
    '203.0.113.5',
    '2001:db8::/32',
    '::1',
    '2001:db8::1',
  ]);

  assert.deepEqual(parseWhitelistText('').entries, []);
  assert.deepEqual(parseWhitelistText(null).entries, []);
  assert.equal(parseWhitelistText('   \n# only comment\n').ok, true);
  assert.equal(
    formatWhitelistText([' 10.0.0.0/8 ', '', '203.0.113.5', null]),
    '10.0.0.0/8\n203.0.113.5',
  );
  assert.equal(formatWhitelistText(null), '');
});

test('parseWhitelistText reports invalid lines with line numbers and keeps valid entries', () => {
  const text = [
    '300.1.1.1',
    '10.0.0.0/33',
    '2001:db8::/129',
    'fe80::1%eth0',
    'not-an-ip',
    '',
    '1.2.3.4/',
    '01.2.3.4',
    ':::',
    '1.2.3.4/24/24',
    '198.51.100.7',
  ].join('\n');
  const parsed = parseWhitelistText(text);
  assert.equal(parsed.ok, false);
  assert.deepEqual(parsed.entries, ['198.51.100.7']);
  assert.deepEqual(
    parsed.errors.map((item) => item.line),
    [1, 2, 3, 4, 5, 7, 8, 9, 10],
  );
  for (const item of parsed.errors) {
    assert.ok(item.message.includes(`第 ${item.line} 行无效`));
    assert.ok(item.value.length > 0);
  }
});

test('IP and CIDR validators cover IPv4, IPv6, prefixes, and malformed input', () => {
  for (const valid of [
    '0.0.0.0/0',
    '255.255.255.255/32',
    '10.0.0.1',
    '::',
    '::1',
    '2001:db8::1',
    '2001:db8::/32',
    '::ffff:192.0.2.128',
    '::192.0.2.1',
    '::/0',
    '2001:db8:0:0:0:0:192.0.2.1',
  ]) {
    assert.equal(isValidIPOrCIDR(valid), true, `${valid} should be valid`);
  }
  for (const invalid of [
    '',
    '256.0.0.1',
    '01.2.3.4',
    '1.2.3',
    '1.2.3.4.5',
    '10.0.0.0/33',
    '2001:db8::/129',
    'fe80::1%eth0',
    '1.2.3.4/',
    '/24',
    '1.2.3.4/24/1',
    'not-an-ip',
    ':::',
    '2001:db8:::1',
    '1:2:3:4:5:6:7:8:9',
    '1.2.3.4 5.6.7.8',
  ]) {
    assert.equal(isValidIPOrCIDR(invalid), false, `${invalid} should be invalid`);
  }
  assert.equal(isValidIPv4('192.0.2.1'), true);
  assert.equal(isValidIPv4('192.0.2.256'), false);
  assert.equal(isValidIPv6('2001:db8::'), true);
  assert.equal(isValidIPv6('2001:db8::1::2'), false);
  assert.equal(isValidIP('10.0.0.1'), true);
  assert.equal(isValidIP('10.0.0.0/8'), false);
  assert.equal(isValidIP('fe80::1%eth0'), false);
});

test('buildInstallCommand and shellQuote escape values for POSIX sh', () => {
  assert.equal(
    buildInstallCommand({
      install_script_url: 'https://center.example/install.sh',
      center_url: 'https://center.example',
      token: 'tok_abc123',
    }),
    "curl -fsSL 'https://center.example/install.sh' | sudo sh -s -- --center-url 'https://center.example' --token 'tok_abc123'",
  );

  assert.equal(shellQuote("a'b"), "'a'\\''b'");
  assert.equal(shellQuote(''), "''");
  assert.equal(shellQuote(null), "''");
  assert.equal(
    buildInstallCommand({
      install_script_url: "https://center.example/it's/install.sh",
      center_url: 'https://center.example',
      token: "tok'en",
    }),
    "curl -fsSL 'https://center.example/it'\\''s/install.sh' | sudo sh -s -- --center-url 'https://center.example' --token 'tok'\\''en'",
  );

  assert.equal(
    buildInstallCommand({ center_url: 'https://center.example/', token: 't1' }),
    "curl -fsSL 'https://center.example/install.sh' | sudo sh -s -- --center-url 'https://center.example/' --token 't1'",
  );
  assert.equal(
    buildInstallCommand({ install_script_url: 'https://c/install.sh', center_url: 'https://c', token: undefined }),
    "curl -fsSL 'https://c/install.sh' | sudo sh -s -- --center-url 'https://c' --token ''",
  );
});

test('LLM config display masks api keys and explains when AI is disabled', () => {
  const off = formatLLMConfig({
    base_url: '',
    model: '',
    timeout_seconds: 30,
    configured: false,
    api_key_configured: false,
    api_key_masked: '',
  });
  assert.equal(off.configured, false);
  assert.equal(off.available, false);
  assert.equal(off.statusLabel, '未配置');
  assert.equal(off.statusTone, 'warn');
  assert.equal(off.apiKeyConfigured, false);
  assert.equal(off.apiKeyDisplay, '未设置');
  assert.equal(off.baseUrlDisplay, '未设置');
  assert.equal(off.modelDisplay, '未设置');
  assert.equal(off.timeoutDisplay, '30 秒');
  assert.deepEqual(off.missingFields, ['base_url', 'model']);
  assert.match(off.notice, /LLM_NOT_CONFIGURED/);
  assert.match(off.notice, /其余功能不受影响/);

  const on = formatLLMConfig({
    base_url: 'https://api.example.com/v1',
    model: 'gpt-4o-mini',
    timeout_seconds: 45,
    configured: true,
    api_key_configured: true,
    api_key_masked: '****1234',
  });
  assert.equal(on.configured, true);
  assert.equal(on.available, true);
  assert.equal(on.statusLabel, '已配置');
  assert.equal(on.statusTone, 'success');
  assert.equal(on.apiKeyConfigured, true);
  assert.equal(on.apiKeyDisplay, '****1234');
  assert.equal(on.baseUrlDisplay, 'https://api.example.com/v1');
  assert.equal(on.modelDisplay, 'gpt-4o-mini');
  assert.equal(on.timeoutDisplay, '45 秒');
  assert.deepEqual(on.missingFields, []);
  assert.doesNotMatch(on.notice, /LLM_NOT_CONFIGURED/);

  const partialMissing = formatLLMConfig({ configured: false, timeout_seconds: 0 });
  assert.deepEqual(partialMissing.missingFields, ['base_url', 'model']);
  assert.equal(partialMissing.timeoutDisplay, '—');

  const fallback = formatLLMConfig({
    base_url: 'https://x/v1',
    model: 'm',
    timeout_seconds: 30,
    configured: true,
    api_key_configured: true,
    api_key_masked: '',
    api_key: 'sk-super-secret-abcd',
  });
  assert.equal(fallback.apiKeyDisplay, '****abcd');
  assert.ok(!fallback.apiKeyDisplay.includes('super-secret'));

  const flagOnly = formatLLMConfig({
    base_url: 'https://x/v1',
    model: 'm',
    configured: false,
    api_key_configured: true,
  });
  assert.equal(flagOnly.apiKeyDisplay, '已配置（已掩码）');
  assert.equal(flagOnly.apiKeyConfigured, true);

  assert.equal(formatLLMConfig(null).configured, false);
  assert.equal(formatLLMConfig(null).apiKeyDisplay, '未设置');
});

test('maskApiKey mirrors the center masking rule', () => {
  assert.equal(maskApiKey('sk-1234567890abcd'), '****abcd');
  assert.equal(maskApiKey('12345678'), '****5678');
  assert.equal(maskApiKey('short'), '****');
  assert.equal(maskApiKey('  '), '');
  assert.equal(maskApiKey(null), '');
});

test('validateLLMForm validates timeout, base URL, and omits blank api keys', () => {
  const blankKey = validateLLMForm({
    base_url: ' https://api.deepseek.com/v1 ',
    model: ' deepseek-chat ',
    timeout_seconds: '30',
    api_key: '   ',
  });
  assert.equal(blankKey.ok, true);
  assert.deepEqual(blankKey.payload, {
    base_url: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    timeout_seconds: 30,
  });
  assert.equal(Object.prototype.hasOwnProperty.call(blankKey.payload, 'api_key'), false);

  const withKey = validateLLMForm({
    base_url: 'http://127.0.0.1:11434/v1',
    model: 'llama3.1',
    timeout_seconds: 60,
    api_key: '  sk-secret  ',
  });
  assert.equal(withKey.ok, true);
  assert.equal(withKey.payload.api_key, 'sk-secret');

  for (const timeout of [0, 601, '0', '601', '1.5', 'abc', '']) {
    const result = validateLLMForm({ base_url: 'https://x/v1', model: 'm', timeout_seconds: timeout });
    assert.equal(result.ok, false, `timeout ${JSON.stringify(timeout)} should be invalid`);
    assert.equal(result.payload, null);
    assert.ok(errorFields(result).includes('timeout_seconds'));
  }
  for (const baseUrl of ['ftp://example.com/v1', 'api.example.com/v1', 'https://bad url/v1']) {
    const result = validateLLMForm({ base_url: baseUrl, model: 'm', timeout_seconds: 30 });
    assert.equal(result.ok, false, `${baseUrl} should be invalid`);
    assert.ok(errorFields(result).includes('base_url'));
  }
  const empty = validateLLMForm({ base_url: '', model: '', timeout_seconds: 30 });
  assert.equal(empty.ok, true);
  assert.deepEqual(empty.payload, { base_url: '', model: '', timeout_seconds: 30 });
});

test('LLM_PROVIDERS lists built-in providers with fixed URLs and custom', () => {
  const expected = [
    'openai',
    'deepseek',
    'openrouter',
    'siliconflow',
    'qwen',
    'zhipu',
    'moonshot',
    'opencode-go',
    'command-code',
    'ollama',
    'custom',
  ];
  assert.deepEqual(
    LLM_PROVIDERS.map((item) => item.value),
    expected,
  );
  const urls = new Set();
  for (const provider of LLM_PROVIDERS) {
    assert.ok(provider.label.trim().length > 0, `${provider.value} needs a label`);
    assert.equal(Object.isFrozen(provider), true);
    if (provider.value === 'custom') {
      assert.equal(provider.baseUrl, '');
    } else {
      assert.match(provider.baseUrl, /^https?:\/\/\S+$/i, `${provider.value} needs a fixed URL`);
      assert.equal(urls.has(provider.baseUrl), false, `duplicate baseUrl ${provider.baseUrl}`);
      urls.add(provider.baseUrl);
      assert.equal(findLLMProvider(provider.value), provider);
    }
  }
  assert.equal(findLLMProvider('unknown'), null);
  assert.equal(findLLMProvider(null), null);
  assert.equal(findLLMProvider(' deepseek ').baseUrl, 'https://api.deepseek.com/v1');
  assert.equal(findLLMProvider('opencode-go').baseUrl, 'https://opencode.ai/inference/go/openai/v1');
  assert.equal(findLLMProvider('command-code').baseUrl, 'https://api.commandcode.ai/provider/v1');
});

test('detectLLMProvider maps saved URLs to providers and keeps unknown URLs custom', () => {
  assert.equal(detectLLMProvider(''), 'openai');
  assert.equal(detectLLMProvider(null), 'openai');
  assert.equal(detectLLMProvider('https://api.openai.com/v1'), 'openai');
  assert.equal(detectLLMProvider('https://api.deepseek.com/v1/'), 'deepseek');
  assert.equal(detectLLMProvider(' https://openrouter.ai/api/v1 '), 'openrouter');
  assert.equal(detectLLMProvider('https://opencode.ai/inference/go/openai/v1'), 'opencode-go');
  assert.equal(detectLLMProvider('https://api.commandcode.ai/provider/v1/'), 'command-code');
  assert.equal(detectLLMProvider('http://127.0.0.1:11434/v1'), 'ollama');
  assert.equal(detectLLMProvider('https://llm.internal.example/v1'), 'custom');
  assert.equal(resolveLLMBaseUrl('deepseek', 'https://ignored.example/v1'), 'https://api.deepseek.com/v1');
  assert.equal(resolveLLMBaseUrl('custom', ' https://my.example/v1 '), 'https://my.example/v1');
  assert.equal(resolveLLMBaseUrl('unknown', ' https://my.example/v1 '), 'https://my.example/v1');
  assert.equal(resolveLLMBaseUrl('openai', ''), 'https://api.openai.com/v1');

  const deepseek = formatLLMConfig({
    base_url: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    timeout_seconds: 30,
    configured: true,
  });
  assert.equal(deepseek.provider, 'deepseek');
  assert.equal(deepseek.providerLabel, 'DeepSeek');
  assert.equal(deepseek.isCustomProvider, false);
  const custom = formatLLMConfig({
    base_url: 'https://my.example/v1',
    model: 'm',
    timeout_seconds: 30,
    configured: true,
  });
  assert.equal(custom.provider, 'custom');
  assert.equal(custom.providerLabel, '自定义');
  assert.equal(custom.isCustomProvider, true);
});

test('validateLLMForm resolves built-in providers and validates custom Base URLs', () => {
  const builtIn = validateLLMForm({
    provider: 'deepseek',
    base_url: 'https://ignored.example/v1',
    model: ' deepseek-chat ',
    timeout_seconds: '45',
    api_key: '',
  });
  assert.equal(builtIn.ok, true);
  assert.deepEqual(builtIn.payload, {
    base_url: 'https://api.deepseek.com/v1',
    model: 'deepseek-chat',
    timeout_seconds: 45,
  });

  const ollama = validateLLMForm({
    provider: 'ollama',
    base_url: '   ',
    model: 'llama3.1',
    timeout_seconds: 30,
  });
  assert.equal(ollama.ok, true);
  assert.equal(ollama.payload.base_url, 'http://127.0.0.1:11434/v1');

  const custom = validateLLMForm({
    provider: 'custom',
    base_url: ' https://my.example/v1 ',
    model: 'custom-model',
    timeout_seconds: 30,
    api_key: 'sk-custom',
  });
  assert.equal(custom.ok, true);
  assert.deepEqual(custom.payload, {
    base_url: 'https://my.example/v1',
    model: 'custom-model',
    timeout_seconds: 30,
    api_key: 'sk-custom',
  });

  const badCustom = validateLLMForm({
    provider: 'custom',
    base_url: 'ftp://my.example/v1',
    model: 'm',
    timeout_seconds: 30,
  });
  assert.equal(badCustom.ok, false);
  assert.ok(errorFields(badCustom).includes('base_url'));

  const badProvider = validateLLMForm({
    provider: 'unknown',
    base_url: 'https://my.example/v1',
    model: 'm',
    timeout_seconds: 30,
  });
  assert.equal(badProvider.ok, false);
  assert.ok(errorFields(badProvider).includes('provider'));
});

test('validateLLMModelsRequest builds provider/base_url payload and omits blank api keys', () => {
  const builtIn = validateLLMModelsRequest({
    provider: 'deepseek',
    base_url: 'https://ignored.example/v1',
    api_key: '   ',
  });
  assert.equal(builtIn.ok, true);
  assert.deepEqual(builtIn.payload, {
    provider: 'deepseek',
    base_url: 'https://api.deepseek.com/v1',
  });

  const withKey = validateLLMModelsRequest({
    provider: 'custom',
    base_url: ' https://my.example/v1 ',
    api_key: ' sk-secret ',
  });
  assert.equal(withKey.ok, true);
  assert.deepEqual(withKey.payload, {
    provider: 'custom',
    base_url: 'https://my.example/v1',
    api_key: 'sk-secret',
  });

  for (const form of [
    { provider: 'custom', base_url: '' },
    { provider: 'custom', base_url: 'ftp://x/v1' },
    { provider: 'custom', base_url: 'https://bad url/v1' },
    { provider: 'unknown', base_url: 'https://x/v1' },
  ]) {
    const result = validateLLMModelsRequest(form);
    assert.equal(result.ok, false, `${JSON.stringify(form)} should be invalid`);
    assert.equal(result.payload, null);
    assert.ok(result.errors.length > 0);
  }
  assert.ok(errorFields(validateLLMModelsRequest({ provider: 'custom', base_url: '' })).includes('base_url'));
  assert.ok(errorFields(validateLLMModelsRequest({ provider: 'unknown', base_url: 'https://x/v1' })).includes('provider'));
});

test('validateRetentionDays enforces the 1–3650 integer range', () => {
  assert.deepEqual(validateRetentionDays(30), { ok: true, value: 30, error: '' });
  assert.deepEqual(validateRetentionDays('7'), { ok: true, value: 7, error: '' });
  assert.equal(validateRetentionDays(1).ok, true);
  assert.equal(validateRetentionDays(3650).ok, true);
  for (const invalid of [0, -1, 3651, 1.5, '1.5', 'abc', '', null, undefined]) {
    const result = validateRetentionDays(invalid);
    assert.equal(result.ok, false, `${JSON.stringify(invalid)} should be invalid`);
    assert.equal(result.value, null);
    assert.match(result.error, /保留天数/);
  }
});

test('validateLLMForm and validateLLMModelsRequest reject hostless URLs', () => {
  for (const baseUrl of ['https:///', 'https://?x', 'https://', 'ftp://x/v1']) {
    const form = validateLLMForm({ provider: 'custom', base_url: baseUrl, model: 'm', timeout_seconds: 30 });
    assert.ok(errorFields(form).includes('base_url'), `expected invalid base_url for ${baseUrl}`);
    const req = validateLLMModelsRequest({ provider: 'custom', base_url: baseUrl });
    assert.ok(errorFields(req).includes('base_url'), `expected invalid models base_url for ${baseUrl}`);
  }
});

test('isValidHttpUrl rejects malformed authorities accepted by WHATWG URL', () => {
  for (const baseUrl of ['https:///', 'https:///example.com/v1', 'http:example.com', 'http:/example.com', 'http://user@:80', 'http://example.com:99999']) {
    const form = validateLLMForm({ provider: 'custom', base_url: baseUrl, model: 'm', timeout_seconds: 30 });
    assert.ok(errorFields(form).includes('base_url'), `expected invalid base_url for ${baseUrl}`);
  }
});

test('isValidHttpUrl rejects port zero and backslash authorities', () => {
  for (const baseUrl of ['https://api.example.com:0/v1', 'https://api.example.com\\@evil.com/v1']) {
    const form = validateLLMForm({ provider: 'custom', base_url: baseUrl, model: 'm', timeout_seconds: 30 });
    assert.ok(errorFields(form).includes('base_url'), `expected invalid base_url for ${baseUrl}`);
  }
});

test('validateLLMForm requires a Base URL for custom provider', () => {
  for (const form of [
    { provider: 'custom', base_url: '', model: 'm', timeout_seconds: 30 },
    { provider: 'custom', base_url: '   ', model: 'm', timeout_seconds: 30 },
  ]) {
    const result = validateLLMForm(form);
    assert.equal(result.ok, false);
    assert.ok(errorFields(result).includes('base_url'));
  }
});

test('isValidHttpUrl rejects controls, bad escapes, numeric hosts, long ports and accepts basic forms', async () => {
  const { isValidHttpUrl } = await import('../src/lib/llm.js');
  const invalid = [
    'https://api.example.com/\u0085v1',
    'https://api.example.com/%zz',
    'https://api.example.com/%',
    'http://127.0.0.1./v1',
    'http://999.999.999.999/v1',
    'https://api.example.com:00000000001/v1',
    'http://[fe80::1%25eth0]/v1',
  ];
  for (const raw of invalid) {
    assert.equal(isValidHttpUrl(raw), false, `expected invalid URL ${raw}`);
  }
  const valid = [
    'https://api.example.com/v1',
    'http://127.0.0.1:11434/v1',
    'http://user@example.com/v1',
    'http://[2001:db8::1]:8080/v1',
  ];
  for (const raw of valid) {
    assert.equal(isValidHttpUrl(raw), true, `expected valid URL ${raw}`);
  }
});

test('isValidHttpUrl rejects percent-encoded hostnames', () => {
  assert.equal(validateLLMForm({ provider: 'custom', base_url: 'https://exa%2Dmple.com/v1', model: 'm', timeout_seconds: 30 }).ok, false);
});

test('isValidHttpUrl rejects query, fragment, and empty port', async () => {
  const { isValidHttpUrl } = await import('../src/lib/llm.js');
  for (const raw of ['https://api.example.com/v1?x=1', 'https://api.example.com/v1#frag', 'http://example.com:/', 'http://[::1]:/']) {
    assert.equal(isValidHttpUrl(raw), false, `expected invalid URL ${raw}`);
  }
});

async function withRulesPage(fn) {
  const requests = [];
  let rules = [
    {
      id: 'rule-1',
      name: 'SSH 暴力破解',
      enabled: true,
      version: 3,
      parser: 'sshd',
      conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
      threshold: 5,
      window_seconds: 60,
      ban_seconds: 3600,
      scope: 'local',
      max_bans_per_minute: 30,
    },
  ];

  const fakeDocument = createFakeDocument();

  async function fetchImpl(path, options = {}) {
    const method = String(options.method || 'GET').toUpperCase();
    const body = options.body ? JSON.parse(options.body) : undefined;
    requests.push({ method, path, body, headers: options.headers || {} });
    if (method === 'GET' && path === '/api/rules') {
      return rulesFakeResponse(200, { rules });
    }
    if (method === 'POST' && path === '/api/rules') {
      const created = { ...body, id: 'rule-2', version: 1 };
      rules = [...rules, created];
      return rulesFakeResponse(200, created);
    }
    if (method === 'PUT' && path.startsWith('/api/rules/')) {
      const id = decodeURIComponent(path.slice('/api/rules/'.length));
      const updated = { ...rules.find((rule) => rule.id === id), ...body, id, version: 4 };
      delete updated.expected_version;
      rules = rules.map((rule) => (rule.id === id ? updated : rule));
      return rulesFakeResponse(200, updated);
    }
    return rulesFakeResponse(404, { error: { code: 'NOT_FOUND', message: 'not found' } });
  }

  const restore = installGlobals({
    document: fakeDocument,
    Node: FakeNode,
    fetch: fetchImpl,
  });

  try {
    const page = await import('../src/pages/rules.js');
    const container = new FakeElement('div');
    let prominent = null;
    page.render(container, {
      isCurrent: () => true,
      registerAssistantPage(provider) {
        prominent = provider;
      },
    });
    await rulesFlushPromises();
    assert.ok(prominent, 'rules page should register assistant provider');
    return await fn({ container, provider: prominent, requests, getRules: () => rules });
  } finally {
    restore();
  }
}

test('rules page supports open_rule_editor/prefill_rule, clears editor state on close and keeps save payloads', async () => {
  await withRulesPage(async ({ container, provider, requests }) => {
    assert.deepEqual(provider.getState().editor, { open: false });
    assert.equal(provider.getState().rules_count, 1);

    // open_rule_editor opens a blank create form with the unchanged DOM ids.
    const opened = await provider.executeAction('open_rule_editor', { mode: 'create' });
    assert.deepEqual(opened, { ok: true });
    assert.equal(provider.getState().editor.open, true);
    assert.equal(provider.getState().editor.mode, 'create');
    assert.equal(provider.getState().editor.name, '');
    assert.equal(provider.getState().editor.parser, 'sshd');
    assert.deepEqual(provider.getState().editor.conditions, []);
    for (const id of [
      'rule-name',
      'rule-parser',
      'rule-scope',
      'rule-enabled',
      'rule-threshold',
      'rule-window',
      'rule-ban',
      'rule-max-bans',
      'rule-preset',
      'rule-condition-fields',
    ]) {
      rulesById(container, id);
    }

    // Validation errors stay inline and never call the API.
    const blankForm = rulesClosestForm(rulesFindButton(container, '创建规则'));
    await blankForm.dispatch('submit');
    assert.match(container.textContent, /规则名称不能为空/);
    assert.equal(requests.filter((req) => req.method === 'POST' && req.path === '/api/rules').length, 0);

    // prefill_rule fills the fields and conditions without saving.
    const prefilled = await provider.executeAction(
      'prefill_rule',
      {
        mode: 'create',
        name: 'SSH brute force AI',
        enabled: true,
        parser: 'sshd',
        conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
        threshold: 5,
        window_seconds: 60,
        ban_seconds: 3600,
        scope: 'local',
        max_bans_per_minute: 30,
      },
    );
    assert.deepEqual(prefilled, { ok: true });
    const prefilledState = provider.getState();
    assert.equal(prefilledState.editor.open, true);
    assert.equal(prefilledState.editor.mode, 'create');
    assert.equal(prefilledState.editor.name, 'SSH brute force AI');
    assert.equal(prefilledState.editor.parser, 'sshd');
    assert.equal(prefilledState.editor.threshold, '5');
    assert.equal(prefilledState.editor.window_seconds, '60');
    assert.equal(prefilledState.editor.ban_seconds, '3600');
    assert.equal(prefilledState.editor.scope, 'local');
    assert.equal(prefilledState.editor.max_bans_per_minute, '30');
    assert.deepEqual(prefilledState.editor.conditions, ['result eq failed']);
    assert.equal(rulesById(container, 'rule-name').value, 'SSH brute force AI');
    assert.equal(rulesById(container, 'rule-threshold').value, '5');

    // Creating a rule posts the exact normalized payload.
    await rulesClosestForm(rulesFindButton(container, '创建规则')).dispatch('submit');
    await rulesFlushPromises();
    const createRequest = requests.filter((req) => req.method === 'POST' && req.path === '/api/rules').at(-1);
    assert.ok(createRequest, 'expected create request');
    assert.deepEqual(createRequest.body, {
      name: 'SSH brute force AI',
      enabled: true,
      parser: 'sshd',
      conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
      threshold: 5,
      window_seconds: 60,
      ban_seconds: 3600,
      scope: 'local',
      max_bans_per_minute: 30,
    });
    assert.equal(provider.getState().editor.open, false);
    assert.match(container.textContent, /规则“SSH brute force AI”已创建/);

    // Cancelling an edit closes the form and clears the read/fill closures.
    const editOpened = await provider.executeAction(
      'open_rule_editor',
      { mode: 'edit', rule_id: 'rule-1' },
    );
    assert.deepEqual(editOpened, { ok: true });
    assert.equal(provider.getState().editor.open, true);
    assert.equal(provider.getState().editor.mode, 'edit');
    assert.equal(provider.getState().editor.rule_id, 'rule-1');
    assert.equal(provider.getState().editor.name, 'SSH 暴力破解');
    await rulesFindButton(container, '取消').click();
    assert.deepEqual(provider.getState().editor, { open: false });

    // Editing a rule puts the verified payload and expected_version.
    await provider.executeAction(
      'open_rule_editor',
      { mode: 'edit', rule_id: 'rule-1' },
    );
    rulesById(container, 'rule-threshold').value = '8';
    await rulesClosestForm(rulesFindButton(container, '保存修改')).dispatch('submit');
    await rulesFlushPromises();
    const updateRequest = requests.filter((req) => req.method === 'PUT').at(-1);
    assert.ok(updateRequest, 'expected update request');
    assert.equal(updateRequest.path, '/api/rules/rule-1');
    assert.deepEqual(updateRequest.body, {
      name: 'SSH 暴力破解',
      enabled: true,
      parser: 'sshd',
      conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
      threshold: 8,
      window_seconds: 60,
      ban_seconds: 3600,
      scope: 'local',
      max_bans_per_minute: 30,
      expected_version: 3,
    });
    assert.equal(provider.getState().editor.open, false);
    assert.match(container.textContent, /规则“SSH 暴力破解”已更新/);
  });
});

test('createRuleEditor returns element/fill/read and wires explicit cancel callback', async () => {
  const restore = installGlobals({
    document: createFakeDocument(),
    Node: FakeNode,
  });

  try {
    let cancelled = 0;
    const editor = createRuleEditor({
      isEdit: false,
      rule: null,
      onCancel: () => {
        cancelled += 1;
      },
    });
    assert.ok(editor.element instanceof FakeElement);
    assert.equal(editor.element.tagName, 'SECTION');
    assert.equal(typeof editor.fill, 'function');
    assert.equal(typeof editor.read, 'function');
    assert.match(editor.element.textContent, /新建规则/);
    const initial = editor.read();
    assert.equal(initial.mode, 'create');
    assert.equal(initial.rule_id, '');
    assert.equal(initial.parser, 'sshd');
    assert.deepEqual(initial.conditions, [{ field: '', operator: 'eq', value: '' }]);

    editor.fill({
      name: '预填规则',
      enabled: false,
      parser: 'nginx',
      scope: 'global',
      threshold: '3',
      window_seconds: '30',
      ban_seconds: '60',
      max_bans_per_minute: '4',
      conditions: [{ field: 'path', operator: 'in', value: '/.env,/.git' }],
    });
    assert.equal(rulesById(editor.element, 'rule-name').value, '预填规则');
    assert.equal(rulesById(editor.element, 'rule-enabled').checked, false);
    assert.equal(rulesById(editor.element, 'rule-parser').value, 'nginx');
    assert.equal(rulesById(editor.element, 'rule-scope').value, 'global');
    assert.equal(rulesById(editor.element, 'rule-threshold').value, '3');
    assert.equal(rulesById(editor.element, 'rule-window').value, '30');
    assert.equal(rulesById(editor.element, 'rule-ban').value, '60');
    assert.equal(rulesById(editor.element, 'rule-max-bans').value, '4');
    const filled = editor.read();
    assert.deepEqual(filled, {
      mode: 'create',
      rule_id: '',
      name: '预填规则',
      enabled: false,
      parser: 'nginx',
      scope: 'global',
      threshold: '3',
      window_seconds: '30',
      ban_seconds: '60',
      max_bans_per_minute: '4',
      conditions: [{ field: 'path', operator: 'in', value: '/.env,/.git' }],
    });
    await rulesFindButton(editor.element, '取消').click();
    assert.equal(cancelled, 1);

    const editing = createRuleEditor({
      isEdit: true,
      rule: {
        id: 'rule-9',
        name: '旧规则',
        version: 7,
        enabled: true,
        parser: 'sshd',
        scope: 'local',
        threshold: 5,
        window_seconds: 60,
        ban_seconds: 3600,
        max_bans_per_minute: 30,
        conditions: [{ field: 'result', operator: 'eq', value: 'failed' }],
      },
    });
    assert.match(editing.element.textContent, /编辑规则 · 旧规则/);
    assert.match(editing.element.textContent, /\(v7\)/);
    const editState = editing.read();
    assert.equal(editState.mode, 'edit');
    assert.equal(editState.rule_id, 'rule-9');
    assert.equal(editState.name, '旧规则');
  } finally {
    restore();
  }
});

test('rules page delegates editor form to ruleEditor and clears read/fill closures before rerender', async () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const rulesSource = await readFile(path.join(testDir, '..', 'src', 'pages', 'rules.js'), 'utf8');
  const editorSource = await readFile(
    path.join(testDir, '..', 'src', 'components', 'ruleEditor.js'),
    'utf8',
  );
  assert.match(rulesSource, /import \{ createRuleEditor \} from '\.\.\/components\/ruleEditor\.js'/);
  for (const name of ['applyFormState', 'collectForm', 'readEditorForm', 'fillEditorForm']) {
    assert.doesNotMatch(rulesSource, new RegExp(`function ${name}\\b`));
  }
  assert.doesNotMatch(rulesSource, /const nameInput = h\('input'/);
  assert.match(rulesSource, /clear\(editorSlot\);\s*readEditorForm = null;\s*fillEditorForm = null;/);
  assert.match(rulesSource, /fillEditorForm = created\.fill;\s*readEditorForm = created\.read;/);
  assert.match(editorSource, /export function createRuleEditor\(/);
  assert.match(editorSource, /return \{ element, fill: applyFormState, read \};/);
});
