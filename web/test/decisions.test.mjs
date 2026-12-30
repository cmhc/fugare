import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  AUDIT_ACTION_LABELS,
  auditActionLabel,
  auditActionTone,
  buildAuditQuery,
  buildDecisionQuery,
  buildEventQuery,
  decisionSourceLabel,
  decisionSourceTone,
  decisionStatusLabel,
  decisionStatusTone,
  DECISION_FILTER_OPTIONS,
  MANUAL_BAN_DEFAULT_DURATION,
  MANUAL_BAN_MAX_DURATION,
  MANUAL_BAN_MIN_DURATION,
  manualBanErrorMessage,
  normalizeEvidence,
  scopeLabel,
  scopeTone,
  truncateEvidenceLine,
  validateManualBan,
} from '../src/lib/decisions.js';

test('buildDecisionQuery builds and trims filter parameters', () => {
  assert.equal(buildDecisionQuery(), '');
  assert.equal(buildDecisionQuery({}), '');
  assert.equal(buildDecisionQuery({ server_id: '', scope: '', status: '', ip: '   ' }), '');

  assert.equal(
    buildDecisionQuery({
      server_id: ' srv-1 ',
      scope: ' local ',
      status: ' active ',
      ip: ' 203.0.113.10 ',
    }),
    '?server_id=srv-1&scope=local&status=active&ip=203.0.113.10',
  );

  assert.equal(
    buildDecisionQuery({ server_id: 'srv-1', scope: 'global', status: 'removed', ip: '2001:db8::1', limit: 50, offset: 0 }),
    '?server_id=srv-1&scope=global&status=removed&ip=2001%3Adb8%3A%3A1&limit=50&offset=0',
  );

  // Invalid pagination values are dropped rather than forwarded.
  assert.equal(buildDecisionQuery({ ip: '198.51.100.7', limit: 0, offset: -5 }), '?ip=198.51.100.7');
  assert.equal(buildDecisionQuery({ limit: 20.5, offset: 'abc' }), '');
});

test('buildEventQuery and buildAuditQuery build filter parameters', () => {
  assert.equal(buildEventQuery(), '');
  assert.equal(
    buildEventQuery({ server_id: ' srv-2 ', kind: ' rule_match ', ip: ' 203.0.113.5 ', limit: 20, offset: 40 }),
    '?server_id=srv-2&kind=rule_match&ip=203.0.113.5&limit=20&offset=40',
  );
  assert.equal(buildEventQuery({ server_id: '', kind: '', ip: '' }), '');

  assert.equal(buildAuditQuery(), '');
  assert.equal(
    buildAuditQuery({
      actor: ' admin ',
      action: ' ban.create ',
      target_type: ' decision ',
      target_id: ' dec-1 ',
      since: 1000,
      until: 2000,
      limit: 50,
      offset: 100,
    }),
    '?actor=admin&action=ban.create&target_type=decision&target_id=dec-1&since=1000&until=2000&limit=50&offset=100',
  );
  assert.equal(buildAuditQuery({ action: '', actor: '', since: 'bad', until: -1, offset: -1 }), '');
});

test('decision status, scope and source display mappings', () => {
  assert.equal(decisionStatusLabel('active'), '生效中');
  assert.equal(decisionStatusLabel('expired'), '已过期');
  assert.equal(decisionStatusLabel('removed'), '已移除');
  assert.equal(decisionStatusLabel('unknown'), 'unknown');
  assert.equal(decisionStatusLabel(''), '—');
  assert.equal(decisionStatusLabel(null), '—');

  assert.equal(decisionStatusTone('active'), 'danger');
  assert.equal(decisionStatusTone('expired'), 'muted');
  assert.equal(decisionStatusTone('removed'), 'warn');
  assert.equal(decisionStatusTone('other'), 'muted');

  assert.equal(scopeLabel('local'), '本机');
  assert.equal(scopeLabel('global'), '全局');
  assert.equal(scopeLabel(''), '—');
  assert.equal(scopeLabel(undefined), '—');
  assert.equal(scopeTone('local'), 'info');
  assert.equal(scopeTone('global'), 'warn');
  assert.equal(scopeTone('other'), 'muted');

  assert.equal(decisionSourceLabel('agent_rule'), 'Agent 规则');
  assert.equal(decisionSourceLabel('center'), '中心');
  assert.equal(decisionSourceLabel(''), '—');
  assert.equal(decisionSourceLabel('custom'), 'custom');
  assert.equal(decisionSourceTone('agent_rule'), 'info');
  assert.equal(decisionSourceTone('center'), 'warn');
  assert.equal(decisionSourceTone('custom'), 'muted');

  assert.deepEqual(
    DECISION_FILTER_OPTIONS.scopes.map((opt) => opt.value),
    ['', 'local', 'global'],
  );
  assert.deepEqual(
    DECISION_FILTER_OPTIONS.statuses.map((opt) => opt.value),
    ['', 'active', 'expired', 'removed'],
  );
});

test('audit action labels map known actions and fall back to raw codes', () => {
  assert.equal(auditActionLabel('ban.create'), '手动封禁');
  assert.equal(auditActionLabel('unban'), '解封决策');
  assert.equal(auditActionLabel('rule.update'), AUDIT_ACTION_LABELS['rule.update']);
  assert.equal(auditActionLabel('custom.action'), 'custom.action');
  assert.equal(auditActionLabel(''), '—');
  assert.equal(auditActionLabel(null), '—');
});

async function collectGoFiles(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await collectGoFiles(full)));
    else if (entry.isFile() && entry.name.endsWith('.go') && !entry.name.endsWith('_test.go')) files.push(full);
  }
  return files;
}

test('frontend audit action labels cover every backend audit action constant', async () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const goFiles = await collectGoFiles(path.join(repoRoot, 'internal'));
  const backendActions = new Set();
  const constPattern = /AuditAction\w+\s*=\s*"([^"]+)"/g;
  for (const file of goFiles) {
    const source = await readFile(file, 'utf8');
    for (const match of source.matchAll(constPattern)) backendActions.add(match[1]);
  }
  assert.ok(backendActions.has('ai_draft.approve'), 'backend writes ai_draft.approve audit action');
  assert.ok(backendActions.has('ai_draft.reject'), 'backend writes ai_draft.reject audit action');
  for (const action of backendActions) {
    assert.ok(
      Object.prototype.hasOwnProperty.call(AUDIT_ACTION_LABELS, action),
      `AUDIT_ACTION_LABELS is missing backend audit action ${action}`,
    );
  }
  assert.equal(auditActionLabel('ai_draft.approve'), '批准 AI 草案');
  assert.equal(auditActionLabel('ai_draft.reject'), '拒绝 AI 草案');
  assert.equal(auditActionTone('ai_draft.approve'), 'warn');
  assert.equal(auditActionTone('ai_draft.reject'), 'warn');
  assert.equal(auditActionLabel('ai.draft.approve'), 'ai.draft.approve');
  assert.equal(auditActionTone('ai.draft.approve'), 'muted');
});

test('frontend audit action labels match the shared contract', async () => {
  const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const contractPath = path.join(repoRoot, 'contracts', 'go-js-contract.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  assert.deepEqual(AUDIT_ACTION_LABELS, contract.auditActions.labels);
  for (const [action, label] of Object.entries(contract.auditActions.labels)) {
    assert.equal(auditActionLabel(action), label);
  }
});

test('manual ban error messages explain whitelist protection with code', () => {
  const whitelist = manualBanErrorMessage({ code: 'WHITELIST_PROTECTED', message: 'ip 127.0.0.1 is protected' });
  assert.equal(whitelist, '该 IP 受白名单保护（回环地址或全局白名单），无法封禁（WHITELIST_PROTECTED）');
  assert.ok(whitelist.includes('白名单'));
  assert.ok(whitelist.includes('WHITELIST_PROTECTED'));
  assert.equal(manualBanErrorMessage('WHITELIST_PROTECTED'), whitelist);

  assert.equal(
    manualBanErrorMessage({ code: 'AGENT_OFFLINE' }),
    '目标服务器当前离线，无法立即下发封禁（AGENT_OFFLINE）',
  );
  assert.equal(
    manualBanErrorMessage({ code: 'VALIDATION_ERROR', message: 'bad duration' }),
    '封禁参数无效，请检查 IP、作用域、服务器、时长与原因（VALIDATION_ERROR）',
  );
  assert.equal(manualBanErrorMessage({ code: 'SOMETHING_ELSE', message: 'boom' }), 'boom（SOMETHING_ELSE）');
  assert.equal(manualBanErrorMessage(null), '操作失败');
});

test('validateManualBan normalizes payloads and enforces bounds', () => {
  const local = validateManualBan({
    ip: ' 203.0.113.10 ',
    scope: 'local',
    server_id: ' srv-1 ',
    duration_seconds: '3600',
    reason: ' repeated ssh failures ',
  });
  assert.deepEqual(local, {
    ok: true,
    payload: {
      ip: '203.0.113.10',
      scope: 'local',
      server_id: 'srv-1',
      duration_seconds: 3600,
      reason: 'repeated ssh failures',
    },
  });

  // Global bans never include server_id even if a stale selection remains.
  const global = validateManualBan({
    ip: '198.51.100.20',
    scope: 'global',
    server_id: 'srv-1',
    duration_seconds: 0,
    reason: 'global brute force',
  });
  assert.deepEqual(global, {
    ok: true,
    payload: {
      ip: '198.51.100.20',
      scope: 'global',
      duration_seconds: MANUAL_BAN_DEFAULT_DURATION,
      reason: 'global brute force',
    },
  });

  // Omitted/blank duration defaults to 3600.
  for (const duration of [undefined, null, '', '   ', 0, '0']) {
    const result = validateManualBan({ ip: '203.0.113.11', scope: 'global', duration_seconds: duration, reason: 'r' });
    assert.equal(result.ok, true);
    assert.equal(result.payload.duration_seconds, 3600);
  }

  // Boundary durations are accepted, out-of-range and non-integer are rejected.
  for (const duration of [MANUAL_BAN_MIN_DURATION, MANUAL_BAN_MAX_DURATION, String(MANUAL_BAN_MIN_DURATION)]) {
    const result = validateManualBan({ ip: '203.0.113.12', scope: 'global', duration_seconds: duration, reason: 'r' });
    assert.equal(result.ok, true, `duration ${duration} should be accepted`);
  }
  for (const duration of [MANUAL_BAN_MIN_DURATION - 1, MANUAL_BAN_MAX_DURATION + 1, 60.5, 'abc', true, -60]) {
    const result = validateManualBan({ ip: '203.0.113.12', scope: 'global', duration_seconds: duration, reason: 'r' });
    assert.equal(result.ok, false, `duration ${String(duration)} should be rejected`);
    assert.match(result.error, /时长/);
  }

  const cases = [
    [{ scope: 'global', duration_seconds: 60, reason: 'r' }, /IP/],
    [{ ip: '   ', scope: 'global', duration_seconds: 60, reason: 'r' }, /IP/],
    [{ ip: '1.2.3.4 5.6.7.8', scope: 'global', duration_seconds: 60, reason: 'r' }, /IP/],
    [{ ip: '203.0.113.1', scope: 'all', duration_seconds: 60, reason: 'r' }, /作用域/],
    [{ ip: '203.0.113.1', scope: 'local', server_id: '', duration_seconds: 60, reason: 'r' }, /服务器/],
    [{ ip: '203.0.113.1', scope: 'global', duration_seconds: 60, reason: '  ' }, /原因/],
  ];
  for (const [form, pattern] of cases) {
    const result = validateManualBan(form);
    assert.equal(result.ok, false);
    assert.match(result.error, pattern);
  }
});

test('truncateEvidenceLine keeps short lines and cuts long lines on UTF-8 boundaries', () => {
  const short = truncateEvidenceLine('Failed password for root from 203.0.113.5');
  assert.equal(short.truncated, false);
  assert.equal(short.text, 'Failed password for root from 203.0.113.5');
  assert.equal(short.byteLength, short.text.length);

  const empty = truncateEvidenceLine(null);
  assert.deepEqual(empty, { text: '', truncated: false, byteLength: 0 });

  const exact = 'a'.repeat(512);
  assert.deepEqual(truncateEvidenceLine(exact, 512), { text: exact, truncated: false, byteLength: 512 });

  const longAscii = truncateEvidenceLine('a'.repeat(600), 512);
  assert.equal(longAscii.truncated, true);
  assert.equal(longAscii.byteLength, 600);
  assert.equal(longAscii.text, `${'a'.repeat(512)}…`);

  // Chinese characters are 3 bytes each: 512 bytes only fits 170 whole chars.
  const chinese = '中'.repeat(200);
  const longCjk = truncateEvidenceLine(chinese, 512);
  assert.equal(longCjk.truncated, true);
  assert.equal(longCjk.byteLength, 600);
  assert.ok(longCjk.text.endsWith('…'));
  assert.equal(longCjk.text, `${'中'.repeat(170)}…`);
  assert.equal(longCjk.text.includes('\uFFFD'), false);

  // Custom limits are respected and the original input is never mutated.
  const custom = truncateEvidenceLine('abcdef', 3);
  assert.deepEqual(custom, { text: 'abc…', truncated: true, byteLength: 6 });
});

test('normalizeEvidence sorts parsed fields and tolerates empty input', () => {
  assert.deepEqual(normalizeEvidence(null), []);
  assert.deepEqual(normalizeEvidence('not-an-array'), []);
  assert.deepEqual(normalizeEvidence([null, 'x']), []);

  assert.deepEqual(
    normalizeEvidence([
      { ts: 1700000000000, line: 'raw line', fields: { user: 'root', src: '203.0.113.5' } },
      { ts: 'bad', line: null },
    ]),
    [
      {
        ts: 1700000000000,
        line: 'raw line',
        fields: [
          { key: 'src', value: '203.0.113.5' },
          { key: 'user', value: 'root' },
        ],
      },
      { ts: 0, line: '', fields: [] },
    ],
  );
});
