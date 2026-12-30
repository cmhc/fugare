import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  LOG_SOURCE_FIRST_SAVE_NOTICE,
  MANAGED_LOG_PREFIXES,
  MAX_LOG_SOURCES,
  MAX_LOG_SOURCE_EXCLUDES,
  MAX_LOG_SOURCE_PATH_BYTES,
  LOG_SOURCE_UNSUPPORTED_MESSAGE,
  addLogSource,
  areLogSourcesDisabled,
  attachLogPath,
  canAttachLogPath,
  createLogSource,
  deriveLogSourcesState,
  detachLogPath,
  formatLogSourceType,
  globMatches,
  initialLogSourcesDraft,
  isExcluded,
  isGlobPattern,
  isLogSourcesSupported,
  isPathCovered,
  isPathExcludedBySources,
  logSourceToForm,
  logSourcesPayload,
  logSourcesStatusView,
  nginxLogActionView,
  normalizeLogSources,
  normalizeLogSource,
  removeLogSource,
  serializeLogSource,
  sourceExcludeEditable,
  sourceCoversPath,
  sourceMatchesPath,
  targetLogSources,
  toggleLogPath,
  validateAttachLogPath,
  validateJournaldUnit,
  validateLogSourcePath,
  validateLogSources,
  validateManagedLogPath,
  validateManagedLogSource,
  updateLogSourcePath,
  cleanPath,
} from '../src/lib/logSources.js';

test('deriveLogSourcesState mirrors center ordering', () => {
  assert.equal(deriveLogSourcesState(null), 'unsupported');
  assert.equal(deriveLogSourcesState({ supported: false }), 'unsupported');
  assert.equal(deriveLogSourcesState({ supported: true, desired_revision: 0 }), 'unmanaged');
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 2,
      reported_revision: 1,
      reported_status: 'applied',
      effective_managed: true,
    }),
    'pending',
  );
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 2,
      reported_revision: 2,
      reported_status: 'failed',
      effective_managed: false,
    }),
    'failed',
  );
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 2,
      reported_revision: 2,
      reported_status: 'failed',
      effective_managed: true,
    }),
    'failed',
  );
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 2,
      reported_revision: 2,
      reported_status: 'applied',
      effective_managed: true,
    }),
    'applied',
  );
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 2,
      reported_revision: 2,
      reported_status: 'applied',
      effective_managed: false,
    }),
    'pending',
  );
  assert.equal(
    deriveLogSourcesState({
      supported: true,
      desired_revision: 3,
      reported_revision: 2,
      reported_status: 'failed',
      effective_managed: true,
    }),
    'pending',
  );
});

test('logSourcesStatusView covers unsupported, unmanaged, pending, applied and failed', () => {
  const unsupported = logSourcesStatusView({ supported: false });
  assert.equal(unsupported.state, 'unsupported');
  assert.equal(unsupported.label, '不支持');
  assert.equal(unsupported.detail, LOG_SOURCE_UNSUPPORTED_MESSAGE);
  assert.match(unsupported.detail, /该 Agent 版本不支持面板控制日志读取，请先升级 Agent/);
  assert.equal(unsupported.disabled, true);
  assert.equal(unsupported.upgradeRequired, true);
  assert.equal(unsupported.tone, 'danger');
  assert.equal(isLogSourcesSupported({ supported: false }), false);
  assert.equal(areLogSourcesDisabled({ supported: false }), true);
  assert.equal(areLogSourcesDisabled({ supported: true }), false);

  const unmanaged = logSourcesStatusView({ supported: true, online: true, desired_revision: 0 });
  assert.equal(unmanaged.state, 'unmanaged');
  assert.equal(unmanaged.label, '未托管');
  assert.equal(unmanaged.disabled, false);
  assert.equal(unmanaged.tone, 'muted');
  assert.match(unmanaged.detail, /agent\.json/);

  const pendingOnline = logSourcesStatusView({
    supported: true,
    online: true,
    desired_revision: 2,
    reported_revision: 1,
    reported_status: 'applied',
    effective_managed: true,
  });
  assert.equal(pendingOnline.state, 'pending');
  assert.equal(pendingOnline.label, '待生效');
  assert.match(pendingOnline.detail, /在线/);
  assert.match(pendingOnline.detail, /revision 2/);
  assert.equal(pendingOnline.tone, 'info');
  assert.equal(pendingOnline.disabled, false);

  const pendingOffline = logSourcesStatusView({
    supported: true,
    online: false,
    desired_revision: 2,
    reported_revision: 1,
    reported_status: 'applied',
    effective_managed: true,
  });
  assert.equal(pendingOffline.state, 'pending');
  assert.match(pendingOffline.detail, /离线/);
  assert.match(pendingOffline.detail, /上线/);
  assert.equal(pendingOffline.tone, 'warn');
  assert.equal(pendingOffline.disabled, false);

  const applied = logSourcesStatusView({
    supported: true,
    online: true,
    desired_revision: 2,
    reported_revision: 2,
    reported_status: 'applied',
    effective_managed: true,
  });
  assert.equal(applied.state, 'applied');
  assert.equal(applied.label, '已生效');
  assert.equal(applied.tone, 'success');
  assert.match(applied.detail, /revision 2/);

  const failedLocal = logSourcesStatusView({
    supported: true,
    online: true,
    desired_revision: 3,
    reported_revision: 3,
    reported_status: 'failed',
    error_code: 'VALIDATION_ERROR',
    error: 'invalid source path',
    effective_managed: false,
  });
  assert.equal(failedLocal.state, 'failed');
  assert.equal(failedLocal.label, '失败');
  assert.equal(failedLocal.tone, 'danger');
  assert.equal(failedLocal.attemptedRevision, 3);
  assert.equal(failedLocal.errorCode, 'VALIDATION_ERROR');
  assert.match(failedLocal.detail, /invalid source path/);
  assert.match(failedLocal.detail, /VALIDATION_ERROR/);
  assert.match(failedLocal.detail, /revision 3/);
  assert.match(failedLocal.detail, /未由面板托管/);
  assert.match(failedLocal.effectiveNote, /agent\.json/);
  assert.doesNotMatch(failedLocal.effectiveNote, /面板托管旧配置/);

  const failedManaged = logSourcesStatusView({
    supported: true,
    online: true,
    desired_revision: 3,
    reported_revision: 3,
    reported_status: 'failed',
    error_code: 'VALIDATION_ERROR',
    error: 'boom',
    effective_managed: true,
  });
  assert.equal(failedManaged.state, 'failed');
  assert.match(failedManaged.detail, /面板托管旧配置/);
  assert.match(failedManaged.detail, /本次 revision 3 未生效/);
  assert.doesNotMatch(failedManaged.effectiveNote, /未由面板托管/);

  assert.match(LOG_SOURCE_FIRST_SAVE_NOTICE, /面板托管/);
  assert.match(LOG_SOURCE_FIRST_SAVE_NOTICE, /agent\.json/);
  assert.match(LOG_SOURCE_FIRST_SAVE_NOTICE, /sources/);
});

test('glob detection and Go-compatible matching', () => {
  for (const value of ['/var/log/*.log', '/var/log/a?.log', '/var/log/[ab].log', '*', '?', '[']) {
    assert.equal(isGlobPattern(value), true, value);
  }
  for (const value of ['/var/log/a.log', '/var/log/a]b.log', '', 'plain', undefined, null]) {
    assert.equal(isGlobPattern(value), false, String(value));
  }

  assert.equal(globMatches('/var/log/*.log', '/var/log/a.log'), true);
  assert.equal(globMatches('/var/log/*.log', '/var/log/sub/a.log'), false);
  assert.equal(globMatches('/var/log/*.log', '/var/log/a.txt'), false);
  assert.equal(globMatches('/var/log/*', '/var/log/a/b'), false);
  assert.equal(globMatches('/var/log/a?.log', '/var/log/a1.log'), true);
  assert.equal(globMatches('/var/log/a?.log', '/var/log/a/.log'), false);
  assert.equal(globMatches('/var/log/[ab].log', '/var/log/a.log'), true);
  assert.equal(globMatches('/var/log/[ab].log', '/var/log/c.log'), false);
  assert.equal(globMatches('/var/log/[a-c].log', '/var/log/b.log'), true);
  assert.equal(globMatches('/var/log/[^a-c].log', '/var/log/d.log'), true);
  assert.equal(globMatches('/var/log/[^a-c].log', '/var/log/b.log'), false);
  assert.equal(globMatches('/var/log/*.log', '/var/log/日志.log'), true);
  assert.equal(globMatches('/var/log/?.log', '/var/log/日.log'), true);
  assert.equal(globMatches('/var/log/a\\*b.log', '/var/log/a*b.log'), true);
  assert.equal(globMatches('/var/log/a\\*b.log', '/var/log/axb.log'), false);
  assert.equal(globMatches('/var/log/[', '/var/log/['), false);
  assert.equal(globMatches('/var/log/a\\', '/var/log/a\\'), false);
  assert.equal(globMatches('', ''), true);
  assert.equal(globMatches('abc', 'abc'), true);
  assert.equal(globMatches('abc', 'abcd'), false);
  // Character classes in Go filepath.Match are not separators-aware.
  assert.equal(globMatches('/var/log/[a/]', '/var/log//'), true);
});

test('isExcluded mirrors Go source.IsExcluded', () => {
  assert.equal(isExcluded('/var/log/a.log', ['/var/log/a.log']), true);
  assert.equal(isExcluded('/var/log//a.log', ['/var/log/a.log']), true);
  assert.equal(isExcluded('/var/log/a.log', [' /var/log/a.log ']), true);
  assert.equal(isExcluded('/var/log/a.log', ['/var/log/*.log']), true);
  assert.equal(isExcluded('/var/log/sub/a.log', ['/var/log/*.log']), false);
  assert.equal(isExcluded('/var/log/a.log', ['/var/log/a.log/', '']), true);
  assert.equal(isExcluded('/var/log/a.log', ['/var/log/[', '/var/log/b.log']), false);
  assert.equal(isExcluded('/var/log/a.log', []), false);
  assert.equal(isExcluded('/var/log/a.log', null), false);
});

test('editor conversion, glob serialization and exclude editability', () => {
  const apiGlob = {
    type: 'file',
    path: '/var/log/*.log',
    format: 'auto',
    exclude: ['/var/log/debug.log'],
  };
  const globForm = logSourceToForm(apiGlob);
  assert.equal(globForm.type, 'glob');
  assert.equal(globForm.path, '/var/log/*.log');
  assert.deepEqual(globForm.exclude, ['/var/log/debug.log']);
  assert.equal(sourceExcludeEditable(globForm), true);

  const apiFile = { type: 'file', path: '/var/log/a.log', format: 'raw' };
  const fileForm = logSourceToForm(apiFile);
  assert.equal(fileForm.type, 'file');
  assert.equal(fileForm.format, 'raw');
  assert.equal(sourceExcludeEditable(fileForm), false);

  const emptyFormat = logSourceToForm({ type: 'file', path: '/var/log/a.log' });
  assert.equal(emptyFormat.format, 'auto');

  const journaldForm = logSourceToForm({ type: 'journald', unit: 'sshd' });
  assert.equal(journaldForm.type, 'journald');
  assert.equal(journaldForm.format, '');
  assert.equal(sourceExcludeEditable(journaldForm), false);

  assert.deepEqual(
    serializeLogSource({
      type: 'glob',
      path: '/var/log/*.log',
      format: 'auto',
      exclude: ['/var/log/debug.log'],
    }),
    {
      type: 'file',
      path: '/var/log/*.log',
      format: 'auto',
      exclude: ['/var/log/debug.log'],
    },
  );
  assert.deepEqual(serializeLogSource({ type: 'file', path: '/var/log/a.log', format: 'auto', exclude: [] }), {
    type: 'file',
    path: '/var/log/a.log',
    format: 'auto',
  });
  // Literal file path never emits excludes even if an editor row kept one.
  assert.deepEqual(
    serializeLogSource({ type: 'file', path: '/var/log/a.log', format: 'raw', exclude: ['/var/log/b.log'] }),
    { type: 'file', path: '/var/log/a.log', format: 'raw' },
  );
  // Glob option always serializes as type=file; exclude dropped for literal paths.
  assert.deepEqual(
    serializeLogSource({ type: 'glob', path: '/var/log/a.log', format: 'auto', exclude: ['/var/log/b.log'] }),
    { type: 'file', path: '/var/log/a.log', format: 'auto' },
  );
  assert.deepEqual(serializeLogSource({ type: 'journald', unit: 'sshd', path: '/x', format: 'raw', exclude: ['/y'] }), {
    type: 'journald',
    unit: 'sshd',
  });
  assert.deepEqual(logSourcesPayload([globForm, journaldForm]), {
    sources: [
      { type: 'file', path: '/var/log/*.log', format: 'auto', exclude: ['/var/log/debug.log'] },
      { type: 'journald', unit: 'sshd' },
    ],
  });

  assert.equal(formatLogSourceType(apiGlob), 'glob');
  assert.equal(formatLogSourceType(apiFile), 'file');
  assert.equal(formatLogSourceType({ type: 'journald', unit: 'sshd' }), 'journald');
  assert.equal(formatLogSourceType({ type: 'glob', path: '' }), 'glob');
});

test('editing a glob path to a literal path clears stale excludes', () => {
  const glob = logSourceToForm({
    type: 'file',
    path: '/var/log/nginx/*.log',
    format: 'auto',
    exclude: ['/var/log/nginx/error.log'],
  });
  assert.equal(glob.type, 'glob');
  assert.deepEqual(glob.exclude, ['/var/log/nginx/error.log']);

  const edited = updateLogSourcePath(glob, '/var/log/nginx/access.log');
  assert.equal(edited.type, 'file');
  assert.equal(edited.path, '/var/log/nginx/access.log');
  assert.deepEqual(edited.exclude, []);
  assert.equal(sourceExcludeEditable(edited), false);
  const validation = validateLogSources([edited]);
  assert.equal(validation.valid, true, validation.issues[0]?.message || '');
  assert.deepEqual(serializeLogSource(edited), {
    type: 'file',
    path: '/var/log/nginx/access.log',
    format: 'auto',
  });

  // Changing glob to another glob keeps excludes editable and unchanged.
  const stillGlob = updateLogSourcePath(glob, '/var/log/nginx/*.access.log');
  assert.equal(stillGlob.type, 'glob');
  assert.deepEqual(stillGlob.exclude, ['/var/log/nginx/error.log']);

  // Editing the literal path back to a glob starts with no stale excludes.
  const backToGlob = updateLogSourcePath(edited, '/var/log/nginx/*.log');
  assert.equal(backToGlob.type, 'glob');
  assert.deepEqual(backToGlob.exclude, []);
  assert.equal(validateLogSources([backToGlob]).valid, true);

  // Literal source with a pre-existing exclude is also cleaned on edit.
  const cleaned = updateLogSourcePath(
    { type: 'file', path: '/var/log/a.log', format: 'raw', exclude: ['/var/log/b.log'] },
    '/var/log/c.log',
  );
  assert.deepEqual(cleaned.exclude, []);
  assert.equal(cleaned.format, 'raw');
  assert.equal(validateLogSources([cleaned]).valid, true);
});

test('managed path validation matches center whitelist rules', () => {
  for (const path of [
    '/var/log/a.log',
    '/var/log/nginx/access.log',
    '/var/log/*.log',
    '/var/log/nginx/*.log',
    '/www/wwwlogs/example.com.log',
    '/www/wwwlogs/*.log',
    '/var/lib/docker/containers/abc/abc-json.log',
    '/var/lib/docker/containers/*/*-json.log',
    '/var/log/a?.log',
  ]) {
    const result = validateManagedLogPath(path);
    assert.equal(result.valid, true, `${path}: ${result.error}`);
    assert.equal(validateLogSourcePath(path).valid, true, path);
  }

  for (const path of [
    '',
    '   ',
    'var/log/a.log',
    '/etc/passwd',
    '/root/.ssh/id_rsa',
    '/etc/shadow',
    '/var/log/../etc/passwd',
    '/var/log/./a.log',
    '/var/log//a.log',
    '/var/log/a.log/',
    '/var/log',
    '/var/log/',
    '/var/log*/a.log',
    '/var/log/a[',
    '/var/log/a\nb.log',
    '/var/log/a\u0000b.log',
    `/var/log/${'a'.repeat(1020)}`,
  ]) {
    const result = validateManagedLogPath(path);
    assert.equal(result.valid, false, `expected invalid: ${JSON.stringify(path)}`);
    assert.ok(result.error.length > 0);
  }
  assert.equal(canAttachLogPath('/var/log/a.log'), true);
  assert.equal(canAttachLogPath('/etc/passwd'), false);
  assert.match(validateAttachLogPath('/etc/nginx/access.log').error, /不在允许目录/);
  assert.match(validateAttachLogPath('/etc/nginx/access.log').error, /需移除后才能保存/);

  assert.equal(cleanPath('/var/log//a/../b/./c'), '/var/log/b/c');
  assert.equal(cleanPath('../a'), '../a');
  assert.equal(cleanPath('/../a'), '/a');
  assert.equal(cleanPath(''), '.');
});

test('managed source validation covers file, glob, journald and excludes', () => {
  assert.equal(validateManagedLogSource({ type: 'file', path: '/var/log/a.log', format: 'auto' }).valid, true);
  assert.equal(validateManagedLogSource({ type: 'file', path: '/var/log/a.log', format: '' }).valid, true);
  assert.equal(
    validateManagedLogSource({
      type: 'file',
      path: '/var/log/*.log',
      format: 'auto',
      exclude: ['/var/log/debug.log', '/var/log/*.gz'],
    }).valid,
    true,
  );
  assert.equal(
    validateManagedLogSource({ type: 'glob', path: '/var/log/*.log', format: 'auto' }).valid,
    true,
  );
  assert.equal(validateManagedLogSource({ type: 'journald', unit: 'sshd' }).valid, true);
  assert.equal(validateManagedLogSource({ type: 'journald', unit: 'nginx@site-a_1.service' }).valid, true);

  assert.match(validateManagedLogSource({ type: 'file', path: '/var/log/a.log', unit: 'sshd' }).error, /unit/);
  assert.match(
    validateManagedLogSource({
      type: 'file',
      path: '/var/log/a.log',
      exclude: ['/var/log/b.log'],
    }).error,
    /exclude/,
  );
  assert.equal(
    validateManagedLogSource({
      type: 'file',
      path: '/var/log/*.log',
      exclude: ['/etc/passwd'],
    }).valid,
    false,
  );
  assert.match(
    validateManagedLogSource({ type: 'file', path: '/var/log/a.log', format: 'json' }).error,
    /格式/,
  );
  assert.match(
    validateManagedLogSource({ type: 'journald', unit: 'sshd', path: '/var/log/a.log' }).error,
    /path/,
  );
  assert.match(
    validateManagedLogSource({ type: 'journald', unit: 'sshd', exclude: ['/var/log/a.log'] }).error,
    /exclude/,
  );
  assert.match(validateManagedLogSource({ type: 'journald', unit: 'sshd', format: 'auto' }).error, /format/);
  assert.match(validateManagedLogSource({ type: 'journald', unit: '' }).error, /unit/);
  assert.match(validateManagedLogSource({ type: 'journald', unit: '-sshd' }).error, /unit/);
  assert.match(validateManagedLogSource({ type: 'journald', unit: 'ssh d' }).error, /unit/);
  assert.match(
    validateManagedLogSource({
      type: 'file',
      path: '/var/log/*.log',
      exclude: Array.from({ length: 65 }, (_, i) => `/var/log/${i}.log`),
    }).error,
    /exclude/,
  );
  assert.match(validateManagedLogSource({ type: 'socket', path: '/var/log/a' }).error, /类型/);
  assert.equal(validateJournaldUnit('sshd').valid, true);
  assert.equal(validateJournaldUnit(`a${'b'.repeat(128)}`).valid, false);
});

test('draft validation flags outside-whitelist effective sources and blocks save', () => {
  const view = {
    supported: true,
    desired_revision: 0,
    desired_sources: [],
    effective_sources: [
      { type: 'file', path: '/etc/nginx/nginx.log', format: 'auto' },
      { type: 'file', path: '/var/log/nginx/access.log', format: 'auto' },
    ],
  };
  const draft = initialLogSourcesDraft(view);
  assert.equal(draft.length, 2);
  assert.equal(draft[0].path, '/etc/nginx/nginx.log');
  const invalid = validateLogSources(draft);
  assert.equal(invalid.valid, false);
  assert.equal(invalid.issues.length, 1);
  assert.equal(invalid.issues[0].index, 0);
  assert.match(invalid.issues[0].message, /不在允许目录/);
  assert.match(invalid.issues[0].message, /需移除后才能保存/);

  const fixed = removeLogSource(draft, 0);
  assert.equal(validateLogSources(fixed).valid, true);
  assert.deepEqual(fixed.map((source) => source.path), ['/var/log/nginx/access.log']);

  const managedView = {
    supported: true,
    desired_revision: 2,
    desired_sources: [{ type: 'file', path: '/var/log/*.log', format: 'auto' }],
    effective_sources: [{ type: 'file', path: '/var/log/a.log', format: 'auto' }],
  };
  assert.deepEqual(initialLogSourcesDraft(managedView).map((source) => source.path), ['/var/log/*.log']);
  assert.deepEqual(targetLogSources(managedView).map((source) => source.path), ['/var/log/*.log']);
  assert.deepEqual(targetLogSources(view).map((source) => source.path), [
    '/etc/nginx/nginx.log',
    '/var/log/nginx/access.log',
  ]);

  const unmanagedWithInvalidFormat = validateLogSources([
    { type: 'file', path: '/var/log/a.log', format: 'bad' },
  ]);
  assert.equal(unmanagedWithInvalidFormat.valid, false);
  assert.match(unmanagedWithInvalidFormat.issues[0].message, /格式/);

  const duplicateFiles = validateLogSources([
    { type: 'file', path: '/var/log/a.log', format: 'auto' },
    { type: 'file', path: '/var/log/a.log', format: 'raw' },
  ]);
  assert.equal(duplicateFiles.valid, false);
  assert.equal(duplicateFiles.issues.length, 1);
  assert.equal(duplicateFiles.issues[0].index, 1);
  assert.match(duplicateFiles.issues[0].message, /重复/);

  const duplicateJournald = validateLogSources([
    { type: 'journald', unit: 'sshd' },
    { type: 'journald', unit: 'sshd' },
  ]);
  assert.equal(duplicateJournald.valid, false);
  assert.equal(duplicateJournald.issues[0].index, 1);

  const tooMany = validateLogSources(
    Array.from({ length: 65 }, (_, i) => ({ type: 'file', path: `/var/log/${i}.log`, format: 'auto' })),
  );
  assert.equal(tooMany.valid, false);
  assert.match(tooMany.errors[0], /64/);

  assert.equal(validateLogSources(null).valid, false);
});

test('source add/remove/normalize helpers are pure and default new sources to format=auto', () => {
  const initial = [{ type: 'file', path: '/var/log/a.log', format: 'raw' }];
  const addedFile = addLogSource(initial, 'file');
  assert.equal(initial.length, 1);
  assert.equal(addedFile.length, 2);
  assert.deepEqual(addedFile[1], createLogSource('file'));
  assert.equal(addedFile[1].format, 'auto');

  const addedGlob = addLogSource(addedFile, 'glob');
  assert.equal(addedGlob[2].type, 'glob');
  assert.equal(addedGlob[2].format, 'auto');
  const addedJournald = addLogSource(addedGlob, 'journald');
  assert.equal(addedJournald[3].type, 'journald');
  assert.equal(addedJournald[3].format, '');

  const removed = removeLogSource(addedJournald, 1);
  assert.equal(removed.length, 3);
  assert.equal(removed[0].path, '/var/log/a.log');
  assert.equal(removeLogSource(removed, 99).length, 3);
  assert.equal(removeLogSource(removed, -1).length, 3);

  const converted = normalizeLogSources([
    null,
    { type: 'file', path: '/var/log/*.log', format: 'auto', exclude: ['/var/log/a.log'] },
    { type: 'journald', unit: 'sshd' },
  ]);
  assert.equal(converted[0].type, 'file');
  assert.equal(converted[1].type, 'glob');
  assert.equal(converted[2].type, 'journald');
  assert.equal(normalizeLogSource(undefined).type, 'file');
  assert.deepEqual(normalizeLogSources(null), []);
});

test('path coverage and exclusion use glob matching and excludes', () => {
  const literal = { type: 'file', path: '/var/log/a.log', format: 'auto' };
  const glob = {
    type: 'file',
    path: '/var/log/*.log',
    format: 'auto',
    exclude: ['/var/log/debug.log', '*.gz'],
  };
  assert.equal(sourceMatchesPath(literal, '/var/log/a.log'), true);
  assert.equal(sourceMatchesPath(literal, '/var/log/a.log/'), true); // cleaned equality
  assert.equal(sourceMatchesPath(literal, '/var/log/b.log'), false);
  assert.equal(sourceCoversPath(literal, '/var/log/a.log'), true);
  assert.equal(sourceMatchesPath(glob, '/var/log/a.log'), true);
  assert.equal(sourceMatchesPath(glob, '/var/log/sub/a.log'), false);
  assert.equal(sourceMatchesPath({ type: 'journald', unit: 'sshd' }, '/var/log/a.log'), false);

  const sources = [literal, glob];
  assert.equal(isPathCovered(sources, '/var/log/a.log'), true);
  assert.equal(isPathCovered(sources, '/var/log/b.log'), true);
  assert.equal(isPathCovered(sources, '/var/log/debug.log'), false);
  assert.equal(isPathExcludedBySources(sources, '/var/log/debug.log'), true);
  const broadGlob = [
    { type: 'file', path: '/var/log/*', format: 'auto', exclude: ['/var/log/*.gz'] },
  ];
  assert.equal(isPathCovered(broadGlob, '/var/log/a.gz'), false);
  assert.equal(isPathExcludedBySources(broadGlob, '/var/log/a.gz'), true);
  assert.equal(isPathCovered(sources, '/var/log/a.log.gz'), false);
  assert.equal(isPathCovered(sources, '/var/log/sub/b.log'), false);
  assert.equal(isPathExcludedBySources(sources, '/var/log/sub/b.log'), false);
  assert.equal(isPathCovered([], '/var/log/a.log'), false);
  assert.equal(isPathCovered(null, '/var/log/a.log'), false);
});

test('attach/detach single path mutates excludes or literal sources idempotently', () => {
  const target = '/var/log/nginx/access.log';
  const activeSources = [
    { type: 'file', path: '/var/log/nginx/*.log', format: 'auto', exclude: ['/var/log/nginx/error.log'] },
    { type: 'journald', unit: 'sshd' },
  ];

  // Cover an excluded path: remove exact exclude, no new literal source.
  const excludedSources = [
    {
      type: 'file',
      path: '/var/log/nginx/*.log',
      format: 'auto',
      exclude: ['/var/log/nginx/error.log', target],
    },
  ];
  const attached = attachLogPath(excludedSources, target);
  assert.equal(isPathCovered(attached, target), true);
  assert.deepEqual(attached[0].exclude, ['/var/log/nginx/error.log']);
  assert.equal(attached.length, 1);
  assert.deepEqual(attachLogPath(attached, target), attached);

  // Already covered by a glob: no change at all.
  assert.deepEqual(attachLogPath(activeSources, target), normalizeLogSources(activeSources));
  const reattachedExcluded = attachLogPath(activeSources, '/var/log/nginx/error.log');
  assert.equal(isPathCovered(reattachedExcluded, '/var/log/nginx/error.log'), true);
  assert.deepEqual(reattachedExcluded[0].exclude, []);
  assert.deepEqual(attachLogPath(reattachedExcluded, '/var/log/nginx/error.log'), reattachedExcluded);

  // Not covered: append a literal file source with format=auto.
  const newPath = '/www/wwwlogs/example.com.log';
  const added = attachLogPath(activeSources, newPath);
  assert.equal(added.length, activeSources.length + 1);
  assert.deepEqual(added[added.length - 1], {
    type: 'file',
    path: newPath,
    unit: '',
    format: 'auto',
    exclude: [],
  });
  assert.equal(isPathCovered(added, newPath), true);
  assert.deepEqual(attachLogPath(added, newPath), added);
  // Original list is not mutated.
  assert.equal(activeSources.length, 2);

  // Excluded by a broad non-exact pattern still needs a literal source.
  const broadExcluded = [
    { type: 'file', path: '/www/wwwlogs/*.log', format: 'auto', exclude: ['/www/wwwlogs/*.gz'] },
  ];
  const broadAttached = attachLogPath(broadExcluded, '/www/wwwlogs/a.log.gz');
  assert.equal(broadAttached.length, 2);
  assert.equal(broadAttached[1].path, '/www/wwwlogs/a.log.gz');
  assert.equal(broadAttached[1].format, 'auto');
  assert.deepEqual(attachLogPath(broadAttached, '/www/wwwlogs/a.log.gz'), broadAttached);

  // Detach a path covered by a glob: add exact exclude to every matching glob.
  const multiGlob = [
    { type: 'file', path: '/var/log/*/*.log', format: 'auto', exclude: ['/var/log/other.log'] },
    { type: 'file', path: '/var/log/nginx/*.log', format: 'auto' },
    { type: 'journald', unit: 'sshd' },
  ];
  const detached = detachLogPath(multiGlob, target);
  assert.equal(isPathCovered(detached, target), false);
  assert.equal(isPathExcludedBySources(detached, target), true);
  assert.deepEqual(detached[0].exclude, ['/var/log/other.log', target]);
  assert.deepEqual(detached[1].exclude, [target]);
  assert.equal(detached[2].unit, 'sshd');
  assert.deepEqual(detachLogPath(detached, target), detached);

  // Detach from a glob and a literal source at once.
  const mixed = [
    { type: 'file', path: target, format: 'auto' },
    { type: 'file', path: '/var/log/nginx/*.log', format: 'auto' },
  ];
  const detachedMixed = detachLogPath(mixed, target);
  assert.equal(detachedMixed.length, 1);
  assert.equal(detachedMixed[0].path, '/var/log/nginx/*.log');
  assert.deepEqual(detachedMixed[0].exclude, [target]);
  assert.equal(isPathCovered(detachedMixed, target), false);

  // Detach literal-only path simply removes it; missing path is a no-op copy.
  const literalOnly = [{ type: 'file', path: target, format: 'raw' }];
  assert.deepEqual(detachLogPath(literalOnly, target), []);
  assert.deepEqual(detachLogPath(literalOnly, '/var/log/absent.log'), [
    { type: 'file', path: target, unit: '', format: 'raw', exclude: [] },
  ]);

  const toggledOn = toggleLogPath(activeSources, newPath);
  assert.equal(isPathCovered(toggledOn, newPath), true);
  const toggledOff = toggleLogPath(toggledOn, newPath);
  assert.equal(isPathCovered(toggledOff, newPath), false);
  assert.equal(attachLogPath([], '/var/log/a.log').length, 1);
  assert.deepEqual(attachLogPath(activeSources, ''), normalizeLogSources(activeSources));
  assert.deepEqual(detachLogPath(activeSources, ''), normalizeLogSources(activeSources));
});

test('old agent disables controls and nginx rows disable outside-whitelist attach', () => {
  const unsupportedView = { supported: false, online: true, effective_sources: [] };
  const inside = '/var/log/other.log';
  const unsupportedAction = nginxLogActionView(unsupportedView, { path: inside, tailed: false });
  assert.equal(unsupportedAction.disabled, true);
  assert.equal(unsupportedAction.label, '接入');
  assert.equal(unsupportedAction.reason, LOG_SOURCE_UNSUPPORTED_MESSAGE);
  assert.equal(unsupportedAction.supported, false);

  const supportedUnmanaged = {
    supported: true,
    online: true,
    desired_revision: 0,
    desired_sources: [],
    effective_sources: [{ type: 'file', path: '/var/log/nginx/*.log', format: 'auto' }],
  };
  const outsideAction = nginxLogActionView(supportedUnmanaged, {
    path: '/etc/nginx/access.log',
    tailed: false,
  });
  assert.equal(outsideAction.disabled, true);
  assert.equal(outsideAction.allowed, false);
  assert.equal(outsideAction.action, 'attach');
  assert.match(outsideAction.reason, /不在允许目录/);
  assert.match(outsideAction.reason, /无法从面板接入/);

  const coveredPath = '/var/log/nginx/access.log';
  const insideAction = nginxLogActionView(supportedUnmanaged, { path: coveredPath, tailed: true });
  assert.equal(insideAction.disabled, false);
  assert.equal(insideAction.allowed, true);
  assert.equal(insideAction.targetCovered, true);
  assert.equal(insideAction.label, '取消接入');
  assert.equal(insideAction.pending, false);

  const notYetAttached = nginxLogActionView(supportedUnmanaged, { path: inside, tailed: false });
  assert.equal(notYetAttached.label, '接入');
  assert.equal(notYetAttached.targetCovered, false);
  assert.equal(notYetAttached.disabled, false);
});

test('nginx rows report target and effective differences while pending', () => {
  const target = '/www/wwwlogs/a.log';
  const pendingOnline = {
    supported: true,
    online: true,
    desired_revision: 2,
    desired_sources: [{ type: 'file', path: '/www/wwwlogs/*.log', format: 'auto' }],
    reported_revision: 1,
    reported_status: 'applied',
    effective_managed: true,
    effective_sources: [],
  };
  const targetOn = nginxLogActionView(pendingOnline, { path: target, tailed: false });
  assert.equal(targetOn.actualTailed, false);
  assert.equal(targetOn.targetCovered, true);
  assert.equal(targetOn.pending, true);
  assert.equal(targetOn.action, 'detach');
  assert.equal(targetOn.label, '取消接入');
  assert.match(targetOn.pendingNotice, /面板目标：接入/);
  assert.match(targetOn.pendingNotice, /待生效/);
  assert.doesNotMatch(targetOn.pendingNotice, /等待 Agent 上线/);

  const pendingOffline = {
    ...pendingOnline,
    online: false,
    desired_sources: [],
    effective_sources: [{ type: 'file', path: '/www/wwwlogs/*.log', format: 'auto' }],
  };
  const targetOff = nginxLogActionView(pendingOffline, { path: target, tailed: true });
  assert.equal(targetOff.actualTailed, true);
  assert.equal(targetOff.targetCovered, false);
  assert.equal(targetOff.pending, true);
  assert.equal(targetOff.action, 'attach');
  assert.equal(targetOff.label, '接入');
  assert.match(targetOff.pendingNotice, /面板目标：取消接入/);
  assert.match(targetOff.pendingNotice, /等待 Agent 上线/);

  const applied = {
    ...pendingOnline,
    reported_revision: 2,
    reported_status: 'applied',
    effective_managed: true,
    effective_sources: pendingOnline.desired_sources,
  };
  const appliedAction = nginxLogActionView(applied, { path: target, tailed: true });
  assert.equal(appliedAction.pending, false);
  assert.equal(appliedAction.pendingNotice, '');
});


test('shared log source contract matches exported prefixes, limits and path/glob/exclude behavior', async () => {
  const testDir = path.dirname(fileURLToPath(import.meta.url));
  const contractPath = path.resolve(testDir, '..', '..', 'contracts', 'go-js-contract.json');
  const contract = JSON.parse(await readFile(contractPath, 'utf8'));
  const logSources = contract.logSources;

  assert.deepEqual(MANAGED_LOG_PREFIXES, logSources.managedPrefixes);
  assert.equal(MAX_LOG_SOURCES, logSources.limits.maxSources);
  assert.equal(MAX_LOG_SOURCE_EXCLUDES, logSources.limits.maxExcludes);
  assert.equal(MAX_LOG_SOURCE_PATH_BYTES, logSources.limits.maxPathBytes);

  for (const tc of logSources.globPatternCases) {
    assert.equal(isGlobPattern(tc.value), tc.isGlob, `isGlobPattern(${tc.value})`);
  }
  for (const tc of logSources.globCases) {
    assert.equal(globMatches(tc.pattern, tc.name), tc.matches, `globMatches(${tc.pattern}, ${tc.name})`);
  }
  for (const tc of logSources.excludeCases) {
    assert.equal(isExcluded(tc.path, tc.patterns), tc.excluded, `isExcluded(${tc.path}, ${JSON.stringify(tc.patterns)})`);
  }
  for (const tc of logSources.basePathCases) {
    const result = validateLogSourcePath(tc.path);
    assert.equal(result.valid, tc.valid, `validateLogSourcePath(${JSON.stringify(tc.path)}): ${result.error}`);
  }
  for (const tc of logSources.managedPathCases) {
    const result = validateManagedLogSource({ type: 'file', path: tc.path });
    assert.equal(result.valid, tc.valid, `validateManagedLogSource(${JSON.stringify(tc.path)}): ${result.error}`);
  }

  const maxPath = 'a'.repeat(logSources.limits.maxPathBytes);
  assert.equal(validateLogSourcePath(maxPath).valid, true);
  assert.equal(validateLogSourcePath(`${maxPath}a`).valid, false);

  const excludes = Array.from(
    { length: logSources.limits.maxExcludes },
    (_, index) => `/var/log/exclude-${index}.log`,
  );
  assert.equal(
    validateManagedLogSource({ type: 'glob', path: '/var/log/*.log', format: 'auto', exclude: excludes }).valid,
    true,
  );
  assert.equal(
    validateManagedLogSource({
      type: 'glob',
      path: '/var/log/*.log',
      format: 'auto',
      exclude: [...excludes, '/var/log/extra.log'],
    }).valid,
    false,
  );

  const sources = Array.from(
    { length: logSources.limits.maxSources },
    (_, index) => ({ type: 'file', path: `/var/log/source-${index}.log`, format: 'auto' }),
  );
  assert.equal(validateLogSources(sources).valid, true);
  assert.equal(
    validateLogSources([...sources, { type: 'file', path: '/var/log/source-extra.log', format: 'auto' }]).valid,
    false,
  );
});
