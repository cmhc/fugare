import assert from 'node:assert/strict';
import test from 'node:test';

import {
  agentUpdateAvailability,
  agentUpdateResultNotice,
  buildQuery,
  formatBytes,
  formatDecisionStatus,
  formatDuration,
  formatEnforcerMode,
  formatEventKind,
  formatExpiry,
  formatHourLabel,
  formatNginxLogOrigin,
  formatPagination,
  formatRelativeTime,
  formatScope,
  formatServerStatus,
  formatStatus,
  formatTime,
  formatTimeShort,
  formatTokenStatus,
  normalizePagination,
} from '../src/lib/format.js';

const T = Date.UTC(2026, 11, 21, 2, 24, 0); // 2026-12-21 02:24:00 UTC

test('format time helpers', () => {
  assert.equal(formatTime(T, { timeZone: 'UTC' }), '2026-12-21 02:24:00');
  assert.equal(formatTime(T, { timeZone: 'UTC', withSeconds: false }), '2026-12-21 02:24');
  assert.equal(formatTime(T, { timeZone: 'Asia/Shanghai' }), '2026-12-21 10:24:00');
  assert.equal(formatTime(T, { timeZone: 'Asia/Shanghai', withSeconds: false }), '2026-12-21 10:24');
  assert.equal(formatTime(0), '—');
  assert.equal(formatTime(null), '—');
  assert.equal(formatTime(undefined), '—');
  assert.equal(formatTime('not-a-timestamp'), '—');

  assert.equal(formatTimeShort(T, { timeZone: 'UTC' }), '12-21 02:24');
  assert.equal(formatTimeShort(0), '—');

  assert.equal(formatHourLabel(T, { timeZone: 'UTC' }), '02:00');
  assert.equal(formatHourLabel(Date.UTC(2026, 11, 21, 0, 0, 0), { timeZone: 'UTC' }), '00:00');
  assert.equal(formatHourLabel(null), '—');
});

test('formatRelativeTime covers past, future, and fallback', () => {
  const now = T;
  assert.equal(formatRelativeTime(now, now), '刚刚');
  assert.equal(formatRelativeTime(now - 4000, now), '刚刚');
  assert.equal(formatRelativeTime(now - 30_000, now), '30 秒前');
  assert.equal(formatRelativeTime(now - 5 * 60_000, now), '5 分钟前');
  assert.equal(formatRelativeTime(now - 2 * 3600_000, now), '2 小时前');
  assert.equal(formatRelativeTime(now - 3 * 86400_000, now), '3 天前');

  assert.equal(formatRelativeTime(now + 30_000, now), '30 秒后');
  assert.equal(formatRelativeTime(now + 5 * 60_000, now), '5 分钟后');
  assert.equal(formatRelativeTime(now + 2 * 3600_000, now), '2 小时后');

  const old = now - 45 * 86400_000;
  assert.equal(formatRelativeTime(old, now), formatTime(old));

  assert.equal(formatRelativeTime(0, now), '—');
  assert.equal(formatRelativeTime(null, now), '—');
  assert.equal(formatRelativeTime(now, NaN), '—');
});

test('formatDuration and formatExpiry', () => {
  assert.equal(formatDuration(0), '0 秒');
  assert.equal(formatDuration(45), '45 秒');
  assert.equal(formatDuration(60), '1 分钟');
  assert.equal(formatDuration(90), '1 分钟 30 秒');
  assert.equal(formatDuration(3600), '1 小时');
  assert.equal(formatDuration(3660), '1 小时 1 分钟');
  assert.equal(formatDuration(86400), '1 天');
  assert.equal(formatDuration(90000), '1 天 1 小时');
  assert.equal(formatDuration(-10), '0 秒');
  assert.equal(formatDuration(NaN), '—');
  assert.equal(formatDuration('60'), '—');

  assert.equal(formatExpiry(T - 1000, T), '已过期');
  assert.equal(formatExpiry(T, T), '已过期');
  assert.equal(formatExpiry(T + 3600_000, T), '1 小时后到期');
  assert.equal(formatExpiry(T + 90_000, T), '1 分钟 30 秒后到期');
  assert.equal(formatExpiry(0, T), '—');
  assert.equal(formatExpiry(T + 1000, NaN), '—');
});

test('status and label formatters', () => {
  assert.equal(formatServerStatus(true), '在线');
  assert.equal(formatServerStatus(false), '离线');
  assert.equal(formatServerStatus(undefined), '离线');

  assert.equal(formatDecisionStatus('active'), '生效中');
  assert.equal(formatDecisionStatus('expired'), '已过期');
  assert.equal(formatDecisionStatus('removed'), '已移除');
  assert.equal(formatDecisionStatus('mystery'), 'mystery');
  assert.equal(formatDecisionStatus(null), '—');

  assert.equal(formatTokenStatus('active'), '有效');
  assert.equal(formatTokenStatus('used'), '已使用');
  assert.equal(formatTokenStatus('expired'), '已过期');
  assert.equal(formatTokenStatus('revoked'), '已吊销');
  assert.equal(formatTokenStatus(undefined), '—');

  assert.equal(formatScope('local'), '本机');
  assert.equal(formatScope('global'), '全局');
  assert.equal(formatScope(''), '—');

  assert.equal(formatEnforcerMode('nftables'), 'nftables');
  assert.equal(formatEnforcerMode('nft-json'), 'nft -j');
  assert.equal(formatEnforcerMode('memory'), 'memory');
  assert.equal(formatEnforcerMode('custom'), 'custom');
  assert.equal(formatEnforcerMode(null), '—');

  assert.equal(formatEventKind('rule_match'), '规则命中');
  assert.equal(formatEventKind('ban_applied'), '封禁生效');
  assert.equal(formatEventKind('ban_expired'), '封禁到期');
  assert.equal(formatEventKind('ban_removed'), '封禁移除');
  assert.equal(formatEventKind('ban_rejected_whitelist'), '白名单拒绝');
  assert.equal(formatEventKind('circuit_breaker'), '熔断暂停');
  assert.equal(formatEventKind('other'), 'other');

  assert.equal(formatNginxLogOrigin('configured'), '已配置');
  assert.equal(formatNginxLogOrigin('nginx_config'), 'nginx 配置');
  assert.equal(formatNginxLogOrigin('common'), '常见路径');
  assert.equal(formatNginxLogOrigin('container'), '容器日志');
  assert.equal(formatNginxLogOrigin('custom'), 'custom');
  assert.equal(formatNginxLogOrigin(''), '—');

  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2048), '2 KiB');
  assert.equal(formatBytes(1536), '1.5 KiB');
  assert.equal(formatBytes(5 * 1024 * 1024), '5 MiB');
  assert.equal(formatBytes(-1), '0 B');
  assert.equal(formatBytes(null), '0 B');

  assert.deepEqual(agentUpdateAvailability({ online: true, agent_update_supported: true }), {
    available: true,
    reason: '',
  });
  assert.equal(agentUpdateAvailability({ online: false, agent_update_supported: true }).available, false);
  assert.equal(agentUpdateAvailability({ online: true, agent_update_supported: false }).available, false);
  assert.equal(agentUpdateAvailability(null).available, false);
  assert.equal(agentUpdateResultNotice({ status: 'updated', message: 'updated a -> b' }).tone, 'success');
  assert.equal(agentUpdateResultNotice({ status: 'up_to_date' }).tone, '');
  assert.equal(agentUpdateResultNotice({ status: 'failed', message: 'boom' }).tone, 'danger');
  assert.equal(agentUpdateResultNotice({ status: 'failed', message: 'boom' }).text, 'Agent 升级失败：boom');

  assert.equal(formatStatus('pending'), '待审批');
  assert.equal(formatStatus('approved'), '已批准');
  assert.equal(formatStatus('rejected'), '已拒绝');
  assert.equal(formatStatus('online'), '在线');
  assert.equal(formatStatus(undefined), '—');
});

test('pagination normalization and summary formatting', () => {
  const empty = normalizePagination({ total: 0, limit: 20, offset: 0 });
  assert.deepEqual(
    {
      total: empty.total,
      limit: empty.limit,
      offset: empty.offset,
      page: empty.page,
      totalPages: empty.totalPages,
      from: empty.from,
      to: empty.to,
      hasPrev: empty.hasPrev,
      hasNext: empty.hasNext,
    },
    {
      total: 0,
      limit: 20,
      offset: 0,
      page: 1,
      totalPages: 1,
      from: 0,
      to: 0,
      hasPrev: false,
      hasNext: false,
    },
  );
  assert.equal(formatPagination({ total: 0, limit: 20, offset: 0 }), '共 0 条');
  assert.equal(formatPagination(0, 20, 0), '共 0 条');

  const middle = normalizePagination({ total: 45, limit: 20, offset: 20 });
  assert.equal(middle.page, 2);
  assert.equal(middle.totalPages, 3);
  assert.equal(middle.from, 21);
  assert.equal(middle.to, 40);
  assert.equal(middle.hasPrev, true);
  assert.equal(middle.hasNext, true);
  assert.equal(middle.prevOffset, 0);
  assert.equal(middle.nextOffset, 40);
  assert.equal(
    formatPagination({ total: 45, limit: 20, offset: 20 }),
    '第 21–40 条，共 45 条（第 2 / 3 页）',
  );
  assert.equal(formatPagination(45, 20, 20), '第 21–40 条，共 45 条（第 2 / 3 页）');

  const last = normalizePagination({ total: 45, limit: 20, offset: 40 });
  assert.equal(last.page, 3);
  assert.equal(last.from, 41);
  assert.equal(last.to, 45);
  assert.equal(last.hasPrev, true);
  assert.equal(last.hasNext, false);
  assert.equal(last.nextOffset, 40);

  const clamped = normalizePagination({ total: 45, limit: 20, offset: 999 });
  assert.equal(clamped.offset, 40);
  assert.equal(clamped.page, 3);

  const fallback = normalizePagination({ total: -5, limit: 0, offset: -1 });
  assert.equal(fallback.total, 0);
  assert.equal(fallback.limit, 20);
  assert.equal(fallback.offset, 0);
});

test('buildQuery skips empty values and encodes parameters', () => {
  assert.equal(buildQuery(), '');
  assert.equal(buildQuery({}), '');
  assert.equal(
    buildQuery({ server_id: 'srv-1', kind: 'rule_match', empty: '', missing: null, undef: undefined, blank: '   ' }),
    '?server_id=srv-1&kind=rule_match',
  );
  assert.equal(buildQuery({ ip: '203.0.113.1', limit: 50, offset: 0 }), '?ip=203.0.113.1&limit=50&offset=0');
  assert.equal(buildQuery({ scope: ['local', 'global'] }), '?scope=local%2Cglobal');
  assert.equal(buildQuery({ q: 'a b' }), '?q=a+b');
});
