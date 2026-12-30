import assert from 'node:assert/strict';
import test from 'node:test';

import {
  createUpdateController,
  isUpdateActionable,
  normalizeUpdateStatus,
  updateBannerView,
  updateTargetLabel,
  updateVersionKey,
} from '../src/lib/updateState.js';

async function flushPromises(rounds = 20) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function createFakeClock(start = 10_000) {
  let now = start;
  let nextId = 1;
  const timers = new Map();
  return {
    now: () => now,
    setTimer(fn, ms) {
      const id = nextId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimer(id) {
      timers.delete(id);
    },
    advance(ms) {
      now += ms;
    },
    count() {
      return timers.size;
    },
    nextDelay() {
      const first = timers.values().next().value;
      return first ? first.ms : null;
    },
    async runNext() {
      const entry = timers.entries().next();
      assert.equal(entry.done, false, 'expected a scheduled timer');
      const [id, timer] = entry.value;
      timers.delete(id);
      const result = timer.fn();
      await Promise.resolve(result);
      await flushPromises();
      return result;
    },
  };
}

function status(overrides = {}) {
  return normalizeUpdateStatus({
    configured: true,
    current_version: 'v1.0.0',
    latest_version: 'v2.0.0',
    channel: 'latest',
    download_base: 'https://dl.example.com/fugare',
    update_available: true,
    center_update_available: true,
    ctl_update_available: true,
    checked_at: 1_700_000_000_000,
    applying: false,
    error: '',
    ...overrides,
  });
}

test('normalizeUpdateStatus and view helpers expose safe defaults', () => {
  const empty = normalizeUpdateStatus(null);
  assert.equal(empty.configured, false);
  assert.equal(empty.update_available, false);
  assert.equal(empty.checked_at, 0);
  assert.equal(empty.error, '');
  assert.equal(isUpdateActionable(empty), false);

  const ready = status();
  assert.equal(isUpdateActionable(ready), true);
  assert.equal(updateTargetLabel(ready), 'v2.0.0');
  assert.equal(updateVersionKey(ready), 'v2.0.0');
  assert.equal(
    updateTargetLabel(normalizeUpdateStatus({ latest_center_sha256: 'abcdef0123456789' })),
    'sha abcdef012345',
  );
  assert.equal(isUpdateActionable(status({ applying: true })), false);
  assert.equal(isUpdateActionable(status({ configured: false })), false);
});

test('updateBannerView reflects availability, applying, failure and success states', () => {
  const baseState = {
    status: status(),
    loaded: true,
    phase: 'idle',
    error: '',
    targetVersion: '',
    dismissedKey: '',
    checkError: '',
  };
  let view = updateBannerView(baseState);
  assert.equal(view.tone, 'info');
  assert.match(view.title, /发现新版本 v2\.0\.0/);
  assert.equal(view.primaryLabel, '立即更新');
  assert.equal(view.dismissLabel, '稍后');

  view = updateBannerView({ ...baseState, dismissedKey: 'v2.0.0' });
  assert.equal(view, null);

  view = updateBannerView({ ...baseState, phase: 'updating', targetVersion: 'v2.0.0' });
  assert.equal(view.tone, 'info');
  assert.match(view.title, /正在更新到 v2\.0\.0/);
  assert.equal(view.primaryLabel, '');

  view = updateBannerView({ ...baseState, phase: 'failed', error: 'boom' });
  assert.equal(view.tone, 'danger');
  assert.equal(view.title, '更新失败');
  assert.equal(view.detail, 'boom');
  assert.equal(view.primaryLabel, '重试');
  assert.equal(view.dismissLabel, '关闭');

  view = updateBannerView({ ...baseState, phase: 'succeeded' });
  assert.equal(view.tone, 'success');
  assert.equal(view.title, '更新完成');
});

test('controller confirms before applying and dismisses only the current release', async () => {
  const clock = createFakeClock();
  let confirmedMessage = '';
  let applyCalls = 0;
  const controller = createUpdateController({
    fetchStatus: async () => status(),
    applyUpdate: async () => {
      applyCalls += 1;
      return { status: 'updating', current_version: 'v1.0.0', target_version: 'v2.0.0' };
    },
    confirm: (message) => {
      confirmedMessage = message;
      return false;
    },
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });

  await controller.refresh({ force: true });
  assert.equal(updateBannerView(controller.getState()).primaryLabel, '立即更新');

  const cancelled = await controller.startUpdate();
  assert.deepEqual(cancelled, { ok: false, cancelled: true });
  assert.equal(applyCalls, 0);
  assert.match(confirmedMessage, /v2\.0\.0/);

  controller.dismiss();
  assert.equal(updateBannerView(controller.getState()), null);
  assert.equal(controller.getState().dismissedKey, 'v2.0.0');

  // A later release clears the old dismissal key.
  await controller.refresh({ force: false });
  assert.equal(updateBannerView(controller.getState()), null);
  controller.dismiss();
  let current = status({ latest_version: 'v3.0.0' });
  const nextController = createUpdateController({
    fetchStatus: async () => current,
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });
  await nextController.refresh({ force: false });
  nextController.dismiss();
  current = status({ latest_version: 'v3.1.0' });
  await nextController.refresh({ force: false });
  assert.match(updateBannerView(nextController.getState()).title, /v3\.1\.0/);
});

test('confirmed update polls health across restart and reloads after success', async () => {
  const clock = createFakeClock();
  const timers = clock;
  let statusResponse = status();
  let healthCalls = 0;
  let statusRefreshes = 0;
  let reloads = 0;

  const controller = createUpdateController({
    fetchStatus: async (force) => {
      if (force) statusRefreshes += 1;
      return statusResponse;
    },
    applyUpdate: async () => ({ status: 'updating', current_version: 'v1.0.0', target_version: 'v2.0.0' }),
    fetchHealth: async () => {
      healthCalls += 1;
      if (healthCalls === 1) throw new Error('connection refused');
      return { status: 'ok', version: 'v2.0.0' };
    },
    confirm: () => true,
    onReload: () => {
      reloads += 1;
    },
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    watchPollMs: 1000,
    successDelayMs: 50,
  });

  await controller.refresh({ force: true });
  const result = await controller.startUpdate();
  assert.deepEqual(result, { ok: true });
  assert.equal(controller.getState().phase, 'updating');
  assert.equal(controller.getState().targetVersion, 'v2.0.0');
  assert.equal(timers.nextDelay(), 1000);

  // First poll: health fails -> center restarting, keep waiting.
  await timers.runNext();
  assert.equal(controller.getState().phase, 'updating');
  assert.equal(timers.nextDelay(), 1000);

  // Second poll: health answers with the new version; verify status via refresh.
  statusResponse = status({
    current_version: 'v2.0.0',
    latest_version: 'v2.0.0',
    update_available: false,
    center_update_available: false,
    ctl_update_available: false,
  });
  await timers.runNext();
  assert.equal(controller.getState().phase, 'succeeded');
  assert.equal(controller.getState().status.update_available, false);
  assert.equal(statusRefreshes, 2);
  assert.equal(timers.nextDelay(), 50);

  await timers.runNext();
  assert.equal(reloads, 1);
});

test('rollback after restart reports failure and keeps old version details', async () => {
  const clock = createFakeClock();
  let healthCalls = 0;
  const controller = createUpdateController({
    fetchStatus: async () => status(),
    applyUpdate: async () => ({ status: 'updating', current_version: 'v1.0.0', target_version: 'v2.0.0' }),
    fetchHealth: async () => {
      healthCalls += 1;
      if (healthCalls === 1) throw new Error('down');
      return { status: 'ok', version: 'v1.0.0' };
    },
    confirm: () => true,
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
  });

  await controller.refresh({ force: false });
  await controller.startUpdate();
  await clock.runNext();
  assert.equal(controller.getState().phase, 'updating');
  await clock.runNext();
  const state = controller.getState();
  assert.equal(state.phase, 'failed');
  assert.match(state.error, /回滚/);
});

test('status probe surfaces early update service failure and apply errors are shown', async () => {
  const clock = createFakeClock();
  let statusCalls = 0;
  let applyError = null;
  const controller = createUpdateController({
    fetchStatus: async () => {
      statusCalls += 1;
      if (statusCalls >= 3) {
        return status({
          applying: false,
          error: '更新服务已结束但 center 未重启',
        });
      }
      return status();
    },
    applyUpdate: async () => {
      if (applyError) throw applyError;
      return { status: 'updating', current_version: 'v1.0.0', target_version: 'v2.0.0' };
    },
    fetchHealth: async () => ({ status: 'ok', version: 'v1.0.0' }),
    confirm: () => true,
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    statusEveryPolls: 1,
    watchPollMs: 1000,
  });

  await controller.refresh({ force: false });
  assert.equal(controller.getState().status.applying, false);

  const err = new Error('start failed');
  err.code = 'UPDATE_FAILED';
  applyError = err;
  const failed = await controller.startUpdate();
  assert.equal(failed.ok, false);
  assert.equal(controller.getState().phase, 'failed');
  assert.equal(controller.getState().error, 'start failed');

  // Retry succeeds; on the second watch poll the status endpoint reports an
  // early failure while health still answers with the old version.
  applyError = null;
  statusCalls = 1;
  await controller.startUpdate();
  await clock.runNext();
  assert.equal(controller.getState().phase, 'updating');
  await clock.runNext();
  assert.equal(controller.getState().phase, 'failed');
  assert.match(controller.getState().error, /未重启/);
});

test('timeout and server-applying status on reload are handled', async () => {
  const clock = createFakeClock(0);
  const controller = createUpdateController({
    fetchStatus: async () => status(),
    applyUpdate: async () => ({ status: 'updating', current_version: 'v1.0.0', target_version: 'v2.0.0' }),
    fetchHealth: async () => ({ status: 'ok', version: 'v1.0.0' }),
    confirm: () => true,
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    watchPollMs: 1000,
    restartTimeoutMs: 1500,
  });

  await controller.refresh({ force: false });
  await controller.startUpdate();
  await clock.runNext();
  assert.equal(controller.getState().phase, 'updating');
  clock.advance(2000);
  await clock.runNext();
  assert.equal(controller.getState().phase, 'failed');
  assert.match(controller.getState().error, /超时/);

  // Reloading the page mid-update should enter the updating phase from the
  // server's applying flag and watch health automatically.
  const midClock = createFakeClock();
  let midStatus = status({ applying: true });
  const mid = createUpdateController({
    fetchStatus: async () => midStatus,
    fetchHealth: async () => ({ status: 'ok', version: 'v2.0.0' }),
    now: midClock.now,
    setTimer: midClock.setTimer,
    clearTimer: midClock.clearTimer,
  });
  await mid.refresh({ force: false });
  assert.equal(mid.getState().phase, 'updating');
  midStatus = status({
    current_version: 'v2.0.0',
    latest_version: 'v2.0.0',
    update_available: false,
    applying: false,
  });
  await midClock.runNext();
  assert.equal(mid.getState().phase, 'succeeded');
});

test('startSession polls in the background and stopSession clears timers and state', async () => {
  const clock = createFakeClock();
  let calls = 0;
  const controller = createUpdateController({
    fetchStatus: async () => {
      calls += 1;
      return status();
    },
    now: clock.now,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    refreshIntervalMs: 5000,
  });

  await controller.startSession();
  assert.equal(calls, 1);
  assert.equal(controller.getState().loaded, true);
  assert.equal(clock.nextDelay(), 5000);
  await clock.runNext();
  assert.equal(calls, 2);
  assert.equal(clock.count(), 1);

  controller.stopSession();
  assert.equal(clock.count(), 0);
  assert.equal(controller.getState().loaded, false);
  assert.equal(updateBannerView(controller.getState()), null);
});
