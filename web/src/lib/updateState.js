// Pure state helpers and controller for panel-driven fugare-center updates.
//
// The controller has no DOM dependencies: it polls the center update status,
// asks for an explicit confirmation before applying, then watches /api/health
// and the update status until the center restarts with the new binary (or
// reports a rollback/failure). `components/updateCenter.js` wires it to the
// real HTTP API, and `components/updateBanner.js` / `updateCard.js` only
// render the state it emits.

export const DEFAULT_REFRESH_INTERVAL_MS = 60_000;
export const DEFAULT_WATCH_POLL_MS = 1_000;
export const DEFAULT_STATUS_EVERY_POLLS = 3;
// Binary downloads can take minutes on slow links (the center binary is tens
// of MiB). Keep watching long enough for download + install + restart.
export const DEFAULT_RESTART_TIMEOUT_MS = 15 * 60_000;
export const DEFAULT_SUCCESS_DELAY_MS = 800;

export function normalizeUpdateStatus(raw) {
  const data = raw && typeof raw === 'object' ? raw : {};
  return {
    configured: data.configured === true,
    current_version: typeof data.current_version === 'string' ? data.current_version : '',
    latest_version: typeof data.latest_version === 'string' ? data.latest_version : '',
    channel: typeof data.channel === 'string' ? data.channel : '',
    download_base: typeof data.download_base === 'string' ? data.download_base : '',
    update_available: data.update_available === true,
    center_update_available: data.center_update_available === true,
    ctl_update_available: data.ctl_update_available === true,
    current_center_sha256: typeof data.current_center_sha256 === 'string' ? data.current_center_sha256 : '',
    latest_center_sha256: typeof data.latest_center_sha256 === 'string' ? data.latest_center_sha256 : '',
    checked_at: typeof data.checked_at === 'number' && Number.isFinite(data.checked_at) ? data.checked_at : 0,
    applying: data.applying === true,
    error: typeof data.error === 'string' ? data.error : '',
  };
}

/** Human label for the available release, falling back to a short checksum. */
export function updateTargetLabel(status) {
  if (!status) return '';
  if (status.latest_version) return status.latest_version;
  if (status.latest_center_sha256) return `sha ${status.latest_center_sha256.slice(0, 12)}`;
  return '';
}

/** Stable key used by the "later" button to hide the banner for one release. */
export function updateVersionKey(status) {
  if (!status) return '';
  return status.latest_version || status.latest_center_sha256 || '';
}

export function isUpdateActionable(status) {
  return Boolean(status && status.configured && status.update_available && !status.applying);
}

function createInitialState() {
  return {
    status: normalizeUpdateStatus({ configured: false }),
    loaded: false,
    phase: 'idle', // idle | updating | failed | succeeded
    error: '',
    targetVersion: '',
    dismissedKey: '',
    checkError: '',
  };
}

/**
 * Create the panel update controller.
 *
 * Injected options (all optional; production wiring lives in
 * components/updateCenter.js):
 * - fetchStatus(force) -> Promise<status>
 * - applyUpdate() -> Promise<{status,target_version,current_version}>
 * - fetchHealth() -> Promise<{status,version}>
 * - formatError(err) -> string
 * - confirm(message) -> boolean
 * - onReload() -> void
 * - now(), setTimer(fn, ms), clearTimer(id)
 */
export function createUpdateController(options = {}) {
  const deps = {
    fetchStatus: options.fetchStatus || (() => Promise.reject(new Error('fetchStatus is not configured'))),
    applyUpdate: options.applyUpdate || (() => Promise.reject(new Error('applyUpdate is not configured'))),
    fetchHealth: options.fetchHealth || (() => Promise.reject(new Error('fetchHealth is not configured'))),
    formatError: options.formatError || ((err) => (err && err.message ? err.message : String(err || '操作失败'))),
    confirm: options.confirm || (() => true),
    onReload: options.onReload || (() => {}),
    now: options.now || (() => Date.now()),
    setTimer: options.setTimer || ((fn, ms) => setTimeout(fn, ms)),
    clearTimer: options.clearTimer || ((id) => clearTimeout(id)),
    refreshIntervalMs: options.refreshIntervalMs ?? DEFAULT_REFRESH_INTERVAL_MS,
    watchPollMs: options.watchPollMs ?? DEFAULT_WATCH_POLL_MS,
    statusEveryPolls: options.statusEveryPolls ?? DEFAULT_STATUS_EVERY_POLLS,
    restartTimeoutMs: options.restartTimeoutMs ?? DEFAULT_RESTART_TIMEOUT_MS,
    successDelayMs: options.successDelayMs ?? DEFAULT_SUCCESS_DELAY_MS,
  };

  let state = createInitialState();
  const listeners = new Set();
  let active = false;
  let lifecycle = 0;
  let checking = false;
  let backgroundTimer = null;
  let watchTimer = null;
  let reloadTimer = null;
  let watchToken = 0;

  function snapshot() {
    return { ...state, status: { ...state.status } };
  }

  function emit() {
    const value = snapshot();
    for (const listener of [...listeners]) {
      try {
        listener(value);
      } catch {
        // Listener errors must not break polling or update state transitions.
      }
    }
  }

  function replaceState(patch) {
    state = { ...state, ...patch };
    emit();
  }

  function subscribe(listener) {
    if (typeof listener !== 'function') return () => {};
    listeners.add(listener);
    return () => listeners.delete(listener);
  }

  function cancelWatch() {
    watchToken += 1;
    if (watchTimer !== null) {
      deps.clearTimer(watchTimer);
      watchTimer = null;
    }
    if (reloadTimer !== null) {
      deps.clearTimer(reloadTimer);
      reloadTimer = null;
    }
  }

  function failUpdate(message) {
    cancelWatch();
    replaceState({
      phase: 'failed',
      error: message || '更新失败',
      status: { ...state.status, applying: false },
    });
  }

  function succeedUpdate(nextStatus, healthVersion) {
    cancelWatch();
    const status = nextStatus
      ? { ...nextStatus, applying: false }
      : {
          ...state.status,
          applying: false,
          update_available: false,
          current_version: healthVersion || state.targetVersion || state.status.current_version,
        };
    replaceState({ status, phase: 'succeeded', error: '' });
    reloadTimer = deps.setTimer(() => {
      reloadTimer = null;
      deps.onReload();
    }, deps.successDelayMs);
  }

  function startWatch({ baselineVersion, targetVersion }) {
    cancelWatch();
    const token = watchToken;
    const startedAt = deps.now();
    const baseline = baselineVersion || state.status.current_version || '';
    const target = targetVersion || state.targetVersion || '';
    let polls = 0;
    let sawDown = false;

    const schedule = (delay) => {
      if (token !== watchToken) return;
      watchTimer = deps.setTimer(() => {
        watchTimer = null;
        runPoll(token);
      }, delay);
    };

    const verifyCompletion = async (healthVersion) => {
      let next = null;
      try {
        const raw = await deps.fetchStatus(true);
        if (token !== watchToken) return;
        next = normalizeUpdateStatus(raw);
      } catch {
        next = null;
      }
      if (token !== watchToken) return;

      const versionChanged = Boolean(healthVersion && baseline && healthVersion !== baseline);
      const targetReached = Boolean(healthVersion && target && healthVersion === target);
      if (next) {
        state = { ...state, status: next };
        if (!next.applying && !next.update_available) {
          succeedUpdate(next, healthVersion);
          return;
        }
        if (versionChanged || targetReached) {
          succeedUpdate(next, healthVersion);
          return;
        }
        if (next.error && !next.applying) {
          failUpdate(next.error);
          return;
        }
        if (next.applying) {
          // The service is still working (or a probe briefly reached the old
          // process before it stopped); keep waiting.
          emit();
          schedule(deps.watchPollMs);
          return;
        }
        failUpdate('更新未完成或已自动回滚，当前仍为旧版本。请查看 journalctl -u fugare-update.service');
        return;
      }

      if (versionChanged || targetReached) {
        succeedUpdate(null, healthVersion);
        return;
      }
      if (sawDown) {
        failUpdate('center 已重启但版本未变化，更新可能已自动回滚。请查看 journalctl -u fugare-update.service');
        return;
      }
      schedule(deps.watchPollMs);
    };

    const runPoll = async (currentToken) => {
      if (currentToken !== watchToken) return;
      polls += 1;
      if (deps.now() - startedAt > deps.restartTimeoutMs) {
        failUpdate('更新超时：center 未在预期时间内完成重启。请检查服务器上的 fugare-update.service 日志，或稍后刷新状态。');
        return;
      }

      if (polls % deps.statusEveryPolls === 0) {
        try {
          const raw = await deps.fetchStatus(false);
          if (currentToken !== watchToken) return;
          const next = normalizeUpdateStatus(raw);
          state = { ...state, status: next };
          emit();
          if (!next.applying && next.error) {
            failUpdate(next.error);
            return;
          }
        } catch {
          // Expected while the center service is restarting.
        }
        if (currentToken !== watchToken) return;
      }

      let health;
      try {
        health = await deps.fetchHealth();
      } catch {
        if (currentToken !== watchToken) return;
        sawDown = true;
        schedule(deps.watchPollMs);
        return;
      }
      if (currentToken !== watchToken) return;

      const version = health && typeof health.version === 'string' ? health.version : '';
      const changed = Boolean(version && baseline && version !== baseline);
      const reachedTarget = Boolean(version && target && version === target);
      if (sawDown || changed || reachedTarget) {
        await verifyCompletion(version);
        return;
      }
      schedule(deps.watchPollMs);
    };

    schedule(deps.watchPollMs);
  }

  function enterApplying(status) {
    const target = updateTargetLabel(status);
    replaceState({
      status,
      loaded: true,
      checkError: '',
      phase: 'updating',
      error: '',
      targetVersion: target,
    });
    startWatch({ baselineVersion: status.current_version, targetVersion: target });
  }

  async function refresh(options = {}) {
    const force = options.force === true;
    if (checking) return snapshot();
    checking = true;
    const epoch = lifecycle;
    try {
      const raw = await deps.fetchStatus(force);
      if (epoch !== lifecycle) return snapshot();
      const status = normalizeUpdateStatus(raw);
      if (state.phase !== 'updating' && state.phase !== 'succeeded' && status.applying) {
        enterApplying(status);
        return snapshot();
      }
      replaceState({ status, loaded: true, checkError: '' });
      return snapshot();
    } catch (err) {
      if (epoch !== lifecycle) return snapshot();
      replaceState({ loaded: true, checkError: deps.formatError(err) });
      return snapshot();
    } finally {
      if (epoch === lifecycle) checking = false;
    }
  }

  function scheduleBackgroundPoll() {
    if (!active) return;
    backgroundTimer = deps.setTimer(async () => {
      backgroundTimer = null;
      if (!active) return;
      if (state.phase !== 'updating') {
        await refresh({ force: false });
      }
      if (active) scheduleBackgroundPoll();
    }, deps.refreshIntervalMs);
  }

  function startSession() {
    if (active) return refresh({ force: false });
    active = true;
    lifecycle += 1;
    state = createInitialState();
    emit();
    const result = refresh({ force: false });
    scheduleBackgroundPoll();
    return result;
  }

  function stopSession() {
    active = false;
    lifecycle += 1;
    checking = false;
    cancelWatch();
    if (backgroundTimer !== null) {
      deps.clearTimer(backgroundTimer);
      backgroundTimer = null;
    }
    state = createInitialState();
    emit();
  }

  function dismiss() {
    replaceState({ dismissedKey: updateVersionKey(state.status) });
  }

  function closeNotice() {
    cancelWatch();
    replaceState({
      phase: 'idle',
      error: '',
      dismissedKey: updateVersionKey(state.status),
    });
  }

  async function startUpdate(options = {}) {
    const prompt = options.prompt !== false;
    if (state.phase === 'updating') {
      return { ok: false, error: '更新已在进行中' };
    }
    const status = state.status;
    if (!isUpdateActionable(status)) {
      const error =
        status.error || state.checkError || (status.applying ? '更新已在进行中' : '当前没有可用更新');
      return { ok: false, error };
    }
    const target = updateTargetLabel(status) || '新版本';
    if (prompt) {
      let confirmed = false;
      try {
        confirmed = Boolean(
          deps.confirm(
            `确认将 fugare 更新到 ${target}？更新期间面板服务会短暂重启并断开连接，完成后页面会自动刷新。`,
          ),
        );
      } catch {
        confirmed = false;
      }
      if (!confirmed) return { ok: false, cancelled: true };
    }

    const epoch = lifecycle;
    replaceState({
      phase: 'updating',
      error: '',
      targetVersion: target,
      checkError: '',
    });
    let response;
    try {
      response = await deps.applyUpdate();
    } catch (err) {
      if (epoch !== lifecycle) return { ok: false, error: deps.formatError(err) };
      if (err && err.code === 'UPDATE_IN_PROGRESS') {
        replaceState({ phase: 'idle', error: '' });
        await refresh({ force: true });
        return { ok: false, error: deps.formatError(err) };
      }
      const message = deps.formatError(err);
      failUpdate(message);
      return { ok: false, error: message };
    }
    if (epoch !== lifecycle) return { ok: false, error: '会话已结束' };
    const baseline =
      (response && response.current_version) || state.status.current_version || '';
    const targetVersion = (response && response.target_version) || target || state.status.latest_version || '';
    replaceState({ targetVersion });
    startWatch({ baselineVersion: baseline, targetVersion });
    return { ok: true };
  }

  return {
    subscribe,
    getState: snapshot,
    refresh,
    startSession,
    stopSession,
    startUpdate,
    dismiss,
    closeNotice,
  };
}

/**
 * Derive the global banner model from controller state. Returns null when no
 * banner should be shown.
 */
export function updateBannerView(state) {
  if (!state) return null;
  const status = state.status || normalizeUpdateStatus({});
  if (state.phase === 'updating') {
    return {
      tone: 'info',
      title: state.targetVersion ? `正在更新到 ${state.targetVersion}` : '正在更新',
      detail: 'center 将下载、校验并替换二进制，随后重启；下载可能需要几分钟，请保持页面打开，完成后会自动刷新。',
      primaryLabel: '',
      dismissLabel: '',
      canRetry: false,
    };
  }
  if (state.phase === 'succeeded') {
    return {
      tone: 'success',
      title: '更新完成',
      detail: '正在刷新页面以加载新版本…',
      primaryLabel: '',
      dismissLabel: '',
      canRetry: false,
    };
  }
  if (state.phase === 'failed') {
    return {
      tone: 'danger',
      title: '更新失败',
      detail: state.error || '请稍后重试或查看服务日志。',
      primaryLabel: '重试',
      dismissLabel: '关闭',
      canRetry: true,
    };
  }
  if (
    status.configured &&
    status.update_available &&
    !status.applying &&
    !status.error &&
    state.dismissedKey !== updateVersionKey(status)
  ) {
    const target = updateTargetLabel(status) || '新版本';
    return {
      tone: 'info',
      title: `发现新版本 ${target}`,
      detail: `当前版本 ${status.current_version || '未知'}${status.channel ? ` · 通道 ${status.channel}` : ''}，确认后由系统下载、校验并重启更新。`,
      primaryLabel: '立即更新',
      dismissLabel: '稍后',
      canRetry: true,
    };
  }
  return null;
}
