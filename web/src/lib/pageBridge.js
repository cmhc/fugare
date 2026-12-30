// Runtime page bridge (route generations, provider registration, navigation
// awaiting, and action execution). Pure snapshot helpers live in
// pageSnapshot.js and page action validators live in pageActionValidation.js.

import {
  DEFAULT_NAVIGATION_TIMEOUT_MS,
  MAX_PAGE_ACTIONS_PER_REPLY,
  PROVIDER_PAGE_KEYS,
  abortError,
  actionError,
  buildDefaultSnapshot,
  buildProviderSnapshot,
  cloneRoute,
  errorMessage,
  isPageKey,
  normalizeCapabilities,
} from './pageSnapshot.js';
import {
  buildNavigateHash,
  validateNavigateParams,
  validatePageAction,
} from './pageActionValidation.js';

export * from './pageSnapshot.js';
export * from './pageActionValidation.js';

/**
 * Create the page bridge owned by the app shell.
 *
 * @param {{
 *   navigate?: (hash: string, info?: {page: string}) => void,
 *   executeAction?: (action: string, params: object, context: object) => unknown,
 *   timeoutMs?: number,
 *   providerPages?: Iterable<string>,
 * }} [options]
 */
export function createPageBridge(options = {}) {
  const navigatorFn = typeof options.navigate === 'function' ? options.navigate : null;
  let fallbackExecutor =
    typeof options.executeAction === 'function' ? options.executeAction : null;
  const defaultTimeout =
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.floor(options.timeoutMs)
      : DEFAULT_NAVIGATION_TIMEOUT_MS;
  const providerPages = new Set(
    options.providerPages && typeof options.providerPages[Symbol.iterator] === 'function'
      ? options.providerPages
      : PROVIDER_PAGE_KEYS,
  );

  let generation = 0;
  let key = '';
  let title = '';
  let route = { segments: [], query: {} };
  let provider = null;
  let status = 'idle'; // 'idle' | 'rendering' | 'ready' | 'failed'
  const waiters = new Set();

  function currentSnapshot() {
    if (!isPageKey(key)) return null;
    if (provider && provider.key === key) {
      return buildProviderSnapshot({ key, title, route, provider });
    }
    return buildDefaultSnapshot({ key, title, route });
  }

  function settleWaiter(waiter, ok, value) {
    if (!waiters.has(waiter)) return;
    waiters.delete(waiter);
    if (waiter.timer) clearTimeout(waiter.timer);
    if (waiter.signal && waiter.abortHandler) {
      waiter.signal.removeEventListener('abort', waiter.abortHandler);
    }
    if (ok) waiter.resolve(value);
    else waiter.reject(value);
  }

  function checkWaiter(waiter) {
    if (!waiters.has(waiter)) return;
    if (generation <= waiter.afterGeneration) return;
    if (status === 'failed') {
      settleWaiter(waiter, false, actionError('目标页面加载失败'));
      return;
    }
    if (key !== waiter.key) {
      if (status === 'ready' || status === 'failed') {
        settleWaiter(waiter, false, actionError(`目标页面 ${waiter.key} 未打开`));
      }
      return;
    }
    if (status !== 'ready') return;
    if (provider && provider.key === waiter.key) {
      settleWaiter(waiter, true, currentSnapshot());
      return;
    }
    if (!providerPages.has(waiter.key)) {
      settleWaiter(waiter, true, currentSnapshot());
    }
    // Provider-backed pages keep waiting until the new generation registers
    // its provider or the navigation timeout expires.
  }

  function checkWaiters() {
    for (const waiter of [...waiters]) checkWaiter(waiter);
  }

  function startRoute({ generation: nextGeneration, key: nextKey, title: nextTitle, route: nextRoute } = {}) {
    let next;
    if (Number.isFinite(nextGeneration)) {
      if (nextGeneration < generation) return false;
      next = Math.floor(nextGeneration);
    } else {
      next = generation + 1;
    }
    generation = next;
    key = typeof nextKey === 'string' ? nextKey : '';
    title = typeof nextTitle === 'string' ? nextTitle : '';
    route = cloneRoute(nextRoute);
    provider = null;
    status = 'rendering';
    checkWaiters();
    return generation;
  }

  function registerPage(generationArg, providerInput) {
    if (generationArg !== generation) return false;
    if (!isPageKey(key)) return false;
    if (!providerInput || typeof providerInput !== 'object') return false;
    if (providerInput.key !== key) return false;
    const executeAction =
      typeof providerInput.executeAction === 'function'
        ? providerInput.executeAction
        : typeof providerInput.handleAction === 'function'
          ? providerInput.handleAction
          : null;
    provider = {
      key,
      getState: typeof providerInput.getState === 'function' ? providerInput.getState : null,
      capabilities: normalizeCapabilities(providerInput.capabilities),
      executeAction,
    };
    checkWaiters();
    return true;
  }

  function completeRoute(generationArg, { failed = false } = {}) {
    if (generationArg !== generation) return false;
    status = failed ? 'failed' : 'ready';
    checkWaiters();
    return true;
  }

  function waitForRoute({ afterGeneration, pageKey, timeoutMs, signal }) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(abortError());
        return;
      }
      const limit =
        Number.isFinite(timeoutMs) && timeoutMs > 0 ? Math.floor(timeoutMs) : defaultTimeout;
      const waiter = {
        afterGeneration,
        key: pageKey,
        resolve,
        reject,
        signal: signal || null,
        abortHandler: null,
        timer: null,
      };
      waiter.timer = setTimeout(() => {
        settleWaiter(waiter, false, actionError(`等待页面 ${pageKey} 就绪超时`));
      }, limit);
      if (signal) {
        waiter.abortHandler = () => settleWaiter(waiter, false, abortError());
        signal.addEventListener('abort', waiter.abortHandler, { once: true });
      }
      waiters.add(waiter);
      checkWaiter(waiter);
    });
  }

  async function navigate(params, { signal, timeoutMs } = {}) {
    const normalized = validateNavigateParams(params);
    if (!normalized.ok) throw actionError(normalized.error);
    if (!navigatorFn) throw actionError('当前环境不支持页面导航');
    const hash = buildNavigateHash(normalized.params);
    const afterGeneration = generation;
    const wait = waitForRoute({
      afterGeneration,
      pageKey: normalized.params.page,
      timeoutMs,
      signal,
    });
    // Attach a no-op catch so an immediate abort/timeout before await does not
    // surface as an unhandled rejection.
    wait.catch(() => {});
    try {
      navigatorFn(hash, { page: normalized.params.page });
    } catch (err) {
      throw actionError(`导航失败：${errorMessage(err)}`);
    }
    return wait;
  }

  function resolveExecutor() {
    if (provider && typeof provider.executeAction === 'function') {
      return { fn: provider.executeAction, thisArg: provider, source: 'provider' };
    }
    if (fallbackExecutor) return { fn: fallbackExecutor, thisArg: null, source: 'fallback' };
    return null;
  }

  /**
   * Execute a reply's page actions in order. Stops on the first failure and
   * marks remaining actions skipped; actions beyond the 5-action limit are
   * skipped without executing. `onStatus` is called with
   * `{id, index, action, status, error}` where status is success/failed/skipped.
   */
  async function executeActions(actions, runOptions = {}) {
    const list = Array.isArray(actions) ? actions : [];
    const onStatus = typeof runOptions.onStatus === 'function' ? runOptions.onStatus : null;
    const signal = runOptions.signal || null;
    const limit = Number.isFinite(runOptions.maxActions)
      ? Math.max(0, Math.floor(runOptions.maxActions))
      : MAX_PAGE_ACTIONS_PER_REPLY;
    const timeoutMs = runOptions.timeoutMs;
    const results = [];
    let stopped = false;

    const report = (item, index, status, error = '') => {
      const entry = {
        id: item && typeof item.id === 'string' ? item.id : '',
        index,
        action: item && typeof item.action === 'string' ? item.action : '',
        status,
        error,
      };
      results.push(entry);
      if (onStatus) {
        try {
          onStatus(entry);
        } catch {
          // UI status callbacks must not break the remaining batch.
        }
      }
    };

    for (let index = 0; index < list.length; index += 1) {
      const item = list[index] && typeof list[index] === 'object' ? list[index] : {};
      if (signal && signal.aborted) {
        stopped = true;
        report(item, index, 'skipped', '已取消');
        continue;
      }
      if (index >= limit) {
        report(item, index, 'skipped', `单次回复最多执行 ${limit} 个页面动作`);
        continue;
      }
      if (stopped) {
        report(item, index, 'skipped', '前一个动作失败，已跳过');
        continue;
      }
      const snapshot = currentSnapshot();
      const validation = validatePageAction(item.action, item.params, snapshot);
      if (!validation.ok) {
        stopped = true;
        report(item, index, 'failed', validation.error);
        continue;
      }
      try {
        if (validation.action === 'navigate') {
          await navigate(validation.params, { signal, timeoutMs });
        } else {
          const executor = resolveExecutor();
          if (!executor) {
            throw actionError(`当前页面不支持执行动作 ${validation.action}`);
          }
          const result = await executor.fn.call(executor.thisArg, validation.action, validation.params, {
            snapshot,
            signal,
            bridge: api,
            validated: true,
          });
          if (result === false) {
            throw actionError(`${validation.action} 执行失败`);
          }
          if (result && typeof result === 'object' && result.ok === false) {
            throw actionError(result.error || result.message || `${validation.action} 执行失败`);
          }
        }
        if (signal && signal.aborted) throw abortError();
        report(item, index, 'success');
      } catch (err) {
        stopped = true;
        if (err && err.name === 'AbortError' && signal && signal.aborted) {
          report(item, index, 'skipped', '已取消');
        } else {
          report(item, index, 'failed', errorMessage(err));
        }
      }
    }
    return results;
  }

  const api = {
    startRoute,
    registerPage,
    completeRoute,
    getGeneration: () => generation,
    getCurrentKey: () => key,
    getProvider: () => provider,
    getSnapshot: currentSnapshot,
    navigate,
    executeActions,
    setExecuteAction(fn) {
      fallbackExecutor = typeof fn === 'function' ? fn : null;
      return api;
    },
    requiresProvider: (pageKey) => providerPages.has(pageKey),
  };

  return api;
}
