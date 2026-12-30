// Production wiring for the panel update controller: connects
// lib/updateState.js to the center HTTP API and browser confirmation/reload.

import { api, formatApiError } from '../api.js';
import { createUpdateController } from '../lib/updateState.js';

function defaultConfirm(message) {
  if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
    return window.confirm(message);
  }
  return true;
}

function defaultReload() {
  if (typeof window !== 'undefined' && window.location && typeof window.location.reload === 'function') {
    window.location.reload();
  }
}

/**
 * Build the shared update controller used by the app shell banner and the
 * settings update card.
 */
export function createPanelUpdateCenter(overrides = {}) {
  return createUpdateController({
    fetchStatus: (force) => api.get(force ? '/api/update/status?refresh=1' : '/api/update/status'),
    applyUpdate: () => api.post('/api/update/apply', {}),
    fetchHealth: () => api.get('/api/health'),
    formatError: (err) => formatApiError(err),
    confirm: defaultConfirm,
    onReload: defaultReload,
    ...overrides,
  });
}
