// Global update banner mounted at the top of the page view. It shows when the
// center reports an available update, while an update is applying, and after a
// failure/success so the administrator always sees the result of the confirmed
// update.

import { h } from '../lib/dom.js';
import { updateBannerView } from '../lib/updateState.js';

export function createUpdateBanner(updates) {
  const element = h('div', {
    class: 'update-banner',
    role: 'status',
    'aria-live': 'polite',
    hidden: true,
  });

  function render(state) {
    const view = updateBannerView(state);
    if (!view) {
      element.hidden = true;
      element.className = 'update-banner';
      element.replaceChildren();
      return;
    }
    element.hidden = false;
    element.className = `update-banner tone-${view.tone}`;

    const buttons = [];
    if (view.primaryLabel) {
      const primary = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-small btn-primary',
          onClick: async () => {
            if (state.phase === 'failed') {
              await updates.refresh({ force: true });
            }
            await updates.startUpdate({ prompt: true });
          },
        },
        view.primaryLabel,
      );
      buttons.push(primary);
    }
    if (view.dismissLabel) {
      const dismiss = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-small',
          onClick: () => {
            if (state.phase === 'failed') {
              updates.closeNotice();
            } else {
              updates.dismiss();
            }
          },
        },
        view.dismissLabel,
      );
      buttons.push(dismiss);
    }

    element.replaceChildren(
      h(
        'div',
        { class: 'update-banner-text' },
        h('div', { class: 'update-banner-title' }, view.title),
        h('div', { class: 'update-banner-detail' }, view.detail),
      ),
      buttons.length ? h('div', { class: 'update-banner-actions' }, buttons) : null,
    );
  }

  const unsubscribe = updates.subscribe(render);
  render(updates.getState());
  return {
    element,
    destroy() {
      unsubscribe();
    },
  };
}
