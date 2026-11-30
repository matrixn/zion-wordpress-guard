/* WooCommerce adapters. The shared verification widget has no React dependency. */
(function () {
  'use strict';
  const config = window.zionEmailGuardBlocks;
  if (!config) return;
  const { mount, t, required, element } = window.ZionEmailGuardUI;
  const { normalize } = window.ZionEmailGuard;
  const validationId = 'zion-email-guard-email';
  let authorizedEmail = '';
  let releaseCheckout;
  let widget;
  let activeField;
  let host;
  let validityQueued = false;
  const submitTrigger = config.ui.trigger === 'submit';
  const nativeButton = '.wc-block-components-checkout-place-order-button';
  function syncClassicButton() {
    const button = document.querySelector('#place_order');
    if (!button) return;
    const lock = !submitTrigger && (!authorizedEmail || normalize(activeField?.value || '') !== authorizedEmail);
    if (lock && !button.hasAttribute('aria-disabled')) {
      button.setAttribute('aria-disabled', 'true');
      button.dataset.zegLocked = 'true';
    } else if (!lock && button.dataset.zegLocked === 'true') {
      button.removeAttribute('aria-disabled');
      delete button.dataset.zegLocked;
    }
  }
  function setValidity(valid, email = '') {
    authorizedEmail = valid ? email : '';
    if (config.classic) syncClassicButton();
    if (!config.native || validityQueued) return;
    validityQueued = true;
    // Let WooCommerce's React input handlers finish before updating its stores.
    setTimeout(() => {
      validityQueued = false;
      const store = window.wp.data.dispatch(window.wc.wcBlocksData.validationStore);
      if (!authorizedEmail && !submitTrigger && !releaseCheckout) {
        const pending = new Promise((resolve) => { releaseCheckout = resolve; });
        window.wp.data.dispatch(window.wc.wcBlocksData.checkoutStore).disableCheckoutFor(() => pending);
      } else if (authorizedEmail && releaseCheckout) {
        releaseCheckout();
        releaseCheckout = undefined;
      }
      if (authorizedEmail) store.clearValidationError(validationId);
      else store.setValidationErrors({ [validationId]: { message: required, hidden: true } });
    }, 0);
  }
  async function persistEmail(email) {
    try {
      const response = await fetch(config.customerEndpoint, {
        method: 'POST', credentials: 'same-origin', cache: 'no-store',
        headers: { 'Content-Type': 'application/json', Nonce: config.storeNonce, 'X-WP-Nonce': config.restNonce },
        body: JSON.stringify({ billing_address: { email } }),
      });
      if (!response.ok) throw new Error();
    } catch {
      const failure = new Error(t('Could not resume checkout. Please try again.'));
      failure.code = 'zeg_checkout_resume';
      throw failure;
    }
  }
  function mountField(node, field, extra = {}) {
    return mount(node, field, { settings: config.ui, purpose: 'checkout', endpoint: config.endpoint, wpNonce: config.restNonce, onValidity: setValidity, ...extra });
  }
  if (config.native || config.classic) {
    const selector = config.native ? '.wc-block-checkout #email' : 'form.checkout #billing_email';
    const find = () => {
      const field = document.querySelector(selector);
      if (field === activeField && host?.isConnected) {
        widget?.sync();
        if (config.classic) syncClassicButton();
        return;
      }
      widget?.destroy();
      host?.remove();
      activeField = field;
      setValidity(false);
      if (!field) return;
      host = element('div', { class: 'zeg-contact-verification' });
      const row = field.closest('.wc-block-components-text-input, .form-row') || field;
      row.insertAdjacentElement('afterend', host);
      widget = mountField(host, field, {
        submitRoot: config.classic ? field.closest('form') : undefined,
        beforeVerified: config.native ? persistEmail : undefined,
      });
      if (config.classic) field.closest('form')?.querySelectorAll('.zeg-recovery').forEach((note) => { note.hidden = true; });
    };
    const observe = () => {
      find();
      const observer = new MutationObserver(find);
      observer.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['value'] });
    };
    if (config.native) {
      setValidity(false);
      observe();
      window.wp.data.subscribe(() => requestAnimationFrame(() => widget?.sync()), window.wc.wcBlocksData.cartStore);
      if (submitTrigger) document.addEventListener('click', (event) => {
        if (authorizedEmail || !event.target.closest(nativeButton)) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        widget?.submit();
      }, true);
    } else observe();
  } else {
    document.querySelectorAll('.zeg-blocks-gate').forEach((node, index) => {
      const id = 'zeg-checkout-email-' + index;
      const field = element('input', { id, type: 'email', autocomplete: 'email', maxlength: '254' });
      field.value = config.initialEmail || '';
      const contact = element('div', { class: 'zeg-checkout-contact', 'data-theme': config.ui.theme });
      const order = element('button', { type: 'button', class: 'zeg-locked-order', 'aria-disabled': 'true' }, t('Place order'));
      order.disabled = !submitTrigger;
      const target = element('div');
      contact.append(element('h2', {}, t('Contact information')), element('label', { for: id }, t('Email address')), field, target, order);
      node.append(contact);
      const gate = mountField(target, field, {
        beforeVerified: persistEmail,
        gate: true,
        onVerified: () => window.location.reload(),
      });
      node.querySelectorAll('.zeg-recovery').forEach((note) => { note.hidden = true; });
      order.addEventListener('click', gate.submit);
    });
  }
})();
