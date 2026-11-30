/* Loaded locally; Cloudflare is contacted only after the enabled server policy requires a check. */
(function () {
  'use strict';
  let api;
  let pending;
  function load() {
    if (window.turnstile) return Promise.resolve(window.turnstile);
    if (!api) api = new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
      script.async = true;
      const failed = () => { clearTimeout(timeout); script.remove(); api = undefined; reject(new Error('Security check unavailable. Please try again.')); };
      const timeout = setTimeout(failed, 10000);
      script.onload = () => { clearTimeout(timeout); if (window.turnstile) resolve(window.turnstile); else failed(); };
      script.onerror = failed;
      document.head.append(script);
    });
    return api;
  }
  async function solve(config) {
    if (pending) throw new Error('Complete the open security check first.');
    if (!config?.site_key) throw new Error('Security check unavailable. Please contact the site administrator.');
    pending = true;
    const previousFocus = document.activeElement;
    const dialog = document.createElement('dialog');
    dialog.setAttribute('aria-label', 'Verification security check');
    const message = document.createElement('p'); message.textContent = 'Complete the security check to continue email verification.';
    const target = document.createElement('div');
    const cancel = document.createElement('button'); cancel.type = 'button'; cancel.textContent = 'Cancel';
    dialog.append(message, target, cancel); document.body.append(dialog); dialog.showModal();
    let provider;
    let widget;
    try {
      return await new Promise((resolve, reject) => {
        const stop = () => reject(new Error('Security check cancelled.'));
        cancel.addEventListener('click', stop);
        dialog.addEventListener('cancel', stop);
        load().then((loaded) => {
          if (!dialog.open) return;
          provider = loaded;
          widget = loaded.render(target, { sitekey: config.site_key, action: config.action,
            callback: resolve, 'error-callback': () => reject(new Error('Security check failed. Please try again.')),
            'expired-callback': () => reject(new Error('Security check expired. Please try again.')) });
        }).catch(reject);
      });
    } finally {
      if (provider && widget !== undefined) provider.remove(widget);
      dialog.close(); dialog.remove(); pending = false; previousFocus?.focus();
    }
  }
  window.ZionEmailGuardTurnstile = { solve };
})();
