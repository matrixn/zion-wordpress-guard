/* Shared verification UI for WordPress, classic checkout and the Checkout Blocks adapter. */
(function () {
  'use strict';
  const { __, sprintf } = window.wp.i18n;
  const { createClient, normalize } = window.ZionEmailGuard;
  const t = (message) => __(message, 'zion-email-guard');
  const required = t('Confirm your email address to continue.');
  const success = t('Email accepted and verified. You can continue.');
  let nextId = 0;

  function element(tag, attributes = {}, text = '') {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    node.textContent = text;
    return node;
  }

  function icon(kind, className = '') {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 28 28');
    svg.setAttribute('class', className);
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(ns, 'path');
    path.setAttribute('d', {
      shield: 'M14 2.8 23 6v6.7c0 5.4-3.3 9.6-9 12.5-5.7-2.9-9-7.1-9-12.5V6l9-3.2Z M10.4 13.8l2.4 2.5 5-5.5',
      envelope: 'M5 7h18a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2Z M3.5 9l10.5 7L24.5 9',
    }[kind]);
    svg.append(path);
    return svg;
  }

  function mount(host, field, options) {
    const { settings, purpose, endpoint, wpNonce, onValidity = () => {}, beforeVerified, onVerified, submitRoot, gate = false } = options;
    const client = createClient(endpoint);
    const request = (action, body) => client.request(action, body, wpNonce);
    const id = 'zeg-verify-' + (++nextId);
    const lifetime = new AbortController();
    const listen = (node, type, handler, capture = false) => node.addEventListener(type, handler, { signal: lifetime.signal, capture });
    const makeButton = (className, text) => element('button', { type: 'button', class: className }, text);
    const root = element('div', { class: 'zeg-ui', 'data-theme': settings.theme, 'data-mode': settings.mode });
    const prompt = settings.public_prompt || required;
    const confirmation = settings.public_success || success;
    root.style.setProperty('--zeg-radius', Math.min(32, Math.max(6, Number(settings.border_radius) || 20)) + 'px');
    root.style.setProperty('--zeg-overlay', Math.min(.9, Math.max(.35, Number(settings.overlay_opacity) / 100 || .72)));
    root.dataset.animation = settings.animation || 'normal';
    const trigger = makeButton('zeg-confirm-email', t('Confirm email address'));
    const feedback = element('p', { id: id + '-feedback', class: 'zeg-email-feedback', role: 'status' });
    const modal = settings.mode !== 'inline' && typeof document.createElement('dialog').showModal === 'function';
    const panel = element(modal ? 'dialog' : 'section', {
      class: 'zeg-otp-modal', 'aria-labelledby': id + '-title', 'aria-describedby': id + '-destination',
    });
    if (!modal) panel.hidden = true;
    const closeButton = makeButton('zeg-modal-close', '×');
    closeButton.setAttribute('aria-label', t('Close'));
    closeButton.hidden = !settings.close_button;
    const badge = icon('shield', 'zeg-shield');
    const heading = element('h2', { id: id + '-title', tabindex: '-1' }, t('Confirm email address'));
    const note = element('p', { class: 'zeg-dialog-note' }, t('Verify that you can access this inbox to continue securely.'));
    const destination = element('bdi', { id: id + '-destination', class: 'zeg-otp-destination' });
    const address = element('div', { class: 'zeg-address' });
    address.append(icon('envelope'), destination);
    const status = element('p', { role: 'status', class: 'zeg-dialog-status', 'aria-live': 'polite' });
    const send = makeButton('zeg-send-code zeg-primary', t('Send verification code'));
    const proceed = makeButton('zeg-continue zeg-primary', t('Continue'));
    const verify = makeButton('zeg-verify-code zeg-primary', t('Verify email'));
    const resend = makeButton('zeg-resend-code zeg-secondary', t('Resend code'));
    const input = element('input', { id: id + '-otp', type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', dir: 'ltr', 'aria-describedby': id + '-hint' });
    const segments = element('div', { class: 'zeg-segments', 'aria-hidden': 'true', dir: 'ltr' });
    const otpFrame = element('div', { class: 'zeg-otp-frame' });
    otpFrame.append(segments, input);
    const hint = element('p', { id: id + '-hint', class: 'zeg-policy' });
    const timer = element('p', { class: 'zeg-timer' });
    const otp = element('div', { class: 'zeg-otp-controls' });
    const actions = element('div', { class: 'zeg-otp-actions' });
    actions.append(verify, resend);
    otp.append(element('label', { for: input.id }, t('Verification code')), otpFrame, hint, timer, actions);
    panel.append(closeButton, badge, heading, note, address, status, send, otp, proceed);
    if (settings.logo && new URL(settings.logo, window.location.href).origin === window.location.origin) {
      panel.prepend(element('img', { class: 'zeg-brand-logo', src: settings.logo, alt: '' }));
    }
    root.append(trigger, feedback, panel);
    host.append(root);
    trigger.setAttribute('aria-controls', id + '-panel');
    panel.id = id + '-panel';
    if (modal) trigger.setAttribute('aria-haspopup', 'dialog');
    const oldDescription = field.getAttribute('aria-describedby');
    field.setAttribute('aria-describedby', [oldDescription, feedback.id].filter(Boolean).join(' '));

    let email = normalize(field.value);
    let established = '';
    let verifiedAddress = '';
    let waitingForResume = false;
    let requireFresh = false;
    let valid = false;
    let pending = false;
    let changing = false;
    let blocked = false;
    let changes = 0;
    let generation;
    let retryUntil = 0;
    let revision = 0;
    let debounce;
    let closeTimer;
    let focusReturn;
    let edited = false;
    let triggerPointer = false;
    let lastPrompt = '';
    const isOpen = () => modal ? panel.open : !panel.hidden;
    const isEmail = (value) => value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
    const seconds = (deadline) => Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
    const omitDigits = (value) => value.replace(/[^0-9]/g, '');
    const message = (value, error = false) => {
      status.setAttribute('aria-live', error ? 'assertive' : 'polite');
      status.textContent = value;
      status.classList.toggle('zeg-error', error);
    };
    function customizeColors() {
      const luminance = (parts) => parts.map((value) => value / 255).map((value) => value <= .04045 ? value / 12.92 : ((value + .055) / 1.055) ** 2.4).reduce((sum, value, index) => sum + value * [.2126, .7152, .0722][index], 0);
      const rating = (left, right) => (Math.max(left, right) + .05) / (Math.min(left, right) + .05);
      const colors = getComputedStyle(root);
      const surface = luminance((colors.getPropertyValue('--zeg-surface').trim().match(/[0-9a-f]{2}/gi) || ['ff', 'ff', 'ff']).map((part) => parseInt(part, 16)));
      const raw = (key) => /^#[0-9a-f]{6}$/i.test(settings[key] || '') ? luminance(settings[key].slice(1).match(/../g).map((part) => parseInt(part, 16))) : null;
      for (const [key, property] of [['primary_color', '--zeg-text'], ['accent_color', '--zeg-accent']]) {
        const value = raw(key);
        if (value !== null && rating(surface, value) >= 4.5) root.style.setProperty(property, settings[key]);
        else root.style.removeProperty(property);
      }
      const value = raw('button_color');
      if (value !== null) {
        root.style.setProperty('--zeg-button', settings.button_color);
        root.style.setProperty('--zeg-on-button', rating(0, value) >= rating(1, value) ? '#000' : '#fff');
      }
    }
    listen(window.matchMedia('(prefers-color-scheme: dark)'), 'change', customizeColors);
    customizeColors();
    const setVerified = (value, exempt = false) => {
      valid = value && !blocked && !changing;
      field.classList.toggle('zeg-email-verified', valid && !exempt);
      root.classList.toggle('is-verified', valid && !exempt);
      feedback.textContent = valid ? (exempt ? t('Checkout is permitted by a temporary account exemption.') : '✓ ' + confirmation) : prompt;
      onValidity(valid, valid ? email : '');
    };
    function render() {
      const cooldown = seconds(Math.max(retryUntil, generation?.resendAt || 0));
      const remaining = generation ? seconds(generation.expiresAt) : 0;
      const locked = !!generation && generation.attempts === 0 && remaining > 0;
      const length = generation?.length || settings.otp_length;
      destination.textContent = field.value.trim();
      trigger.hidden = valid;
      trigger.disabled = !isEmail(email) || changing;
      trigger.setAttribute('aria-expanded', String(isOpen()));
      send.hidden = !!generation || valid || waitingForResume;
      send.disabled = pending || changing || blocked || cooldown > 0;
      send.textContent = !generation && cooldown ? sprintf(t('Try again in %s seconds'), cooldown) : t('Send verification code');
      otp.hidden = !generation || valid || waitingForResume;
      proceed.hidden = !waitingForResume;
      proceed.disabled = pending;
      panel.classList.toggle('is-confirmed', waitingForResume);
      input.maxLength = length;
      input.disabled = pending || changing || blocked || !remaining || generation?.attempts === 0 || seconds(retryUntil) > 0;
      verify.hidden = settings.auto_verify;
      verify.disabled = input.disabled || input.value.length !== length;
      resend.disabled = pending || changing || blocked || cooldown > 0 || (!!remaining && (generation?.resends === 0 || generation?.attempts === 0));
      resend.textContent = cooldown ? t('Resend code in') + ' ' + cooldown + 's' : t('Resend code');
      const formatted = Math.floor(remaining / 60) + ':' + String(remaining % 60).padStart(2, '0');
      timer.textContent = locked ? sprintf(t('Too many attempts. Request a new code in %s.'), formatted)
        : remaining ? sprintf(t('Code expires in %s'), formatted) : t('This code has expired. Request a new code.');
      hint.textContent = generation ? [
        sprintf(t('Enter the %s-digit code from your inbox.'), length),
        sprintf(t('Resends remaining: %s'), generation.resends),
        settings.show_attempts ? sprintf(t('Attempts remaining: %s'), generation.attempts) : '',
      ].filter(Boolean).join(' ') : '';
      if (segments.childElementCount !== length) {
        segments.replaceChildren(...Array.from({ length }, () => element('span')));
        segments.style.setProperty('--zeg-digits', length);
      }
      [...segments.children].forEach((digit, index) => {
        digit.textContent = input.value[index] || '';
        digit.classList.toggle('is-current', index === Math.min(input.selectionStart ?? input.value.length, length - 1));
      });
      panel.setAttribute('aria-busy', String(pending || changing));
    }
    function open() {
      if (isOpen() || valid || !isEmail(email) || changing || blocked) return;
      focusReturn = document.activeElement === document.body ? field : document.activeElement;
      lastPrompt = email;
      if (!established) established = email;
      if (modal) panel.showModal();
      else panel.hidden = false;
      render();
      const focus = generation && !input.disabled ? input : heading;
      focus.focus();
      requestAnimationFrame(() => {
        if (isOpen() && (!panel.contains(document.activeElement) || document.activeElement === closeButton)) focus.focus();
      });
    }
    function close(restore = true) {
      if (modal && panel.open) panel.close();
      else if (!modal) panel.hidden = true;
      input.value = '';
      render();
      if (restore) {
        const target = focusReturn instanceof HTMLElement && focusReturn.isConnected && !focusReturn.hidden && !focusReturn.disabled && !panel.contains(focusReturn) ? focusReturn : field;
        target.focus();
      }
    }
    async function resume() {
      if (!waitingForResume || pending) return;
      const sequence = revision;
      pending = true;
      render();
      try {
        await beforeVerified?.(email);
        if (sequence !== revision || lifetime.signal.aborted) return;
        waitingForResume = false;
        setVerified(true);
        close();
        onVerified?.();
      } catch (error) {
        message(error.message, true);
        proceed.focus();
      } finally {
        pending = false;
        render();
      }
    }
    function report(error) {
      if (error.details?.retry_after > 0) retryUntil = performance.now() + error.details.retry_after * 1000;
      if (generation && Number.isInteger(error.details?.remaining_attempts)) generation.attempts = error.details.remaining_attempts;
      if (error.code === 'zeg_flow_unavailable') {
        generation = undefined;
        established = '';
      }
      message(error.code ? error.message : t('Connection interrupted. Check your connection and try again.'), true);
    }
    async function askCode() {
      if (pending || changing || blocked || !isEmail(email)) return;
      const target = email;
      const action = generation && seconds(generation.expiresAt) ? 'resend' : 'challenge';
      const body = action === 'resend' ? { email: target, flow: generation.flow } : { email: target, purpose };
      const sequence = ++revision;
      pending = true;
      established = target;
      input.value = '';
      message(t('Sending your verification code…'));
      render();
      try {
        const data = await request(action, body);
        if (sequence !== revision || lifetime.signal.aborted) return;
        const now = performance.now();
        generation = {
          flow: data.flow, length: data.otp_length, attempts: data.remaining_attempts, resends: data.remaining_resends,
          expiresAt: now + (data.expires_at - data.server_time) * 1000,
          resendAt: now + (data.resend_at - data.server_time) * 1000,
        };
        message(t('We sent a code to the email address:'));
      } catch (error) {
        if (sequence === revision) report(error);
      } finally {
        pending = false;
        render();
        if (sequence === revision && isOpen() && generation && !input.disabled) input.focus();
      }
    }
    async function confirmCode() {
      if (pending || changing || !generation || input.disabled || input.value.length !== generation.length) return;
      const sequence = ++revision;
      const target = email;
      const code = input.value;
      pending = true;
      input.value = '';
      message(t('Verifying your code…'));
      render();
      try {
        await request('verify', { flow: generation.flow, otp: code });
        if (sequence !== revision || lifetime.signal.aborted) return;
        requireFresh = false;
        verifiedAddress = target;
        message(confirmation);
        heading.textContent = t('Email verified');
        heading.focus();
        waitingForResume = true;
        if (settings.auto_close) closeTimer = setTimeout(() => { if (sequence === revision && !lifetime.signal.aborted) void resume(); }, 650);
      } catch (error) {
        if (sequence === revision) report(error);
      } finally {
        pending = false;
        render();
        if (!valid && isOpen() && !input.disabled) input.focus();
      }
    }
    async function check() {
      if (!isEmail(email) || pending || changing || waitingForResume || edited || blocked) return;
      const sequence = revision;
      try {
        const result = await request('status', { email, purpose });
        if (sequence !== revision || lifetime.signal.aborted || pending) return;
        const trusted = result.verified === true && (!requireFresh || valid);
        if (trusted) {
          established = email;
          verifiedAddress = email;
          if (gate && !waitingForResume) {
            waitingForResume = true;
            open();
            heading.textContent = t('Email verified');
          }
        } else if (verifiedAddress === email) verifiedAddress = '';
        setVerified((trusted || result.exempt === true) && !gate, result.exempt === true && !trusted);
        if (valid && isOpen() && !generation && !waitingForResume) close();
      } catch {
        if (sequence === revision && !pending) setVerified(false);
      }
      render();
    }
    function edit() {
      const next = normalize(field.value);
      if (next === email) return;
      if (!edited && isEmail(email) && !established && !settings.change_before) established = email;
      if (!edited && isEmail(email) && !established && isOpen()) established = email;
      email = next;
      lastPrompt = '';
      edited = true;
      blocked = false;
      waitingForResume = false;
      ++revision;
      clearTimeout(closeTimer);
      clearTimeout(debounce);
      close(false);
      heading.textContent = t('Confirm email address');
      setVerified(false);
      if (settings.trigger === 'debounce') debounce = setTimeout(() => commitEdit(true), settings.debounce);
      render();
    }
    async function commitEdit(shouldOpen) {
      if (changing || pending) return false;
      if (edited && established && established !== email) {
        const phase = established === verifiedAddress ? 'verified' : generation ? seconds(generation.expiresAt) ? 'active' : 'expired' : 'before';
        const allowed = changes < settings.max_changes && settings['change_' + phase] &&
          (!settings.confirm_abandon || phase === 'before' || window.confirm(t('Abandon verification for the previous email address?')));
        if (!allowed) {
          blocked = true;
          feedback.textContent = t('Restore the previous email address to continue.');
          render();
          return false;
        }
        changing = true;
        render();
        try {
          await request('abandon', { email: established, purpose });
          established = '';
          verifiedAddress = '';
          generation = undefined;
          retryUntil = 0;
          changes += 1;
          requireFresh = true;
          message('');
        } catch (error) {
          blocked = true;
          feedback.textContent = error.code ? error.message : t('Connection interrupted. Check your connection and try again.');
          return false;
        } finally {
          changing = false;
          render();
        }
      }
      edited = false;
      blocked = false;
      const sequence = revision;
      if (shouldOpen && lastPrompt !== email) open();
      if (sequence === revision && !valid) void check();
      return true;
    }
    listen(trigger, 'pointerdown', () => { triggerPointer = true; });
    listen(trigger, 'click', async () => { triggerPointer = false; if (await commitEdit(false)) open(); });
    function dismiss() {
      if (waitingForResume) {
        if (!pending) void resume();
      } else {
        close();
      }
    }
    listen(closeButton, 'click', dismiss);
    listen(proceed, 'click', resume);
    listen(panel, 'cancel', (event) => { event.preventDefault(); if (settings.escape) dismiss(); });
    listen(panel, 'keydown', (event) => {
      if (!modal && settings.escape && event.key === 'Escape') {
        event.stopPropagation();
        dismiss();
      }
    });
    listen(panel, 'click', (event) => { if (modal && settings.backdrop && event.target === panel) {
      const rect = panel.getBoundingClientRect();
      if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) dismiss();
    } });
    listen(send, 'click', askCode);
    listen(resend, 'click', askCode);
    listen(verify, 'click', confirmCode);
    listen(input, 'input', () => {
      input.value = omitDigits(input.value).slice(0, input.maxLength);
      render();
      if (settings.auto_verify) void confirmCode();
    });
    listen(input, 'paste', (event) => {
      const digits = omitDigits(event.clipboardData?.getData('text') || '');
      if (!digits) return;
      event.preventDefault();
      input.setRangeText(digits.slice(0, input.maxLength), digits.length >= input.maxLength ? 0 : input.selectionStart, digits.length >= input.maxLength ? input.value.length : input.selectionEnd, 'end');
      input.dispatchEvent(new Event('input'));
    });
    ['focus', 'click', 'keyup', 'select'].forEach((type) => listen(input, type, render));
    listen(input, 'keydown', (event) => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      event.stopPropagation();
      void confirmCode();
    });
    listen(field, 'input', edit, true);
    listen(field, 'change', edit, true);
    listen(field, 'blur', (event) => {
      const manualClick = event.relatedTarget === trigger && triggerPointer;
      triggerPointer = false;
      if (!manualClick && (edited || settings.trigger === 'blur')) void commitEdit(settings.trigger === 'blur');
    });
    if (submitRoot) listen(submitRoot, 'submit', (event) => {
      if (valid && normalize(field.value) === email) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      feedback.textContent = prompt;
      if (settings.trigger === 'submit') void commitEdit(true);
      else if (!isEmail(email)) field.focus();
      else trigger.focus();
    }, true);
    listen(document, 'visibilitychange', () => { if (!document.hidden) { render(); void check(); } });
    const timerId = setInterval(() => { if (isOpen()) render(); }, 1000);
    const pollId = setInterval(check, 30000);
    setVerified(false);
    render();
    void check();
    return {
      submit: () => { if (settings.trigger === 'submit') void commitEdit(true); },
      sync: () => {
        if (document.activeElement !== field && normalize(field.value) !== email) {
          edit();
          void commitEdit(false);
        }
      },
      destroy() {
        lifetime.abort();
        clearTimeout(closeTimer);
        clearTimeout(debounce);
        clearInterval(timerId);
        clearInterval(pollId);
        field.classList.remove('zeg-email-verified');
        if (oldDescription === null) field.removeAttribute('aria-describedby');
        else field.setAttribute('aria-describedby', oldDescription);
        root.remove();
      },
    };
  }
  window.ZionEmailGuardUI = { mount, t, required, element };
})();
