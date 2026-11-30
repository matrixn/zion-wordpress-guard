/* Inline confirmation; server checks remain authoritative. */
(function () {
  'use strict';
  const config = window.zionEmailGuardBlocks;
  if (!config) return;
  const { createElement: h, createRoot, createPortal, useState, useEffect, useRef, useId } = window.wp.element;
  const { __ } = window.wp.i18n;
  const { normalize, createClient } = window.ZionEmailGuard;
  const client = createClient(config.endpoint);
  const validationId = 'zion-email-guard-email';
  const requiredMessage = __('Confirm your email address to continue.', 'zion-email-guard');
  const successMessage = __('Email accepted and verified. You can continue.', 'zion-email-guard');
  let authorizedEmail = '';
  let releaseCheckout;
  function setValidity(valid, email = '') {
    authorizedEmail = valid ? email : '';
    if (config.native) {
      const store = window.wp.data.dispatch(window.wc.wcBlocksData.validationStore);
      if (!valid && !releaseCheckout) {
        const pending = new Promise((resolve) => { releaseCheckout = resolve; });
        window.wp.data.dispatch(window.wc.wcBlocksData.checkoutStore).disableCheckoutFor(() => pending);
      } else if (valid && releaseCheckout) {
        releaseCheckout(); releaseCheckout = undefined;
      }
      if (valid) store.clearValidationError(validationId);
      else store.setValidationErrors({ [validationId]: { message: requiredMessage, hidden: true } });
    }
    if (config.classic) document.querySelectorAll('#place_order').forEach((button) => { button.disabled = !valid; });
  }
  async function persistEmail(email) {
    const response = await fetch(config.customerEndpoint, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', Nonce: config.storeNonce, 'X-WP-Nonce': config.restNonce },
      body: JSON.stringify({ billing_address: { email } }),
    });
    if (!response.ok) throw new Error(__('Could not resume checkout. Please try again.', 'zion-email-guard'));
  }
  function VerificationForm({ billingEmail, field }) {
    const [enteredEmail, setEmail] = useState(config.initialEmail || '');
    const email = normalize(billingEmail ?? enteredEmail);
    const [otp, setOtp] = useState('');
    const [flow, setFlow] = useState('');
    const [busy, setBusy] = useState(false);
    const [verified, setVerified] = useState(false);
    const [message, setMessage] = useState('');
    const [cooldown, setCooldown] = useState(0);
    const [open, setOpen] = useState(false);
    const dialog = useRef(null);
    const trigger = useRef(null);
    const revision = useRef(0);
    const emailRef = useRef(email);
    const actionFeedback = useRef(false);
    emailRef.current = email;
    const id = useId();
    const validEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
    useEffect(() => {
      ++revision.current;
      let live = true;
      actionFeedback.current = false;
      setFlow(''); setOtp(''); setVerified(false); setValidity(false); setOpen(false); setMessage('');
      const check = async () => {
        if (!validEmail) return;
        const action = revision.current;
        try {
          const result = await client.request('status', { email, purpose: 'checkout' });
          if (!live || action !== revision.current) return;
          setVerified(result.verified === true); setValidity(result.verified === true, email);
          if (!actionFeedback.current) setMessage(result.verified ? successMessage : '');
        } catch (error) {
          if (!live || action !== revision.current) return;
          setVerified(false); setValidity(false);
          if (!actionFeedback.current) setMessage(error.message);
        }
      };
      const debounce = setTimeout(check, 300);
      const interval = setInterval(check, 30000);
      const onFocus = () => { if (!document.hidden) check(); };
      document.addEventListener('visibilitychange', onFocus);
      return () => { live = false; clearTimeout(debounce); clearInterval(interval); document.removeEventListener('visibilitychange', onFocus); };
    }, [email, validEmail, field]);
    useEffect(() => {
      if (!field) return;
      const previousDescription = field.getAttribute('aria-describedby');
      field.classList.toggle('zeg-email-verified', verified);
      field.setAttribute('aria-describedby', [previousDescription, id + '-feedback'].filter(Boolean).join(' '));
      return () => {
        field.classList.remove('zeg-email-verified');
        if (previousDescription === null) field.removeAttribute('aria-describedby');
        else field.setAttribute('aria-describedby', previousDescription);
      };
    }, [verified, field, id]);
    useEffect(() => {
      if (!cooldown) return;
      const timer = setTimeout(() => setCooldown(cooldown - 1), 1000);
      return () => clearTimeout(timer);
    }, [cooldown]);
    useEffect(() => {
      if (open && !dialog.current.open) dialog.current.showModal();
      else if (!open && dialog.current.open) dialog.current.close();
    }, [open]);
    function close() { setOpen(false); setOtp(''); trigger.current?.focus(); }
    async function sendCode() {
      const requestedEmail = email;
      ++revision.current;
      actionFeedback.current = true;
      setOpen(true); setBusy(true); setFlow(''); setOtp(''); setVerified(false); setValidity(false);
      setMessage(__('Sending your verification code…', 'zion-email-guard'));
      try {
        const result = await client.request('challenge', { email: requestedEmail, purpose: 'checkout' });
        if (emailRef.current !== requestedEmail) return;
        setFlow(result.flow); setCooldown(60);
        setMessage(__('We sent a code to the email address:', 'zion-email-guard'));
      } catch (error) { if (emailRef.current === requestedEmail) setMessage(error.message); }
      finally { setBusy(false); }
    }
    async function verifyCode(event) {
      event.preventDefault();
      event.stopPropagation();
      const requestedEmail = email;
      ++revision.current;
      actionFeedback.current = true;
      setBusy(true);
      try {
        await client.request('verify', { flow, otp });
        setOtp('');
        if (emailRef.current !== requestedEmail) return;
        const result = await client.request('status', { email: requestedEmail, purpose: 'checkout' });
        if (!result.verified || emailRef.current !== requestedEmail) return;
        if (!config.classic) await persistEmail(requestedEmail);
        if (emailRef.current !== requestedEmail) return;
        actionFeedback.current = false;
        setFlow(''); setVerified(true); setValidity(true, requestedEmail); setMessage(successMessage); close();
        // Same checkout URL. Native initialization follows server authorization, without a confirmation page.
        if (!config.native && !config.classic) window.location.reload();
      } catch (error) { if (emailRef.current === requestedEmail) setMessage(error.message); }
      finally { setBusy(false); }
    }
    return h('div', { className: 'zeg-inline-verification' + (verified ? ' is-verified' : ''), 'aria-busy': busy },
      billingEmail === undefined && h('div', { className: 'zeg-contact-field' },
        h('label', { htmlFor: id + '-email' }, __('Email address', 'zion-email-guard')),
        h('input', { id: id + '-email', type: 'email', autoComplete: 'email', maxLength: 254, value: enteredEmail, className: verified ? 'zeg-email-verified' : '', 'aria-describedby': id + '-feedback', onChange: (event) => { setValidity(false); setEmail(event.target.value); } })),
      !verified && h('button', { type: 'button', className: 'zeg-confirm-email', ref: trigger, disabled: busy || !validEmail, onClick: () => flow ? setOpen(true) : sendCode() }, __('Confirm email address', 'zion-email-guard')),
      h('p', { id: id + '-feedback', className: 'zeg-email-feedback', role: 'status', 'aria-live': 'polite' }, verified ? '✓ ' + successMessage : (open ? '' : message)),
      h('dialog', { ref: dialog, className: 'zeg-otp-modal', 'aria-labelledby': id + '-title', 'aria-describedby': id + '-destination', onCancel: (event) => { event.preventDefault(); close(); } },
        h('button', { type: 'button', className: 'zeg-modal-close', 'aria-label': __('Close', 'zion-email-guard'), onClick: close }, '×'),
        h('h2', { id: id + '-title' }, __('Confirm email address', 'zion-email-guard')),
        h('p', { id: id + '-destination', role: 'status', 'aria-live': 'polite' }, message, flow && h('strong', { className: 'zeg-otp-destination' }, email)),
        flow && h('div', { role: 'form', onKeyDown: (event) => { if (event.key === 'Enter') { event.preventDefault(); event.stopPropagation(); if (!busy && otp.length === 6) verifyCode(event); } } },
          h('label', { htmlFor: id + '-otp' }, __('Verification code', 'zion-email-guard')),
          h('input', { id: id + '-otp', type: 'text', inputMode: 'numeric', autoComplete: 'one-time-code', pattern: '[0-9]{6}', maxLength: 6, value: otp, disabled: busy, autoFocus: true, onChange: (event) => setOtp(event.target.value.replace(/[^0-9]/g, '')) }),
          h('p', null, __('Enter the six-digit code from your inbox. It expires in 10 minutes.', 'zion-email-guard')),
          h('button', { type: 'button', className: 'zeg-verify-code', disabled: busy || otp.length !== 6, onClick: verifyCode }, __('Verify email', 'zion-email-guard'))),
        h('button', { type: 'button', className: 'zeg-resend-code', disabled: busy || cooldown > 0, onClick: sendCode }, cooldown ? __('Resend code in', 'zion-email-guard') + ' ' + cooldown + 's' : __('Resend code', 'zion-email-guard')))
    );
  }
  function useContact(selector) {
    const [contact, setContact] = useState(null);
    useEffect(() => {
      let node;
      let previousField;
      const find = () => {
        const field = document.querySelector(selector);
        if (!field || (node?.isConnected && previousField === field && node.previousElementSibling?.contains(field))) return;
        node?.remove();
        node = document.createElement('div'); node.className = 'zeg-contact-verification';
        const wrapper = field.closest('.wc-block-components-text-input, .form-row') || field;
        wrapper.insertAdjacentElement('afterend', node);
        previousField = field;
        setContact({ node, field });
      };
      find();
      const observer = new MutationObserver(find);
      observer.observe(document.body, { childList: true, subtree: true });
      return () => { observer.disconnect(); node?.remove(); };
    }, [selector]);
    return contact;
  }
  if (config.native) {
    setValidity(false);
    function NativeVerification() {
      const billingEmail = window.wp.data.useSelect((select) => select(window.wc.wcBlocksData.cartStore).getCustomerData().billingAddress.email, []);
      const contact = useContact('#email');
      return contact ? createPortal(h(VerificationForm, { billingEmail, field: contact.field }), contact.node) : null;
    }
    window.wp.plugins.registerPlugin('zion-email-guard', { render: NativeVerification, scope: 'woocommerce-checkout' });
  } else if (config.classic) {
    setValidity(false);
    function ClassicVerification() {
      const contact = useContact('#billing_email');
      const [email, setEmail] = useState('');
      useEffect(() => {
        if (!contact) return;
        const update = () => setEmail(contact.field.value);
        update(); contact.field.addEventListener('input', update);
        return () => contact.field.removeEventListener('input', update);
      }, [contact]);
      return contact ? createPortal(h(VerificationForm, { billingEmail: email, field: contact.field }), contact.node) : null;
    }
    const mount = document.createElement('div'); document.body.append(mount);
    createRoot(mount).render(h(ClassicVerification));
    const observer = new MutationObserver(() => document.querySelectorAll('#place_order').forEach((button) => {
      const email = document.querySelector('#billing_email')?.value || '';
      button.disabled = !authorizedEmail || normalize(email) !== authorizedEmail;
    }));
    observer.observe(document.body, { childList: true, subtree: true });
    document.addEventListener('submit', (event) => {
      if (event.target.matches('form.checkout') && !authorizedEmail) event.preventDefault();
    }, true);
  } else {
    document.querySelectorAll('.zeg-blocks-gate').forEach((node) => createRoot(node).render(
      h('div', { className: 'zeg-checkout-contact' },
        h('h2', null, __('Contact information', 'zion-email-guard')),
        h(VerificationForm),
        h('p', { className: 'zeg-checkout-help' }, requiredMessage),
        h('button', { type: 'button', className: 'zeg-locked-order', disabled: true }, __('Place order', 'zion-email-guard')))
    ));
  }
})();
