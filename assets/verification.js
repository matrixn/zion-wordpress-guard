/* Attach to the actual registration address when WordPress or WooCommerce owns the form. */
document.querySelectorAll('.zeg-widget').forEach((widget) => {
  const { mount, element, t } = window.ZionEmailGuardUI;
  const form = widget.closest('form');
  const native = form?.querySelector('input[type="email"][name="user_email"], input[type="email"][name="email"], #billing_email');
  const field = native || element('input', { type: 'email', autocomplete: 'email', maxlength: '254', class: 'zeg-email' });
  if (native) {
    const row = field.closest('p, .form-row, .login-field');
    (row && row !== form ? row : field).insertAdjacentElement('afterend', widget);
  } else {
    const label = element('label', {}, t('Email address'));
    label.append(field);
    widget.append(label);
  }
  const settings = JSON.parse(widget.dataset.settings);
  mount(widget, field, {
    settings, endpoint: widget.dataset.endpoint, purpose: widget.dataset.purpose, submitRoot: native ? form : undefined,
    onValidity(valid) {
      if (!native) return;
      form.querySelectorAll('button[type="submit"], input[type="submit"]').forEach((button) => {
        if (valid) {
          if (button.dataset.zegLocked === 'true') button.removeAttribute('aria-disabled');
          delete button.dataset.zegLocked;
        } else if (!button.hasAttribute('aria-disabled')) {
          button.dataset.zegLocked = 'true';
          button.setAttribute('aria-disabled', 'true');
        }
      });
    },
  });
  widget.querySelectorAll('.zeg-recovery').forEach((note) => { note.hidden = true; });
});
