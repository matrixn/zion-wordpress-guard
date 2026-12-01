/* WordPress-admin application. Build displayed text with the DOM, never with interpolated markup. */
(() => {
  'use strict';
  const config = window.zegControlCenter;
  const app = document.getElementById('zeg-control-app');
  if (!config || !app) return;
  const feedback = document.getElementById('zeg-control-feedback');
  const allowed = config.permissions;
  const node = (type, text = '', attrs = {}) => {
    const el = document.createElement(type);
    el.textContent = text;
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
    return el;
  };
  const wrap = (type, className, ...children) => {
    const el = node(type, '', { class: className });
    el.append(...children);
    return el;
  };
  const button = (text, run, primary = false) => {
    const el = node('button', text, { type: 'button', class: primary ? 'button button-primary' : 'button' });
    el.addEventListener('click', () => void run());
    return el;
  };
  function notice(text, error = false) {
    feedback.textContent = text;
    feedback.classList.toggle('is-error', error);
  }
  async function api(action, payload = {}) {
    const response = await fetch(config.api + action, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': config.nonce },
      body: JSON.stringify(payload),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.message || 'The request could not be completed.');
    return body;
  }
  async function run(action, payload, callback) {
    notice('Working…');
    app.setAttribute('aria-busy', 'true');
    try { await callback(await api(action, payload)); }
    catch (error) { notice(error.message || 'Check your connection and try again.', true); }
    finally { app.setAttribute('aria-busy', 'false'); }
  }
  const title = (text) => node('h2', text);
  const help = (text) => {
    const details = wrap('details', 'zeg-help', node('summary', 'About this view'), node('p', text));
    return details;
  };
  const choice = (choices, all = true) => {
    const select = node('select');
    if (all) select.append(node('option', 'All', { value: '' }));
    for (const value of choices) select.append(node('option', value ? value.replaceAll('_', ' ') : 'Use site default', { value }));
    return select;
  };
  const field = (label, input) => wrap('label', 'zeg-field', node('span', label), input);
  const input = (type, attrs = {}) => node('input', '', { type, ...attrs });
  const isState = (key) => ['status', 'state', 'delivery', 'severity'].includes(key);
  const pretty = (value) => String(value ?? '—').replaceAll('_', ' ');
  const grid = (columns, rows, customize) => {
    const headings = wrap('tr', '', ...columns.map(([, label]) => node('th', label, { scope: 'col' })));
    const table = wrap('table', 'zeg-grid', wrap('thead', '', headings));
    const body = node('tbody');
    rows.forEach((row) => {
      const tr = node('tr');
      columns.forEach(([key]) => {
        const span = customize?.(key, row) || node('span', isState(key) ? pretty(row[key]) : String(row[key] ?? '—'));
        if (row[key] && isState(key)) span.classList.add('zeg-pill', 'is-' + String(row[key]).replace(/[^a-z_-]/g, ''));
        tr.append(wrap('td', '', span));
      });
      body.append(tr);
    });
    if (!rows.length) body.append(wrap('tr', '', node('td', 'No records match these filters.', { colspan: columns.length })));
    table.append(body);
    const region = wrap('div', 'zeg-grid-wrap', table);
    region.tabIndex = 0;
    region.setAttribute('role', 'region');
    region.setAttribute('aria-label', columns[0][1] + ' data table');
    return region;
  };
  function download(name, data) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    const link = node('a', '', { href: url, download: name + '.json' });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  const dates = () => {
    const today = new Date();
    const from = input('date', { value: new Date(today - 6 * 86400000).toISOString().slice(0, 10) });
    const to = input('date', { value: today.toISOString().slice(0, 10) });
    return [from, to];
  };
  const chartKeys = ['requests', 'accepted', 'verified', 'blocked'];
  function chart(days) {
    const svgNS = 'http://www.w3.org/2000/svg';
    const values = Object.entries(days);
    const svg = document.createElementNS(svgNS, 'svg');
    svg.setAttribute('viewBox', '0 0 760 220');
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'Daily requests, transport acceptance, verifications and denied requests. Tabular values follow.');
    const max = Math.max(1, ...values.flatMap(([, row]) => chartKeys.map((key) => row[key])));
    chartKeys.forEach((key, index) => {
      const line = document.createElementNS(svgNS, 'polyline');
      line.setAttribute('class', 'zeg-series zeg-series-' + index);
      line.setAttribute('points', values.map(([, row], i) => (values.length > 1 ? 12 + i * 736 / (values.length - 1) : 380) + ',' + (208 - row[key] * 194 / max)).join(' '));
      svg.append(line);
    });
    const rows = values.map(([date, data]) => ({ date, ...data }));
    return wrap('section', 'zeg-card', title('Activity by day'), svg,
      wrap('div', 'zeg-legend', ...chartKeys.map((key, index) => node('span', key, { class: 'zeg-series-' + index }))),
      wrap('details', '', node('summary', 'View chart data'), grid([['date', 'UTC day'], ...chartKeys.map((key) => [key, key])], rows)));
  }
  const measureLabels = {
    requests: 'Verification requests', otp: 'OTP generations', attempted: 'Mail attempts', acceptance: 'Transport acceptance rate',
    success: 'Verification success rate', failed: 'Failed OTP attempts', blocked: 'Denied request decisions',
    registration: 'Prevented registrations', checkout: 'Prevented checkouts', average: 'Average verification duration',
    resend: 'Resend rate', suspicious: 'Suspicious activity', delivered: 'Provider-confirmed delivery',
  };
  function overview() {
    const [from, to] = dates();
    const output = node('div');
    const load = () => run('overview', { from: from.value, to: to.value }, (data) => {
      const fmt = (key, value) => value === null ? 'Unavailable' : String(value) + (['acceptance', 'success', 'resend'].includes(key) ? '%' : key === 'average' ? ' s' : '');
      const metrics = Object.entries(data.period.measures).map(([key, value]) => wrap('article', 'zeg-card zeg-metric',
        node('h3', measureLabels[key]), node('strong', fmt(key, value)), node('small', 'Previous period: ' + fmt(key, data.previous[key]))));
      for (const [key, label] of [['pending', 'Active pending'], ['expiring', 'Expiring soon'], ['expired', 'Expired']]) {
        const count = Number(data.states[key] || 0) + (key === 'pending' ? Number(data.states.expiring || 0) : 0);
        metrics.push(wrap('article', 'zeg-card zeg-metric', node('h3', label), node('strong', String(count)), node('small', 'Current status of selected cohort')));
      }
      const mix = (label, groups) => wrap('section', 'zeg-card', title(label), grid([['name', 'Group'], ['count', 'Count']], Object.entries(groups).map(([name, count]) => ({ name: pretty(name), count }))));
      output.replaceChildren(wrap('div', 'zeg-metrics', ...metrics), chart(data.period.days),
        wrap('div', 'zeg-split', mix('Current status breakdown', data.states), mix('Request context', data.period.contexts)));
      notice('');
    });
    app.replaceChildren(title('Overview'), help('Times use UTC. Comparisons use the preceding period of equal length. Transport acceptance comes from wp_mail and does not establish inbox delivery. Rates are unavailable if their denominator is missing. Historical states are observations after retention, not transaction counts.'), wrap('div', 'zeg-toolbar', field('From', from), field('Through', to), button('Apply dates', load, true)), output);
    void load();
    if (allowed.settings) void api('health').then((health) => { if (!health.onboarded) app.prepend(button('Start setup checklist', onboarding, true)); }).catch(() => {});
  }
  const monitor = [['id', 'Verification ID'], ['recipient', 'Recipient'], ['purpose', 'Purpose'], ['state', 'Verification'], ['delivery', 'Delivery'], ['generated_at', 'Generated (UTC)'], ['first_sent', 'First accepted'], ['last_sent', 'Last accepted'], ['expires_at', 'Expires (UTC)'], ['remaining', 'Remaining'], ['attempts', 'Attempts'], ['resends', 'Resends'], ['verified_at', 'Verified (UTC)'], ['user_id', 'User'], ['order_id', 'Order'], ['request_id', 'Request ref']];
  const mail = [['created_at', 'Reserved (UTC)'], ['recipient', 'Recipient'], ['purpose', 'Purpose'], ['template_key', 'Template'], ['subject_kind', 'Subject configuration'], ['correlation_id', 'Correlation ID'], ['status', 'Transport / provider'], ['reason', 'Reason'], ['updated_at', 'Updated (UTC)'], ['flow_id', 'Verification']];
  const events = [['created_at', 'UTC'], ['severity', 'Severity'], ['event', 'Event'], ['reason', 'Reason'], ['purpose', 'Purpose'], ['recipient', 'Recipient'], ['occurrences', 'Occurrences'], ['actor_type', 'Actor'], ['user_id', 'User'], ['flow_id', 'Verification']];
  function list(view) {
    const [from, to] = dates();
    const purpose = choice(['registration', 'checkout', 'test']);
    const search = input('email', { maxlength: '254', autocomplete: 'off', placeholder: 'Exact email' });
    const delivery = choice(config.deliveries);
    const state = choice(config.states);
    const severity = choice(config.severities);
    const event = choice(config.events);
    const id = input('search', { maxlength: '64', placeholder: 'Full verification ID' });
    const output = node('div');
    let page = 1;
    let filters = {};
    let loading = false;
    const formatRemaining = (deadline) => {
      const seconds = Math.max(0, Math.ceil((deadline - performance.now()) / 1000));
      return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
    };
    const load = async (quiet = false) => {
      if (loading) return;
      loading = true;
      if (!quiet) notice('Loading records…');
      try {
        const data = await api(view, { ...filters, page });
        const clickable = (key, row) => {
          if (key === 'remaining') {
            const expiry = row.state === 'locked' ? row.lock_until : row.expires_at;
            if (!expiry || !['pending', 'expiring', 'locked'].includes(row.state)) return node('span', '—');
            const deadline = performance.now() + Date.parse(expiry.replace(' ', 'T') + 'Z') - data.now * 1000;
            return node('span', formatRemaining(deadline), { 'data-zeg-deadline': deadline });
          }
          if ((key === 'flow_id' || (key === 'id' && view === 'monitor')) && row[key]) return button(view === 'monitor' ? row[key] : 'Open verification', () => timeline(row[key], row));
          return null;
        };
        const table = grid(view === 'monitor' ? monitor : view === 'email' ? mail : events, data.rows, clickable);
        const back = button('Previous page', () => { --page; return load(); });
        const next = button('Next page', () => { ++page; return load(); });
        back.disabled = page <= 1;
        next.disabled = !data.more || page >= 200;
        output.replaceChildren(table, wrap('div', 'zeg-toolbar', back, node('span', 'Page ' + page), next));
        if (!quiet) notice(data.rows.length ? '' : 'No records in this range.');
      } catch (error) { if (!quiet) notice(error.message, true); }
      finally { loading = false; }
    };
    const apply = () => {
      page = 1;
      filters = { from: from.value, to: to.value, purpose: purpose.value, search: search.value, delivery: delivery.value, state: state.value, severity: severity.value, event: event.value, id: id.value };
      return load();
    };
    const filtersBar = wrap('div', 'zeg-toolbar', field('From', from), field('Through', to), field('Purpose', purpose), field('Recipient', search));
    if (view === 'monitor') filtersBar.append(field('Verification status', state), field('Verification ID', id));
    if (view !== 'events') filtersBar.append(field('Delivery status', delivery));
    if (view === 'events') filtersBar.append(field('Severity', severity), field('Event', event));
    filtersBar.append(button('Apply filters', apply, true), button('Refresh', () => load()));
    if (view !== 'monitor' && allowed.export) filtersBar.append(button('Export filtered metadata', () => run('export', { ...filters, kind: view }, (data) => { download('zion-' + view, data); notice('Exported up to 500 records.'); })));
    const heading = { monitor: 'Live Verification Monitor', email: 'Email Logs', events: 'Security Events' };
    app.replaceChildren(title(heading[view]), help('Search matches the exact normalized address and is audited. Addresses are masked. Transport acceptance describes the WordPress mail handoff. Repeated security decisions can appear as one event with an occurrence count.'), filtersBar, output);
    void apply();
    if (view === 'monitor') setInterval(() => {
      if (!document.hidden && page === 1 && !filters.search && !output.contains(document.activeElement) && !document.querySelector('.zeg-control dialog[open]')) void load(true);
    }, 15000);
    if (view === 'monitor') setInterval(() => {
      if (!document.hidden) output.querySelectorAll('[data-zeg-deadline]').forEach((timer) => { timer.textContent = formatRemaining(Number(timer.dataset.zegDeadline)); });
    }, 1000);
  }
  function timeline(id, record) {
    const dialog = node('dialog', '', { class: 'zeg-detail', 'aria-label': 'Verification timeline' });
    const timelineBody = node('div');
    const close = button('Close', () => dialog.close());
    const revealOutput = node('p', '', { role: 'status' });
    const actions = wrap('div', 'zeg-toolbar', close);
    const change = (action, label) => button(label, () => {
      if (!window.confirm(label + '?')) return;
      return run(action, { id, confirm: true }, (data) => { revealOutput.textContent = data.changed ? 'Updated.' : 'The record has no eligible state for this action.'; return load(); });
    });
    if (allowed.reveal) actions.append(button('Reveal recipient', () => run('reveal', { id }, (data) => { revealOutput.textContent = data.recipient || 'Recipient no longer retained.'; notice(''); })));
    if (allowed.security) actions.append(change('cancel', 'Cancel challenge'), change('revoke', 'Revoke unused proof'));
    let page = 1;
    const load = () => run('timeline', { id, page }, (data) => {
      const next = button('Later events', () => { ++page; return load(); });
      const previous = button('Earlier events', () => { --page; return load(); });
      next.disabled = !data.more;
      previous.disabled = page === 1;
      timelineBody.replaceChildren(grid([['timestamp', 'UTC'], ['kind', 'Type'], ['generation', 'Generation'], ['status', 'Event / outcome'], ['reason', 'Reason'], ['correlation_id', 'Correlation ID'], ['count', 'Count']], data.rows), wrap('div', 'zeg-toolbar', previous, next));
      notice('');
    });
    dialog.append(title('Verification timeline'), node('p', id), node('p', [record.recipient, record.state].filter(Boolean).join(' · ')), actions, revealOutput, timelineBody);
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    app.append(dialog);
    dialog.showModal();
    close.focus();
    void load();
  }
  function settingInput(type, bounds, value) {
    if (type === 'enum') {
      const select = choice(bounds, false);
      select.value = value;
      return [select, () => select.value];
    }
    if (type === 'list') {
      const text = node('textarea', '', { rows: '4' });
      text.value = value.join?.('\n') ?? value;
      return [text, () => text.value];
    }
    const control = input(({ bool: 'checkbox', secret: 'password', number: 'number', email: 'email', url: 'url' })[type] || 'text');
    if (type === 'bool') control.checked = value;
    else control.value = value;
    if (type === 'number') { control.min = bounds[0]; control.max = bounds[1]; }
    if (type === 'color') control.setAttribute('placeholder', '#006847 or blank for default');
    if (type === 'secret') control.autocomplete = 'new-password';
    return [control, () => type === 'bool' ? control.checked : type === 'number' ? control.valueAsNumber : control.value];
  }
  function appearancePreview(form, read) {
    const panel = wrap('div', 'zeg-preview');
    const sample = wrap('article', 'zeg-sample', title('Verify your email address'), node('p', '', { class: 'sample-prompt' }), node('code', 'shopper@example.test'));
    let step = 0;
    const outcome = node('p', '', { role: 'status' });
    const action = button('Send verification code', () => {
      step = (step + 1) % 3;
      action.textContent = ['Send verification code', 'Verify email', 'Restart preview'][step];
      sample.querySelector('code').textContent = step === 1 ? '○ ○ ○ ○ ○ ○' : 'shopper@example.test';
      outcome.textContent = step === 2 ? read.public_success() || 'Email accepted and verified. You can continue.' : '';
    }, true);
    sample.append(outcome);
    sample.append(action);
    const update = () => {
      const color = (key, fallback) => /^#[0-9a-f]{6}$/i.test(read[key]()) ? read[key]() : fallback;
      sample.querySelector('.sample-prompt').textContent = read.public_prompt() || 'Confirm your email address to continue.';
      sample.style.borderRadius = (read.border_radius() || 20) + 'px';
      sample.dataset.theme = read.theme();
      panel.dataset.mode = read.mode();
      panel.dataset.animation = read.animation();
      panel.style.backgroundColor = 'rgb(9 22 39 / ' + Math.max(.35, Math.min(.9, read.overlay_opacity() / 100 || .72)) + ')';
      sample.style.borderColor = color('accent_color', '#168563');
      sample.style.color = color('primary_color', '');
      action.style.backgroundColor = color('button_color', '#006847');
    };
    form.addEventListener('input', update);
    update();
    panel.append(sample);
    return wrap('section', 'zeg-card', title('Interactive appearance preview'), panel);
  }
  function diagnostics() {
    const panel = wrap('section', 'zeg-card', title('Platform diagnostics'));
    void api('health').then((data) => {
      const details = { WordPress: data.wordpress, WooCommerce: data.woocommerce || 'Inactive', 'WooCommerce Classic': data.classic ? 'Available' : 'Inactive', 'Checkout Blocks': data.blocks ? 'Qualified platform' : 'Classic fallback or inactive', 'WordPress mail function': data.wp_mail ? 'Available' : 'Unavailable', PHP: data.php, 'Database schema': data.stored_schema + ' / ' + data.schema, 'Next cleanup': data.cleanup ? new Date(data.cleanup * 1000).toLocaleString() : 'Unscheduled', ...data.checks };
      panel.append(grid([['item', 'Check'], ['result', 'Result']], Object.entries(details).map(([item, result]) => ({ item, result: typeof result === 'boolean' ? result ? 'OK' : 'Review' : result }))));
      data.warnings.forEach((warning) => panel.append(node('p', warning)));
      panel.append(node('p', 'SMTP uses WordPress mail and the site mail plugin. Use a dummy test to observe transport acceptance.'));
    }).catch((error) => panel.append(node('p', error.message)));
    return panel;
  }
  function extras(tab) {
    const extra = node('div', '', { class: 'zeg-settings-extra' });
    const confirm = (action, label, describe = (data) => data.removed === undefined ? 'Completed.' : 'Cleared ' + data.removed + ' expired entries.') => button(label, () => {
      if (window.confirm(label + '?')) return run(action, { confirm: true }, (data) => notice(describe(data)));
    });
    if (tab === 'integrations' || tab === 'advanced') extra.append(diagnostics());
    if (tab === 'privacy') {
      const items = Object.entries(config.privacy).filter(([, url]) => url).map(([label, url]) => node('a', 'WordPress personal data ' + label, { href: url, class: 'button' }));
      extra.append(wrap('section', 'zeg-card', title('Data protection'), node('p', 'Addresses remain masked until an audited disclosure. IP identifiers are always pseudonymous.'), wrap('div', 'zeg-toolbar', ...items, ...(allowed.security ? [confirm('cleanup', 'Run one bounded cleanup')] : []))));
    }
    if (tab === 'mail') {
      const frame = node('iframe', '', { sandbox: '', title: 'Dummy email preview', class: 'zeg-mail-preview', hidden: '' });
      const recipient = input('email', { maxlength: '254', autocomplete: 'off' });
      const preview = (mobile) => run('preview', {}, (data) => { frame.classList.toggle('mobile', mobile); frame.srcdoc = data.html; frame.hidden = false; notice(''); });
      const send = () => {
        if (recipient.value && recipient.reportValidity() && window.confirm('Send a dummy code to ' + recipient.value + '?')) return run('test-mail', { email: recipient.value, confirm: true }, (data) => notice(data.message));
      };
      extra.append(wrap('section', 'zeg-card', title('Email preview and test'), node('p', 'Subject variables: {site_name} and {brand}. Code, recipient and expiration are rendered from trusted template variables. Preview uses the saved settings.'), wrap('div', 'zeg-toolbar', button('Desktop preview', () => preview(false)), button('Mobile preview', () => preview(true)), field('Test recipient', recipient), button('Send dummy email', send)), frame));
    }
    if (tab === 'advanced') {
      const file = input('file', { accept: 'application/json,.json' });
      const operations = wrap('div', 'zeg-toolbar');
      if (allowed.export) operations.append(button('Export settings', () => run('config-export', {}, (data) => { download('zion-settings', data); notice('Settings exported.'); })));
      if (allowed.security) operations.append(field('Import settings', file), button('Import configuration', async () => {
        try {
          if (!file.files[0] || file.files[0].size > 96000) throw new Error('Choose a configuration JSON file under 96 KB.');
          if (!window.confirm('Replace settings in the uploaded configuration?')) return;
          await run('config-import', { ...JSON.parse(await file.files[0].text()), confirm: true }, () => notice('Configuration imported.'));
        } catch (error) { notice(error.message, true); }
      }), confirm('reset', 'Reset to secure defaults'), confirm('clear-locks', 'Clear expired locks'), button('Check audit segment', () => run('integrity', {}, (data) => notice(data.valid ? 'Retained segment passed. Cursor ' + data.cursor : 'Audit integrity check failed.', !data.valid))));
      extra.append(wrap('section', 'zeg-card', title('Operations'), operations));
      if (allowed.security) extra.append(exemptions());
    }
    return extra;
  }
  function exemptions() {
    const user = input('number', { min: '1' });
    const hours = input('number', { min: '1', max: '168', value: '24' });
    const results = node('div');
    const load = () => run('exemptions', {}, (data) => {
      results.replaceChildren(grid([['user_id', 'User ID'], ['created_at', 'Granted (UTC)'], ['expires_at', 'Expires (UTC)'], ['remove', 'Action']], data.rows, (key, row) => key === 'remove' ? button('Remove', () => save(Number(row.user_id), 0)) : null));
      notice('');
    });
    const save = (uid, duration) => {
      if (window.confirm(duration ? 'Grant a temporary checkout exemption?' : 'Remove this checkout exemption?')) return run('exemption', { user: uid, hours: duration, confirm: true }, load);
    };
    const section = wrap('section', 'zeg-card', title('Explicit checkout exemptions'), node('p', 'Applies only to the authenticated user and their current account address. The exemption grants no verified identity.'), wrap('div', 'zeg-toolbar', field('WordPress user ID', user), field('Expires in hours', hours), button('Grant exemption', () => {
      if (user.value && hours.value && user.reportValidity() && hours.reportValidity()) return save(user.valueAsNumber, hours.valueAsNumber);
    })), results);
    void load();
    return section;
  }
  function settings() {
    const tabs = node('nav', '', { 'aria-label': 'Settings sections', class: 'zeg-tabs' });
    const body = node('div');
    let revision = 0;
    const select = (tab) => {
      const current = ++revision;
      for (const link of tabs.children) link.setAttribute('aria-pressed', String(link.dataset.tab === tab));
      return run('settings', { tab }, (data) => {
        if (current !== revision) return;
        const read = {};
        const form = node('form', '', { class: 'zeg-settings-fields' });
        for (const [key, [label, , type, bounds]] of Object.entries(data.fields)) {
          const [control, value] = settingInput(type, bounds, data.values[key]);
          read[key] = value;
          form.append(field(label, control));
        }
        const save = node('button', 'Save settings', { type: 'submit', class: 'button button-primary' });
        save.disabled = !allowed.security && ['general', 'otp', 'abuse', 'integrations', 'privacy'].includes(tab);
        form.append(save);
        form.addEventListener('submit', (event) => {
          event.preventDefault();
          const values = Object.fromEntries(Object.entries(read).map(([key, value]) => [key, value()]));
          if ((tab === 'general' || (tab === 'privacy' && values.erase_uninstall)) && !window.confirm(tab === 'general' ? 'Apply changes to the store protection policy?' : 'Allow permanent erasure when this plugin is uninstalled?')) return;
          void run('save', { tab, values, confirm: true }, () => {
            form.querySelectorAll('input[type=password]').forEach((item) => { item.value = ''; });
            notice('Settings saved.');
          });
        });
        body.replaceChildren(title(config.tabs[tab]), form, tab === 'appearance' ? appearancePreview(form, read) : extras(tab));
        notice('');
      });
    };
    Object.entries(config.tabs).forEach(([key, label]) => {
      const tab = button(label, () => select(key));
      tab.dataset.tab = key;
      tabs.append(tab);
    });
    app.replaceChildren(title('Settings'), help('Changes to protection, abuse, retention and integrations require security management permission. Code and proof lifetimes and rate limits are validated on the server.'), tabs, body);
    const requestedTab = new URLSearchParams(window.location.search).get('tab');
    void select(Object.hasOwn(config.tabs, requestedTab) ? requestedTab : 'general');
  }
  function onboarding() {
    const steps = [
      ['Review platform health', 'Confirm the database, HTTPS and cleanup schedule before changing protection.'],
      ['Review checkout protection', 'Strict mode gates new Checkout Blocks before initialization. Review your registration and checkout contexts under General settings.'],
      ['Check email transport', 'Use Email Templates to review the saved layout and send a dummy message to an authorized test mailbox.'],
    ];
    let index = 0;
    const dialog = node('dialog', '', { class: 'zeg-detail', 'aria-label': 'Control Center setup checklist' });
    const heading = title('');
    const content = node('p');
    const next = button('Next', () => {
      if (index + 1 === steps.length) return run('onboard', {}, () => { dialog.close(); notice('Setup checklist completed.'); });
      [heading.textContent, content.textContent] = steps[++index];
      next.textContent = index + 1 === steps.length ? 'Finish checklist' : 'Next';
    }, true);
    [heading.textContent, content.textContent] = steps[index];
    dialog.append(heading, content, wrap('div', 'zeg-toolbar', next, button('Close', () => dialog.close())));
    dialog.addEventListener('close', () => dialog.remove(), { once: true });
    app.append(dialog);
    dialog.showModal();
  }
  if (config.view === 'overview') overview();
  else if (config.view === 'settings') settings();
  else { list(config.view); app.setAttribute('aria-busy', 'false'); }
})();
