import { test, expect } from '@playwright/test';

test('pretty and plain Store API checkout cannot submit without proof', async ({ request }) => {
  for (const route of ['/wp-json/wc/store/v1/checkout', '/?rest_route=/wc/store/v1/checkout']) {
    const response = await request.post(route, { data: { billing_address: { email: 'direct-fixture@example.test' } } });
    expect(response.status()).toBe(403);
    expect((await response.json()).code).toBe('zeg_verification_required');
  }
});

test('public API HTTP schemas, cache headers, cookie flags and session isolation', async ({ request, playwright }) => {
  const origin = 'https://localhost:9443';
  const endpoint = origin + '/wp-json/zion-email-guard/v1/';
  const bootstrap = await request.post(endpoint + 'session', { headers: { Origin: origin }, data: {} });
  expect(bootstrap.status()).toBe(200);
  const { success, data: { csrf } } = await bootstrap.json();
  expect(success).toBe(true);
  const cookie = bootstrap.headers()['set-cookie'] || '';
  expect(/__Host-zeg_session=/.test(cookie) && /secure/i.test(cookie) && /httponly/i.test(cookie) && /samesite=strict/i.test(cookie)).toBe(true);
  expect(bootstrap.headers()['cache-control']).toContain('no-store');
  const plainBootstrap = await request.post(origin + '/?rest_route=/zion-email-guard/v1/session', { headers: { Origin: origin }, data: {} });
  expect(plainBootstrap.status()).toBe(200);
  const headers = { Origin: origin, 'X-Zeg-Csrf': csrf };
  const forged = await request.post(endpoint + 'request', { headers: { ...headers, Origin: 'https://attacker.test' }, data: { email: 'api-browser@example.test', purpose: 'checkout' } });
  expect(forged.status()).toBe(403);
  expect(forged.headers()['cache-control']).toContain('no-store');
  const numeric = await request.post(endpoint + 'request', { headers, data: { email: 123, purpose: 'checkout' } });
  expect(numeric.status()).toBe(400);
  expect((await numeric.json()).code).toBe('zeg_invalid_request');
  const method = await request.get(endpoint + 'session', { headers });
  expect(method.status()).toBe(405);
  expect(method.headers().allow).toContain('POST');
  expect(method.headers()['cache-control']).toContain('no-store');
  const oversized = await request.post(endpoint + 'session', { headers, data: { ignored: 'x'.repeat(5000) } });
  expect(oversized.status()).toBe(413);
  expect(oversized.headers()['cache-control']).toContain('no-store');
  const sent = await request.post(endpoint + 'request', { headers, data: { email: 'api-browser@example.test', purpose: 'checkout' } });
  expect(sent.status()).toBe(202);
  const { data: { flow } } = await sent.json();
  const pending = await request.get(endpoint + 'status', { headers, params: { flow } });
  expect(pending.status()).toBe(200);
  expect((await pending.json()).data.verified).toBe(false);
  expect(pending.headers()['cache-control']).toContain('no-store');
  const plainStatus = await request.get(origin + '/', { headers, params: { rest_route: '/zion-email-guard/v1/status', flow } });
  expect(plainStatus.status()).toBe(200);
  expect((await plainStatus.json()).data.verified).toBe(false);
  const foreign = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  try {
    const otherBootstrap = await foreign.post(endpoint + 'session', { headers: { Origin: origin }, data: {} });
    expect(otherBootstrap.status()).toBe(200);
    const other = await otherBootstrap.json();
    const inaccessible = await foreign.get(endpoint + 'status', { headers: { Origin: origin, 'X-Zeg-Csrf': other.data.csrf }, params: { flow } });
    expect(inaccessible.status()).toBe(403);
    expect((await inaccessible.json()).code).toBe('zeg_flow_unavailable');
  } finally { await foreign.dispose(); }
  const cancelled = await request.delete(endpoint + 'verification', { headers, data: { flow } });
  expect(cancelled.status()).toBe(200);
  const absent = await request.get(endpoint + 'status', { headers, params: { flow } });
  expect(absent.status()).toBe(403);
});
