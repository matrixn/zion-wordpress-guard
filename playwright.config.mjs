import { defineConfig } from '@playwright/test';
export default defineConfig({
  testDir: './tests/Browser', testMatch: '*.spec.mjs', workers: 1, fullyParallel: false,
  timeout: 90000, expect: { timeout: 15000 },
  use: {
    baseURL: 'https://localhost:9443', ignoreHTTPSErrors: true, trace: 'off', screenshot: 'off',
    browserName: process.env.ZEG_BROWSER || 'chromium',
    channel: process.env.ZEG_BROWSER_CHANNEL || undefined,
  },
});
