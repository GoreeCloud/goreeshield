import {defineConfig, devices} from '@playwright/test';

// Every test starts its own server process on an ephemeral loopback port, so
// each one begins with the default-deny state of a fresh session.
export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 30_000,
  reporter: 'list',
  use: {trace: 'off', video: 'off'},
  projects: [
    {name: 'chromium', use: {...devices['Desktop Chrome']}},
    {name: 'firefox', use: {...devices['Desktop Firefox']}},
    {name: 'narrow', use: {...devices['Pixel 7']}},
  ],
});
