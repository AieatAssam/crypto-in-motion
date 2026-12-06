import { defineConfig, devices } from '@playwright/test';

// BASE_URL set: smoke-test a deployed site. Unset: test the local build.
const live = process.env.BASE_URL;

export default defineConfig({
  testDir: 'tests/e2e',
  use: { baseURL: live ?? 'http://localhost:4173/' },
  webServer: live ? undefined : { command: 'npm run preview', url: 'http://localhost:4173/', reuseExistingServer: true },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'mobile', use: { ...devices['Pixel 7'] } },
  ],
});
