import { defineConfig, devices } from '@playwright/test';

// BASE_URL set: smoke-test a deployed site. Unset: test the local build.
const live = process.env.BASE_URL;
// One port per checkout, and never reuse a running server: parallel worktrees once tested each other's builds.
const port = 4200 + ([...process.cwd()].reduce((h, c) => (h * 31 + c.charCodeAt(0)) >>> 0, 0) % 800);
const local = `http://localhost:${port}/`;

export default defineConfig({
  testDir: 'tests/e2e',
  use: { baseURL: live ?? local },
  webServer: live ? undefined : { command: `npx vite preview --port ${port} --strictPort`, url: local, reuseExistingServer: false },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'mobile', use: { ...devices['Pixel 7'] } },
  ],
});
