import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  reporter: 'line',
  use: { baseURL: 'http://127.0.0.1:4398', reducedMotion: 'reduce', screenshot: 'only-on-failure' },
  webServer: { command: 'npx vite preview --outDir dist --host 127.0.0.1 --port 4398 --strictPort', url: 'http://127.0.0.1:4398', reuseExistingServer: !process.env.CI },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'phone', use: { ...devices['iPhone 13'] } },
  ],
});
