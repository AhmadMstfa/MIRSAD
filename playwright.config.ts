import fs from 'node:fs';
import path from 'node:path';
import { defineConfig, devices } from '@playwright/test';

const winVenv = path.resolve(__dirname, 'mirsad-final/.venv/Scripts/python.exe');
const unixVenv = path.resolve(__dirname, 'mirsad-final/.venv/bin/python');
const pythonCmd = fs.existsSync(winVenv)
  ? winVenv
  : fs.existsSync(unixVenv)
    ? unixVenv
    : process.platform === 'win32'
      ? 'python'
      : 'python3';

const port = process.env.MIRSAD_E2E_PORT || '5055';
const baseURL = `http://127.0.0.1:${port}`;
const localChrome = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
const useSystemChrome =
  !process.env.CI && process.platform === 'win32' && fs.existsSync(localChrome);

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  timeout: 30_000,
  expect: {
    timeout: 12_000,
  },
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL,
    headless: true,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
    viewport: { width: 1440, height: 900 },
    ...(useSystemChrome
      ? { launchOptions: { executablePath: localChrome } }
      : {}),
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: `"${pythonCmd}" app.py --replay --replay-speed 4 --replay-csv ../e2e/fixtures/clean_flight.csv --port ${port}`,
    cwd: path.resolve(__dirname, 'mirsad-final'),
    port: Number(port),
    reuseExistingServer: false,
    timeout: 30_000,
    env: {
      ...process.env,
      MIRSAD_PORT: port,
      MIRSAD_DECISION_TIMEOUT: '6',
      MIRSAD_DECISION_COOLDOWN: '10',
      MIRSAD_SSE_INTERVAL: '0.2',
      MIRSAD_TEST_MODE: '1',
      PYTHONUNBUFFERED: '1',
    },
  },
});
