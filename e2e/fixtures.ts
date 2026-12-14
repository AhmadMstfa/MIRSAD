import { test as base, expect, Page } from '@playwright/test';

type MirsadFixtures = {
  strictPage: Page;
};

export const test = base.extend<MirsadFixtures>({
  strictPage: async ({ page, request }, use) => {
    const errors: string[] = [];

    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        errors.push(`console.error: ${msg.text()}`);
      }
    });
    page.on('pageerror', (err) => {
      errors.push(`pageerror: ${err.message}`);
    });

    const resetRes = await request.post('/api/test/reset');
    expect(resetRes.ok()).toBeTruthy();

    await use(page);

    expect(errors, `Browser console/page errors detected:\n${errors.join('\n')}`).toEqual([]);
  },
});

export { expect };
