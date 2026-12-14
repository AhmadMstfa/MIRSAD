import { test, expect } from './fixtures';

test.describe('MIRSAD Blue Team & Red Team E2E', () => {
  test('Clean flight produces no alert and unconnected Red Team console cannot raise one', async ({
    strictPage: page,
    request,
  }) => {
    await page.goto('/');

    await expect(page.locator('#hdrLink')).toHaveText('REPLAY');
    await expect(page.locator('#stateText')).toHaveText('NOMINAL');
    await expect(page.locator('#vTitle')).toHaveText('NOMINAL');
    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/);
    await expect(page.locator('#log')).toContainText('No responses fired this session.');

    // Register an unconnected Red Team console attack (connected=False)
    const res = await request.post('/api/test/unconnected-console-attack', {
      data: { attack: 'gps_spoofing' },
    });
    expect(res.ok()).toBeTruthy();

    // Wait across multiple SSE cycles and verify dashboard remains completely quiet
    await page.waitForTimeout(1500);
    await expect(page.locator('#stateText')).toHaveText('NOMINAL');
    await expect(page.locator('#vTitle')).toHaveText('NOMINAL');
    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/);
    await expect(page.locator('#logCount')).toHaveText('0');
  });

  test('Red-team tester launches parameter tampering -> Blue Team detects -> Operator chooses manual fix', async ({
    strictPage: page,
  }) => {
    // Red-team tester starts Parameter Tampering on Red Team console
    await page.goto('/attack-console');
    const card = page.locator('.card[data-attack="parameter_tampering"]');
    await card.locator('button').click();

    await expect(card).toHaveClass(/is-running/);
    await expect(card.locator('.pill .st')).toHaveText('RUNNING');
    await expect(page.locator('#sumRunning')).toHaveText('1');

    // Operator switches to Blue Team dashboard
    await page.goto('/');
    await expect(page.locator('#vTitle')).toHaveText('PARAMETER TAMPERING');
    await expect(page.locator('#vLayer')).toHaveText('L3 RULES');
    await expect(page.locator('#stateText')).toHaveText('DECISION PENDING');
    await expect(page.locator('#decision')).toHaveClass(/\bon\b/);

    // Verify countdown ticks down
    const t1 = parseFloat((await page.locator('#dSeconds').textContent()) || '0');
    await page.waitForTimeout(600);
    const t2 = parseFloat((await page.locator('#dSeconds').textContent()) || '0');
    expect(t2).toBeLessThan(t1);

    // Operator chooses manual response
    await page.locator('#dOptions button.opt[data-id="param_watchdog_revert"]').click();

    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/);
    await expect(page.locator('#logCount')).toHaveText('1');
    await expect(page.locator('#log .e').first()).toContainText('RESTORE SAFE PARAMETERS');
    await expect(page.locator('#log .e').first()).toContainText('MANUAL');
  });

  test('Operator timeout with no choice runs conservative default automatically', async ({
    strictPage: page,
  }) => {
    await page.goto('/attack-console');
    const card = page.locator('.card[data-attack="gps_spoofing"]');
    await card.locator('button').click();
    await expect(card).toHaveClass(/is-running/);

    await page.goto('/');
    await expect(page.locator('#vTitle')).toHaveText('GPS SPOOFING');
    await expect(page.locator('#vLayer')).toHaveText(/L1 TELEMETRY|L3 RULES/);
    await expect(page.locator('#decision')).toHaveClass(/\bon\b/);

    // Confirm countdown is actively ticking without operator clicks
    const startSec = parseFloat((await page.locator('#dSeconds').textContent()) || '0');
    await page.waitForTimeout(1000);
    const midSec = parseFloat((await page.locator('#dSeconds').textContent()) || '0');
    expect(midSec).toBeLessThan(startSec);

    // Wait for 6s decision timeout to fire the default automatically
    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/, { timeout: 10000 });
    await expect(page.locator('#logCount')).toHaveText('1');
    await expect(page.locator('#log .e').first()).toContainText('GPS ISOLATION + DEAD RECKONING + RTL');
    await expect(page.locator('#log .e').first()).toContainText('AUTO');
  });

  test('Cooldown suppresses repeat decision window during sustained attack', async ({
    strictPage: page,
  }) => {
    await page.goto('/attack-console');
    await page.locator('.card[data-attack="gps_spoofing"] button').click();

    await page.goto('/');
    await expect(page.locator('#vTitle')).toHaveText('GPS SPOOFING');
    await expect(page.locator('#vLayer')).toHaveText(/L1 TELEMETRY|L3 RULES/);
    await expect(page.locator('#decision')).toHaveClass(/\bon\b/);

    // Resolve with Monitor only while the sustained attack remains active
    await page.locator('#dOptions button.opt[data-id="monitor_only"]').click();
    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/);
    await expect(page.locator('#logCount')).toHaveText('1');
    await expect(page.locator('#log .e').first()).toContainText('MONITOR ONLY');
    await expect(page.locator('#log .e').first()).toContainText('MANUAL');

    // Cooldown (8s in test mode) must suppress reopening the decision window
    await page.waitForTimeout(2500);
    await expect(page.locator('#decision')).not.toHaveClass(/\bon\b/);
    await expect(page.locator('#logCount')).toHaveText('1');
  });

  test('Multi-layer simultaneous fire resolves by priority (L4 Protocol overrides L3 Rules)', async ({
    strictPage: page,
  }) => {
    // Signal jamming injects both degraded RADIO_STATUS (L3 Rules) and ping flood (L4 Protocol ML)
    await page.goto('/attack-console');
    const card = page.locator('.card[data-attack="signal_jamming"]');
    await card.locator('button').click();
    await expect(card).toHaveClass(/is-running/);

    await page.goto('/');
    // Wait for L4 3-window confirmation to override L3 via ai_engine._combine priority
    await expect(page.locator('#vLayer')).toHaveText('L4 PROTOCOL', { timeout: 10000 });
    await expect(page.locator('#vTitle')).toHaveText('MAVLINK FLOODING');
    await expect(page.locator('#decision')).toHaveClass(/\bon\b/);
  });

  test('Judge / demo viewer inspects dashboard layers, telemetry, and Red Team console cleanly', async ({
    strictPage: page,
    context,
  }) => {
    await page.goto('/');

    // Verify architecture visibility on first load
    await expect(page.locator('#hdrLink')).toHaveText('REPLAY');
    await expect(page.locator('#radar')).toBeVisible();
    await expect(page.locator('#l1st')).toHaveText(/MULTI-CLASS|BINARY/);
    await expect(page.locator('#l2st')).toHaveText('ACTIVE');
    await expect(page.locator('#l3st')).toHaveText('ACTIVE');
    await expect(page.locator('#replayBar')).toBeVisible();
    await expect(page.locator('#t_mode')).not.toHaveText('--');

    // Navigate via the Red Team console link (opens in new tab)
    const [consolePage] = await Promise.all([
      context.waitForEvent('page'),
      page.locator('a[href="/attack-console"]').click(),
    ]);
    const consoleErrors: string[] = [];
    consolePage.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    consolePage.on('pageerror', (e) => consoleErrors.push(e.message));

    await consolePage.waitForLoadState('domcontentloaded');
    await expect(consolePage.locator('.card[data-attack]')).toHaveCount(5);
    // In replay mode, even scenario 05 (MAVLink Flooding) becomes replayable
    await expect(consolePage.locator('#floodBtn')).toBeEnabled();
    expect(consoleErrors).toEqual([]);
    await consolePage.close();
  });
});
