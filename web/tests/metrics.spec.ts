import { expect, test } from '@playwright/test';
import { adminApi, bootstrapAndLogin, screenshot } from './admin';
import { startE2EHarness, type E2EHarness } from './harness';
import { assertStandardTotpVector } from './totp';

interface Issued {
  profile: { id: string };
}

let harness: E2EHarness;

test.beforeAll(async () => {
  assertStandardTotpVector();
  harness = await startE2EHarness();
});

test.afterAll(async () => {
  await harness?.stop();
});

test('real summary, complete-bucket series, transport and private-safe session history', async ({ page }) => {
  test.setTimeout(240_000);
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  page.on('console', (message) => { if (message.type() === 'error') consoleErrors.push(message.text()); });
  page.on('pageerror', (error) => pageErrors.push(error.message));

  await bootstrapAndLogin(page);
  await page.goto('/metrics');
  await expect(page.getByText('За выбранный диапазон нет завершённых интервалов')).toBeVisible();
  await expect(page.getByText('Завершённых сессий пока нет')).toBeVisible();
  await screenshot(page, 'metrics-empty-desktop.png');

  const user = await adminApi<{ id: string }>(page, '/api/v1/users', 'POST', {
    name: 'Метрики E2E', expires_at: null, quota_bytes: null, max_sessions: 2,
  });
  const first = await adminApi<Issued>(page, '/api/v1/profiles', 'POST', { user_id: user.id });
  const second = await adminApi<Issued>(page, '/api/v1/profiles', 'POST', { user_id: user.id });
  const udpSession = await harness.openSession(first.profile.id, 'udp');
  const httpsSession = await harness.openSession(second.profile.id, 'https');
  await harness.heartbeat(udpSession, 1024, 2048);
  await harness.heartbeat(httpsSession, 3000, 4000);
  await harness.restartBackend();
  await expect.poll(async () => {
    const response = await page.request.get('/api/v1/metrics/summary?range=1h');
    const body = await response.json() as { bits_per_second_in: number };
    return body.bits_per_second_in;
  }).toBeGreaterThan(0);
  const rollupMinute = Math.floor(Date.now() / 60_000);

  await page.goto('/');
  const hero = page.getByRole('region', { name: 'Активные сессии' });
  await expect(hero).toBeVisible();
  await expect(hero.locator('strong')).toHaveText('2');
  await expect(page.locator('.chart-summary')).toContainText('UDP: 1');
  await expect(page.locator('.chart-summary')).toContainText('HTTPS: 1');
  await expect(page.locator('.chart-summary')).toContainText('Неизвестный транспорт: 0');
  await expect(page.locator('.rate-pair dd').nth(0)).not.toHaveText('0 бит/с');
  await expect(page.locator('.rate-pair dd').nth(1)).not.toHaveText('0 бит/с');
  await expect(page.locator('.bucket-disclosure')).toContainText('Сводка использует текущие данные');
  await screenshot(page, 'dashboard-real-desktop.png');

  await harness.closeSession(httpsSession);
  await expect.poll(() => Math.floor(Date.now() / 60_000), { timeout: 65_000 }).toBeGreaterThan(rollupMinute);
  await page.goto('/metrics');
  await expect(page.locator('.metrics-facts dd').nth(0)).toHaveText('1');
  await expect(page.getByRole('img', { name: 'Входящий и исходящий трафик' })).toBeVisible();
  await expect(page.getByRole('img', { name: 'Скорость входящего и исходящего трафика' })).toBeVisible();
  await expect(page.getByRole('table', { name: 'История завершённых сессий' })).toBeVisible();
  await expect(page.locator('.history-table')).toContainText('HTTPS');
  await expect(page.locator('.history-table')).toContainText(second.profile.id);
  await expect(page.locator('.history-table')).toContainText('2,93 КиБ');
  await expect(page.locator('.history-table')).toContainText('3,91 КиБ');
  await expect(page.locator('.bucket-disclosure')).toContainText('только завершённые интервалы');

  const summaryResponse = await page.request.get('/api/v1/metrics/summary?range=1h');
  const seriesResponse = await page.request.get('/api/v1/metrics/timeseries?range=1h&bucket=auto');
  const historyResponse = await page.request.get('/api/v1/sessions?page=1&page_size=20');
  expect(summaryResponse.status()).toBe(200);
  expect(seriesResponse.status()).toBe(200);
  expect(historyResponse.status()).toBe(200);
  const summary = await summaryResponse.json() as Record<string, unknown>;
  const series = await seriesResponse.json() as { bucket_seconds: number; points: Array<Record<string, unknown>> };
  const history = await historyResponse.json() as { total: number; sessions: Array<Record<string, unknown>> };
  expect(summary.active_sessions).toBe(1);
  expect(summary.udp_sessions).toBe(1);
  expect(summary.https_sessions).toBe(0);
  expect(series.bucket_seconds).toBe(60);
  expect(series.points.length).toBeGreaterThan(0);
  expect(Object.keys(series.points[0]).sort()).toEqual([
    'bits_per_second_in', 'bits_per_second_out', 'bytes_in', 'bytes_out',
    'handshake_errors', 'reconnects', 'timestamp',
  ].sort());
  expect(history.total).toBe(1);
  expect(Object.keys(history.sessions[0]).sort()).toEqual([
    'bytes_in', 'bytes_out', 'ended_at', 'profile_id', 'started_at', 'termination', 'transport',
  ].sort());
  for (const payload of [summary, series, history]) {
    expect(JSON.stringify(payload)).not.toMatch(/source[_ ]?ip|destination|dns|payload|private_key|credential/iu);
  }
  expect(await page.locator('body').textContent()).not.toMatch(/source[_ ]?ip|destination|dns|payload/iu);

  const tables = page.getByText('Таблица данных', { exact: true });
  await tables.nth(0).click();
  await tables.nth(1).click();
  await expect(page.getByRole('table', { name: 'Данные входящего и исходящего трафика' })).toBeVisible();
  await expect(page.locator('.chart-table').first()).toContainText('UTC');
  await expect(page.locator('.chart-table').first()).toContainText('КиБ');
  await screenshot(page, 'metrics-real-desktop.png');

  const rangeResponse = page.waitForResponse('/api/v1/metrics/summary?range=24h');
  const rangeSeriesResponse = page.waitForResponse('/api/v1/metrics/timeseries?range=24h&bucket=auto');
  await page.getByRole('button', { name: '24 часа' }).click();
  expect((await rangeResponse).status()).toBe(200);
  expect((await rangeSeriesResponse).status()).toBe(200);
  await expect(page.getByRole('button', { name: '24 часа' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.bucket-disclosure')).toContainText('5 мин');
  const sevenDayResponse = page.waitForResponse('/api/v1/metrics/timeseries?range=7d&bucket=auto');
  await page.getByRole('button', { name: '7 дней' }).click();
  expect((await sevenDayResponse).status()).toBe(200);
  await expect(page.locator('.bucket-disclosure')).toContainText('1 ч');

  const oneHourSeriesResponse = page.waitForResponse('/api/v1/metrics/timeseries?range=1h&bucket=auto');
  await page.getByRole('button', { name: '1 час', exact: true }).click();
  expect((await oneHourSeriesResponse).status()).toBe(200);
  await expect(page.getByRole('img', { name: 'Входящий и исходящий трафик' })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'metrics-real-390.png');
  await page.setViewportSize({ width: 320, height: 720 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'metrics-real-320.png');
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.evaluate(() => { document.documentElement.style.fontSize = '32px'; });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'metrics-real-text200.png');
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });

  await harness.closeSession(udpSession);
  expect(pageErrors).toEqual([]);
  expect(consoleErrors).toEqual([]);
});
