import { expect, test } from '@playwright/test';
import { adminApi, bootstrapAndLogin, screenshot } from './admin';
import { startE2EHarness, type E2EHarness } from './harness';

let harness: E2EHarness;

test.beforeEach(async () => {
  harness = await startE2EHarness();
});

test.afterEach(async () => {
  await harness?.stop();
});

test('real settings validation, helper failure, audit and maintenance states', async ({ page }) => {
  test.setTimeout(180_000);

  await bootstrapAndLogin(page);
  await page.goto('/settings');
  const domain = page.getByLabel('Домен');
  await expect(domain).toHaveValue('vpn.example');
  await expect(page.getByText('Загруженная ревизия: 1')).toBeVisible();
  await expect(page.getByRole('group', { name: 'Публичный доступ' })).toBeVisible();
  await expect(page.getByRole('group', { name: 'Внутренние слушатели' })).toBeVisible();
  await expect(page.getByRole('group', { name: 'Туннель' })).toBeVisible();
  await expect(page.getByRole('group', { name: 'Хранение' })).toBeVisible();
  await expect(page.getByLabel(/service token|токен сервиса/iu)).toHaveCount(0);
  await screenshot(page, 'settings-desktop.png');

  const mtu = page.getByLabel('MTU');
  await mtu.fill('1200');
  await mtu.blur();
  await expect(mtu).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByText('Ошибка: MTU должен быть от 1280 до 65517.')).toBeVisible();
  await mtu.fill('1400');
  await expect(mtu).toHaveAttribute('aria-invalid', 'false');
  await page.getByRole('button', { name: 'Сохранить настройки' }).click();
  const confirmation = page.getByRole('dialog', { name: 'Подтвердить изменения настроек?' });
  await expect(confirmation).toContainText('MTU');
  await expect(confirmation).toContainText('ревизия 1');
  await screenshot(page, 'settings-confirm-desktop.png');
  await page.getByRole('button', { name: 'Подтвердить сохранение' }).click();
  await expect(page.getByRole('alert')).toContainText(/Помощник применения настроек недоступен|Требуется восстановление настроек/u);
  await expect(page.getByText('Настройки применены помощником.')).toHaveCount(0);
  await expect(page.getByText('Загруженная ревизия: 1')).toBeVisible();
  await screenshot(page, 'settings-helper-unavailable.png');

  await page.goto('/audit');
  await expect(page.getByRole('table', { name: 'Журнал аудита' })).toBeVisible();
  await expect(page.getByText('auth.login', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('settings.apply_failed', { exact: true })).toHaveCount(0);
  await expect(page.getByText('Admin').first()).toBeVisible();
  expect(await page.locator('body').textContent()).not.toContain('source_ip');
  expect(await page.locator('body').textContent()).not.toContain('192.0.2.99');
  await screenshot(page, 'audit-real-desktop.png');
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'audit-real-390.png');
  await page.setViewportSize({ width: 1440, height: 960 });

  await page.goto('/maintenance');
  await expect(page.getByText('Публичная бета; независимый аудит не завершён.')).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('Помощник обслуживания недоступен');
  await expect(page.getByRole('button', { name: 'Применить обновление' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Откатить обновление' })).toBeDisabled();
  await expect(page.getByText(/Стабильный выпуск не заявлен/u)).toBeVisible();
  await screenshot(page, 'maintenance-unavailable-desktop.png');
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'maintenance-unavailable-390.png');
});

test('real stale settings revision is rebased without overwriting the server settings', async ({ page }) => {
  test.setTimeout(180_000);
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const requestedUrls: string[] = [];
  page.on('console', (message) => { if (message.type() === 'error') consoleErrors.push(message.text()); });
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('request', (request) => requestedUrls.push(request.url()));

  await bootstrapAndLogin(page);
  await page.goto('/settings');
  await expect(page.getByLabel('MTU')).toHaveValue('1420');
  const conflictRevision = await harness.bumpSettingsRevision();
  const retention = page.getByLabel('Срок хранения (дни)');
  await retention.fill('45');
  await page.getByRole('button', { name: 'Сохранить настройки' }).click();
  await page.getByRole('button', { name: 'Подтвердить сохранение' }).click();
  await expect(page.getByRole('alert')).toContainText('Настройки изменились в другом сеансе');
  await expect(page.getByRole('button', { name: 'Загрузить значения сервера' })).toBeVisible();
  await screenshot(page, 'settings-conflict-desktop.png');
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'settings-conflict-390.png');
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.evaluate(() => { document.documentElement.style.fontSize = '32px'; });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'settings-conflict-text200.png');
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });

  await page.getByRole('button', { name: 'Перенести мои изменения на новую ревизию' }).click();
  await expect(page.getByText(`Загруженная ревизия: ${conflictRevision}`)).toBeVisible();
  await expect(retention).toHaveValue('45');
  await page.getByRole('button', { name: 'Сохранить настройки' }).click();
  const putPromise = page.waitForRequest((request) => request.url().endsWith('/api/v1/settings') && request.method() === 'PUT');
  await page.getByRole('button', { name: 'Подтвердить сохранение' }).click();
  const put = await putPromise;
  expect(put.postDataJSON().expected_revision).toBe(conflictRevision);
  expect(put.postDataJSON().settings.retention_days).toBe(45);
  await expect(page.getByRole('alert')).toContainText(/Помощник применения настроек недоступен|Требуется восстановление настроек/u);

  const current = await adminApi<{ revision: number; settings: { retention_days: number } }>(page, '/api/v1/settings');
  expect(current.revision).toBe(conflictRevision);
  expect(current.settings.retention_days).toBe(30);
  expect(pageErrors).toEqual([]);
  expect(consoleErrors.every((message) => !/Content Security Policy|Refused to|CSP/iu.test(message))).toBe(true);
  expect(consoleErrors.every((message) => /status of (409|503)/u.test(message) || !/Failed to load resource/iu.test(message))).toBe(true);
  expect(requestedUrls.every((url) => new URL(url).origin === harness.origin)).toBe(true);
});
