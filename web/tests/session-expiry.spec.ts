import { expect, test } from '@playwright/test';
import { adminApi, bootstrapAndLogin } from './admin';
import { startE2EHarness, type E2EHarness } from './harness';
import { assertStandardTotpVector } from './totp';

let harness: E2EHarness;

test.beforeAll(async () => {
  assertStandardTotpVector();
  harness = await startE2EHarness();
});

test.afterAll(async () => {
  await harness?.stop();
});

test('revoked admin session returns to login with a safe management return route', async ({ page }) => {
  test.setTimeout(120_000);
  await bootstrapAndLogin(page);
  await page.goto('/users?status=active');
  await expect(page.getByText('Пользователей пока нет')).toBeVisible();

  await adminApi<void>(page, '/api/v1/auth/logout', 'POST', {});
  await expect(page.getByRole('heading', { name: 'Пользователи', level: 1 })).toBeVisible();
  await expect(page).toHaveURL(/\/users\?status=active$/u);

  await page.getByLabel('Поиск пользователей').fill('expired');
  await page.getByRole('button', { name: 'Найти' }).click();

  await expect(page).toHaveURL(/\/login$/u);
  await expect(page.getByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
  expect(await page.evaluate(() => window.history.state)).toMatchObject({ from: '/users?status=active' });
  expect(await page.title()).toBe('Вход | BearNet');
});
