import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { adminApi, bootstrapAndLogin, screenshot } from './admin';
import { startE2EHarness, type E2EHarness } from './harness';
import { assertStandardTotpVector } from './totp';

interface User {
  id: string;
  name: string;
  enabled: boolean;
  expires_at: string | null;
  quota_bytes: number | null;
  used_bytes: number;
  max_sessions: number;
}

let harness: E2EHarness;

test.beforeAll(async () => {
  assertStandardTotpVector();
  harness = await startE2EHarness();
});

test.afterAll(async () => {
  await harness?.stop();
});

test('real user, two-profile secret, aggregate accounting, runtime revocation and lifecycle journey', async ({ page }) => {
  test.setTimeout(240_000);
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const requestedUrls: string[] = [];
  page.on('console', (message) => { if (message.type() === 'error') consoleErrors.push(message.text()); });
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('request', (request) => requestedUrls.push(request.url()));

  await bootstrapAndLogin(page);
  await page.goto('/users');
  await expect(page.getByText('Пользователей пока нет')).toBeVisible();
  await page.getByRole('button', { name: 'Новый пользователь' }).click();
  await page.getByLabel('Имя', { exact: true }).fill('Оператор E2E');
  await page.getByLabel('Срок действия (UTC)').fill('2030-01-02T03:04');
  await page.getByLabel('Квота').fill('1');
  await page.getByLabel('Единица квоты').selectOption('GiB');
  await page.getByLabel('Максимум одновременных сессий').fill('2');
  await page.getByRole('button', { name: 'Создать пользователя' }).click();
  await expect(page.getByText('Оператор E2E')).toBeVisible();
  await screenshot(page, 'users-normal-desktop.png');

  await page.getByRole('link', { name: 'Открыть пользователя Оператор E2E' }).click();
  await expect(page.getByRole('heading', { name: 'Оператор E2E', level: 1 })).toBeVisible();
  const userId = new URL(page.url()).pathname.split('/').at(-1)!;
  await page.getByRole('button', { name: 'Редактировать пользователя' }).click();
  await page.getByLabel('Имя', { exact: true }).fill('Оператор E2E изменён');
  await page.getByLabel('Квота').fill('2');
  await page.getByLabel('Единица квоты').selectOption('GiB');
  await page.getByRole('button', { name: 'Сохранить изменения' }).click();
  await expect(page.getByRole('heading', { name: 'Оператор E2E изменён', level: 1 })).toBeVisible();

  await page.getByRole('button', { name: 'Выдать профиль', exact: true }).click();
  const firstDownloadDialog = page.getByRole('dialog', { name: 'Скачать секретный профиль' });
  await expect(firstDownloadDialog).toBeVisible();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Скачать .bearnet' }).click();
  const download = await downloadPromise;
  const downloadPath = await download.path();
  expect(downloadPath).not.toBeNull();
  const rawProfile = await readFile(downloadPath!, 'utf8');
  const profileFile = JSON.parse(rawProfile) as {
    format_version: number;
    profile_id: string;
    identity_private_key: string;
    tunnel_ips: string[];
  };
  expect(profileFile.format_version).toBe(1);
  expect(profileFile.profile_id).toMatch(/^[0-9a-f-]{36}$/u);
  expect(profileFile.identity_private_key).toMatch(/^[0-9a-f]{64}$/u);
  expect(profileFile.tunnel_ips).toHaveLength(2);
  expect(download.suggestedFilename()).toBe(`${profileFile.profile_id}.bearnet`);
  await download.delete();
  const firstProfileId = profileFile.profile_id;
  expect(await page.locator('body').textContent()).not.toContain(profileFile.identity_private_key);
  expect(await page.locator('body').textContent()).not.toContain(rawProfile);

  await page.getByRole('button', { name: 'Закрыть без скачивания' }).click();
  await expect(firstDownloadDialog).toHaveCount(0);
  expect(await page.evaluate(() => ({ local: window.localStorage.length, session: window.sessionStorage.length }))).toEqual({ local: 0, session: 0 });
  expect(await page.locator('body').textContent()).not.toContain(profileFile.identity_private_key);
  const recovery = await page.request.get(`/api/v1/profiles/${firstProfileId}/download`);
  expect(recovery.status()).toBe(410);
  await page.reload();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(await page.locator('body').textContent()).not.toContain(profileFile.identity_private_key);

  await page.getByRole('button', { name: 'Выдать профиль', exact: true }).click();
  await expect(page.getByRole('dialog', { name: 'Скачать секретный профиль' })).toBeVisible();
  await page.getByRole('button', { name: 'Закрыть без скачивания' }).click();
  const initialRuntime = await harness.readRuntime();
  expect(initialRuntime.profiles).toHaveLength(2);
  const firstRuntime = initialRuntime.profiles.find((profile) => profile.id === firstProfileId);
  const secondRuntime = initialRuntime.profiles.find((profile) => profile.id !== firstProfileId);
  expect(firstRuntime).toBeDefined();
  expect(secondRuntime).toBeDefined();
  const secondProfileId = secondRuntime!.id;

  const firstSession = await harness.openSession(firstProfileId, 'udp');
  const secondSession = await harness.openSession(secondProfileId, 'https');
  await expect(harness.openSession(firstProfileId, 'udp')).rejects.toThrow('session_limit');
  await harness.heartbeat(firstSession, 600, 0);
  await harness.heartbeat(secondSession, 400, 0);
  const accountedUser = await adminApi<User>(page, `/api/v1/users/${userId}`);
  expect(accountedUser.used_bytes).toBe(1000);
  expect(accountedUser.max_sessions).toBe(2);
  await page.reload();
  const quotaText = (await page.locator('.quota-badge').textContent())?.replace(/\s+/gu, ' ');
  expect(quotaText).toContain('1 000 Б / 2 ГиБ');
  expect(quotaText).toContain('общая для всех профилей');
  await expect(page.locator('.detail-ledger')).toContainText('2 на все профили');
  await harness.closeSession(firstSession);
  await harness.closeSession(secondSession);

  await page.goto('/profiles');
  await expect(page.getByRole('table', { name: 'Список профилей' })).toBeVisible();
  await page.getByRole('button', { name: `Перевыпустить профиль ${firstProfileId}` }).click();
  await expect(page.getByRole('dialog', { name: 'Перевыпустить профиль?' })).toBeVisible();
  await page.getByRole('button', { name: 'Подтвердить перевыпуск' }).click();
  await expect(page.getByRole('dialog', { name: 'Скачать секретный профиль' })).toBeVisible();
  await page.getByRole('button', { name: 'Закрыть без скачивания' }).click();
  const reissueRuntime = await harness.readRuntime();
  expect(reissueRuntime.profiles.some((profile) => profile.id === firstProfileId)).toBe(true);
  expect(reissueRuntime.profiles.some((profile) => profile.public_key === firstRuntime!.public_key)).toBe(false);
  expect(reissueRuntime.profiles.find((profile) => profile.id === firstProfileId)?.public_key).not.toBe(firstRuntime!.public_key);
  expect(reissueRuntime.profiles.some((profile) => profile.id === secondProfileId)).toBe(true);

  await page.getByRole('button', { name: `Отозвать профиль ${secondProfileId}` }).click();
  await expect(page.getByRole('dialog', { name: 'Отозвать профиль?' })).toBeVisible();
  await page.getByRole('button', { name: 'Подтвердить отзыв' }).click();
  await expect.poll(async () => (await harness.readRuntime()).profiles.length).toBe(1);
  const revokedRuntime = await harness.readRuntime();
  expect(revokedRuntime.profiles.some((profile) => profile.public_key === secondRuntime!.public_key)).toBe(false);
  await expect(page.getByText('Отозван', { exact: true })).toHaveCount(1);

  await page.goto(`/users/${userId}`);
  await page.getByRole('button', { name: 'Отключить пользователя' }).click();
  await page.getByRole('button', { name: 'Подтвердить отключение' }).click();
  await expect(page.locator('.page-heading-row .status-label')).toHaveText('Отключён');
  await expect(page.getByRole('button', { name: /Включить/u })).toHaveCount(0);
  await page.getByRole('button', { name: 'Сбросить квоту' }).click();
  await page.getByRole('button', { name: 'Подтвердить сброс квоты' }).click();
  await expect.poll(async () => (await adminApi<User>(page, `/api/v1/users/${userId}`)).used_bytes).toBe(0);
  await page.getByRole('button', { name: 'Удалить пользователя' }).click();
  await page.getByRole('button', { name: 'Подтвердить удаление' }).click();
  await expect(page).toHaveURL(/\/users$/u);
  await expect(page.getByText('Пользователей пока нет')).toBeVisible();

  const longName = `Александра Wiśniewska-Kowalczyk 王秀英 ${'Я́'.repeat(200)}`.slice(0, 200);
  const worstUsers = await Promise.all([
    adminApi<User>(page, '/api/v1/users', 'POST', { name: longName, expires_at: '2030-01-02T03:04:05Z', quota_bytes: 2 * 1024 ** 3, max_sessions: 2 }),
    adminApi<User>(page, '/api/v1/users', 'POST', { name: '<b>Оператор</b>&amp;**не разметка**', expires_at: null, quota_bytes: null, max_sessions: 1 }),
    adminApi<User>(page, '/api/v1/users', 'POST', { name: 'J', expires_at: '2020-01-01T00:00:00Z', quota_bytes: 0, max_sessions: 1 }),
  ]);
  await adminApi<void>(page, `/api/v1/users/${worstUsers[1].id}/disable`, 'POST', {});
  await page.reload();
  await expect(page.getByText(longName)).toBeVisible();
  await expect(page.getByText('<b>Оператор</b>&amp;**не разметка**')).toBeVisible();
  expect(await page.locator('tbody b').count()).toBe(0);
  await expect(page.getByText('Отключён', { exact: true })).toBeVisible();
  await expect(page.getByText('Истёк', { exact: true })).toBeVisible();
  await screenshot(page, 'users-worst-desktop.png');

  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'users-worst-390.png');
  await page.getByRole('button', { name: 'Новый пользователь' }).click();
  await expect(page.getByRole('dialog', { name: 'Создать пользователя' })).toBeVisible();
  await screenshot(page, 'user-dialog-390.png');
  const dialogSubmit = page.getByRole('button', { name: 'Создать пользователя', exact: true });
  await dialogSubmit.scrollIntoViewIfNeeded();
  await expect(dialogSubmit).toBeInViewport();
  await screenshot(page, 'user-dialog-actions-390.png');
  await page.keyboard.press('Escape');
  await page.setViewportSize({ width: 320, height: 720 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'users-worst-320.png');
  await page.setViewportSize({ width: 1440, height: 960 });
  await page.evaluate(() => { document.documentElement.style.fontSize = '32px'; });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'users-worst-text200.png');
  await page.evaluate(() => { document.documentElement.style.fontSize = ''; });

  expect(requestedUrls.every((url) => new URL(url).origin === harness.origin)).toBe(true);
  expect(requestedUrls.some((url) => url.includes('/api/v1/profiles/') && url.endsWith('/download'))).toBe(false);
  expect(pageErrors).toEqual([]);
  expect(consoleErrors).toEqual([]);
});
