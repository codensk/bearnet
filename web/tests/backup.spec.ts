import { expect, test, type Page } from '@playwright/test';
import { spawnSync } from 'node:child_process';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { adminApi, bootstrapAndLogin, screenshot } from './admin';
import { startE2EHarness, type E2EHarness } from './harness';
import { totp } from './totp';

const archivePassphrase = 'task9-unique-archive-passphrase-with-sufficient-entropy';

interface IssuedProfile {
  profile: { id: string; user_id: string; public_key: string };
  download: { filename: string; contents: string };
}

interface User {
  id: string;
  name: string;
  used_bytes: number;
  quota_bytes: number | null;
}

let harness: E2EHarness;

test.beforeAll(async () => {
  harness = await startE2EHarness();
});

test.afterAll(async () => {
  await harness?.stop();
});

async function nextCode(secret: string, usedStep: number): Promise<{ code: string; step: number }> {
  await expect.poll(() => Math.floor(Date.now() / 30_000), { timeout: 40_000 }).toBeGreaterThan(usedStep);
  const step = Math.floor(Date.now() / 30_000);
  return { code: totp(secret), step };
}

async function fillRestore(page: Page, archive: string, code: string, passphrase: string): Promise<void> {
  await page.getByLabel('Файл age-архива').setInputFiles(archive);
  await page.getByLabel('Пароль администратора для восстановления').fill('task8-real-test-password');
  await page.getByLabel('Свежий TOTP для восстановления').fill(code);
  await page.getByLabel('Парольная фраза для восстановления').fill(passphrase);
}

function verifyArchive(archive: string, privateKey: string, credential: string): void {
  const cargo = process.env.CARGO_BIN ?? 'cargo';
  const result = spawnSync(cargo, [
    'run', '--quiet', '-p', 'bearnet-control', '--example', 'verify-age-archive', '--', archive,
  ], {
    cwd: path.resolve('..'),
    env: {
      ...process.env,
      BEARNET_VERIFY_PASSPHRASE: archivePassphrase,
      BEARNET_VERIFY_PRIVATE: privateKey,
      BEARNET_VERIFY_CREDENTIAL: credential,
    },
    encoding: 'utf8',
    timeout: 180_000,
  });
  expect(result.status, `age verification failed without secret output: ${result.stderr}`).toBe(0);
  expect(result.stdout).toContain('BEARNET_AGE_ARCHIVE_OK version=1 entries=3');
  expect(result.stdout).not.toContain(privateKey);
  expect(result.stdout).not.toContain(credential);
}

test('real age export, replay/wrong-passphrase/tamper rejection, restore restart and fresh login', async ({ page }) => {
  test.setTimeout(420_000);
  const work = await mkdtemp(path.join(tmpdir(), 'bearnet-task9-browser-'));
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const requestedUrls: string[] = [];
  const secretValues = new Set<string>(['task8-real-test-password', archivePassphrase]);
  page.on('console', (message) => { if (message.type() === 'error') consoleErrors.push(message.text()); });
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('request', (request) => requestedUrls.push(request.url()));

  try {
    const admin = await bootstrapAndLogin(page);
    let usedStep = Math.floor(Date.now() / 30_000);
    const user = await adminApi<User>(page, '/api/v1/users', 'POST', {
      name: 'Backup restore operator', expires_at: null, quota_bytes: 10_000, max_sessions: 2,
    });
    const issued = await adminApi<IssuedProfile>(page, '/api/v1/profiles', 'POST', { user_id: user.id });
    const profileSecret = JSON.parse(issued.download.contents) as {
      identity_private_key: string;
      https_credential: string;
      server_public_key: string;
    };
    secretValues.add(profileSecret.identity_private_key);
    secretValues.add(profileSecret.https_credential);
    const session = await harness.openSession(issued.profile.id, 'udp');
    await harness.heartbeat(session, 600, 400);
    await harness.closeSession(session);
    expect((await adminApi<User>(page, `/api/v1/users/${user.id}`)).used_bytes).toBe(1000);
    const runtimeBefore = await harness.readRuntime();
    expect(runtimeBefore.profiles).toHaveLength(1);
    expect(runtimeBefore.profiles[0].public_key).toBe(issued.profile.public_key);

    await page.goto('/maintenance');
    await expect(page.getByRole('region', { name: 'Экспорт резервной копии' })).toBeVisible();
    await screenshot(page, 'backup-maintenance-desktop.png');
    let fresh = await nextCode(admin.totpSecret, usedStep);
    usedStep = fresh.step;
    secretValues.add(fresh.code);
    await page.getByLabel('Пароль администратора для экспорта').fill(admin.password);
    await page.getByLabel('Свежий TOTP для экспорта').fill(fresh.code);
    await page.getByLabel('Парольная фраза архива').fill(archivePassphrase);
    await page.getByRole('button', { name: 'Создать резервную копию' }).click();
    await expect(page.getByRole('progressbar', { name: 'Создание резервной копии' })).toBeVisible();
    const downloadButton = page.getByRole('button', { name: 'Скачать age-архив' });
    await downloadButton.waitFor({ state: 'visible', timeout: 120_000 });
    await expect(page.getByLabel('Пароль администратора для экспорта')).toHaveValue('');
    await expect(page.getByLabel('Свежий TOTP для экспорта')).toHaveValue('');
    await expect(page.getByLabel('Парольная фраза архива')).toHaveValue('');
    await screenshot(page, 'backup-export-ready-desktop.png');
    const downloadEvent = page.waitForEvent('download');
    await downloadButton.click();
    const download = await downloadEvent;
    expect(download.suggestedFilename()).toMatch(/^bearnet-node-[0-9]{8}T[0-9]{6}Z\.age$/u);
    const downloadedPath = await download.path();
    expect(downloadedPath).not.toBeNull();
    const encrypted = await readFile(downloadedPath!);
    expect(encrypted.byteLength).toBeGreaterThan(16 * 1024);
    const originalArchive = path.join(work, 'original.age');
    await copyFile(downloadedPath!, originalArchive);
    verifyArchive(originalArchive, profileSecret.identity_private_key, profileSecret.https_credential);
    await download.delete();
    const auditAfterExport = await adminApi<{ events: Array<{ action: string }> }>(page, '/api/v1/audit?page=1&page_size=100');
    expect(auditAfterExport.events.some((event) => event.action === 'backup.export')).toBe(true);
    expect(auditAfterExport.events.some((event) => event.action === 'auth.reauth')).toBe(true);
    for (const secret of secretValues) {
      expect(encrypted.includes(secret)).toBe(false);
    }

    await fillRestore(page, originalArchive, fresh.code, archivePassphrase);
    await page.getByRole('button', { name: 'Восстановить узел' }).click();
    await page.getByRole('button', { name: 'Подтвердить восстановление' }).click();
    await expect(page.getByText('Повторная проверка пароля и свежего TOTP не пройдена', { exact: false })).toBeVisible();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(page.getByLabel('Пароль администратора для восстановления')).toHaveValue('');
    await expect(page.getByLabel('Файл age-архива')).toHaveValue('');

    fresh = await nextCode(admin.totpSecret, usedStep);
    usedStep = fresh.step;
    secretValues.add(fresh.code);
    await fillRestore(page, originalArchive, fresh.code, 'wrong-passphrase-for-restore');
    await page.getByRole('button', { name: 'Восстановить узел' }).click();
    await page.getByRole('button', { name: 'Подтвердить восстановление' }).click();
    await expect(page.getByText('Неверная парольная фраза или повреждённый архив', { exact: false }).first()).toBeVisible();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect((await adminApi<User>(page, `/api/v1/users/${user.id}`)).used_bytes).toBe(1000);
    expect((await harness.readRuntime()).profiles[0].public_key).toBe(issued.profile.public_key);

    fresh = await nextCode(admin.totpSecret, usedStep);
    usedStep = fresh.step;
    secretValues.add(fresh.code);
    const tamperedArchive = path.join(work, 'tampered.age');
    const tampered = Buffer.from(encrypted);
    tampered[tampered.length - 20] ^= 1;
    await writeFile(tamperedArchive, tampered, { mode: 0o600 });
    await fillRestore(page, tamperedArchive, fresh.code, archivePassphrase);
    await page.getByRole('button', { name: 'Восстановить узел' }).click();
    await page.getByRole('button', { name: 'Подтвердить восстановление' }).click();
    await expect(page.getByText('Неверная парольная фраза или повреждённый архив', { exact: false }).first()).toBeVisible();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    expect((await harness.readRuntime()).profiles[0].public_key).toBe(issued.profile.public_key);

    fresh = await nextCode(admin.totpSecret, usedStep);
    usedStep = fresh.step;
    secretValues.add(fresh.code);
    await fillRestore(page, originalArchive, fresh.code, archivePassphrase);
    await page.getByRole('button', { name: 'Восстановить узел' }).click();
    const restoreDialog = page.getByRole('dialog', { name: 'Подтвердить восстановление узла?' });
    await expect(restoreDialog).toContainText('Все сеансы будут отозваны');
    const secretMask = page.locator('#restore-totp');
    await secretMask.evaluate((element) => element.setAttribute('type', 'password'));
    await screenshot(page, 'backup-restore-confirm-desktop.png');
    await page.setViewportSize({ width: 390, height: 844 });
    await screenshot(page, 'backup-restore-confirm-390.png');
    await secretMask.evaluate((element) => element.setAttribute('type', 'text'));
    const confirm = page.getByRole('button', { name: 'Подтвердить восстановление' });
    await confirm.scrollIntoViewIfNeeded();
    await confirm.click();
    await expect(page.getByText('Восстановление завершено. Требуется полный перезапуск узла и новый вход.')).toBeVisible({ timeout: 120_000 });
    await expect(page.getByLabel('Пароль администратора для восстановления')).toHaveValue('');
    await expect(page.getByLabel('Свежий TOTP для восстановления')).toHaveValue('');
    await expect(page.getByLabel('Парольная фраза для восстановления')).toHaveValue('');
    await expect(page.getByLabel('Файл age-архива')).toHaveValue('');
    await screenshot(page, 'backup-restart-required-390.png');
    await page.setViewportSize({ width: 1440, height: 960 });
    await expect(page.getByText('Control подключён', { exact: true })).toHaveCount(0);
    await expect(page.getByRole('alert').filter({ hasText: 'Control перезапускается; состояние не подтверждено' })).toBeVisible();
    await page.evaluate(() => { document.documentElement.style.fontSize = '32px'; });
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    await screenshot(page, 'backup-restart-required-text200.png');
    await page.evaluate(() => { document.documentElement.style.fontSize = ''; });

    await harness.restartBackend();
    expect((await page.request.get('/api/v1/auth/session')).status()).toBe(401);
    const replayLogin = await page.request.post('/api/v1/auth/login', {
      data: { username: admin.username, password: admin.password, totp: fresh.code },
    });
    expect(replayLogin.status()).toBe(401);
    fresh = await nextCode(admin.totpSecret, usedStep);
    usedStep = fresh.step;
    secretValues.add(fresh.code);
    await page.goto('/login');
    await page.getByLabel('Имя пользователя', { exact: false }).fill(admin.username);
    await page.getByLabel('Пароль', { exact: false }).fill(admin.password);
    await page.getByLabel('Код из приложения', { exact: false }).fill(fresh.code);
    await page.getByRole('button', { name: 'Войти', exact: true }).click();
    await expect(page.getByRole('button', { name: 'Выйти', exact: true })).toBeVisible();
    await expect(page.getByText('Control подключён', { exact: true })).toBeVisible();
    await expect(page.getByText('Control перезапускается; состояние не подтверждено', { exact: true })).toHaveCount(0);

    const restoredUser = await adminApi<User>(page, `/api/v1/users/${user.id}`);
    expect(restoredUser.used_bytes).toBe(1000);
    expect(restoredUser.quota_bytes).toBe(10_000);
    const restoredProfiles = await adminApi<{ profiles: Array<{ id: string; public_key: string }> }>(page, '/api/v1/profiles');
    expect(restoredProfiles.profiles).toHaveLength(1);
    expect(restoredProfiles.profiles[0].public_key).toBe(issued.profile.public_key);
    const restoredRuntime = await harness.readRuntime();
    expect(restoredRuntime.profiles).toHaveLength(1);
    expect(restoredRuntime.profiles[0].public_key).toBe(runtimeBefore.profiles[0].public_key);
    expect(restoredRuntime.profiles[0].credential_hash).toBe(runtimeBefore.profiles[0].credential_hash);
    const second = await adminApi<IssuedProfile>(page, '/api/v1/profiles', 'POST', { user_id: user.id });
    const secondSecret = JSON.parse(second.download.contents) as { server_public_key: string; identity_private_key: string; https_credential: string };
    expect(secondSecret.server_public_key).toBe(profileSecret.server_public_key);
    secretValues.add(secondSecret.identity_private_key);
    secretValues.add(secondSecret.https_credential);
    await adminApi<void>(page, `/api/v1/profiles/${second.profile.id}`, 'DELETE');
    expect((await page.request.get(`/api/v1/profiles/${issued.profile.id}/download`)).status()).toBe(410);

    await page.goto('/audit');
    await expect(page.getByText('backup.restore').first()).toBeVisible();
    await expect(page.getByText('auth.reauth').first()).toBeVisible();
    await screenshot(page, 'audit-after-restore-desktop.png');
    const publicText = await page.locator('body').textContent();
    expect(publicText).not.toContain(profileSecret.identity_private_key);
    expect(publicText).not.toContain(profileSecret.https_credential);
    expect(publicText).not.toContain('source_ip');
    expect(publicText).not.toContain('192.0.2.99');
    const publicApis = await Promise.all([
      page.request.get(`/api/v1/users/${user.id}`),
      page.request.get('/api/v1/profiles'),
      page.request.get('/api/v1/audit?page=1&page_size=100'),
      page.request.get('/api/v1/sessions?page=1&page_size=100'),
    ]);
    for (const response of publicApis) {
      const text = await response.text();
      expect(text).not.toContain(profileSecret.identity_private_key);
      expect(text).not.toContain(profileSecret.https_credential);
      expect(text).not.toContain('source_ip');
      expect(text).not.toContain('192.0.2.99');
    }
    expect(await page.evaluate(() => ({ local: window.localStorage.length, session: window.sessionStorage.length }))).toEqual({ local: 0, session: 0 });
    for (const url of requestedUrls) {
      for (const secret of secretValues) expect(url.includes(secret)).toBe(false);
    }
    for (const message of [...consoleErrors, ...pageErrors]) {
      for (const secret of secretValues) expect(message.includes(secret)).toBe(false);
    }
    expect(pageErrors).toEqual([]);
    expect(consoleErrors.every((message) => !/Content Security Policy|Refused to|CSP/iu.test(message))).toBe(true);
    expect(requestedUrls.every((url) => new URL(url).origin === harness.origin)).toBe(true);
  } finally {
    await rm(work, { recursive: true, force: true });
  }
});
