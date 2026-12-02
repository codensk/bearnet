import { expect, test, type Page } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { startE2EHarness, type E2EHarness } from './harness';
import { assertStandardTotpVector, totp } from './totp';

let harness: E2EHarness;
const screenshots = process.env.BEARNET_E2E_SCREENSHOTS ?? path.resolve('test-results/auth-screenshots');

test.beforeAll(async () => {
  assertStandardTotpVector();
  await mkdir(screenshots, { recursive: true });
  harness = await startE2EHarness();
});

test.afterAll(async () => {
  await harness?.stop();
});

async function screenshot(page: Page, name: string): Promise<void> {
  await page.screenshot({ path: path.join(screenshots, name), fullPage: true });
}

test('real bootstrap, TOTP login, protected routing, revocation, keyboard and mobile layouts', async ({ page, context, browser }) => {
  test.setTimeout(150_000);
  const origin = harness.origin;
  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];
  const requestedUrls: string[] = [];
  const observe = (observedPage: Page) => {
    observedPage.on('console', (message) => {
      if (message.type() === 'error') consoleErrors.push(message.text());
    });
    observedPage.on('pageerror', (error) => pageErrors.push(error.message));
    observedPage.on('request', (request) => requestedUrls.push(request.url()));
  };
  observe(page);

  const documentResponse = await page.goto('/users');
  await expect(page).toHaveURL(/\/login$/u);
  await expect(page.getByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
  expect(new URL(page.url()).pathname).toBe('/login');
  const csp = documentResponse?.headers()['content-security-policy'];
  expect(csp).toContain("script-src 'self'");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain('unsafe-inline');
  expect(documentResponse?.headers()['strict-transport-security']).toBe('max-age=300');
  expect(documentResponse?.headers()['x-frame-options']).toBe('DENY');
  await screenshot(page, 'login-desktop.png');

  await page.getByRole('link', { name: 'Первичная настройка' }).click();
  await expect(page).toHaveURL(/\/bootstrap$/u);
  await screenshot(page, 'bootstrap-desktop.png');
  await page.getByLabel('Имя пользователя', { exact: false }).fill('Admin');
  await page.getByRole('button', { name: 'Получить одноразовые данные' }).click();
  await expect(page.getByRole('heading', { name: 'Подтвердите настройку', level: 2 })).toBeFocused();
  const secret = (await page.locator('#bootstrap-totp-secret').textContent())?.trim();
  expect(secret).toMatch(/^[A-Z2-7]+$/u);
  const enrollmentStep = Math.floor(Date.now() / 30_000);
  const enrollmentCode = totp(secret!);
  await page.getByLabel('Новый пароль', { exact: false }).fill('replacement-test-password');
  await page.getByLabel('Код из приложения', { exact: false }).fill(enrollmentCode);
  await page.getByRole('button', { name: 'Завершить настройку' }).click();
  await expect(page).toHaveURL(/\/login$/u);
  await expect(page.locator('#bootstrap-initial-password')).toHaveCount(0);
  await expect(page.locator('#bootstrap-totp-secret')).toHaveCount(0);

  await page.getByLabel('Имя пользователя', { exact: false }).fill('Admin');
  await page.getByLabel('Пароль', { exact: false }).fill('definitely-wrong-password');
  await page.getByLabel('Код из приложения', { exact: false }).fill(totp(secret!));
  await page.getByRole('button', { name: 'Войти' }).click();
  await expect(page.getByRole('alert')).toHaveText('Не удалось войти. Проверьте имя пользователя, пароль и код.');
  await expect(page.getByLabel('Пароль', { exact: false })).toHaveValue('');
  await expect(page.getByLabel('Код из приложения', { exact: false })).toHaveValue('');

  await expect.poll(() => Math.floor(Date.now() / 30_000), { timeout: 35_000 }).toBeGreaterThan(enrollmentStep);
  await page.getByLabel('Пароль', { exact: false }).fill('replacement-test-password');
  const freshCode = totp(secret!);
  await page.getByLabel('Код из приложения', { exact: false }).fill(freshCode);
  await page.getByLabel('Код из приложения', { exact: false }).press('Enter');
  await expect(page).toHaveURL(/\/users$/u);
  await expect(page.getByRole('heading', { name: 'Пользователи', level: 1 })).toBeVisible();
  await expect(page.getByText('Пользователей пока нет')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Новый пользователь' })).toBeVisible();
  expect(await page.title()).toBe('Пользователи | BearNet');
  await screenshot(page, 'users-desktop.png');

  const cookies = await context.cookies(`${origin}/api/v1/auth/session`);
  const sessionCookie = cookies.find((cookie) => cookie.name === 'bearnet_admin_session');
  expect(sessionCookie).toMatchObject({ secure: true, httpOnly: true, sameSite: 'Strict', path: '/api/v1' });
  const storageAfterLogin = await page.evaluate(() => ({
    local: Object.fromEntries(Object.entries(window.localStorage)),
    session: Object.fromEntries(Object.entries(window.sessionStorage)),
  }));
  expect(storageAfterLogin).toEqual({ local: {}, session: {} });

  await page.getByRole('link', { name: 'Метрики', exact: true }).click();
  await expect(page).toHaveURL(/\/metrics$/u);
  expect(await page.title()).toBe('Метрики | BearNet');
  await expect(page.getByText('Завершённых сессий пока нет')).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/\/users$/u);

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Меню' }).click();
  await expect(page.getByRole('navigation', { name: 'Основная навигация' })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  await screenshot(page, 'shell-mobile.png');
  await page.getByRole('button', { name: 'Закрыть меню' }).click();
  await page.setViewportSize({ width: 1440, height: 960 });

  await page.getByRole('button', { name: 'Выйти', exact: true }).click();
  await expect(page).toHaveURL(/\/login$/u);
  expect((await context.cookies(`${origin}/api/v1/auth/session`)).some((cookie) => cookie.name === 'bearnet_admin_session')).toBe(false);
  const revokedStatus = await page.evaluate(async () => {
    const response = await fetch('/api/v1/auth/session', { credentials: 'same-origin', cache: 'no-store' });
    return response.status;
  });
  expect(revokedStatus).toBe(401);
  expect(await page.evaluate(() => ({ local: window.localStorage.length, session: window.sessionStorage.length }))).toEqual({ local: 0, session: 0 });

  await expect(page.getByRole('heading', { name: 'Вход в панель', level: 1 })).toBeFocused();
  await page.keyboard.press('Shift+Tab');
  await expect(page.getByRole('link', { name: 'К основному содержимому' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Вход в панель', level: 1 })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Имя пользователя', { exact: false })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Пароль', { exact: false })).toBeFocused();
  await page.keyboard.press('Tab');
  const showPassword = page.getByRole('button', { name: 'Показать пароль' });
  await expect(showPassword).toBeFocused();
  await page.keyboard.press('Space');
  await expect(page.getByLabel('Пароль', { exact: false })).toHaveAttribute('type', 'text');
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Код из приложения', { exact: false })).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Войти', exact: true })).toBeFocused();

  await page.goto('/settings');
  await expect(page).toHaveURL(/\/login$/u);
  expect(await page.evaluate(() => window.history.state)).toMatchObject({ from: '/settings' });

  const mobileContext = await browser.newContext({
    baseURL: origin,
    ignoreHTTPSErrors: true,
    viewport: { width: 390, height: 844 },
    isMobile: true,
    hasTouch: true,
  });
  const mobilePage = await mobileContext.newPage();
  observe(mobilePage);
  await mobilePage.goto('/login');
  await expect(mobilePage.getByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
  expect(await mobilePage.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  const controlHeights = await mobilePage.locator('input, button[type="submit"], .password-toggle').evaluateAll((elements) => elements.map((element) => element.getBoundingClientRect().height));
  expect(controlHeights.every((height) => height >= 52)).toBe(true);
  await mobilePage.getByLabel('Код из приложения', { exact: false }).focus();
  await mobilePage.getByRole('button', { name: 'Войти', exact: true }).scrollIntoViewIfNeeded();
  await expect(mobilePage.getByRole('button', { name: 'Войти', exact: true })).toBeInViewport();
  await screenshot(mobilePage, 'login-mobile.png');
  await mobileContext.close();

  expect(requestedUrls.every((url) => new URL(url).origin === origin)).toBe(true);
  expect(pageErrors).toEqual([]);
  const unexpectedConsoleErrors = consoleErrors.filter((message) => !/^Failed to load resource: the server responded with a status of 401 \((?:Unauthorized)?\)\.?$/u.test(message));
  expect(unexpectedConsoleErrors).toEqual([]);
  expect(consoleErrors.every((message) => !/Content Security Policy|Refused to|CSP/iu.test(message))).toBe(true);
});
