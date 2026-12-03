import { expect, type Page } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import path from 'node:path';
import { totp } from './totp';

const screenshots = process.env.BEARNET_E2E_SCREENSHOTS ?? path.resolve('test-results/task8-screenshots');

export async function bootstrapAndLogin(page: Page): Promise<{ username: string; password: string; totpSecret: string }> {
  const beginResponse = await page.request.post('/api/v1/auth/bootstrap/begin', { data: { username: 'Admin' } });
  expect(beginResponse.status()).toBe(201);
  const begin = await beginResponse.json() as {
    bootstrap_token: string;
    password: string;
    totp_secret: string;
  };
  const enrollmentStep = Math.floor(Date.now() / 30_000);
  const confirm = await page.request.post('/api/v1/auth/bootstrap/confirm', {
    data: {
      bootstrap_token: begin.bootstrap_token,
      password: begin.password,
      new_password: 'task8-real-test-password',
      totp: totp(begin.totp_secret),
    },
  });
  expect(confirm.status()).toBe(204);
  await expect.poll(() => Math.floor(Date.now() / 30_000), { timeout: 35_000 }).toBeGreaterThan(enrollmentStep);
  const login = await page.request.post('/api/v1/auth/login', {
    data: { username: 'Admin', password: 'task8-real-test-password', totp: totp(begin.totp_secret) },
  });
  expect(login.status()).toBe(200);
  return { username: 'Admin', password: 'task8-real-test-password', totpSecret: begin.totp_secret };
}

export async function adminApi<T>(page: Page, route: string, method = 'GET', body?: unknown): Promise<T> {
  const session = await page.request.get('/api/v1/auth/session');
  expect(session.status()).toBe(200);
  const info = await session.json() as { csrf_token: string };
  const response = await page.request.fetch(route, {
    method,
    data: body,
    headers: method === 'GET' ? undefined : { 'X-CSRF-Token': info.csrf_token },
  });
  if (response.status() === 204) return undefined as T;
  const payload = await response.json() as T;
  expect(response.ok()).toBe(true);
  return payload;
}

export async function screenshot(page: Page, name: string): Promise<void> {
  await mkdir(screenshots, { recursive: true });
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.screenshot({ path: path.join(screenshots, name), fullPage: true });
}
