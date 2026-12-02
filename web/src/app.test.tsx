import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './app';

const session = {
  username: 'Admin',
  csrf_token: 'session-csrf',
  expires_at: '2026-12-02T20:00:00Z',
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('App session routing', () => {
  beforeEach(() => {
    window.history.replaceState(null, '', '/');
  });

  it('redirects a protected deep link to login once and returns there after authentication', async () => {
    window.history.replaceState(null, '', '/users');
    const fetchMock = vi.fn<typeof fetch>(async (path) => {
      if (path === '/api/v1/auth/session') return json(401, { error: 'authentication required' });
      return json(200, session);
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/login');
    expect(window.history.state).toMatchObject({ from: '/users' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(document.title).toBe('Вход | BearNet');

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.type(screen.getByLabelText('Пароль', { exact: false }), 'correct-password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '012345');
    await user.click(screen.getByRole('button', { name: 'Войти' }));

    expect(await screen.findByRole('heading', { name: 'Пользователи', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/users');
    expect(document.title).toBe('Пользователи | BearNet');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('keeps SPA titles, honest placeholders, and browser back navigation', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(json(200, session)));
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'Обзор узла', level: 1 })).toBeVisible();
    expect(document.title).toBe('Обзор | BearNet');

    const user = userEvent.setup();
    await user.click(screen.getByRole('link', { name: 'Метрики' }));
    expect(await screen.findByRole('heading', { name: 'Метрики', level: 1 })).toBeVisible();
    expect(screen.getByText('Метрики не загружены; этот экран будет реализован в следующей задаче.')).toBeVisible();
    expect(document.title).toBe('Метрики | BearNet');
    expect(window.location.pathname).toBe('/metrics');

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe('/'));
    expect(await screen.findByRole('heading', { name: 'Обзор узла', level: 1 })).toBeVisible();
    expect(document.title).toBe('Обзор | BearNet');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('keeps focus on the confirmation heading when bootstrap becomes pending', async () => {
    window.history.replaceState(null, '', '/bootstrap');
    const fetchMock = vi.fn<typeof fetch>(async (path, init) => {
      if (path === '/api/v1/auth/session') return json(401, { error: 'authentication required' });
      expect(init?.method).toBe('POST');
      return json(201, {
        bootstrap_token: 'one-time-token',
        username: 'Admin',
        password: 'initial-one-time-password',
        totp_secret: 'JBSWY3DPEHPK3PXP',
        totp_uri: 'otpauth://totp/BearNet%3AAdmin?secret=JBSWY3DPEHPK3PXP&issuer=BearNet',
        expires_at: '2026-12-02T20:00:00Z',
      });
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'Первичная настройка', level: 1 })).toBeVisible();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.click(screen.getByRole('button', { name: 'Получить одноразовые данные' }));

    const stepHeading = await screen.findByRole('heading', { name: 'Подтвердите настройку', level: 2 });
    await waitFor(() => expect(stepHeading).toHaveFocus());
  });
});
