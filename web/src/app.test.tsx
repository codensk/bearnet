import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './app';

const session = {
  username: 'Admin',
  csrf_token: 'session-csrf',
  expires_at: '2026-12-02T20:00:00Z',
};

const completeSettings = {
  admin_port: 9443,
  domain: 'vpn.example',
  panel_url: 'https://vpn.example:9443',
  vpn_url: 'https://vpn.example',
  decoy_url: 'https://decoy.example/news',
  public_udp_endpoint: '192.0.2.20:51820',
  direct_udp_listen: '0.0.0.0:51820',
  relay_listen: '127.0.0.1:51821',
  gateway_listen: '127.0.0.1:8443',
  gateway_upstream: '127.0.0.1:51821',
  dns_servers: ['1.1.1.1'],
  mtu: 1420,
  retention_days: 30,
  websocket_path: '/private-relay',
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
    const fetchMock = vi.fn<typeof fetch>(async (path, init) => {
      if (path === '/api/v1/auth/session') return json(401, { error: 'authentication required' });
      if (path === '/api/v1/auth/login') return json(200, session);
      if (String(path).startsWith('/api/v1/users') && init?.method !== 'POST') {
        return json(200, { users: [], total: 0, page: 1, page_size: 20 });
      }
      throw new Error(`Unexpected API request ${String(path)}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/login');
    expect(window.history.state).toMatchObject({ from: '/users' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(document.title).toBe('Вход | BearNet'));

    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.type(screen.getByLabelText('Пароль', { exact: false }), 'correct-password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '012345');
    await user.click(screen.getByRole('button', { name: 'Войти' }));

    expect(await screen.findByRole('heading', { name: 'Пользователи', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/users');
    expect(document.title).toBe('Пользователи | BearNet');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('keeps SPA titles, real management routes, and browser back navigation', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value.startsWith('/api/v1/metrics/summary')) return json(200, {
        active_sessions: 0, udp_sessions: 0, https_sessions: 0,
        bits_per_second_in: 0, bits_per_second_out: 0,
        cpu_percent: null, memory_bytes: null, reconnects: 0, handshake_errors: 0,
      });
      if (value.startsWith('/api/v1/metrics/timeseries')) return json(200, { bucket_seconds: 60, points: [] });
      if (value.startsWith('/api/v1/sessions')) return json(200, { sessions: [], total: 0 });
      throw new Error(`Unexpected API request ${value}`);
    }));
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'Обзор узла', level: 1 })).toBeVisible();
    expect(document.title).toBe('Обзор | BearNet');

    const user = userEvent.setup();
    await user.click(screen.getByRole('link', { name: 'Метрики' }));
    expect(await screen.findByRole('heading', { name: 'Метрики', level: 1 })).toBeVisible();
    expect(screen.queryByText('Метрики не загружены; этот экран будет реализован в следующей задаче.')).not.toBeInTheDocument();
    expect(await screen.findByText('Завершённых сессий пока нет')).toBeVisible();
    expect(document.title).toBe('Метрики | BearNet');
    expect(window.location.pathname).toBe('/metrics');

    window.history.back();
    await waitFor(() => expect(window.location.pathname).toBe('/'));
    expect(await screen.findByRole('heading', { name: 'Обзор узла', level: 1 })).toBeVisible();
    expect(document.title).toBe('Обзор | BearNet');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('routes a dynamic user detail deep link without a router dependency', async () => {
    const id = '00000000-0000-4000-8000-000000000001';
    window.history.replaceState(null, '', `/users/${id}`);
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value === `/api/v1/users/${id}`) return json(200, {
        id, name: 'Детальный оператор', enabled: true, expires_at: null,
        quota_bytes: null, used_bytes: 0, max_sessions: 1, created_at: '2026-12-01T10:00:00.000Z',
      });
      throw new Error(`Unexpected API request ${value}`);
    }));
    render(<App />);

    expect(await screen.findByRole('heading', { name: 'Детальный оператор', level: 1 })).toBeVisible();
    expect(document.title).toBe('Пользователь | BearNet');
    expect(window.location.pathname).toBe(`/users/${id}`);
  });

  it('keeps logout 401 idempotent while returning to login', async () => {
    window.history.replaceState(null, '', '/users');
    let logoutCalls = 0;
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value === '/api/v1/auth/logout') {
        logoutCalls += 1;
        return json(401, { error: 'authentication required' });
      }
      if (value.startsWith('/api/v1/users')) return json(200, { users: [], total: 0, page: 1, page_size: 20 });
      throw new Error(`Unexpected API request ${value}`);
    }));
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText('Пользователей пока нет');
    await user.click(screen.getByRole('button', { name: 'Выйти' }));

    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/login');
    expect(logoutCalls).toBe(1);
  });

  it('returns to login with the safe route when an authenticated management API expires', async () => {
    let expired = false;
    window.history.replaceState(null, '', '/users?status=active');
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value.startsWith('/api/v1/users')) {
        if (expired) return json(401, { error: 'authentication required' });
        return json(200, { users: [], total: 0, page: 1, page_size: 20 });
      }
      throw new Error(`Unexpected API request ${value}`);
    }));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText('Пользователей пока нет')).toBeVisible();

    expired = true;
    await user.type(screen.getByLabelText('Поиск пользователей'), 'expired');
    await user.click(screen.getByRole('button', { name: 'Найти' }));

    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/login');
    expect(window.history.state).toMatchObject({ from: '/users?status=active' });
    expect(document.title).toBe('Вход | BearNet');
  });

  it('routes settings, audit, and maintenance to real Task 9 pages with unique titles', async () => {
    window.history.replaceState(null, '', '/settings');
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value === '/api/v1/settings') return json(200, { revision: 1, restart_required: false, settings: completeSettings });
      if (value.startsWith('/api/v1/audit')) return json(200, { events: [], total: 0, page: 1, page_size: 100 });
      if (value === '/api/v1/maintenance/status') return json(200, {
        state: 'healthy', current_version: 'beta', available_version: null,
        recovery: { required: false, operations: [] },
      });
      throw new Error(`Unexpected API request ${value}`);
    }));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByLabelText('Домен')).toHaveValue('vpn.example');
    expect(document.title).toBe('Настройки | BearNet');
    await user.click(screen.getByRole('link', { name: 'Аудит' }));
    expect(await screen.findByText('Событий аудита пока нет')).toBeVisible();
    expect(document.title).toBe('Аудит | BearNet');
    await user.click(screen.getByRole('link', { name: 'Обслуживание' }));
    expect(await screen.findByText('Публичная бета; независимый аудит не завершён.')).toBeVisible();
    expect(document.title).toBe('Обслуживание | BearNet');
    expect(screen.queryByText(/редактор появится в следующей задаче/u)).not.toBeInTheDocument();
  });

  it('replaces the healthy shell state after a successful settings revision', async () => {
    window.history.replaceState(null, '', '/settings');
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value === '/api/v1/settings' && init?.method === 'PUT') {
        return json(200, {
          revision: 2,
          restart_required: true,
          settings: { ...completeSettings, mtu: 1400 },
        });
      }
      if (value === '/api/v1/settings') {
        return json(200, { revision: 1, restart_required: false, settings: completeSettings });
      }
      throw new Error(`Unexpected API request ${value}`);
    }));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText('Control подключён')).toBeVisible();
    const mtu = await screen.findByLabelText('MTU');
    await user.clear(mtu);
    await user.type(mtu, '1400');
    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить сохранение' }));

    expect(await screen.findByText('Control перезапускается; состояние не подтверждено')).toBeVisible();
    expect(screen.queryByText('Control подключён')).not.toBeInTheDocument();
    expect(screen.getByText('Настройки сохранены. Требуется полный перезапуск; состояние Control не подтверждено.')).toBeVisible();
  });

  it('replaces the healthy shell state after restore and keeps it until a fresh login', async () => {
    window.history.replaceState(null, '', '/maintenance');
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value === '/api/v1/auth/session') return json(200, session);
      if (value === '/api/v1/auth/login') return json(200, session);
      if (value === '/api/v1/auth/logout') return new Response(null, { status: 204 });
      if (value === '/api/v1/maintenance/status') return json(200, {
        state: 'healthy', current_version: 'beta', available_version: null,
        recovery: { required: false, operations: [] },
      });
      if (value === '/api/v1/backup/restore') {
        return json(200, { restart_required: true, users: 1, profiles: 1 });
      }
      if (value.startsWith('/api/v1/metrics/')) throw new Error('later network failure');
      throw new Error(`Unexpected API request ${value}`);
    }));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText('Control подключён')).toBeVisible();
    await user.upload(
      screen.getByLabelText('Файл age-архива'),
      new File(['archive'], 'node.age', { type: 'application/age' }),
    );
    await user.type(screen.getByLabelText('Пароль администратора для восстановления'), 'password');
    await user.type(screen.getByLabelText('Свежий TOTP для восстановления'), '123456');
    await user.type(screen.getByLabelText('Парольная фраза для восстановления'), 'unique phrase');
    await user.click(screen.getByRole('button', { name: 'Восстановить узел' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить восстановление' }));

    expect(await screen.findByText('Control перезапускается; состояние не подтверждено')).toBeVisible();
    expect(screen.queryByText('Control подключён')).not.toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Обзор' }));
    expect(screen.queryByText('Control подключён')).not.toBeInTheDocument();
    expect(screen.getByText('Control перезапускается; состояние не подтверждено')).toBeVisible();

    await user.click(screen.getByRole('button', { name: 'Выйти' }));
    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.type(screen.getByLabelText('Пароль', { exact: false }), 'password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '654321');
    await user.click(screen.getByRole('button', { name: 'Войти' }));
    expect(await screen.findByText('Control подключён')).toBeVisible();
    expect(screen.queryByText('Control перезапускается; состояние не подтверждено')).not.toBeInTheDocument();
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

  it('ignores a stale login completion after navigation to bootstrap', async () => {
    window.history.replaceState(null, '', '/login');
    let resolveLogin: ((value: Response) => void) | undefined;
    const pendingLogin = new Promise<Response>((resolve) => { resolveLogin = resolve; });
    const fetchMock = vi.fn<typeof fetch>((path) => {
      if (path === '/api/v1/auth/session') {
        return Promise.resolve(json(401, { error: 'authentication required' }));
      }
      if (path === '/api/v1/auth/login') return pendingLogin;
      return Promise.reject(new Error('unexpected API request'));
    });
    vi.stubGlobal('fetch', fetchMock);
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'Вход в панель', level: 1 })).toBeVisible();
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.type(screen.getByLabelText('Пароль', { exact: false }), 'correct-password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '012345');
    await user.click(screen.getByRole('button', { name: 'Войти' }));
    await user.click(screen.getByRole('link', { name: 'Первичная настройка' }));
    expect(await screen.findByRole('heading', { name: 'Первичная настройка', level: 1 })).toBeVisible();
    expect(window.location.pathname).toBe('/bootstrap');

    await act(async () => {
      resolveLogin?.(json(200, session));
      await pendingLogin;
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    await waitFor(() => expect(window.location.pathname).toBe('/bootstrap'));
    expect(screen.getByRole('heading', { name: 'Первичная настройка', level: 1 })).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Выйти' })).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});
