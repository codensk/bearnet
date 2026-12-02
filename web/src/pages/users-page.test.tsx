import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { UsersPage } from './users-page';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function uuid(index: number): string {
  return `00000000-0000-4000-8000-${String(index).padStart(12, '0')}`;
}

function userFixture(index = 1, overrides: Record<string, unknown> = {}) {
  return {
    id: uuid(index),
    name: `Пользователь ${index}`,
    enabled: true,
    expires_at: null,
    quota_bytes: null,
    used_bytes: 0,
    max_sessions: 1,
    created_at: '2026-12-01T10:00:00.000Z',
    ...overrides,
  };
}

function pageBody(users: unknown[], total = users.length, page = 1) {
  return { users, total, page, page_size: 20 };
}

describe('UsersPage', () => {
  it('renders schema-backed worst-case names literally with shared limits, UTC state and specific actions', async () => {
    const longName = `Александра Wiśniewska-${'王秀英'.repeat(3)}-${'Я́'.repeat(91)}`.slice(0, 200);
    const markupName = '<b>Оператор</b>&amp;**не разметка**';
    const users = [
      userFixture(1, {
        name: longName,
        expires_at: '2030-01-02T03:04:05.000Z',
        quota_bytes: 2 * 1024 ** 3,
        used_bytes: 1536,
        max_sessions: 2,
      }),
      userFixture(2, { name: markupName, enabled: false, used_bytes: 1284 }),
      userFixture(3, { name: 'J', expires_at: '2020-01-01T00:00:00.000Z' }),
    ];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(json(200, pageBody(users))));

    render(<UsersPage csrf="csrf-test" />);

    expect(await screen.findByText(longName)).toBeVisible();
    expect(screen.getByText(markupName)).toBeVisible();
    expect(document.querySelector('tbody b')).toBeNull();
    expect(screen.getByRole('region', { name: 'Список пользователей' })).toBeVisible();
    expect(screen.getByRole('table', { name: 'Список пользователей' })).toBeVisible();
    expect(screen.getAllByText(/общая для всех профилей/iu).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/UTC/iu).length).toBeGreaterThan(0);
    expect(screen.getByText('Отключён')).toBeVisible();
    expect(screen.getByText('Истёк')).toBeVisible();
    expect(screen.getByRole('link', { name: `Открыть пользователя ${longName}` })).toBeVisible();
    expect(screen.getByRole('button', { name: `Отключить пользователя ${longName}` })).toBeVisible();
    expect(screen.queryByRole('button', { name: /Включить пользователя/iu })).not.toBeInTheDocument();
  });

  it('creates a user with an explicit UTC expiry, quota units and max-session bound', async () => {
    let users: unknown[] = [];
    const calls: Array<{ path: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn<typeof fetch>(async (path, init) => {
      calls.push({ path: String(path), init });
      if (path === '/api/v1/users' && init?.method === 'POST') {
        const created = userFixture(10, {
          name: 'Новый оператор',
          expires_at: '2030-01-02T03:04:00.000Z',
          quota_bytes: 2 * 1024 ** 3,
          max_sessions: 2,
        });
        users = [created];
        return json(201, created);
      }
      return json(200, pageBody(users));
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<UsersPage csrf="csrf-test" />);

    expect(await screen.findByText('Пользователей пока нет')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Новый пользователь' }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Новый оператор');
    await user.type(screen.getByLabelText('Срок действия (UTC)'), '2030-01-02T03:04');
    await user.type(screen.getByLabelText('Квота'), '2');
    await user.selectOptions(screen.getByLabelText('Единица квоты'), 'GiB');
    await user.clear(screen.getByLabelText('Максимум одновременных сессий'));
    await user.type(screen.getByLabelText('Максимум одновременных сессий'), '0');
    await user.tab();
    expect(screen.getByLabelText('Максимум одновременных сессий')).toHaveAttribute('aria-invalid', 'true');
    await user.clear(screen.getByLabelText('Максимум одновременных сессий'));
    await user.type(screen.getByLabelText('Максимум одновременных сессий'), '2');
    expect(screen.getByLabelText('Максимум одновременных сессий')).not.toHaveAttribute('aria-invalid');
    await user.click(screen.getByRole('button', { name: 'Создать пользователя' }));

    expect(await screen.findByText('Новый оператор')).toBeVisible();
    const mutation = calls.find((call) => call.init?.method === 'POST');
    expect(mutation?.init?.headers).toMatchObject({ 'X-CSRF-Token': 'csrf-test' });
    expect(JSON.parse(String(mutation?.init?.body))).toEqual({
      name: 'Новый оператор',
      expires_at: '2030-01-02T03:04:00.000Z',
      quota_bytes: 2 * 1024 ** 3,
      max_sessions: 2,
    });
  });

  it('ignores a deferred create completion after close and reopen', async () => {
    let resolveCreate: ((response: Response) => void) | undefined;
    const pendingCreate = new Promise<Response>((resolve) => { resolveCreate = resolve; });
    const fetchMock = vi.fn<typeof fetch>((path, init) => {
      const value = String(path);
      if (value === '/api/v1/users' && init?.method === 'POST') return pendingCreate;
      const page = Number(new URLSearchParams(value.split('?')[1]).get('page') ?? '1');
      return Promise.resolve(json(200, pageBody([userFixture(page)], 101, page)));
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<UsersPage csrf="csrf-test" />);
    await screen.findByText('Пользователь 1');
    await user.click(screen.getByRole('button', { name: 'Вперёд' }));
    await screen.findByText('Пользователь 2');

    await user.click(screen.getByRole('button', { name: 'Новый пользователь' }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Старый запрос');
    await user.click(screen.getByRole('button', { name: 'Создать пользователя' }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true));
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await user.type(screen.getByLabelText('Поиск пользователей'), 'Новый поиск');
    await user.click(screen.getByRole('button', { name: 'Новый пользователь' }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Новый черновик');

    await act(async () => {
      resolveCreate?.(json(201, userFixture(10, { name: 'Старый запрос' })));
      await pendingCreate;
    });

    expect(screen.getByRole('dialog', { name: 'Создать пользователя' })).toBeVisible();
    expect(screen.getByLabelText('Имя', { exact: true })).toHaveValue('Новый черновик');
    expect(screen.getByLabelText('Поиск пользователей')).toHaveValue('Новый поиск');
    expect(screen.getByText('Страница 2 из 6')).toBeVisible();
  });

  it('handles 0, 1, exactly 100 and 101 records without a phantom next page', async () => {
    for (const total of [0, 1, 100, 101]) {
      const rows = Array.from({ length: total === 101 ? 20 : Math.min(total, 20) }, (_, index) => userFixture(index + 1));
      vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(json(200, pageBody(rows, total))));
      const { unmount } = render(<UsersPage csrf="csrf-test" />);
      if (total === 0) {
        expect(await screen.findByText('Пользователей пока нет')).toBeVisible();
      } else {
        await screen.findByText('Пользователь 1');
      }
      expect(screen.getByText(`Всего: ${total}`)).toBeVisible();
      expect(screen.getByRole('button', { name: 'Назад' })).toBeDisabled();
      if (total >= 100) {
        expect(screen.getByText(`Страница 1 из ${Math.ceil(total / 20)}`)).toBeVisible();
        expect(screen.getByRole('button', { name: 'Вперёд' })).toBeEnabled();
      } else {
        expect(screen.getByText(`Страница 1 из ${Math.max(1, Math.ceil(total / 20))}`)).toBeVisible();
        expect(screen.getByRole('button', { name: 'Вперёд' })).toBeDisabled();
      }
      unmount();
    }
  });

  it('keeps the newest search result when earlier requests settle late', async () => {
    let resolveFirst: ((response: Response) => void) | undefined;
    let resolveSecond: ((response: Response) => void) | undefined;
    const first = new Promise<Response>((resolve) => { resolveFirst = resolve; });
    const second = new Promise<Response>((resolve) => { resolveSecond = resolve; });
    const fetchMock = vi.fn<typeof fetch>((path) => {
      const value = String(path);
      if (value.includes('search=first')) return first;
      if (value.includes('search=second')) return second;
      return Promise.resolve(json(200, pageBody([userFixture(1, { name: 'Исходный' })])));
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<UsersPage csrf="csrf-test" />);
    await screen.findByText('Исходный');

    await user.type(screen.getByLabelText('Поиск пользователей'), 'first');
    await user.click(screen.getByRole('button', { name: 'Найти' }));
    await user.clear(screen.getByLabelText('Поиск пользователей'));
    await user.type(screen.getByLabelText('Поиск пользователей'), 'second');
    await user.click(screen.getByRole('button', { name: 'Найти' }));
    await act(async () => {
      resolveSecond?.(json(200, pageBody([userFixture(2, { name: 'Актуальный' })])));
      await second;
    });
    await screen.findByText('Актуальный');
    await act(async () => {
      resolveFirst?.(json(200, pageBody([userFixture(3, { name: 'Устаревший' })])));
      await first;
    });

    await waitFor(() => expect(screen.queryByText('Устаревший')).not.toBeInTheDocument());
    expect(screen.getByText('Актуальный')).toBeVisible();
  });

  it('shows loading and actionable API errors without inventing rows', async () => {
    let resolve: ((response: Response) => void) | undefined;
    const pending = new Promise<Response>((resolvePending) => { resolve = resolvePending; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(() => pending));
    const { unmount } = render(<UsersPage csrf="csrf-test" />);
    expect(screen.getByText('Загрузка пользователей…')).toBeVisible();
    await act(async () => {
      resolve?.(json(500, { code: 'internal_error', message: 'Сбой хранилища' }));
      await pending;
    });
    expect(await screen.findByRole('alert')).toHaveTextContent('Сбой хранилища');
    expect(screen.getByRole('button', { name: 'Повторить загрузку' })).toBeVisible();
    unmount();
  });
});
