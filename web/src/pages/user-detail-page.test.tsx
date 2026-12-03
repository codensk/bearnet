import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { UserDetailPage } from './user-detail-page';
import { RouterProvider, RouterLink } from '../router';

const userId = '00000000-0000-4000-8000-000000000001';
const baseUser = {
  id: userId,
  name: 'Общий оператор',
  enabled: true,
  expires_at: '2030-01-02T03:04:05.000Z',
  quota_bytes: 1024 ** 3,
  used_bytes: 512 * 1024 ** 2,
  max_sessions: 2,
  created_at: '2026-12-01T10:00:00.000Z',
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function renderDetail() {
  return render(<RouterProvider><UserDetailPage userId={userId} csrf="csrf-test" /></RouterProvider>);
}

beforeEach(() => {
  window.history.replaceState(null, '', `/users/${userId}`);
});

describe('UserDetailPage', () => {
  it('fully replaces editable policy fields and shows shared usage without an enable action', async () => {
    let current = { ...baseUser };
    const calls: Array<{ method?: string; body?: unknown }> = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      calls.push({ method: init?.method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (init?.method === 'PUT') current = { ...current, ...JSON.parse(String(init.body)) };
      return json(200, current);
    }));
    const user = userEvent.setup();
    renderDetail();
    expect(await screen.findByRole('heading', { name: baseUser.name, level: 1 })).toBeVisible();
    expect(screen.getByText(/общий расход всех профилей/iu)).toBeVisible();
    expect(screen.getByText(/2 на все профили/iu)).toBeVisible();
    expect(screen.queryByRole('button', { name: /Включить/iu })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Редактировать пользователя' }));
    await user.clear(screen.getByLabelText('Имя', { exact: true }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'J');
    await user.clear(screen.getByLabelText('Срок действия (UTC)'));
    await user.clear(screen.getByLabelText('Квота'));
    await user.clear(screen.getByLabelText('Максимум одновременных сессий'));
    await user.type(screen.getByLabelText('Максимум одновременных сессий'), '1');
    await user.click(screen.getByRole('button', { name: 'Сохранить изменения' }));

    await waitFor(() => expect(calls.some((call) => call.method === 'PUT')).toBe(true));
    expect(calls.find((call) => call.method === 'PUT')?.body).toEqual({
      name: 'J', expires_at: null, quota_bytes: null, max_sessions: 1,
    });
    expect(await screen.findByRole('heading', { name: 'J', level: 1 })).toBeVisible();
  });

  it('confirms manual quota reset and disable, and safely returns focus on cancel', async () => {
    let current = { ...baseUser };
    const methods: string[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      methods.push(`${init?.method ?? 'GET'} ${String(path)}`);
      if (String(path).endsWith('/reset-quota')) {
        current = { ...current, used_bytes: 0 };
        return new Response(null, { status: 204 });
      }
      if (String(path).endsWith('/disable')) {
        current = { ...current, enabled: false };
        return new Response(null, { status: 204 });
      }
      return json(200, current);
    }));
    const user = userEvent.setup();
    renderDetail();
    await screen.findByRole('heading', { name: baseUser.name, level: 1 });

    const reset = screen.getByRole('button', { name: 'Сбросить квоту' });
    await user.click(reset);
    expect(screen.getByRole('dialog', { name: 'Сбросить квоту?' })).toBeVisible();
    const cancel = screen.getByRole('button', { name: 'Отмена' });
    expect(cancel).toHaveFocus();
    await user.click(cancel);
    await waitFor(() => expect(reset).toHaveFocus());
    expect(methods.some((entry) => entry.includes('reset-quota'))).toBe(false);

    await user.click(reset);
    await user.click(screen.getByRole('button', { name: 'Подтвердить сброс квоты' }));
    await waitFor(() => expect(methods).toContain(`POST /api/v1/users/${userId}/reset-quota`));

    await user.click(screen.getByRole('button', { name: 'Отключить пользователя' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить отключение' }));
    expect((await screen.findAllByText('Отключён')).length).toBeGreaterThan(0);
    expect(methods).toContain(`POST /api/v1/users/${userId}/disable`);
    expect(screen.queryByRole('button', { name: /Включить/iu })).not.toBeInTheDocument();
  });

  it('confirms deletion and returns to the real user list route', async () => {
    const methods: string[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      methods.push(init?.method ?? 'GET');
      if (init?.method === 'DELETE') return new Response(null, { status: 204 });
      return json(200, baseUser);
    }));
    const user = userEvent.setup();
    renderDetail();
    await screen.findByRole('heading', { name: baseUser.name, level: 1 });
    await user.click(screen.getByRole('button', { name: 'Удалить пользователя' }));
    expect(screen.getByRole('dialog', { name: 'Удалить пользователя?' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Подтвердить удаление' }));

    await waitFor(() => expect(window.location.pathname).toBe('/users'));
    expect(methods).toContain('DELETE');
  });

  it('does not navigate a newer route when a pending delete completes late', async () => {
    let resolveDelete: ((response: Response) => void) | undefined;
    const pendingDelete = new Promise<Response>((resolve) => { resolveDelete = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((_path, init) => {
      if (init?.method === 'DELETE') return pendingDelete;
      return Promise.resolve(json(200, baseUser));
    }));
    const user = userEvent.setup();
    const view = render(<RouterProvider><RouterLink to="/profiles">Поздний переход</RouterLink><UserDetailPage userId={userId} csrf="csrf-test" /></RouterProvider>);
    await user.click(await screen.findByRole('button', { name: 'Удалить пользователя' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить удаление' }));
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('link', { name: 'Поздний переход' }));
    expect(window.location.pathname).toBe('/profiles');
    view.unmount();

    resolveDelete?.(new Response(null, { status: 204 }));
    await pendingDelete;
    await new Promise((resolve) => setTimeout(resolve, 0));
    await waitFor(() => expect(window.location.pathname).toBe('/profiles'));
  });

  it('ignores a deferred edit completion after cancel and reopen', async () => {
    let resolveEdit: ((response: Response) => void) | undefined;
    const pendingEdit = new Promise<Response>((resolve) => { resolveEdit = resolve; });
    const fetchMock = vi.fn<typeof fetch>((_path, init) => {
      if (init?.method === 'PUT') return pendingEdit;
      return Promise.resolve(json(200, baseUser));
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    renderDetail();
    await screen.findByRole('heading', { name: baseUser.name, level: 1 });
    await user.click(screen.getByRole('button', { name: 'Редактировать пользователя' }));
    await user.clear(screen.getByLabelText('Имя', { exact: true }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Старое сохранение');
    await user.click(screen.getByRole('button', { name: 'Сохранить изменения' }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'PUT')).toBe(true));
    await user.click(screen.getByRole('button', { name: 'Отмена' }));
    await user.click(screen.getByRole('button', { name: 'Редактировать пользователя' }));
    await user.clear(screen.getByLabelText('Имя', { exact: true }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Новый черновик');

    resolveEdit?.(json(200, { ...baseUser, name: 'Старое сохранение' }));
    await pendingEdit;
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(screen.getByLabelText('Имя', { exact: true })).toHaveValue('Новый черновик');
    expect(screen.getByRole('heading', { name: baseUser.name, level: 1 })).toBeVisible();
    expect(screen.queryByRole('heading', { name: 'Старое сохранение', level: 1 })).not.toBeInTheDocument();
  });

  it('preserves a legacy over-limit name while requiring an explicit shorten-on-edit', async () => {
    const legacyName = '王'.repeat(201);
    let current = { ...baseUser, name: legacyName };
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      if (init?.method === 'PUT') current = { ...current, ...JSON.parse(String(init.body)) };
      return json(200, current);
    }));
    const user = userEvent.setup();
    renderDetail();

    expect(await screen.findByRole('heading', { name: legacyName, level: 1 })).toBeVisible();
    expect(screen.getByText('Имя из прежней версии длиннее 200 символов. Сократите его при редактировании; отключение и удаление остаются доступными.')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Отключить пользователя' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Удалить пользователя' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Редактировать пользователя' }));
    expect(screen.getByLabelText('Имя', { exact: true })).toHaveValue(legacyName);
    const shortened = '王'.repeat(200);
    await user.clear(screen.getByLabelText('Имя', { exact: true }));
    await user.paste(shortened);
    await user.click(screen.getByRole('button', { name: 'Сохранить изменения' }));

    expect(await screen.findByRole('heading', { name: shortened, level: 1 })).toBeVisible();
    expect(current.name).toBe(shortened);
  });

  it('ignores a deferred edit completion after the user route changes', async () => {
    const secondId = '00000000-0000-4000-8000-000000000002';
    const secondUser = { ...baseUser, id: secondId, name: 'Второй оператор' };
    let resolveEdit: ((response: Response) => void) | undefined;
    const pendingEdit = new Promise<Response>((resolve) => { resolveEdit = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((path, init) => {
      if (init?.method === 'PUT') return pendingEdit;
      return Promise.resolve(json(200, String(path).endsWith(secondId) ? secondUser : baseUser));
    }));
    const user = userEvent.setup();
    const view = render(<RouterProvider><UserDetailPage userId={userId} csrf="csrf-test" /></RouterProvider>);
    await screen.findByRole('heading', { name: baseUser.name, level: 1 });
    await user.click(screen.getByRole('button', { name: 'Редактировать пользователя' }));
    await user.clear(screen.getByLabelText('Имя', { exact: true }));
    await user.type(screen.getByLabelText('Имя', { exact: true }), 'Старое сохранение');
    await user.click(screen.getByRole('button', { name: 'Сохранить изменения' }));
    view.rerender(<RouterProvider><UserDetailPage userId={secondId} csrf="csrf-test" /></RouterProvider>);
    await screen.findByRole('heading', { name: secondUser.name, level: 1 });

    resolveEdit?.(json(200, { ...baseUser, name: 'Старое сохранение' }));
    await pendingEdit;
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(screen.getByRole('heading', { name: secondUser.name, level: 1 })).toBeVisible();
    expect(screen.queryByRole('heading', { name: 'Старое сохранение', level: 1 })).not.toBeInTheDocument();
  });
});
