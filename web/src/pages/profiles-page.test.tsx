import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { ProfilesPage } from './profiles-page';

const profileId = '10000000-0000-4000-8000-000000000000';
const userId = '20000000-0000-4000-8000-000000000000';
const secret = 'PRIVATE-PROFILE-CONTENTS';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function profile(overrides: Record<string, unknown> = {}) {
  return {
    id: profileId,
    user_id: userId,
    public_key: 'ab'.repeat(32),
    tunnel_ips: ['10.64.0.2', 'fd00::2'],
    created_at: '2026-12-02T20:00:00.000Z',
    revoked_at: null,
    ...overrides,
  };
}

function issued(id = profileId) {
  return {
    profile: profile({ id }),
    download: { filename: 'chosen-user.bearnet', contents: secret },
  };
}

function profilesBody(rows: unknown[], total = rows.length) {
  return { profiles: rows, total, page: 1, page_size: 20 };
}

describe('ProfilesPage', () => {
  it('lists only public metadata, keeps revoked rows marked and filters by user', async () => {
    const revoked = profile({ id: '30000000-0000-4000-8000-000000000000', revoked_at: '2026-12-02T21:00:00.000Z' });
    const calls: string[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      calls.push(String(path));
      return json(200, profilesBody([profile(), revoked], 2));
    }));

    render(<ProfilesPage csrf="csrf-test" />);

    expect(await screen.findByText('Отозван')).toBeVisible();
    expect(screen.getAllByText('Активен')).toHaveLength(1);
    expect(screen.getByRole('region', { name: 'Список профилей' })).toBeVisible();
    expect(screen.queryByText(new RegExp(secret))).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: `Перевыпустить профиль ${profileId}` })).toBeVisible();
    expect(screen.getByRole('button', { name: `Отозвать профиль ${profileId}` })).toBeVisible();
    expect(screen.queryByRole('button', { name: `Отозвать профиль ${revoked.id}` })).not.toBeInTheDocument();

    await userEvent.setup().type(screen.getByLabelText('Фильтр по UUID пользователя'), userId);
    await userEvent.setup().click(screen.getByRole('button', { name: 'Применить фильтр' }));
    await waitFor(() => expect(calls.some((path) => path.includes(`user_id=${userId}`))).toBe(true));
    expect(calls.every((path) => !path.includes('/download'))).toBe(true);
  });

  it('issues for a searched and paginated chosen user rather than truncating selection to the first 100', async () => {
    const chosen = { id: userId, name: 'Пользователь со страницы 2', enabled: true, expires_at: null, quota_bytes: null, used_bytes: 0, max_sessions: 1, created_at: '2026-12-01T00:00:00Z' };
    const calls: Array<{ path: string; init?: RequestInit }> = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      const value = String(path);
      calls.push({ path: value, init });
      if (value.startsWith('/api/v1/profiles') && init?.method === 'POST') return json(201, issued());
      if (value.startsWith('/api/v1/users')) {
        const page = new URLSearchParams(value.split('?')[1]).get('page');
        return json(200, { users: page === '2' ? [chosen] : [], total: 101, page: Number(page), page_size: 20 });
      }
      return json(200, profilesBody([]));
    }));
    const user = userEvent.setup();
    render(<ProfilesPage csrf="csrf-test" />);
    await screen.findByText('Профилей пока нет');

    await user.click(screen.getByRole('button', { name: 'Выдать профиль' }));
    const issueDialog = screen.getByRole('dialog', { name: 'Выдать профиль' });
    await user.type(within(issueDialog).getByLabelText('Поиск пользователя для выпуска'), 'оператор');
    await user.click(within(issueDialog).getByRole('button', { name: 'Найти пользователя' }));
    expect(await within(issueDialog).findByText('Страница 1 из 6')).toBeVisible();
    await user.click(within(issueDialog).getByRole('button', { name: 'Следующие пользователи' }));
    await user.click(await within(issueDialog).findByRole('radio', { name: chosen.name }));
    await user.click(within(issueDialog).getByRole('button', { name: 'Выдать выбранному пользователю' }));

    expect(await screen.findByRole('dialog', { name: 'Скачать секретный профиль' })).toBeVisible();
    const mutation = calls.find((call) => call.init?.method === 'POST');
    expect(JSON.parse(String(mutation?.init?.body))).toEqual({ user_id: userId });
    expect(document.documentElement.innerHTML).not.toContain(secret);
  });

  it('requires confirmation for reissue and revoke and never restores erased secret contents', async () => {
    let rows = [profile()];
    const calls: Array<{ path: string; method?: string; body?: unknown }> = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      const value = String(path);
      calls.push({ path: value, method: init?.method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (value.endsWith('/reissue')) return json(200, issued());
      if (init?.method === 'DELETE') {
        rows = [profile({ revoked_at: '2026-12-02T22:00:00.000Z' })];
        return new Response(null, { status: 204 });
      }
      return json(200, profilesBody(rows));
    }));
    const user = userEvent.setup();
    render(<ProfilesPage csrf="csrf-test" />);
    await screen.findByRole('button', { name: `Перевыпустить профиль ${profileId}` });

    await user.click(screen.getByRole('button', { name: `Перевыпустить профиль ${profileId}` }));
    expect(screen.getByRole('dialog', { name: 'Перевыпустить профиль?' })).toBeVisible();
    expect(screen.getByRole('button', { name: 'Отмена' })).toHaveFocus();
    await user.click(screen.getByRole('button', { name: 'Подтвердить перевыпуск' }));
    const download = await screen.findByRole('dialog', { name: 'Скачать секретный профиль' });
    expect(download).toHaveTextContent(/приватный ключ/iu);
    await user.click(screen.getByRole('button', { name: 'Закрыть без скачивания' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(document.documentElement.innerHTML).not.toContain(secret);

    await user.click(screen.getByRole('button', { name: `Отозвать профиль ${profileId}` }));
    expect(screen.getByRole('dialog', { name: 'Отозвать профиль?' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Подтвердить отзыв' }));
    expect(await screen.findByText('Отозван')).toBeVisible();
    expect(calls).toContainEqual({ path: `/api/v1/profiles/${profileId}/reissue`, method: 'POST', body: {} });
    expect(calls).toContainEqual({ path: `/api/v1/profiles/${profileId}`, method: 'DELETE', body: undefined });
  });

  it('does not issue to a retained user after a new picker search', async () => {
    const secondUserId = '20000000-0000-4000-8000-000000000002';
    const userA = { id: userId, name: 'Оператор A', enabled: true, expires_at: null, quota_bytes: null, used_bytes: 0, max_sessions: 1, created_at: '2026-12-01T00:00:00Z' };
    const userB = { ...userA, id: secondUserId, name: 'Оператор B' };
    let resolveB: ((response: Response) => void) | undefined;
    const pendingB = new Promise<Response>((resolve) => { resolveB = resolve; });
    const profilePosts: unknown[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((path, init) => {
      const value = String(path);
      if (value.startsWith('/api/v1/profiles') && init?.method === 'POST') {
        profilePosts.push(JSON.parse(String(init.body)));
        return new Promise<Response>(() => undefined);
      }
      if (value.startsWith('/api/v1/users')) {
        if (value.includes('search=B')) return pendingB;
        return Promise.resolve(json(200, { users: [userA], total: 1, page: 1, page_size: 20 }));
      }
      return Promise.resolve(json(200, profilesBody([])));
    }));
    const user = userEvent.setup();
    render(<ProfilesPage csrf="csrf-test" />);
    await screen.findByText('Профилей пока нет');
    await user.click(screen.getByRole('button', { name: 'Выдать профиль' }));
    const dialog = screen.getByRole('dialog', { name: 'Выдать профиль' });
    await user.type(within(dialog).getByLabelText('Поиск пользователя для выпуска'), 'A');
    await user.click(within(dialog).getByRole('button', { name: 'Найти пользователя' }));
    await user.click(await within(dialog).findByRole('radio', { name: userA.name }));
    const issueButton = within(dialog).getByRole('button', { name: 'Выдать выбранному пользователю' });
    expect(issueButton).toBeEnabled();

    await user.clear(within(dialog).getByLabelText('Поиск пользователя для выпуска'));
    await user.type(within(dialog).getByLabelText('Поиск пользователя для выпуска'), 'B');
    await user.click(within(dialog).getByRole('button', { name: 'Найти пользователя' }));
    await user.click(issueButton);
    expect(profilePosts).toEqual([]);

    await act(async () => {
      resolveB?.(json(200, { users: [userB], total: 1, page: 1, page_size: 20 }));
      await pendingB;
    });
    await within(dialog).findByRole('radio', { name: userB.name });
    expect(within(dialog).getByRole('radio', { name: userB.name })).not.toBeChecked();
    expect(issueButton).toBeDisabled();
    await user.click(issueButton);
    expect(profilePosts).toEqual([]);
  });

  it('ignores a late reissue secret after its confirmation dialog closes', async () => {
    let resolveReissue: ((response: Response) => void) | undefined;
    const pendingReissue = new Promise<Response>((resolve) => { resolveReissue = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((path, init) => {
      const value = String(path);
      if (value.endsWith('/reissue') && init?.method === 'POST') return pendingReissue;
      return Promise.resolve(json(200, profilesBody([profile()])));
    }));
    const user = userEvent.setup();
    render(<ProfilesPage csrf="csrf-test" />);
    await user.click(await screen.findByRole('button', { name: `Перевыпустить профиль ${profileId}` }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить перевыпуск' }));
    await user.keyboard('{Escape}');
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());

    await act(async () => {
      resolveReissue?.(json(200, issued()));
      await pendingReissue;
    });

    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Скачать секретный профиль' })).not.toBeInTheDocument());
    expect(document.documentElement.innerHTML).not.toContain(secret);
  });

  it('ignores a late issuance completion after its dialog closes', async () => {
    let resolveIssue: ((response: Response) => void) | undefined;
    const pendingIssue = new Promise<Response>((resolve) => { resolveIssue = resolve; });
    const chosen = { id: userId, name: 'J', enabled: true, expires_at: null, quota_bytes: null, used_bytes: 0, max_sessions: 1, created_at: '2026-12-01T00:00:00Z' };
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((path, init) => {
      const value = String(path);
      if (value.startsWith('/api/v1/profiles') && init?.method === 'POST') return pendingIssue;
      if (value.startsWith('/api/v1/users')) return Promise.resolve(json(200, { users: [chosen], total: 1, page: 1, page_size: 20 }));
      return Promise.resolve(json(200, profilesBody([])));
    }));
    const user = userEvent.setup();
    render(<ProfilesPage csrf="csrf-test" />);
    await screen.findByText('Профилей пока нет');
    await user.click(screen.getByRole('button', { name: 'Выдать профиль' }));
    const issueDialog = screen.getByRole('dialog', { name: 'Выдать профиль' });
    await user.click(within(issueDialog).getByRole('button', { name: 'Найти пользователя' }));
    await user.click(await within(issueDialog).findByRole('radio', { name: 'J' }));
    await user.click(within(issueDialog).getByRole('button', { name: 'Выдать выбранному пользователю' }));
    await user.click(within(issueDialog).getByRole('button', { name: 'Отмена' }));

    await act(async () => {
      resolveIssue?.(json(201, issued()));
      await pendingIssue;
    });

    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Скачать секретный профиль' })).not.toBeInTheDocument());
    expect(document.documentElement.innerHTML).not.toContain(secret);
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});
