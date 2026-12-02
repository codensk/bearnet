import { describe, expect, it, vi } from 'vitest';
import { ApiError, apiClient } from './client';

const session = {
  username: 'Admin',
  csrf_token: 'fresh-csrf',
  expires_at: '2026-12-02T20:00:00Z',
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('apiClient', () => {
  it('sends same-origin JSON with cookies and returns the typed payload', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(json(200, session));

    await expect(
      apiClient<typeof session>('/api/v1/auth/session', { method: 'GET' }, fetchMock),
    ).resolves.toEqual(session);

    expect(fetchMock).toHaveBeenCalledOnce();
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/v1/auth/session');
    expect(init).toMatchObject({
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
  });

  it('refreshes a middleware-rejected CSRF token and replays the original mutation once', async () => {
    const calls: string[] = [];
    const fetchMock = vi.fn<typeof fetch>(async (path, init) => {
      if (path === '/api/v1/auth/session') {
        calls.push('session');
        return json(200, session);
      }
      const csrf = new Headers(init?.headers).get('X-CSRF-Token');
      calls.push(`logout:${csrf}`);
      if (csrf === 'stale-csrf') {
        return json(403, { code: 'invalid_csrf', message: 'Проверка CSRF не пройдена' });
      }
      expect(csrf).toBe('fresh-csrf');
      expect(init?.body).toBe('{}');
      return new Response(null, { status: 204 });
    });

    await expect(
      apiClient<void>(
        '/api/v1/auth/logout',
        { method: 'POST', body: {}, csrf: 'stale-csrf' },
        fetchMock,
      ),
    ).resolves.toBeUndefined();
    expect(calls).toEqual(['logout:stale-csrf', 'session', 'logout:fresh-csrf']);
  });

  it('never repeats the CSRF refresh or replay more than once', async () => {
    let mutations = 0;
    const fetchMock = vi.fn<typeof fetch>(async (path) => {
      if (path === '/api/v1/auth/session') return json(200, session);
      mutations += 1;
      return json(403, { error: 'CSRF validation failed' });
    });

    const result = apiClient<void>(
      '/api/v1/auth/logout',
      { method: 'POST', body: {}, csrf: 'stale-csrf' },
      fetchMock,
    );
    await expect(result).rejects.toMatchObject({ code: 'invalid_csrf', status: 403 });
    expect(mutations).toBe(2);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('turns a network failure into an explicit error without retrying', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockRejectedValue(new TypeError('offline'));

    const result = apiClient<void>(
      '/api/v1/auth/logout',
      { method: 'POST', body: {}, csrf: 'stale-csrf' },
      fetchMock,
    );
    await expect(result).rejects.toMatchObject({ code: 'network_error', status: 0 });
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it.each([
    ['malformed JSON', new Response('{', { status: 200, headers: { 'Content-Type': 'application/json' } })],
    ['wrong media type', new Response('{}', { status: 200, headers: { 'Content-Type': 'text/plain' } })],
    ['an oversized body', new Response(`{"value":"${'x'.repeat(70 * 1024)}"}`, { status: 200, headers: { 'Content-Type': 'application/json' } })],
  ])('rejects %s as an invalid response', async (_name, response) => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(response);

    await expect(
      apiClient('/api/v1/auth/session', { method: 'GET' }, fetchMock),
    ).rejects.toMatchObject({ code: 'invalid_response', status: 0 });
  });

  it('normalizes structured and legacy errors without inventing field data', async () => {
    const structured = await apiClient('/api/v1/users', { method: 'GET' }, vi.fn<typeof fetch>().mockResolvedValue(json(400, {
      code: 'invalid_pagination',
      message: 'Некорректная страница',
      fields: { page: ['1–100'] },
    }))).catch((error: unknown) => error);
    expect(structured).toBeInstanceOf(ApiError);
    expect(structured).toMatchObject({
      code: 'invalid_pagination',
      message: 'Некорректная страница',
      fields: { page: ['1–100'] },
      status: 400,
    });

    const legacy = await apiClient('/api/v1/auth/login', { method: 'POST', body: {} }, vi.fn<typeof fetch>().mockResolvedValue(json(401, {
      error: 'authentication failed',
    }))).catch((error: unknown) => error);
    expect(legacy).toMatchObject({
      code: 'invalid_credentials',
      message: 'authentication failed',
      status: 401,
    });
    expect(legacy).toBeInstanceOf(ApiError);
    expect((legacy as ApiError).fields).toBeUndefined();
  });
});
