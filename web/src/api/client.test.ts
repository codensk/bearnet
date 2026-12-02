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
  ])('rejects %s as an invalid response', async (_name, response) => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(response);

    await expect(
      apiClient('/api/v1/auth/session', { method: 'GET' }, fetchMock),
    ).rejects.toMatchObject({ code: 'invalid_response', status: 0 });
  });

  it('accepts a valid 100-user page with 200-character CJK names and every field', async () => {
    const user = {
      id: '00000000-0000-4000-8000-000000000000',
      name: '王'.repeat(200),
      enabled: true,
      expires_at: '2030-01-02T03:04:05.000Z',
      quota_bytes: Number.MAX_SAFE_INTEGER,
      used_bytes: Number.MAX_SAFE_INTEGER,
      max_sessions: 4_294_967_295,
      created_at: '2026-12-02T20:00:00.000Z',
    };
    const page = { users: Array.from({ length: 100 }, () => user), total: 101, page: 1, page_size: 100 };
    expect(new TextEncoder().encode(JSON.stringify(page)).byteLength).toBeGreaterThan(64 * 1024);
    expect(new TextEncoder().encode(JSON.stringify(page)).byteLength).toBeLessThan(128 * 1024);
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(json(200, page));

    await expect(apiClient<typeof page>('/api/v1/users?page=1&page_size=100', {}, fetchMock)).resolves.toEqual(page);
  });

  it('rejects a streamed JSON body at exactly 128 KiB plus one byte', async () => {
    const cap = 128 * 1024;
    const overhead = new TextEncoder().encode('{"value":""}').byteLength;
    const body = `{"value":"${'x'.repeat(cap + 1 - overhead)}"}`;
    expect(new TextEncoder().encode(body).byteLength).toBe(cap + 1);
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(new Response(body, {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }));

    await expect(apiClient('/api/v1/users', {}, fetchMock)).rejects.toMatchObject({
      code: 'invalid_response',
      status: 0,
    });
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
