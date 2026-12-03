import { describe, expect, it, vi } from 'vitest';
import { ApiError } from './client';
import { subscribeToSessionExpiry } from '../auth/session-events';
import {
  backupFilename,
  exportBackup,
  readBoundedBinary,
  restoreBackup,
} from './backup';

const credentials = {
  password: 'admin-password-secret',
  totp: '012345',
  passphrase: 'distinct-archive-passphrase',
};

describe('backup API', () => {
  it('reads exact binary bounds and cancels an oversized stream', async () => {
    await expect(readBoundedBinary(new Response(new Uint8Array(10)), 10)).resolves.toEqual(new Uint8Array(10));
    let cancelled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(11));
      },
      cancel() {
        cancelled = true;
      },
    });
    await expect(readBoundedBinary(new Response(stream), 10)).rejects.toMatchObject({ code: 'invalid_response' });
    expect(cancelled).toBe(true);
  });

  it('exports through a fixed same-origin POST without credentials in URL or secret headers', async () => {
    const bytes = new Uint8Array([1, 2, 3, 4]);
    const fetchMock = vi.fn<typeof fetch>(async () => new Response(bytes, {
      status: 200,
      headers: { 'Content-Type': 'application/age', 'Content-Disposition': 'attachment; filename="../../unsafe.age"' },
    }));
    await expect(exportBackup(credentials, 'csrf-value', fetchMock)).resolves.toEqual(bytes);
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/v1/backup');
    expect(String(path)).not.toContain('password');
    expect(init?.method).toBe('POST');
    expect(init?.credentials).toBe('same-origin');
    expect(init?.cache).toBe('no-store');
    expect(init?.redirect).toBe('error');
    const headers = init?.headers as Record<string, string>;
    expect(headers['X-CSRF-Token']).toBe('csrf-value');
    expect(Object.values(headers).join(' ')).not.toContain(credentials.password);
    expect(Object.values(headers).join(' ')).not.toContain(credentials.totp);
    expect(Object.values(headers).join(' ')).not.toContain(credentials.passphrase);
    expect(JSON.parse(String(init?.body))).toEqual(credentials);
  });

  it('uses bounded multipart fields and a fixed safe archive name for restore', async () => {
    const file = new File([new Uint8Array([1, 2, 3])], '../../operator-input.age', { type: 'application/age' });
    const fetchMock = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      restart_required: true, users: 2, profiles: 3,
    }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    await expect(restoreBackup(credentials, file, 'csrf-value', fetchMock)).resolves.toEqual({
      restart_required: true, users: 2, profiles: 3,
    });
    const [path, init] = fetchMock.mock.calls[0];
    expect(path).toBe('/api/v1/backup/restore');
    expect(String(path)).not.toContain(credentials.passphrase);
    const body = init?.body as FormData;
    expect(body).toBeInstanceOf(FormData);
    expect(body.get('password')).toBe(credentials.password);
    expect(body.get('totp')).toBe(credentials.totp);
    expect(body.get('passphrase')).toBe(credentials.passphrase);
    const archive = body.get('archive') as File;
    expect(archive.name).toBe('node.age');
    expect(archive.size).toBe(3);
    const headers = init?.headers as Record<string, string>;
    expect(headers['Content-Type']).toBeUndefined();
    expect(Object.values(headers).join(' ')).not.toContain(credentials.password);
  });

  it('preserves stable wrong-passphrase and tamper API errors', async () => {
    const fetchMock = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      code: 'backup_authentication_failed', message: 'Архив не расшифрован',
    }), { status: 400, headers: { 'Content-Type': 'application/json' } }));
    const result = exportBackup(credentials, 'csrf', fetchMock);
    await expect(result).rejects.toEqual(expect.objectContaining<Partial<ApiError>>({
      code: 'backup_authentication_failed', status: 400,
    }));
  });

  it('does not expire a valid session for failed reauth but preserves real session expiry', async () => {
    let expirations = 0;
    const unsubscribe = subscribeToSessionExpiry(() => { expirations += 1; });
    const reauthFailure = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      code: 'invalid_reauthentication', message: 'Свежий TOTP требуется',
    }), { status: 401, headers: { 'Content-Type': 'application/json' } }));
    await expect(exportBackup(credentials, 'csrf', reauthFailure)).rejects.toMatchObject({ code: 'invalid_reauthentication' });
    expect(expirations).toBe(0);
    const expired = vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      code: 'authentication_required', message: 'Сеанс недействителен',
    }), { status: 401, headers: { 'Content-Type': 'application/json' } }));
    await expect(exportBackup(credentials, 'csrf', expired)).rejects.toMatchObject({ code: 'authentication_required' });
    expect(expirations).toBe(1);
    unsubscribe();
  });

  it('generates a safe UTC filename without trusting response disposition', () => {
    expect(backupFilename(new Date('2026-12-03T04:05:06Z'))).toBe('bearnet-node-20261203T040506Z.age');
    expect(backupFilename(new Date('invalid'))).toMatch(/^bearnet-node-[0-9TZ]+\.age$/u);
  });
});
