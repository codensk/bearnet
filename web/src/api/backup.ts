import { notifySessionExpired } from '../auth/session-events';
import type { RestoreReport } from './types';
import { ApiError } from './client';

export const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const MAX_JSON_BYTES = 128 * 1024;

export interface BackupCredentials {
  password: string;
  totp: string;
  passphrase: string;
}

function invalid(message: string): ApiError {
  return new ApiError('invalid_response', message, 0);
}

export async function readBoundedBinary(response: Response, maximum: number): Promise<Uint8Array> {
  const declared = Number(response.headers.get('Content-Length'));
  if (Number.isFinite(declared) && declared > maximum) {
    await response.body?.cancel();
    throw invalid('Ответ сервера превышает допустимый размер');
  }
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.byteLength > maximum) throw invalid('Ответ сервера превышает допустимый размер');
    return bytes;
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let received = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    if (received > maximum) {
      await reader.cancel();
      throw invalid('Ответ сервера превышает допустимый размер');
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(received);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function readJson(response: Response): Promise<unknown> {
  const contentType = response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    await response.body?.cancel();
    throw invalid('Сервер вернул ответ не в формате JSON');
  }
  const bytes = await readBoundedBinary(response, MAX_JSON_BYTES);
  try {
    return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
  } catch {
    throw invalid('Сервер вернул некорректный JSON');
  }
}

async function throwResponseError(response: Response): Promise<never> {
  const payload = await readJson(response);
  if (typeof payload === 'object' && payload !== null) {
    const value = payload as Record<string, unknown>;
    if (response.status === 401 && (value.code === 'authentication_required' || value.error === 'authentication required')) {
      notifySessionExpired();
    }
    if (typeof value.code === 'string' && typeof value.message === 'string') {
      throw new ApiError(value.code, value.message, response.status);
    }
  }
  if (response.status === 401) notifySessionExpired();
  throw new ApiError(`http_${response.status}`, `Ошибка HTTP ${response.status}`, response.status);
}

function mediaType(response: Response): string {
  return response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() ?? '';
}

async function backupFetch(path: string, init: RequestInit, fetchImpl: typeof fetch): Promise<Response> {
  try {
    return await fetchImpl(path, {
      ...init,
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
    });
  } catch {
    throw new ApiError('network_error', 'Не удалось связаться с сервером управления; результат операции может быть неизвестен', 0);
  }
}

export async function exportBackup(
  credentials: BackupCredentials,
  csrf: string,
  fetchImpl: typeof fetch = fetch,
): Promise<Uint8Array> {
  const response = await backupFetch('/api/v1/backup', {
    method: 'POST',
    headers: {
      Accept: 'application/age',
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf,
    },
    body: JSON.stringify(credentials),
  }, fetchImpl);
  if (!response.ok) await throwResponseError(response);
  if (mediaType(response) !== 'application/age') {
    await response.body?.cancel();
    throw invalid('Сервер не вернул бинарный age-архив');
  }
  return readBoundedBinary(response, MAX_ARCHIVE_BYTES);
}

export async function restoreBackup(
  credentials: BackupCredentials,
  archive: File,
  csrf: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RestoreReport> {
  if (archive.size > MAX_ARCHIVE_BYTES) {
    throw new ApiError('payload_too_large', 'Размер архива превышает допустимый предел', 413);
  }
  const body = new FormData();
  body.append('password', credentials.password);
  body.append('totp', credentials.totp);
  body.append('passphrase', credentials.passphrase);
  body.append('archive', archive.slice(0, archive.size, archive.type || 'application/age'), 'node.age');
  const response = await backupFetch('/api/v1/backup/restore', {
    method: 'POST',
    headers: { Accept: 'application/json', 'X-CSRF-Token': csrf },
    body,
  }, fetchImpl);
  if (!response.ok) await throwResponseError(response);
  const payload = await readJson(response) as Partial<RestoreReport>;
  if (
    payload.restart_required !== true ||
    !Number.isSafeInteger(payload.users) || (payload.users ?? -1) < 0 ||
    !Number.isSafeInteger(payload.profiles) || (payload.profiles ?? -1) < 0
  ) {
    throw invalid('Сервер вернул некорректный отчёт восстановления');
  }
  return payload as RestoreReport;
}

export function backupFilename(date: Date): string {
  const valid = Number.isFinite(date.getTime()) ? date : new Date();
  const timestamp = valid.toISOString().replace(/\.\d{3}Z$/u, 'Z').replace(/[-:]/gu, '');
  return `bearnet-node-${timestamp}.age`;
}
