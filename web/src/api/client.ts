import type { SessionInfo } from './types';
import { notifySessionExpired } from '../auth/session-events';

const MAX_RESPONSE_BYTES = 128 * 1024;

export interface ApiRequestOptions {
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  csrf?: string;
}

export class ApiError extends Error {
  readonly code: string;
  readonly fields?: Record<string, string[]>;
  readonly status: number;

  constructor(
    code: string,
    message: string,
    status: number,
    fields?: Record<string, string[]>,
  ) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.fields = fields;
  }
}

const legacyCodes: Record<string, string> = {
  'authentication failed': 'invalid_credentials',
  'authentication required': 'authentication_required',
  'bootstrap confirmation failed': 'bootstrap_confirmation_failed',
  'admin bootstrap is not available': 'bootstrap_unavailable',
  'CSRF validation failed': 'invalid_csrf',
  'invalid request': 'invalid_request',
  'too many authentication attempts': 'rate_limited',
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseFields(value: unknown): Record<string, string[]> | undefined {
  if (!isRecord(value)) return undefined;
  const fields: Record<string, string[]> = {};
  for (const [name, messages] of Object.entries(value)) {
    if (Array.isArray(messages) && messages.every((message) => typeof message === 'string')) {
      fields[name] = messages;
    } else if (typeof messages === 'string') {
      fields[name] = [messages];
    }
  }
  return Object.keys(fields).length > 0 ? fields : undefined;
}

async function responseText(response: Response): Promise<string> {
  const declaredLength = Number(response.headers.get('Content-Length'));
  if (Number.isFinite(declaredLength) && declaredLength > MAX_RESPONSE_BYTES) {
    await response.body?.cancel();
    throw new ApiError('invalid_response', 'Ответ сервера превышает допустимый размер', 0);
  }
  if (!response.body) {
    const text = await response.text();
    if (new TextEncoder().encode(text).byteLength > MAX_RESPONSE_BYTES) {
      throw new ApiError('invalid_response', 'Ответ сервера превышает допустимый размер', 0);
    }
    return text;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let received = 0;
  let text = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    received += value.byteLength;
    if (received > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new ApiError('invalid_response', 'Ответ сервера превышает допустимый размер', 0);
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

function parseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ApiError('invalid_response', 'Сервер вернул некорректный JSON', 0);
  }
}

function requireJson(response: Response): void {
  const mediaType = response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase();
  if (mediaType !== 'application/json') {
    throw new ApiError('invalid_response', 'Сервер вернул ответ не в формате JSON', 0);
  }
}

function errorFromPayload(response: Response, payload: unknown): ApiError {
  if (isRecord(payload)) {
    if (typeof payload.code === 'string' && typeof payload.message === 'string') {
      return new ApiError(payload.code, payload.message, response.status, parseFields(payload.fields));
    }
    if (typeof payload.error === 'string') {
      const code = legacyCodes[payload.error] ?? `http_${response.status}`;
      return new ApiError(code, payload.error, response.status);
    }
  }
  return new ApiError(`http_${response.status}`, `Ошибка HTTP ${response.status}`, response.status);
}

async function request<T>(
  path: string,
  options: ApiRequestOptions,
  fetchImpl: typeof fetch,
): Promise<T> {
  if (!path.startsWith('/api/v1/') || path.startsWith('//')) {
    throw new ApiError('invalid_request', 'API доступен только по same-origin пути /api/v1/', 0);
  }
  const method = options.method ?? 'GET';
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (options.csrf) headers['X-CSRF-Token'] = options.csrf;
  let body: string | undefined;
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    try {
      body = JSON.stringify(options.body);
    } catch {
      throw new ApiError('invalid_request', 'Тело запроса не может быть сериализовано', 0);
    }
  }

  let response: Response;
  try {
    response = await fetchImpl(path, {
      method,
      body,
      credentials: 'same-origin',
      headers,
      cache: 'no-store',
      redirect: 'error',
    });
  } catch {
    throw new ApiError('network_error', 'Не удалось связаться с сервером управления', 0);
  }

  if (response.status === 204 || response.status === 205) return undefined as T;
  requireJson(response);
  const text = await responseText(response);
  const payload = parseJson(text);
  if (!response.ok) {
    const error = errorFromPayload(response, payload);
    const excludedAuthRequest = path === '/api/v1/auth/login' ||
      path === '/api/v1/auth/logout' ||
      path === '/api/v1/auth/bootstrap/begin' ||
      path === '/api/v1/auth/bootstrap/confirm';
    if (response.status === 401 && !excludedAuthRequest) notifySessionExpired();
    throw error;
  }
  return payload as T;
}

export async function apiClient<T>(
  path: string,
  options: ApiRequestOptions = {},
  fetchImpl: typeof fetch = fetch,
): Promise<T> {
  try {
    return await request<T>(path, options, fetchImpl);
  } catch (error) {
    const method = options.method ?? 'GET';
    const middlewareRejectedCsrf =
      error instanceof ApiError &&
      error.status === 403 &&
      error.code === 'invalid_csrf' &&
      method !== 'GET' &&
      method !== 'HEAD';
    if (!middlewareRejectedCsrf) throw error;

    const refreshed = await request<SessionInfo>(
      '/api/v1/auth/session',
      { method: 'GET' },
      fetchImpl,
    );
    if (typeof refreshed.csrf_token !== 'string' || refreshed.csrf_token.length === 0) {
      throw new ApiError('invalid_response', 'Сервер не вернул CSRF-токен сеанса', 0);
    }
    return request<T>(path, { ...options, csrf: refreshed.csrf_token }, fetchImpl);
  }
}
