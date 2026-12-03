import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MaintenanceApiStatus } from '../api/types';
import { MaintenancePage } from './maintenance-page';

const operationId = '00000000-0000-4000-8000-000000000001';

function status(overrides: Partial<MaintenanceApiStatus> = {}): MaintenanceApiStatus {
  return {
    state: 'healthy',
    current_version: '0.1.0-beta.1',
    available_version: null,
    recovery: { required: false, operations: [] },
    ...overrides,
  };
}

function json(statusCode: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status: statusCode, headers: { 'Content-Type': 'application/json' } });
}

describe('MaintenancePage', () => {
  beforeEach(() => vi.unstubAllGlobals());

  it('uses only typed status, check-update and apply operations and treats accepted as uncertain', async () => {
    const calls: Array<{ path: string; body?: unknown; csrf?: string }> = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      const value = String(path);
      if (init?.method === 'POST') {
        calls.push({ path: value, body: JSON.parse(String(init.body)), csrf: (init.headers as Record<string, string>)['X-CSRF-Token'] });
      }
      if (value === '/api/v1/maintenance/check-update') {
        return json(200, status({ state: 'update_available', available_version: '0.1.0-beta.2' }));
      }
      if (value === '/api/v1/maintenance/apply-update') {
        return json(200, status({
          state: 'applying',
          available_version: '0.1.0-beta.2',
          receipt: { operation_id: operationId, operation: 'apply_update', outcome: 'accepted' },
        }));
      }
      return json(200, status());
    }));
    const user = userEvent.setup();
    render(<MaintenancePage csrf="csrf" />);
    expect(await screen.findByText('0.1.0-beta.1')).toBeVisible();
    expect(screen.getByText('Публичная бета; независимый аудит не завершён.')).toBeVisible();
    expect(screen.getByText(/Стабильный выпуск не заявлен/u)).toBeVisible();
    expect(screen.queryByLabelText('Версия')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Команда')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Путь')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Проверить обновления' }));
    expect(await screen.findByText('0.1.0-beta.2')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Применить обновление' }));
    const dialog = screen.getByRole('dialog', { name: 'Применить обновление?' });
    expect(dialog).toHaveTextContent('результат может быть неизвестен');
    await user.click(screen.getByRole('button', { name: 'Подтвердить обновление' }));

    expect(await screen.findByText(/Результат ещё не подтверждён/u)).toBeVisible();
    expect(screen.getByText(operationId)).toBeVisible();
    expect(screen.queryByText(/обновление успешно/iu)).not.toBeInTheDocument();
    expect(calls).toEqual([{ path: '/api/v1/maintenance/apply-update', body: {}, csrf: 'csrf' }]);
  });

  it('requires rollback confirmation and sends no version, path, or command', async () => {
    let body: unknown;
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      if (String(path) === '/api/v1/maintenance/rollback') {
        body = JSON.parse(String(init?.body));
        return json(200, status({
          receipt: { operation_id: operationId, operation: 'rollback', outcome: 'completed' },
        }));
      }
      return json(200, status());
    }));
    const user = userEvent.setup();
    render(<MaintenancePage csrf="csrf" />);
    await user.click(await screen.findByRole('button', { name: 'Откатить обновление' }));
    expect(screen.getByRole('dialog', { name: 'Откатить обновление?' })).toHaveTextContent('неопределённость');
    await user.click(screen.getByRole('button', { name: 'Подтвердить откат' }));
    await waitFor(() => expect(body).toEqual({}));
    expect(await screen.findByText(/Квитанция: completed/u)).toBeVisible();
  });

  it('blocks unsafe mutations during recovery and reconciles only an exact listed operation UUID', async () => {
    const secondId = '00000000-0000-4000-8000-000000000002';
    let reconcileBody: unknown;
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      if (String(path) === '/api/v1/maintenance/reconcile') {
        reconcileBody = JSON.parse(String(init?.body));
        return json(200, status());
      }
      return json(200, status({
        recovery: {
          required: true,
          operations: [
            { operation_id: operationId, operation: 'apply_update', state: 'recovery_required' },
            { operation_id: secondId, operation: 'rollback', state: 'pending' },
          ],
        },
      }));
    }));
    const user = userEvent.setup();
    render(<MaintenancePage csrf="csrf" />);
    expect(await screen.findByText('Требуется восстановление обслуживания')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Применить обновление' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Откатить обновление' })).toBeDisabled();
    expect(screen.queryByRole('textbox', { name: /UUID/u })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: `Согласовать ${secondId}` }));
    await waitFor(() => expect(reconcileBody).toEqual({ operation_id: secondId }));
  });

  it('keeps read-only beta state honest when the helper is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => json(503, {
      code: 'maintenance_unavailable', message: 'Помощник недоступен',
    })));
    render(<MaintenancePage csrf="csrf" />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Помощник обслуживания недоступен');
    expect(screen.getByText('Публичная бета; независимый аудит не завершён.')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Применить обновление' })).toBeDisabled();
    expect(screen.queryByText('Здоров')).not.toBeInTheDocument();
  });

  it('ignores a late maintenance completion after the page is replaced', async () => {
    let resolveApply: ((response: Response) => void) | undefined;
    const deferred = new Promise<Response>((resolve) => { resolveApply = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path, init) => {
      if (String(path) === '/api/v1/maintenance/apply-update') return deferred;
      if (init?.method === 'PUT') throw new Error('unexpected');
      return json(200, status({ current_version: 'fresh-beta' }));
    }));
    const user = userEvent.setup();
    const { rerender } = render(<MaintenancePage key="old" csrf="csrf" />);
    await user.click(await screen.findByRole('button', { name: 'Применить обновление' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить обновление' }));
    rerender(<MaintenancePage key="new" csrf="csrf" />);
    expect(await screen.findAllByText('fresh-beta')).not.toHaveLength(0);
    await act(async () => {
      resolveApply?.(json(200, status({ current_version: 'stale-beta', available_version: 'stale-update' })));
      await deferred;
    });
    expect(screen.queryByText('stale-beta')).not.toBeInTheDocument();
    expect(screen.queryByText('stale-update')).not.toBeInTheDocument();
  });
});
