import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SettingsInput, SettingsView } from '../api/types';
import { SettingsPage } from './settings-page';

const baseSettings: SettingsInput = {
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
  dns_servers: ['1.1.1.1', '2606:4700:4700::1111'],
  mtu: 1420,
  retention_days: 30,
  websocket_path: '/private-relay',
};

function view(revision = 1, overrides: Partial<SettingsInput> = {}): SettingsView {
  return { revision, restart_required: false, settings: { ...baseSettings, ...overrides } };
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('SettingsPage', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
  });

  it('loads every typed field, validates after interaction, and confirms only changed names and revision', async () => {
    let putBody: Record<string, unknown> | undefined;
    const fetchMock = vi.fn<typeof fetch>(async (path, init) => {
      if (path === '/api/v1/settings' && (!init?.method || init.method === 'GET')) return json(200, view());
      if (path === '/api/v1/settings' && init?.method === 'PUT') {
        putBody = JSON.parse(String(init.body)) as Record<string, unknown>;
        return json(200, { ...view(2, { mtu: 1400 }), restart_required: true });
      }
      throw new Error(`Unexpected request ${String(path)}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<SettingsPage csrf="csrf-value" />);

    const domain = await screen.findByLabelText('Домен');
    expect(domain).toHaveValue('vpn.example');
    expect(screen.getByRole('group', { name: 'Публичный доступ' })).toBeVisible();
    expect(screen.getByRole('group', { name: 'Внутренние слушатели' })).toBeVisible();
    expect(screen.getByRole('group', { name: 'Туннель' })).toBeVisible();
    expect(screen.getByRole('group', { name: 'Хранение' })).toBeVisible();
    expect(screen.getByLabelText('Публичный UDP endpoint')).toHaveValue('192.0.2.20:51820');
    expect(screen.getByLabelText('DNS-серверы')).toHaveValue('1.1.1.1, 2606:4700:4700::1111');
    expect(screen.getByLabelText('WebSocket-путь')).toHaveValue('/private-relay');
    expect(screen.queryByLabelText(/service token|токен сервиса/iu)).not.toBeInTheDocument();
    expect(screen.getByText('Загруженная ревизия: 1')).toBeVisible();
    expect(screen.getByLabelText('MTU')).toHaveAttribute('aria-invalid', 'false');

    const mtu = screen.getByLabelText('MTU');
    await user.clear(mtu);
    await user.type(mtu, '1200');
    await user.tab();
    expect(mtu).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('Ошибка: MTU должен быть от 1280 до 65517.')).toBeVisible();
    await user.clear(mtu);
    await user.type(mtu, '1400');
    expect(mtu).toHaveAttribute('aria-invalid', 'false');
    expect(screen.queryByText('Ошибка: MTU должен быть от 1280 до 65517.')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));
    const dialog = screen.getByRole('dialog', { name: 'Подтвердить изменения настроек?' });
    expect(dialog).toHaveTextContent('MTU');
    expect(dialog).toHaveTextContent('ревизия 1');
    expect(dialog).not.toHaveTextContent('Домен,');
    await user.click(within(dialog).getByRole('button', { name: 'Подтвердить сохранение' }));

    await waitFor(() => expect(putBody).toBeDefined());
    expect(putBody).toEqual({
      expected_revision: 1,
      settings: { ...baseSettings, mtu: 1400 },
    });
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/settings', expect.objectContaining({
      method: 'PUT',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'csrf-value' }),
    }));
    expect(await screen.findByText('Настройки сохранены. Требуется полный перезапуск; состояние Control не подтверждено.')).toBeVisible();
    expect(screen.queryByText('Настройки применены помощником.')).not.toBeInTheDocument();
    expect(screen.getByText('Загруженная ревизия: 2')).toBeVisible();
  });

  it('focuses the first invalid field and preserves edited values on a failed submit', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => json(200, view())));
    const user = userEvent.setup();
    render(<SettingsPage csrf="csrf" />);
    const domain = await screen.findByLabelText('Домен');
    await user.clear(domain);
    const retention = screen.getByLabelText('Срок хранения (дни)');
    await user.clear(retention);
    await user.type(retention, '45');
    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));

    expect(domain).toHaveFocus();
    expect(domain).toHaveAttribute('aria-invalid', 'true');
    expect(retention).toHaveValue(45);
    expect(screen.getByRole('alert')).toHaveTextContent('Исправьте отмеченные поля');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('offers explicit reload and rebase after stale revision 409 without silently overwriting', async () => {
    const latest = view(2, { mtu: 1380, retention_days: 60 });
    let gets = 0;
    const put = vi.fn(async () => json(409, { code: 'settings_conflict', message: 'Конфликт ревизии' }));
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      if (init?.method === 'PUT') return put();
      gets += 1;
      return json(200, gets === 1 ? view() : latest);
    }));
    const user = userEvent.setup();
    render(<SettingsPage csrf="csrf" />);
    const retention = await screen.findByLabelText('Срок хранения (дни)');
    await user.clear(retention);
    await user.type(retention, '45');
    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить сохранение' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('Настройки изменились в другом сеансе');
    expect(screen.getByRole('button', { name: 'Загрузить значения сервера' })).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Перенести мои изменения на новую ревизию' }));
    expect(await screen.findByLabelText('Срок хранения (дни)')).toHaveValue(45);
    expect(screen.getByLabelText('MTU')).toHaveValue(1380);
    expect(screen.getByText('Загруженная ревизия: 2')).toBeVisible();
    expect(put).toHaveBeenCalledTimes(1);
  });

  it('reload discards local edits only after an explicit user action', async () => {
    let gets = 0;
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      if (init?.method === 'PUT') return json(409, { code: 'settings_conflict', message: 'Конфликт ревизии' });
      gets += 1;
      return json(200, gets === 1 ? view() : view(3, { domain: 'new.example', panel_url: 'https://new.example:9443', vpn_url: 'https://new.example' }));
    }));
    const user = userEvent.setup();
    render(<SettingsPage csrf="csrf" />);
    const mtu = await screen.findByLabelText('MTU');
    await user.clear(mtu);
    await user.type(mtu, '1400');
    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить сохранение' }));
    await user.click(await screen.findByRole('button', { name: 'Загрузить значения сервера' }));

    expect(await screen.findByLabelText('Домен')).toHaveValue('new.example');
    expect(screen.getByLabelText('MTU')).toHaveValue(1420);
    expect(screen.getByText('Загруженная ревизия: 3')).toBeVisible();
  });

  it.each([
    ['maintenance_unavailable', 'Помощник применения настроек недоступен'],
    ['settings_recovery_required', 'Требуется восстановление настроек'],
  ])('reports %s without claiming success', async (code, expected) => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (_path, init) => {
      if (init?.method === 'PUT') return json(503, { code, message: 'Операция не выполнена' });
      return json(200, view());
    }));
    const user = userEvent.setup();
    render(<SettingsPage csrf="csrf" />);
    const mtu = await screen.findByLabelText('MTU');
    await user.clear(mtu);
    await user.type(mtu, '1400');
    await user.click(screen.getByRole('button', { name: 'Сохранить настройки' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить сохранение' }));

    expect(await screen.findByRole('alert')).toHaveTextContent(expected);
    expect(screen.queryByText('Настройки применены помощником.')).not.toBeInTheDocument();
    expect(screen.getByText('Загруженная ревизия: 1')).toBeVisible();
  });
});
