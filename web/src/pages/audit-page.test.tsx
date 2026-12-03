import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuditPage } from '../api/types';
import { AuditPage as AuditScreen } from './audit-page';

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function page(events: AuditPage['events'], total = events.length, pageNumber = 1): AuditPage {
  return { events, total, page: pageNumber, page_size: 100 };
}

const event = {
  id: 1,
  created_at: '2026-12-02T20:00:00Z',
  actor: '<b>Администратор</b>',
  action: 'settings.apply',
  entity_id: '00000000-0000-4000-8000-000000000001',
  metadata: {
    revision: 2,
    changed_fields: ['mtu', 'retention_days'],
    source_ip: '203.0.113.99',
    password: 'must-not-render',
    raw_body: 'secret-body',
  },
};

describe('AuditPage', () => {
  beforeEach(() => vi.unstubAllGlobals());

  it('renders UTC events and only allowlisted metadata as literal text', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => json(200, page([event]))));
    render(<AuditScreen />);
    expect(await screen.findByRole('table', { name: 'Журнал аудита' })).toBeVisible();
    expect(screen.getByText('<b>Администратор</b>')).toBeVisible();
    expect(screen.queryByRole('generic', { name: 'Администратор' })).not.toBeInTheDocument();
    expect(document.querySelector('tbody b')).toBeNull();
    expect(screen.getByText('02.12.2026, 20:00:00 UTC')).toBeVisible();
    expect(screen.getByText('00000000-0000-4000-8000-000000000001')).toBeVisible();
    expect(screen.getByText(/Ревизия: 2/u)).toBeVisible();
    expect(screen.getByText(/Поля: mtu, retention_days/u)).toBeVisible();
    const body = document.body.textContent ?? '';
    expect(body).not.toContain('203.0.113.99');
    expect(body).not.toContain('must-not-render');
    expect(body).not.toContain('secret-body');
    expect(body).not.toContain('source_ip');
    expect(body).not.toContain('raw_body');
  });

  it('bounds pagination at 100 and handles empty and page-plus-one states', async () => {
    const requests: string[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      requests.push(String(path));
      const pageNumber = Number(new URL(String(path), 'https://panel.test').searchParams.get('page'));
      return json(200, pageNumber === 1 ? page([event], 101) : page([], 101, 2));
    }));
    const user = userEvent.setup();
    render(<AuditScreen />);
    await screen.findByText('Всего: 101');
    expect(requests[0]).toBe('/api/v1/audit?page=1&page_size=100');
    expect(screen.getByText('Страница 1 из 2')).toBeVisible();
    await user.click(screen.getByRole('button', { name: 'Вперёд' }));
    expect(await screen.findByText('На этой странице событий нет')).toBeVisible();
    expect(screen.getByText('Страница 2 из 2')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Вперёд' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Назад' }));
    await screen.findByText('<b>Администратор</b>');
    expect(screen.queryByText('Страница 3 из 2')).not.toBeInTheDocument();
  });

  it('does not apply a late page response after newer navigation', async () => {
    let resolveSecond: ((response: Response) => void) | undefined;
    const deferred = new Promise<Response>((resolve) => { resolveSecond = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const pageNumber = Number(new URL(String(path), 'https://panel.test').searchParams.get('page'));
      if (pageNumber === 2) return deferred;
      return json(200, page([event], 101, 1));
    }));
    const user = userEvent.setup();
    render(<AuditScreen />);
    await screen.findByText('<b>Администратор</b>');
    await user.click(screen.getByRole('button', { name: 'Вперёд' }));
    await user.click(screen.getByRole('button', { name: 'Назад' }));
    await act(async () => {
      resolveSecond?.(json(200, page([{ ...event, id: 2, actor: 'Устаревший ответ' }], 101, 2)));
      await deferred;
    });
    await waitFor(() => expect(screen.getByText('Страница 1 из 2')).toBeVisible());
    expect(screen.queryByText('Устаревший ответ')).not.toBeInTheDocument();
  });

  it('shows an honest empty journal without phantom pages', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => json(200, page([], 0))));
    render(<AuditScreen />);
    expect(await screen.findByText('Событий аудита пока нет')).toBeVisible();
    expect(screen.getByText('Страница 1 из 1')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Назад' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Вперёд' })).toBeDisabled();
  });
});
