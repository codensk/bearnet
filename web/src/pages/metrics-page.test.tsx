import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { DashboardPage } from './dashboard-page';
import { MetricsPage } from './metrics-page';
import type { MetricsSummary, MetricsTimeseries, SessionHistory } from '../api/types';

const summary = {
  active_sessions: 3,
  udp_sessions: 1,
  https_sessions: 1,
  bits_per_second_in: 1_000_000,
  bits_per_second_out: 0,
  cpu_percent: null,
  memory_bytes: null,
  reconnects: 0,
  handshake_errors: 0,
};

const emptySeries = { bucket_seconds: 60, points: [] };
const emptyHistory = { sessions: [], total: 0 };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function mockMetrics({ summaryBody = summary, seriesBody = emptySeries, historyBody = emptyHistory }: {
  summaryBody?: MetricsSummary;
  seriesBody?: MetricsTimeseries;
  historyBody?: SessionHistory;
} = {}) {
  const calls: string[] = [];
  const fetchMock = vi.fn<typeof fetch>(async (path) => {
    const value = String(path);
    calls.push(value);
    if (value.startsWith('/api/v1/metrics/summary')) return json(200, summaryBody);
    if (value.startsWith('/api/v1/metrics/timeseries')) return json(200, seriesBody);
    if (value.startsWith('/api/v1/sessions')) return json(200, historyBody);
    throw new Error(`Unexpected request ${value}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  return calls;
}

describe('DashboardPage', () => {
  it('uses real active-session, rate, transport and host data with unknowns and no fake points', async () => {
    mockMetrics();
    render(<DashboardPage />);

    const hero = await screen.findByRole('region', { name: 'Активные сессии' });
    expect(within(hero).getByText('3')).toBeVisible();
    expect(screen.getByText(/1 Мбит\/с/iu)).toBeVisible();
    expect(screen.getAllByText(/0 бит\/с/iu).length).toBeGreaterThan(0);
    expect(screen.getByText(/UDP: 1/iu)).toBeVisible();
    expect(screen.getByText(/HTTPS: 1/iu)).toBeVisible();
    expect(screen.getByText(/Неизвестный транспорт: 1/iu)).toBeVisible();
    expect(screen.getAllByText('Недоступно').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('За выбранный диапазон нет завершённых интервалов')).toBeVisible();
    expect(screen.queryByRole('row', { name: /1970/iu })).not.toBeInTheDocument();
    expect(screen.getByText(/только завершённые интервалы/iu)).toBeVisible();
    expect(screen.getByText(/сводка.*текущ/iu)).toBeVisible();
  });
});

describe('MetricsPage', () => {
  it('renders sparse, zero, one-point and large safe values with SVG names and semantic table alternatives', async () => {
    const points = [
      { timestamp: '2026-12-02T20:00:00.000Z', bytes_in: 0, bytes_out: 0, bits_per_second_in: 0, bits_per_second_out: 0, reconnects: 0, handshake_errors: 0 },
      { timestamp: '2026-12-02T21:00:00.000Z', bytes_in: 1024 ** 3, bytes_out: 1536, bits_per_second_in: 1_000_000, bits_per_second_out: Number.MAX_SAFE_INTEGER, reconnects: 1, handshake_errors: 0 },
    ];
    const history = {
      sessions: [{
        profile_id: '10000000-0000-4000-8000-000000000000',
        started_at: '2026-12-02T20:00:00.000Z',
        ended_at: '2026-12-02T20:05:00.000Z',
        transport: 'unknown',
        bytes_in: 1024,
        bytes_out: 0,
        termination: 'quota_exceeded',
      }],
      total: 1,
    };
    mockMetrics({
      summaryBody: { ...summary, active_sessions: 1, udp_sessions: 0, https_sessions: 0, cpu_percent: 12.5, memory_bytes: 1024 ** 3 },
      seriesBody: { bucket_seconds: 3600, points },
      historyBody: history,
    });
    const user = userEvent.setup();
    render(<MetricsPage />);

    expect(await screen.findByRole('img', { name: 'Входящий и исходящий трафик' })).toBeVisible();
    expect(screen.getByRole('img', { name: 'Скорость входящего и исходящего трафика' })).toBeVisible();
    const disclosures = screen.getAllByText('Таблица данных');
    expect(disclosures).toHaveLength(2);
    await user.click(disclosures[0]);
    expect(screen.getByRole('table', { name: 'Данные входящего и исходящего трафика' })).toBeVisible();
    expect(screen.getAllByText(/ГиБ/iu).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/КиБ/iu).length).toBeGreaterThan(0);
    expect(screen.getAllByText('Неизвестный транспорт').length).toBeGreaterThan(0);
    expect(screen.getByRole('table', { name: 'История завершённых сессий' })).toBeVisible();
    expect(screen.getAllByText(/UTC/iu).length).toBeGreaterThan(0);
    expect(document.body.textContent).not.toMatch(/NaN|Infinity/iu);
    expect(document.body.textContent).not.toMatch(/source[_ ]?ip|destination|dns|payload/iu);
  });

  it('never presents unsafe or invalid numbers as exact measurements', async () => {
    const unsafe = Number.MAX_SAFE_INTEGER + 1;
    mockMetrics({
      summaryBody: { ...summary, active_sessions: unsafe, bits_per_second_in: -1, memory_bytes: unsafe, cpu_percent: Number.NaN },
      seriesBody: { bucket_seconds: 60, points: [{ timestamp: '2026-12-02T20:00:00.000Z', bytes_in: unsafe, bytes_out: -5, bits_per_second_in: unsafe, bits_per_second_out: 0, reconnects: 0, handshake_errors: 0 }] },
      historyBody: { sessions: [{ profile_id: '10000000-0000-4000-8000-000000000000', started_at: 'bad', ended_at: 'bad', transport: 'mystery', bytes_in: unsafe, bytes_out: -1, termination: 'unknown' }], total: 1 },
    });
    const user = userEvent.setup();
    render(<MetricsPage />);
    await screen.findAllByText('Недоступно');
    for (const disclosure of screen.getAllByText('Таблица данных')) await user.click(disclosure);

    expect(screen.getAllByText('Недоступно').length).toBeGreaterThanOrEqual(4);
    expect(document.body.textContent).not.toContain(String(unsafe));
    expect(document.body.textContent).not.toMatch(/NaN|Infinity/iu);
  });

  it('does not invent an exact unknown count from inconsistent transport totals', async () => {
    mockMetrics({ summaryBody: { ...summary, active_sessions: 0, udp_sessions: 1, https_sessions: 1 } });
    render(<DashboardPage />);
    await screen.findByRole('region', { name: 'Активные сессии' });
    expect(screen.getByText(/Неизвестный транспорт: Недоступно/iu)).toBeVisible();
  });

  it('switches all range-bound requests and ignores a stale range completion', async () => {
    let resolve24: ((response: Response) => void) | undefined;
    let resolve30: ((response: Response) => void) | undefined;
    const pending24 = new Promise<Response>((resolve) => { resolve24 = resolve; });
    const pending30 = new Promise<Response>((resolve) => { resolve30 = resolve; });
    const calls: string[] = [];
    vi.stubGlobal('fetch', vi.fn<typeof fetch>((path) => {
      const value = String(path);
      calls.push(value);
      if (value.startsWith('/api/v1/sessions')) return Promise.resolve(json(200, emptyHistory));
      if (value.startsWith('/api/v1/metrics/summary') && value.includes('range=24h')) return pending24;
      if (value.startsWith('/api/v1/metrics/summary') && value.includes('range=30d')) return pending30;
      return Promise.resolve(json(200, value.includes('timeseries') ? emptySeries : summary));
    }));
    const user = userEvent.setup();
    render(<MetricsPage />);
    await screen.findByRole('heading', { name: 'Сводка за 1 час' });

    await user.click(screen.getByRole('button', { name: '24 часа' }));
    await user.click(screen.getByRole('button', { name: '30 дней' }));
    await act(async () => {
      resolve30?.(json(200, summary));
      await pending30;
    });
    await act(async () => {
      resolve24?.(json(200, { ...summary, active_sessions: 99 }));
      await pending24;
    });

    expect(screen.queryByText('99')).not.toBeInTheDocument();
    expect(calls).toContain('/api/v1/metrics/summary?range=24h');
    expect(calls).toContain('/api/v1/metrics/timeseries?range=24h&bucket=auto');
    expect(calls).toContain('/api/v1/metrics/summary?range=30d');
    expect(calls).toContain('/api/v1/metrics/timeseries?range=30d&bucket=auto');
  });

  it('keeps partial data visible when one request fails and exposes a retry', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async (path) => {
      const value = String(path);
      if (value.startsWith('/api/v1/metrics/summary')) return json(500, { code: 'internal_error', message: 'Сводка недоступна' });
      if (value.startsWith('/api/v1/metrics/timeseries')) return json(200, emptySeries);
      return json(200, emptyHistory);
    }));
    render(<MetricsPage />);

    expect(await screen.findByRole('alert')).toHaveTextContent('Сводка недоступна');
    expect(screen.getByText('За выбранный диапазон нет завершённых интервалов')).toBeVisible();
    expect(screen.getByText('Завершённых сессий пока нет')).toBeVisible();
    expect(screen.getByRole('button', { name: 'Повторить загрузку' })).toBeVisible();
  });
});
