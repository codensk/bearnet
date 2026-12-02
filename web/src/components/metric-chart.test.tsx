import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { MetricsBucket } from '../api/types';
import { MetricChart } from './metric-chart';

function point(timestamp: string, incoming: number, outgoing = incoming): MetricsBucket {
  return {
    timestamp,
    bytes_in: incoming,
    bytes_out: outgoing,
    bits_per_second_in: 0,
    bits_per_second_out: 0,
    reconnects: 0,
    handshake_errors: 0,
  };
}

describe('MetricChart geometry', () => {
  it('uses UTC time spacing and starts a new path segment at a missing bucket', () => {
    const points = [
      point('2026-12-02T20:00:00.000Z', 10),
      point('2026-12-02T20:01:00.000Z', 20),
      point('2026-12-02T20:03:00.000Z', 30),
    ];
    const { container } = render(<MetricChart title="Входящий и исходящий трафик" points={points} mode="bytes" bucketSeconds={60} />);

    const path = container.querySelector('.chart-line-in');
    expect(path?.getAttribute('d')).toBe('M40.00,140.00 L266.67,80.00 M720.00,20.00');
    expect(container.querySelectorAll('.chart-point-in')).toHaveLength(3);
  });

  it('handles one, zero and invalid timestamps without fabricated SVG geometry', () => {
    const valid = render(<MetricChart title="Одна точка" points={[point('2026-12-02T20:00:00.000Z', 30)]} mode="bytes" bucketSeconds={60} />);
    expect(valid.container.querySelector('.chart-line-in')?.getAttribute('d')).toBe('M380.00,20.00');
    expect(valid.container.querySelector('.chart-point-in')).toHaveAttribute('cx', '380');
    valid.unmount();

    const empty = render(<MetricChart title="Пусто" points={[]} mode="bytes" bucketSeconds={60} />);
    expect(empty.container.querySelector('.chart-line-in')?.getAttribute('d')).toBe('');
    expect(empty.container.querySelectorAll('.chart-point-in')).toHaveLength(0);
    empty.unmount();

    const invalid = render(<MetricChart title="Некорректное время" points={[point('not-a-date', 30)]} mode="bytes" bucketSeconds={60} />);
    expect(invalid.container.querySelector('.chart-line-in')?.getAttribute('d')).toBe('');
    expect(invalid.container.querySelectorAll('.chart-point-in')).toHaveLength(0);
  });
});
