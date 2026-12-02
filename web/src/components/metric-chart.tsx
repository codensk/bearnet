import { useId } from 'react';
import type { MetricsBucket } from '../api/types';
import { formatBytes, formatRate, formatUtc, isSafeCounter } from '../format';

type MetricMode = 'bytes' | 'rates';

function linePath(values: Array<number | null>, max: number): string {
  const width = 680;
  const height = 180;
  let path = '';
  let continuing = false;
  values.forEach((value, index) => {
    if (value === null) {
      continuing = false;
      return;
    }
    const x = 40 + (values.length === 1 ? width / 2 : (index / (values.length - 1)) * width);
    const y = 200 - (value / max) * height;
    path += `${continuing ? 'L' : 'M'}${x.toFixed(2)},${y.toFixed(2)} `;
    continuing = true;
  });
  return path.trim();
}

export function MetricChart({ points, mode, title }: { points: MetricsBucket[]; mode: MetricMode; title: string }) {
  const descriptionId = useId();
  const incoming = points.map((point) => {
    const value = mode === 'bytes' ? point.bytes_in : point.bits_per_second_in;
    return isSafeCounter(value) ? value : null;
  });
  const outgoing = points.map((point) => {
    const value = mode === 'bytes' ? point.bytes_out : point.bits_per_second_out;
    return isSafeCounter(value) ? value : null;
  });
  const valid = [...incoming, ...outgoing].filter((value): value is number => value !== null);
  const max = Math.max(1, ...valid);
  const format = mode === 'bytes' ? formatBytes : formatRate;
  const hasUnavailable = incoming.some((value) => value === null) || outgoing.some((value) => value === null);

  return (
    <figure className="metric-figure">
      <figcaption>{title}</figcaption>
      <div className="chart-legend" aria-hidden="true"><span className="legend-in">Входящий</span><span className="legend-out">Исходящий</span></div>
      <svg className="metric-chart" viewBox="0 0 760 240" role="img" aria-label={title} aria-describedby={descriptionId}>
        <title>{title}</title>
        <desc id={descriptionId}>{points.length} завершённых интервалов. Точные значения доступны в семантической таблице ниже.</desc>
        <line className="chart-axis" x1="40" y1="200" x2="720" y2="200" />
        <path className="chart-line chart-line-in" d={linePath(incoming, max)} />
        <path className="chart-line chart-line-out" d={linePath(outgoing, max)} />
        {points.length === 1 ? <>
          {incoming[0] !== null ? <circle className="chart-point-in" cx="380" cy={200 - (incoming[0] / max) * 180} r="5" /> : null}
          {outgoing[0] !== null ? <circle className="chart-point-out" cx="380" cy={200 - (outgoing[0] / max) * 180} r="5" /> : null}
        </> : null}
      </svg>
      {hasUnavailable ? <p className="chart-warning">Некоторые значения недоступны; они не заменены нулём.</p> : null}
      <details className="chart-data">
        <summary>Таблица данных</summary>
        <div className="table-wrapper" tabIndex={0} role="region" aria-label={`Данные: ${title}`}>
          <table className="ledger-table chart-table">
            <caption>Данные {mode === 'bytes' ? 'входящего и исходящего трафика' : 'скорости входящего и исходящего трафика'}</caption>
            <thead><tr><th scope="col">Интервал</th><th scope="col">Входящий</th><th scope="col">Исходящий</th></tr></thead>
            <tbody>{points.map((point, index) => <tr key={`${point.timestamp}-${index}`}><th scope="row">{formatUtc(point.timestamp)}</th><td data-label="Входящий">{format(incoming[index])}</td><td data-label="Исходящий">{format(outgoing[index])}</td></tr>)}</tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
