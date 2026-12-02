import { useId } from 'react';
import type { MetricsBucket } from '../api/types';
import { formatBytes, formatRate, formatUtc, isSafeCounter } from '../format';

type MetricMode = 'bytes' | 'rates';

interface ChartGeometry {
  times: Array<number | null>;
  positions: Array<number | null>;
}

function chartGeometry(points: MetricsBucket[]): ChartGeometry {
  const times = points.map((point) => {
    const timestamp = Date.parse(point.timestamp);
    return Number.isFinite(timestamp) ? timestamp : null;
  });
  const validTimes = times.filter((time): time is number => time !== null);
  const start = validTimes.length > 0 ? Math.min(...validTimes) : 0;
  const end = validTimes.length > 0 ? Math.max(...validTimes) : 0;
  const centered = validTimes.length === 1 || start === end;
  const positions = times.map((time) => {
    if (time === null) return null;
    if (centered) return 380;
    return 40 + ((time - start) / (end - start)) * 680;
  });
  return { times, positions };
}

function linePath(
  values: Array<number | null>,
  geometry: ChartGeometry,
  max: number,
  bucketSeconds: number,
): string {
  const bucketMilliseconds = isSafeCounter(bucketSeconds) && bucketSeconds > 0 ? bucketSeconds * 1000 : null;
  let path = '';
  let previousTime: number | null = null;
  values.forEach((value, index) => {
    const time = geometry.times[index];
    const x = geometry.positions[index];
    if (value === null || time === null || x === null) {
      previousTime = null;
      return;
    }
    const adjacent = previousTime !== null &&
      time > previousTime &&
      bucketMilliseconds !== null &&
      Number.isSafeInteger(bucketMilliseconds) &&
      time - previousTime <= bucketMilliseconds;
    const y = 200 - (value / max) * 180;
    path += `${adjacent ? 'L' : 'M'}${x.toFixed(2)},${y.toFixed(2)} `;
    previousTime = time;
  });
  return path.trim();
}

export function MetricChart({ points, mode, title, bucketSeconds }: {
  points: MetricsBucket[];
  mode: MetricMode;
  title: string;
  bucketSeconds: number;
}) {
  const descriptionId = useId();
  const geometry = chartGeometry(points);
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
  const hasUnavailable = geometry.times.some((time) => time === null) || incoming.some((value) => value === null) || outgoing.some((value) => value === null);

  return (
    <figure className="metric-figure">
      <figcaption>{title}</figcaption>
      <div className="chart-legend" aria-hidden="true"><span className="legend-in">Входящий</span><span className="legend-out">Исходящий</span></div>
      <svg className="metric-chart" viewBox="0 0 760 240" role="img" aria-label={title} aria-describedby={descriptionId}>
        <title>{title}</title>
        <desc id={descriptionId}>{points.length} завершённых интервалов. Точные значения доступны в семантической таблице ниже.</desc>
        <line className="chart-axis" x1="40" y1="200" x2="720" y2="200" />
        <path className="chart-line chart-line-in" d={linePath(incoming, geometry, max, bucketSeconds)} />
        <path className="chart-line chart-line-out" d={linePath(outgoing, geometry, max, bucketSeconds)} />
        {points.map((_, index) => {
          const x = geometry.positions[index];
          if (x === null) return null;
          return <g key={`${points[index].timestamp}-${index}`}>
            {incoming[index] !== null ? <circle className="chart-point-in" cx={x} cy={200 - (incoming[index] / max) * 180} r="5" /> : null}
            {outgoing[index] !== null ? <circle className="chart-point-out" cx={x} cy={200 - (outgoing[index] / max) * 180} r="5" /> : null}
          </g>;
        })}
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
