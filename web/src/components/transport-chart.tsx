import type { MetricsSummary } from '../api/types';
import { formatCount, isSafeCounter } from '../format';

export function TransportChart({ summary }: { summary: MetricsSummary }) {
  const unknown = isSafeCounter(summary.active_sessions) && isSafeCounter(summary.udp_sessions) && isSafeCounter(summary.https_sessions)
    ? (() => {
      const known = summary.udp_sessions + summary.https_sessions;
      return Number.isSafeInteger(known) && known <= summary.active_sessions
        ? summary.active_sessions - known
        : null;
    })()
    : null;
  const values = [summary.udp_sessions, summary.https_sessions, unknown];
  const valid = values.filter(isSafeCounter);
  const max = Math.max(1, ...valid);
  const rows = [
    ['UDP', summary.udp_sessions],
    ['HTTPS', summary.https_sessions],
    ['Неизвестный транспорт', unknown],
  ] as const;

  return (
    <figure className="transport-figure">
      <figcaption>Распределение активных сессий по фактическому транспорту</figcaption>
      <div className="transport-bars" aria-hidden="true">
        {rows.map(([label, value]) => <div className="transport-bar" key={label}><span>{label}</span><span className="transport-track"><span className={label === 'HTTPS' ? 'transport-fill transport-fill-alt' : 'transport-fill'} style={{ inlineSize: `${isSafeCounter(value) ? (value / max) * 100 : 0}%` }} /></span></div>)}
      </div>
      <table className="transport-table">
        <caption className="visually-hidden">Активные сессии по транспорту</caption>
        <tbody>{rows.map(([label, value]) => <tr key={label}><th scope="row">{label}</th><td>{formatCount(value)}</td></tr>)}</tbody>
      </table>
      <p className="chart-summary">UDP: {formatCount(summary.udp_sessions)} · HTTPS: {formatCount(summary.https_sessions)} · Неизвестный транспорт: {formatCount(unknown)}</p>
    </figure>
  );
}
