import { useState } from 'react';
import type { MetricRange } from '../api/types';
import { MetricChart } from '../components/metric-chart';
import { TransportChart } from '../components/transport-chart';
import { bucketLag, formatBytes, formatCount, formatPercent, formatRate, formatUtc, isValidTimestamp, transportLabel } from '../format';
import { useMetricResources } from '../metrics-data';

const ranges: Array<[MetricRange, string]> = [['1h', '1 час'], ['24h', '24 часа'], ['7d', '7 дней'], ['30d', '30 дней']];

export function MetricsPage() {
  const [range, setRange] = useState<MetricRange>('1h');
  const resources = useMetricResources(range, true);
  const { summary, series, history } = resources;

  return (
    <>
      <p className="page-kicker">Агрегаты без содержимого трафика</p>
      <h1 id="content" tabIndex={-1}>Метрики</h1>
      <p className="page-intro">Объёмы в байтах (IEC), скорость в битах/с (SI), время в UTC. Пустые интервалы не заменяются выдуманными нулевыми точками.</p>
      <div className="range-selector" role="group" aria-label="Диапазон метрик">
        {ranges.map(([value, label]) => <button key={value} className="secondary-button" type="button" aria-pressed={range === value} onClick={() => setRange(value)}>{label}</button>)}
      </div>
      {resources.summaryError ? <div className="form-summary" role="alert"><p>{resources.summaryError}</p><button className="secondary-button" type="button" onClick={resources.retry}>Повторить загрузку</button></div> : null}
      {resources.summaryLoading ? <p>Загрузка сводки…</p> : null}
      {summary ? (
        <section className="metrics-summary" aria-labelledby="summary-heading">
          <h2 id="summary-heading">Сводка за {ranges.find(([value]) => value === range)?.[1]}</h2>
          <dl className="metrics-facts">
            <div><dt>Активные сессии</dt><dd>{formatCount(summary.active_sessions)}</dd></div>
            <div><dt>Скорость входящего</dt><dd>{formatRate(summary.bits_per_second_in)}</dd></div>
            <div><dt>Скорость исходящего</dt><dd>{formatRate(summary.bits_per_second_out)}</dd></div>
            <div><dt>CPU</dt><dd>{formatPercent(summary.cpu_percent)}</dd></div>
            <div><dt>RAM</dt><dd>{formatBytes(summary.memory_bytes)}</dd></div>
            <div><dt>Reconnect</dt><dd>{formatCount(summary.reconnects)}</dd></div>
            <div><dt>Ошибки handshake</dt><dd>{formatCount(summary.handshake_errors)}</dd></div>
          </dl>
          <TransportChart summary={summary} />
        </section>
      ) : null}
      <section className="chart-section" aria-labelledby="traffic-chart-heading">
        <h2 id="traffic-chart-heading">Трафик по завершённым интервалам</h2>
        {resources.seriesError ? <div className="form-summary" role="alert"><p>{resources.seriesError}</p><button className="secondary-button" type="button" onClick={resources.retry}>Повторить загрузку</button></div> : null}
        {resources.seriesLoading ? <p>Загрузка графика…</p> : null}
        {series ? <>
          <p className="bucket-disclosure">График содержит только завершённые интервалы и может отставать на один интервал (до {bucketLag(series.bucket_seconds)}). Сводка использует текущие данные.</p>
          {series.points.length === 0 ? <p className="empty-state">За выбранный диапазон нет завершённых интервалов</p> : <>
            <MetricChart title="Входящий и исходящий трафик" points={series.points} mode="bytes" bucketSeconds={series.bucket_seconds} />
            <MetricChart title="Скорость входящего и исходящего трафика" points={series.points} mode="rates" bucketSeconds={series.bucket_seconds} />
          </>}
        </> : null}
      </section>
      <section className="history-section" aria-labelledby="history-heading">
        <h2 id="history-heading">Завершённые сессии</h2>
        <p className="section-note">Сохраняются только профиль, время, транспорт, байты и категория завершения.</p>
        {resources.historyError ? <div className="form-summary" role="alert">{resources.historyError}</div> : null}
        {resources.historyLoading ? <p>Загрузка истории…</p> : null}
        {history ? history.sessions.length === 0 ? <p className="empty-state">Завершённых сессий пока нет</p> : (
          <div className="table-wrapper" tabIndex={0} role="region" aria-label="История завершённых сессий">
            <table className="ledger-table history-table">
              <caption>История завершённых сессий</caption>
              <thead><tr><th scope="col">Профиль</th><th scope="col">Начало</th><th scope="col">Конец</th><th scope="col">Транспорт</th><th scope="col">Входящие</th><th scope="col">Исходящие</th><th scope="col">Завершение</th></tr></thead>
              <tbody>{history.sessions.map((session, index) => <tr key={`${session.profile_id}-${session.started_at}-${index}`}><th scope="row"><span className="identifier" title={session.profile_id}>{session.profile_id}</span></th><td data-label="Начало">{isValidTimestamp(session.started_at) ? <time dateTime={session.started_at}>{formatUtc(session.started_at)}</time> : 'Недоступно'}</td><td data-label="Конец">{isValidTimestamp(session.ended_at) ? <time dateTime={session.ended_at}>{formatUtc(session.ended_at)}</time> : 'Недоступно'}</td><td data-label="Транспорт">{transportLabel(session.transport)}</td><td data-label="Входящие">{formatBytes(session.bytes_in)}</td><td data-label="Исходящие">{formatBytes(session.bytes_out)}</td><td data-label="Завершение">{session.termination || 'Не указано'}</td></tr>)}</tbody>
            </table>
          </div>
        ) : null}
      </section>
    </>
  );
}
