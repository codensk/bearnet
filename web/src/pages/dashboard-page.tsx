import { MetricChart } from '../components/metric-chart';
import { TransportChart } from '../components/transport-chart';
import { bucketLag, formatBytes, formatCount, formatPercent, formatRate } from '../format';
import { useMetricResources } from '../metrics-data';

export function DashboardPage() {
  const resources = useMetricResources('1h', false);
  const { summary, series } = resources;

  return (
    <>
      <p className="page-kicker">Узел управления</p>
      <h1 id="content" tabIndex={-1}>Обзор узла</h1>
      <p className="page-intro">Фактические сессии и агрегированный трафик без истории адресов, назначений или DNS.</p>
      {resources.summaryError ? <div className="form-summary" role="alert"><p>{resources.summaryError}</p><button className="secondary-button" type="button" onClick={resources.retry}>Повторить загрузку</button></div> : null}
      {resources.summaryLoading ? <p>Загрузка сводки…</p> : null}
      {summary ? (
        <>
          <section className="session-hero" aria-label="Активные сессии">
            <span>Активные сессии</span>
            <strong className="numeric">{formatCount(summary.active_sessions)}</strong>
            <small>по всем пользователям и профилям</small>
          </section>
          <section className="dashboard-facts" aria-labelledby="current-rates-heading">
            <div><h2 id="current-rates-heading">Средняя скорость за 1 час</h2><dl className="rate-pair"><div><dt>Входящая</dt><dd>{formatRate(summary.bits_per_second_in)}</dd></div><div><dt>Исходящая</dt><dd>{formatRate(summary.bits_per_second_out)}</dd></div></dl></div>
            <div><h2>Состояние узла</h2><dl className="host-facts"><div><dt>CPU</dt><dd>{formatPercent(summary.cpu_percent)}</dd></div><div><dt>RAM</dt><dd>{formatBytes(summary.memory_bytes)}</dd></div><div><dt>Ошибки handshake</dt><dd>{formatCount(summary.handshake_errors)}</dd></div><div><dt>Reconnect</dt><dd>{formatCount(summary.reconnects)}</dd></div></dl></div>
          </section>
          <TransportChart summary={summary} />
        </>
      ) : null}
      <section className="chart-section" aria-labelledby="dashboard-chart-heading">
        <h2 id="dashboard-chart-heading">Трафик за 1 час</h2>
        {resources.seriesError ? <div className="form-summary" role="alert">{resources.seriesError}</div> : null}
        {resources.seriesLoading ? <p>Загрузка графика…</p> : null}
        {series ? <>
          <p className="bucket-disclosure">График содержит только завершённые интервалы и может отставать на один интервал (до {bucketLag(series.bucket_seconds)}). Сводка использует текущие данные.</p>
          {series.points.length === 0 ? <p className="empty-state">За выбранный диапазон нет завершённых интервалов</p> : <MetricChart title="Входящий и исходящий трафик" points={series.points} mode="bytes" bucketSeconds={series.bucket_seconds} />}
        </> : null}
      </section>
    </>
  );
}
