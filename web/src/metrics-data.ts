import { useEffect, useState } from 'react';
import { apiClient } from './api/client';
import type { MetricRange, MetricsSummary, MetricsTimeseries, SessionHistory } from './api/types';
import { errorMessage } from './format';

export function useMetricResources(range: MetricRange, includeHistory: boolean) {
  const [reload, setReload] = useState(0);
  const [summary, setSummary] = useState<MetricsSummary | null>(null);
  const [series, setSeries] = useState<MetricsTimeseries | null>(null);
  const [history, setHistory] = useState<SessionHistory | null>(null);
  const [summaryError, setSummaryError] = useState('');
  const [seriesError, setSeriesError] = useState('');
  const [historyError, setHistoryError] = useState('');
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [seriesLoading, setSeriesLoading] = useState(true);
  const [historyLoading, setHistoryLoading] = useState(includeHistory);

  useEffect(() => {
    let active = true;
    setSummary(null);
    setSeries(null);
    setSummaryError('');
    setSeriesError('');
    setSummaryLoading(true);
    setSeriesLoading(true);
    if (includeHistory) {
      setHistory(null);
      setHistoryError('');
      setHistoryLoading(true);
    }

    apiClient<MetricsSummary>(`/api/v1/metrics/summary?range=${range}`)
      .then((result) => { if (active) setSummary(result); })
      .catch((cause: unknown) => { if (active) setSummaryError(errorMessage(cause)); })
      .finally(() => { if (active) setSummaryLoading(false); });
    apiClient<MetricsTimeseries>(`/api/v1/metrics/timeseries?range=${range}&bucket=auto`)
      .then((result) => { if (active) setSeries(result); })
      .catch((cause: unknown) => { if (active) setSeriesError(errorMessage(cause)); })
      .finally(() => { if (active) setSeriesLoading(false); });
    if (includeHistory) {
      apiClient<SessionHistory>('/api/v1/sessions?page=1&page_size=20')
        .then((result) => { if (active) setHistory(result); })
        .catch((cause: unknown) => { if (active) setHistoryError(errorMessage(cause)); })
        .finally(() => { if (active) setHistoryLoading(false); });
    }
    return () => {
      active = false;
    };
  }, [range, includeHistory, reload]);

  return {
    summary, series, history,
    summaryError, seriesError, historyError,
    summaryLoading, seriesLoading, historyLoading,
    retry: () => setReload((value) => value + 1),
  };
}
