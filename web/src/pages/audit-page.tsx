import { useEffect, useState } from 'react';
import { apiClient } from '../api/client';
import type { AuditPage as AuditData } from '../api/types';
import { errorMessage, formatCount, formatUtc } from '../format';

const pageSize = 100;

function metadata(event: AuditData['events'][number]): string {
  const parts: string[] = [];
  const revision = event.metadata.revision;
  if (typeof revision === 'number' && Number.isSafeInteger(revision) && revision >= 0) {
    parts.push(`Ревизия: ${revision}`);
  }
  const changed = event.metadata.changed_fields;
  if (Array.isArray(changed)) {
    const fields = changed.filter((field): field is string => typeof field === 'string' && field.length <= 64).slice(0, 16);
    if (fields.length) parts.push(`Поля: ${fields.join(', ')}`);
  }
  return parts.join('; ') || '—';
}

export function AuditPage() {
  const [data, setData] = useState<AuditData | null>(null);
  const [pageNumber, setPageNumber] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    apiClient<AuditData>(`/api/v1/audit?page=${pageNumber}&page_size=${pageSize}`)
      .then((result) => {
        if (active) setData(result);
      })
      .catch((cause: unknown) => {
        if (active) setError(errorMessage(cause));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [pageNumber, reload]);

  const totalPages = data && Number.isSafeInteger(data.total) && data.total >= 0
    ? Math.max(1, Math.ceil(data.total / pageSize))
    : 1;

  return (
    <>
      <p className="page-kicker">Действия администратора</p>
      <h1 id="content" tabIndex={-1}>Аудит</h1>
      <p className="page-intro">Только UTC, участник, действие, UUID сущности и разрешённые метаданные. Сетевые адреса, тела запросов и секреты не отображаются.</p>
      {error ? (
        <div className="form-summary" role="alert">
          <p>{error}</p>
          <button className="secondary-button" type="button" onClick={() => setReload((value) => value + 1)}>Повторить загрузку</button>
        </div>
      ) : null}
      {loading && !data ? <p className="loading-state">Загрузка журнала аудита…</p> : null}
      {data ? (
        <section className="ledger-section" aria-label="События аудита">
          <div className="list-meta">
            <span>Всего: {formatCount(data.total)}</span>
            {loading ? <span>Обновление…</span> : null}
          </div>
          {data.events.length === 0 ? (
            <p className="empty-state">{data.total === 0 ? 'Событий аудита пока нет' : 'На этой странице событий нет'}</p>
          ) : (
            <div className="table-wrapper" tabIndex={0} role="region" aria-label="Журнал аудита">
              <table className="ledger-table audit-table">
                <caption>Журнал аудита</caption>
                <thead><tr><th scope="col">Время (UTC)</th><th scope="col">Участник</th><th scope="col">Действие</th><th scope="col">UUID сущности</th><th scope="col">Метаданные</th></tr></thead>
                <tbody>
                  {data.events.map((event) => (
                    <tr key={event.id}>
                      <th scope="row"><time dateTime={event.created_at}>{formatUtc(event.created_at)}</time></th>
                      <td data-label="Участник"><span className="wrapped-name" dir="auto">{event.actor}</span></td>
                      <td data-label="Действие"><span className="identifier">{event.action}</span></td>
                      <td data-label="UUID сущности">{event.entity_id ? <span className="identifier">{event.entity_id}</span> : '—'}</td>
                      <td data-label="Метаданные">{metadata(event)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <nav className="pagination" aria-label="Страницы аудита">
            <button className="secondary-button" type="button" disabled={pageNumber <= 1} onClick={() => setPageNumber((value) => Math.max(1, value - 1))}>Назад</button>
            <span>Страница {pageNumber} из {totalPages}</span>
            <button className="secondary-button" type="button" disabled={pageNumber >= totalPages} onClick={() => setPageNumber((value) => value + 1)}>Вперёд</button>
          </nav>
        </section>
      ) : null}
    </>
  );
}
