import { useEffect, useRef, useState } from 'react';
import { ApiError, apiClient } from '../api/client';
import type { MaintenanceApiStatus, MaintenanceOperationKind } from '../api/types';
import { ConfirmDialog } from '../components/confirm-dialog';
import { errorMessage } from '../format';
import { BackupPanel } from './backup-panel';

const stateLabels = {
  healthy: 'Штатное состояние',
  update_available: 'Доступно обновление',
  applying: 'Операция выполняется',
  failed: 'Ошибка операции',
} as const;

function maintenanceError(cause: unknown): string {
  if (cause instanceof ApiError) {
    if (cause.code === 'maintenance_not_received') return 'Помощник не получил операцию; поздний запрос заблокирован. Это не успешное обновление.';
    if (cause.code === 'maintenance_recovery_required') return 'Требуется восстановление обслуживания: результат неизвестен, новые изменения заблокированы.';
    if (cause.code === 'maintenance_unavailable' || cause.code === 'maintenance_unsupported_platform' || cause.code === 'maintenance_timeout') return 'Помощник обслуживания недоступен. Операция не считается выполненной.';
    if (cause.code === 'restart_required') return 'Требуется полный перезапуск после восстановления; текущее состояние не считается подтверждённым.';
  }
  return errorMessage(cause);
}

export function MaintenancePage({
  csrf,
  restartRequired: sharedRestartRequired = false,
  onRestartRequired = () => {},
}: {
  csrf: string;
  restartRequired?: boolean;
  onRestartRequired?: () => void;
}) {
  const [data, setData] = useState<MaintenanceApiStatus | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [pending, setPending] = useState('');
  const [confirmation, setConfirmation] = useState<MaintenanceOperationKind | null>(null);
  const [localRestartRequired, setLocalRestartRequired] = useState(false);
  const restartRequired = localRestartRequired || sharedRestartRequired;
  const operation = useRef(0);

  useEffect(() => {
    const identity = ++operation.current;
    apiClient<MaintenanceApiStatus>('/api/v1/maintenance/status')
      .then((result) => {
        if (identity === operation.current) {
          setData(result);
          setError('');
        }
      })
      .catch((cause: unknown) => {
        if (identity === operation.current) setError(maintenanceError(cause));
      })
      .finally(() => {
        if (identity === operation.current) setLoading(false);
      });
    return () => {
      operation.current += 1;
    };
  }, []);

  const run = async (kind: 'status' | 'check-update' | MaintenanceOperationKind | 'reconcile', operationId?: string) => {
    const identity = ++operation.current;
    setPending(kind);
    setError('');
    const path = kind === 'status' || kind === 'check-update'
      ? `/api/v1/maintenance/${kind}`
      : kind === 'reconcile'
        ? '/api/v1/maintenance/reconcile'
        : `/api/v1/maintenance/${kind === 'apply_update' ? 'apply-update' : 'rollback'}`;
    try {
      const result = await apiClient<MaintenanceApiStatus>(path, {
        method: kind === 'status' || kind === 'check-update' ? 'GET' : 'POST',
        csrf: kind === 'status' || kind === 'check-update' ? undefined : csrf,
        body: kind === 'status' || kind === 'check-update'
          ? undefined
          : kind === 'reconcile'
            ? { operation_id: operationId }
            : {},
      });
      if (identity === operation.current) setData(result);
    } catch (cause) {
      if (identity === operation.current) setError(maintenanceError(cause));
    } finally {
      if (identity === operation.current) setPending('');
    }
  };

  const receipt = data?.receipt;
  const mutationsBlocked = !data || data.recovery.required || restartRequired || Boolean(pending);

  return (
    <>
      <p className="page-kicker">Эксплуатация и восстановление</p>
      <h1 id="content" tabIndex={-1}>Обслуживание</h1>
      <div className="release-status">
        <strong>Публичная бета; независимый аудит не завершён.</strong>
        <p>Стабильный выпуск не заявлен и не представлен как проверенный или доступный. Недоступность помощника не является ни аудитом, ни успешным обновлением.</p>
      </div>
      {error ? <div className="form-summary" role="alert">{error}</div> : null}
      {restartRequired ? (
        <div className="secret-warning" role="status">Восстановление завершено. Статус ниже относится к состоянию до восстановления; требуется полный перезапуск, свежий API probe и новый вход.</div>
      ) : null}
      <section className="maintenance-status" aria-labelledby="maintenance-status-title">
        <h2 id="maintenance-status-title">Состояние и типизированные операции</h2>
        {loading && !data ? <p className="loading-state">Запрос состояния помощника…</p> : null}
        {data ? (
          <dl className="maintenance-facts">
            <div><dt>Состояние</dt><dd>{stateLabels[data.state] ?? 'Неизвестное состояние'}</dd></div>
            <div><dt>Текущая версия</dt><dd>{data.current_version ?? 'Недоступно'}</dd></div>
            <div><dt>Доступная версия</dt><dd>{data.available_version ?? 'Нет подтверждённого обновления'}</dd></div>
          </dl>
        ) : null}
        {receipt ? (
          <div className="receipt-ledger">
            <h3>Квитанция операции</h3>
            <p>Операция: <span className="identifier">{receipt.operation_id}</span></p>
            <p>Тип: {receipt.operation}; Квитанция: {receipt.outcome}</p>
            {receipt.outcome === 'accepted' ? <p className="status-warning" role="status">Результат ещё не подтверждён. Accepted не означает успешное обновление.</p> : null}
            {receipt.outcome === 'not_received' ? <p className="status-warning">Операция не получена; это не успех.</p> : null}
          </div>
        ) : null}
        <div className="management-actions">
          <button className="secondary-button" type="button" disabled={Boolean(pending) || restartRequired} onClick={() => void run('status')}>Обновить состояние</button>
          <button className="secondary-button" type="button" disabled={!data || Boolean(pending) || restartRequired} onClick={() => void run('check-update')}>Проверить обновления</button>
          <button className="primary-button" type="button" disabled={mutationsBlocked} onClick={() => setConfirmation('apply_update')}>Применить обновление</button>
          <button className="danger-button" type="button" disabled={mutationsBlocked} onClick={() => setConfirmation('rollback')}>Откатить обновление</button>
        </div>
        {pending ? <progress className="operation-progress" aria-label={`Операция ${pending}`} /> : null}
      </section>

      {data?.recovery.required ? (
        <section className="recovery-panel" aria-labelledby="maintenance-recovery-title">
          <h2 id="maintenance-recovery-title">Требуется восстановление обслуживания</h2>
          <p className="secret-warning">Неизвестный результат нельзя считать успехом. Apply и rollback заблокированы; согласуйте конкретную операцию по её UUID.</p>
          <ul className="recovery-list">
            {data.recovery.operations.map((item) => (
              <li key={item.operation_id}>
                <span><span className="identifier">{item.operation_id}</span> — {item.operation}, {item.state}</span>
                <button className="secondary-button" type="button" disabled={Boolean(pending) || restartRequired} onClick={() => void run('reconcile', item.operation_id)}>Согласовать {item.operation_id}</button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <BackupPanel
        csrf={csrf}
        onRestartRequired={() => {
          setLocalRestartRequired(true);
          onRestartRequired();
        }}
      />
      {confirmation === 'apply_update' ? (
        <ConfirmDialog
          title="Применить обновление?"
          description="Обновление изменяет узел, а результат может быть неизвестен при потере связи. Accepted не является успешным завершением; при неопределённости потребуется exact reconcile."
          confirmLabel="Подтвердить обновление"
          onClose={() => setConfirmation(null)}
          onConfirm={() => run('apply_update')}
        />
      ) : null}
      {confirmation === 'rollback' ? (
        <ConfirmDialog
          title="Откатить обновление?"
          description="Откат изменяет исполняемый выпуск и может прервать доступность. При обрыве сохраняется неопределённость; не считайте операцию успешной без точной квитанции."
          confirmLabel="Подтвердить откат"
          onClose={() => setConfirmation(null)}
          onConfirm={() => run('rollback')}
        />
      ) : null}
    </>
  );
}
