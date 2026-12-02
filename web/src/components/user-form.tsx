import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import type { User, UserInput } from '../api/types';
import { errorMessage, isSafeCounter } from '../format';

const units = [
  ['B', 'Б', 1n],
  ['KiB', 'КиБ', 1024n],
  ['MiB', 'МиБ', 1024n ** 2n],
  ['GiB', 'ГиБ', 1024n ** 3n],
  ['TiB', 'ТиБ', 1024n ** 4n],
] as const;

function initialQuota(value: number | null | undefined) {
  if (!isSafeCounter(value)) return { amount: '', unit: 'GiB' };
  for (const [unit, , multiplier] of [...units].reverse()) {
    if (multiplier > 1n && BigInt(value) % multiplier === 0n) {
      return { amount: String(BigInt(value) / multiplier), unit };
    }
  }
  return { amount: String(value), unit: 'B' };
}

interface UserFormProps {
  initial?: User;
  submitLabel: string;
  onSubmit: (input: UserInput) => Promise<void>;
  onCancel?: () => void;
}

export function UserForm({ initial, submitLabel, onSubmit, onCancel }: UserFormProps) {
  const id = useId();
  const operation = useRef(0);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const quota = initialQuota(initial?.quota_bytes);

  useEffect(() => () => {
    operation.current += 1;
  }, []);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = String(data.get('name') ?? '').trim();
    const expiry = String(data.get('expires_at') ?? '');
    const quotaAmount = String(data.get('quota_amount') ?? '').trim();
    const quotaUnit = String(data.get('quota_unit') ?? 'GiB');
    const maxSessions = Number(data.get('max_sessions'));
    let quotaBytes: number | null = null;

    if (!name || name.length > 200) {
      setError('Имя должно содержать от 1 до 200 символов.');
      const nameField = form.elements.namedItem('name');
      if (nameField instanceof HTMLElement) nameField.focus();
      return;
    }
    if (quotaAmount) {
      try {
        const multiplier = units.find(([unit]) => unit === quotaUnit)?.[2] ?? 1n;
        const bytes = BigInt(quotaAmount) * multiplier;
        if (bytes > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('unsafe');
        quotaBytes = Number(bytes);
      } catch {
        setError(`Квота должна быть целым числом не больше ${Number.MAX_SAFE_INTEGER} Б с учётом единицы.`);
        const field = form.elements.namedItem('quota_amount');
        if (field instanceof HTMLElement) field.focus();
        return;
      }
    }
    if (!Number.isSafeInteger(maxSessions) || maxSessions < 1 || maxSessions > 4_294_967_295) {
      setError('Лимит сессий должен быть целым числом от 1 до 4294967295.');
      const field = form.elements.namedItem('max_sessions');
      if (field instanceof HTMLElement) field.focus();
      return;
    }
    const expiresAt = expiry ? new Date(`${expiry}:00Z`) : null;
    if (expiresAt && !Number.isFinite(expiresAt.getTime())) {
      setError('Укажите корректный срок действия в UTC.');
      const field = form.elements.namedItem('expires_at');
      if (field instanceof HTMLElement) field.focus();
      return;
    }

    const identity = ++operation.current;
    setPending(true);
    setError('');
    try {
      await onSubmit({
        name,
        expires_at: expiresAt?.toISOString() ?? null,
        quota_bytes: quotaBytes,
        max_sessions: maxSessions,
      });
    } catch (cause) {
      if (identity === operation.current) setError(errorMessage(cause));
    } finally {
      if (identity === operation.current) setPending(false);
    }
  };

  return (
    <form
      className="user-form"
      onSubmit={submit}
      aria-label="Параметры пользователя"
      onBlur={(event) => {
        const field = event.target;
        if ((field instanceof HTMLInputElement || field instanceof HTMLSelectElement || field instanceof HTMLTextAreaElement) && !field.validity.valid) {
          field.setAttribute('aria-invalid', 'true');
          field.reportValidity();
        }
      }}
      onInput={(event) => {
        const field = event.target;
        if ((field instanceof HTMLInputElement || field instanceof HTMLSelectElement || field instanceof HTMLTextAreaElement) && field.validity.valid) {
          field.removeAttribute('aria-invalid');
        }
      }}
      onInvalidCapture={(event) => {
        if (event.target instanceof HTMLElement) event.target.setAttribute('aria-invalid', 'true');
      }}
    >
      {error ? <p className="form-summary" role="alert">{error}</p> : null}
      <div className="field">
        <label htmlFor={`${id}-name`}>Имя</label>
        <p className="field-help" id={`${id}-name-help`}>От 1 до 200 символов; международные имена сохраняются как текст.</p>
        <input
          id={`${id}-name`}
          name="name"
          type="text"
          required
          minLength={1}
          maxLength={200}
          defaultValue={initial?.name ?? ''}
          aria-describedby={`${id}-name-help`}
          autoComplete="off"
        />
      </div>
      <div className="field">
        <label htmlFor={`${id}-expiry`}>Срок действия (UTC)</label>
        <p className="field-help" id={`${id}-expiry-help`}>Необязательно. Значение интерпретируется и сохраняется в UTC.</p>
        <input
          id={`${id}-expiry`}
          name="expires_at"
          type="datetime-local"
          defaultValue={initial?.expires_at && Number.isFinite(Date.parse(initial.expires_at)) ? new Date(initial.expires_at).toISOString().slice(0, 16) : ''}
          aria-describedby={`${id}-expiry-help`}
        />
      </div>
      <fieldset className="quota-fields">
        <legend>Общая квота</legend>
        <p className="field-help">Необязательно. Расход суммируется по всем профилям и не сбрасывается при редактировании.</p>
        <div className="field">
          <label htmlFor={`${id}-quota`}>Квота</label>
          <input
            id={`${id}-quota`}
            name="quota_amount"
            type="text"
            inputMode="numeric"
            pattern="[0-9]+"
            defaultValue={quota.amount}
            aria-describedby={`${id}-quota-help`}
          />
          <p className="field-help" id={`${id}-quota-help`}>Пустое поле означает отсутствие лимита.</p>
        </div>
        <div className="field">
          <label htmlFor={`${id}-unit`}>Единица квоты</label>
          <select id={`${id}-unit`} name="quota_unit" defaultValue={quota.unit}>
            {units.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </div>
      </fieldset>
      <div className="field">
        <label htmlFor={`${id}-sessions`}>Максимум одновременных сессий</label>
        <p className="field-help" id={`${id}-sessions-help`}>От 1 до 4294967295; лимит общий для всех профилей.</p>
        <input
          id={`${id}-sessions`}
          name="max_sessions"
          type="number"
          required
          min={1}
          max={4_294_967_295}
          step={1}
          defaultValue={isSafeCounter(initial?.max_sessions) && initial.max_sessions > 0 ? initial.max_sessions : 1}
          aria-describedby={`${id}-sessions-help`}
        />
      </div>
      <div className="form-actions">
        {(onCancel || initial) ? (
          <button
            className="secondary-button"
            type="button"
            onClick={(event) => {
              if (onCancel) onCancel();
              else event.currentTarget.closest('dialog')?.close();
            }}
          >
            Отмена
          </button>
        ) : (
          <button className="secondary-button" type="button" onClick={(event) => event.currentTarget.closest('dialog')?.close()}>Отмена</button>
        )}
        <button className="primary-button" type="submit" disabled={pending}>{pending ? 'Сохранение…' : submitLabel}</button>
      </div>
    </form>
  );
}
