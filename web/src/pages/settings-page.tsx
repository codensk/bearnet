import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, apiClient } from '../api/client';
import type { SettingsInput, SettingsView } from '../api/types';
import { ConfirmDialog } from '../components/confirm-dialog';
import { errorMessage } from '../format';

type FieldName = keyof SettingsInput;
type SettingsDraft = { [K in FieldName]: string };
type Errors = Partial<Record<FieldName, string>>;

const fieldLabels: Record<FieldName, string> = {
  admin_port: 'Порт панели Control',
  domain: 'Домен',
  panel_url: 'URL панели',
  vpn_url: 'Публичный HTTPS URL',
  decoy_url: 'URL decoy-сайта',
  public_udp_endpoint: 'Публичный UDP endpoint',
  direct_udp_listen: 'UDP listen',
  relay_listen: 'Relay listen',
  gateway_listen: 'Gateway listen',
  gateway_upstream: 'Gateway upstream',
  dns_servers: 'DNS-серверы',
  mtu: 'MTU',
  retention_days: 'Срок хранения (дни)',
  websocket_path: 'WebSocket-путь',
};

const fieldOrder = Object.keys(fieldLabels) as FieldName[];

function draftFrom(settings: SettingsInput): SettingsDraft {
  return {
    admin_port: String(settings.admin_port),
    domain: settings.domain,
    panel_url: settings.panel_url,
    vpn_url: settings.vpn_url,
    decoy_url: settings.decoy_url,
    public_udp_endpoint: settings.public_udp_endpoint,
    direct_udp_listen: settings.direct_udp_listen,
    relay_listen: settings.relay_listen,
    gateway_listen: settings.gateway_listen,
    gateway_upstream: settings.gateway_upstream,
    dns_servers: settings.dns_servers.join(', '),
    mtu: String(settings.mtu),
    retention_days: String(settings.retention_days),
    websocket_path: settings.websocket_path,
  };
}

function integer(value: string, minimum: number, maximum: number): number | null {
  if (!/^[0-9]+$/u.test(value)) return null;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) && parsed >= minimum && parsed <= maximum ? parsed : null;
}

function validDomain(value: string): boolean {
  return value.length <= 253 && value === value.toLowerCase() && value.split('.').length >= 2 && value.split('.').every((label) => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/u.test(label));
}

function validHttps(value: string, allowPath: boolean): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash && (allowPath || (!url.search && (url.pathname === '/' || url.pathname === '')));
  } catch {
    return false;
  }
}

function validSocket(value: string): boolean {
  const match = /^(?:\[[0-9A-Fa-f:.]+\]|[^\s:]+):([0-9]{1,5})$/u.exec(value);
  if (!match) return false;
  const port = Number(match[1]);
  return port >= 1 && port <= 65535;
}

function validIp(value: string): boolean {
  if (value.includes(':')) return /^[0-9A-Fa-f:]+$/u.test(value) && value.includes('::') || /^[0-9A-Fa-f:]+$/u.test(value);
  const parts = value.split('.');
  return parts.length === 4 && parts.every((part) => /^(0|[1-9][0-9]{0,2})$/u.test(part) && Number(part) <= 255);
}

function parseDraft(draft: SettingsDraft): { settings?: SettingsInput; errors: Errors } {
  const errors: Errors = {};
  for (const name of fieldOrder) {
    if (!draft[name].trim()) errors[name] = 'Ошибка: поле обязательно; введите значение.';
  }
  const adminPort = integer(draft.admin_port, 1024, 65535);
  if (adminPort === null) errors.admin_port = 'Ошибка: укажите целый порт от 1024 до 65535.';
  const mtu = integer(draft.mtu, 1280, 65517);
  if (mtu === null) errors.mtu = 'Ошибка: MTU должен быть от 1280 до 65517.';
  const retention = integer(draft.retention_days, 1, 3650);
  if (retention === null) errors.retention_days = 'Ошибка: срок хранения должен быть от 1 до 3650 дней.';
  if (!validDomain(draft.domain)) errors.domain = 'Ошибка: укажите DNS-домен строчными буквами, например vpn.example.';
  for (const name of ['panel_url', 'vpn_url'] as const) {
    if (!validHttps(draft[name], false)) errors[name] = 'Ошибка: укажите HTTPS URL без запроса, учётных данных и фрагмента.';
  }
  if (!validHttps(draft.decoy_url, true)) errors.decoy_url = 'Ошибка: укажите HTTPS URL decoy-сайта без учётных данных и фрагмента.';
  for (const name of ['public_udp_endpoint', 'direct_udp_listen', 'relay_listen', 'gateway_listen', 'gateway_upstream'] as const) {
    if (!validSocket(draft[name])) errors[name] = 'Ошибка: укажите адрес и ненулевой порт, например 127.0.0.1:51821.';
  }
  const dns = draft.dns_servers.split(/[\s,]+/u).map((value) => value.trim()).filter(Boolean);
  if (dns.length < 1 || dns.length > 4 || dns.some((value) => !validIp(value)) || new Set(dns).size !== dns.length) {
    errors.dns_servers = 'Ошибка: укажите от 1 до 4 уникальных IP-адресов через запятую.';
  }
  if (!draft.websocket_path.startsWith('/') || draft.websocket_path.length > 256 || /[?#]/u.test(draft.websocket_path)) {
    errors.websocket_path = 'Ошибка: путь должен начинаться с / и не содержать ? или #.';
  }
  if (Object.keys(errors).length) return { errors };
  return {
    errors,
    settings: {
      admin_port: adminPort!,
      domain: draft.domain,
      panel_url: draft.panel_url,
      vpn_url: draft.vpn_url,
      decoy_url: draft.decoy_url,
      public_udp_endpoint: draft.public_udp_endpoint,
      direct_udp_listen: draft.direct_udp_listen,
      relay_listen: draft.relay_listen,
      gateway_listen: draft.gateway_listen,
      gateway_upstream: draft.gateway_upstream,
      dns_servers: dns,
      mtu: mtu!,
      retention_days: retention!,
      websocket_path: draft.websocket_path,
    },
  };
}

function changedFields(original: SettingsInput, settings: SettingsInput): FieldName[] {
  return fieldOrder.filter((name) => {
    if (name === 'dns_servers') return original.dns_servers.join('\0') !== settings.dns_servers.join('\0');
    return original[name] !== settings[name];
  });
}

interface FieldProps {
  name: FieldName;
  hint: string;
  draft: SettingsDraft;
  errors: Errors;
  visibleErrors: Errors;
  type?: string;
  min?: number;
  max?: number;
  onChange: (name: FieldName, value: string) => void;
  onBlur: (name: FieldName) => void;
}

function SettingsField({ name, hint, draft, errors, visibleErrors, type = 'text', min, max, onChange, onBlur }: FieldProps) {
  const id = `settings-${name}`;
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const visibleError = visibleErrors[name];
  return (
    <div className="field">
      <label htmlFor={id}>{fieldLabels[name]}</label>
      <p className="field-help" id={hintId}>{hint}</p>
      <input
        id={id}
        name={name}
        type={type}
        required
        min={min}
        max={max}
        step={type === 'number' ? 1 : undefined}
        value={draft[name]}
        data-error={errorId}
        aria-invalid={visibleError ? 'true' : 'false'}
        aria-describedby={`${hintId}${visibleError ? ` ${errorId}` : ''}`}
        onChange={(event) => onChange(name, event.target.value)}
        onBlur={() => onBlur(name)}
      />
      {visibleError ? <p className="field-error" id={errorId}>{visibleError}</p> : null}
      {!visibleError && errors[name] ? <span className="visually-hidden" aria-hidden="true">{errors[name]}</span> : null}
    </div>
  );
}

export function SettingsPage({ csrf, onRestartRequired }: { csrf: string; onRestartRequired?: () => void }) {
  const [view, setView] = useState<SettingsView | null>(null);
  const [draft, setDraft] = useState<SettingsDraft | null>(null);
  const [visibleErrors, setVisibleErrors] = useState<Errors>({});
  const [loading, setLoading] = useState(true);
  const [pageError, setPageError] = useState('');
  const [status, setStatus] = useState('');
  const [conflict, setConflict] = useState(false);
  const [confirmation, setConfirmation] = useState<{ settings: SettingsInput; changed: FieldName[] } | null>(null);
  const [actionPending, setActionPending] = useState(false);
  const operation = useRef(0);
  const errors = draft ? parseDraft(draft).errors : {};

  useEffect(() => {
    const identity = ++operation.current;
    setLoading(true);
    apiClient<SettingsView>('/api/v1/settings')
      .then((result) => {
        if (identity !== operation.current) return;
        setView(result);
        setDraft(draftFrom(result.settings));
        setPageError('');
      })
      .catch((cause: unknown) => {
        if (identity === operation.current) setPageError(errorMessage(cause));
      })
      .finally(() => {
        if (identity === operation.current) setLoading(false);
      });
    return () => {
      operation.current += 1;
    };
  }, []);

  const updateField = (name: FieldName, value: string) => {
    if (!draft) return;
    const next = { ...draft, [name]: value };
    setDraft(next);
    setStatus('');
    if (visibleErrors[name]) {
      const nextError = parseDraft(next).errors[name];
      setVisibleErrors((current) => {
        const updated = { ...current };
        if (nextError) updated[name] = nextError;
        else delete updated[name];
        return updated;
      });
    }
  };

  const blurField = (name: FieldName) => {
    const error = errors[name];
    setVisibleErrors((current) => {
      const updated = { ...current };
      if (error) updated[name] = error;
      else delete updated[name];
      return updated;
    });
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!view || !draft || actionPending) return;
    const parsed = parseDraft(draft);
    if (!parsed.settings) {
      setVisibleErrors(parsed.errors);
      setPageError('Исправьте отмеченные поля; текущие значения сохранены в форме.');
      const first = fieldOrder.find((name) => parsed.errors[name]);
      setTimeout(() => document.getElementById(`settings-${first}`)?.focus(), 0);
      return;
    }
    const changed = changedFields(view.settings, parsed.settings);
    if (!changed.length) {
      setStatus('Изменений нет; запрос не отправлялся.');
      return;
    }
    setPageError('');
    setConfirmation({ settings: parsed.settings, changed });
  };

  const apply = async () => {
    if (!view || !confirmation) return;
    const identity = ++operation.current;
    try {
      const result = await apiClient<SettingsView>('/api/v1/settings', {
        method: 'PUT',
        csrf,
        body: { expected_revision: view.revision, settings: confirmation.settings },
      });
      if (identity !== operation.current) return;
      setView(result);
      setDraft(draftFrom(result.settings));
      setVisibleErrors({});
      setConflict(false);
      setPageError('');
      onRestartRequired?.();
      setStatus(result.restart_required
        ? 'Настройки сохранены. Требуется полный перезапуск; состояние Control не подтверждено.'
        : 'Служба не подтвердила обязательный перезапуск; состояние Control неизвестно.');
    } catch (cause) {
      if (identity !== operation.current) return;
      if (cause instanceof ApiError && cause.code === 'settings_conflict') {
        setConflict(true);
        setPageError('Настройки изменились в другом сеансе. Загрузите серверные значения или явно перенесите свои изменения на новую ревизию.');
      } else if (cause instanceof ApiError && cause.code === 'settings_recovery_required') {
        setPageError('Требуется восстановление настроек. Активная ревизия не заменялась этой формой.');
      } else if (cause instanceof ApiError && (cause.code === 'maintenance_unavailable' || cause.code === 'maintenance_unsupported_platform')) {
        setPageError('Помощник применения настроек недоступен. Изменения не считаются применёнными.');
      } else {
        setPageError(errorMessage(cause));
      }
      setStatus('');
    }
  };

  const loadLatest = async (rebase: boolean) => {
    if (!view || !draft) return;
    const identity = ++operation.current;
    setActionPending(true);
    setPageError('');
    try {
      const result = await apiClient<SettingsView>('/api/v1/settings');
      if (identity !== operation.current) return;
      let next = draftFrom(result.settings);
      if (rebase) {
        const parsed = parseDraft(draft);
        if (parsed.settings) {
          const changed = changedFields(view.settings, parsed.settings);
          for (const name of changed) next = { ...next, [name]: draft[name] };
        }
      }
      setView(result);
      setDraft(next);
      setVisibleErrors({});
      setConflict(false);
      setStatus(rebase ? 'Изменения перенесены на новую ревизию; подтвердите сохранение ещё раз.' : 'Загружены значения сервера; локальные изменения отброшены.');
    } catch (cause) {
      if (identity === operation.current) setPageError(errorMessage(cause));
    } finally {
      if (identity === operation.current) setActionPending(false);
    }
  };

  const field = (name: FieldName, hint: string, type = 'text', min?: number, max?: number) => draft ? (
    <SettingsField name={name} hint={hint} draft={draft} errors={errors} visibleErrors={visibleErrors} type={type} min={min} max={max} onChange={updateField} onBlur={blurField} />
  ) : null;

  return (
    <>
      <p className="page-kicker">Конфигурация узла</p>
      <h1 id="content" tabIndex={-1}>Настройки</h1>
      <p className="page-intro">Полная типизированная конфигурация. Service token сюда не входит и никогда не отображается.</p>
      {pageError ? <div className={conflict ? 'form-summary' : 'form-summary'} role="alert"><p>{pageError}</p></div> : null}
      {conflict ? (
        <div className="secret-warning recovery-actions">
          <p>Конфликт ревизий: автоматическая перезапись запрещена.</p>
          <div className="management-actions">
            <button className="secondary-button" type="button" disabled={actionPending} onClick={() => void loadLatest(false)}>Загрузить значения сервера</button>
            <button className="secondary-button" type="button" disabled={actionPending} onClick={() => void loadLatest(true)}>Перенести мои изменения на новую ревизию</button>
          </div>
        </div>
      ) : null}
      {status ? <p className="operation-status" role="status">{status}</p> : null}
      {loading && !view ? <p className="loading-state">Загрузка настроек…</p> : null}
      {!loading && !view ? <button className="secondary-button" type="button" onClick={() => window.location.reload()}>Повторить загрузку</button> : null}
      {view && draft ? (
        <form className="settings-form" aria-label="Настройки узла" noValidate onSubmit={submit}>
          <p className="section-note">Загруженная ревизия: {view.revision}</p>
          <fieldset className="settings-group">
            <legend>Публичный доступ</legend>
            {field('domain', 'DNS-имя, общее для панели и VPN; строчные буквы.')}
            {field('panel_url', 'HTTPS URL панели; порт должен соответствовать Control.')}
            {field('vpn_url', 'Публичный HTTPS endpoint VPN, без query и фрагмента.')}
            {field('decoy_url', 'HTTPS URL обычного decoy-сайта; путь разрешён.')}
            {field('public_udp_endpoint', 'Внешний IP и UDP-порт, выдаваемый в профилях.')}
          </fieldset>
          <fieldset className="settings-group">
            <legend>Внутренние слушатели</legend>
            <p className="field-help">Relay и gateway должны оставаться loopback-only; это не публичные endpoint.</p>
            {field('admin_port', 'TCP-порт Control на loopback; 1024–65535.', 'number', 1024, 65535)}
            {field('relay_listen', 'Loopback UDP listener relay.')}
            {field('gateway_listen', 'Loopback TCP listener gateway.')}
            {field('gateway_upstream', 'Должен точно указывать на relay listen.')}
          </fieldset>
          <fieldset className="settings-group">
            <legend>Туннель</legend>
            {field('direct_udp_listen', 'Фактический UDP listener; порт совпадает с публичным endpoint.')}
            {field('dns_servers', '1–4 уникальных IP-адреса через запятую; без имён хостов.')}
            {field('mtu', '1280–65517 байт; значение применяется к туннелю.', 'number', 1280, 65517)}
            {field('websocket_path', 'Секретный путь relay, начинается с /; без query и фрагмента.')}
          </fieldset>
          <fieldset className="settings-group">
            <legend>Хранение</legend>
            {field('retention_days', 'Метрики и завершённые сессии: 1–3650 дней; по умолчанию 30.', 'number', 1, 3650)}
          </fieldset>
          <button className="primary-button" type="submit" disabled={actionPending}>Сохранить настройки</button>
        </form>
      ) : null}
      {confirmation && view ? (
        <ConfirmDialog
          title="Подтвердить изменения настроек?"
          description={`Будут отправлены изменённые поля: ${confirmation.changed.map((name) => fieldLabels[name]).join(', ')}. Текущая ревизия ${view.revision}; помощник может быть недоступен, поэтому успех не предполагается заранее.`}
          confirmLabel="Подтвердить сохранение"
          onClose={() => setConfirmation(null)}
          onConfirm={apply}
        />
      ) : null}
    </>
  );
}
