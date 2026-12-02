import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, apiClient } from '../api/client';
import type { BootstrapBegin, BootstrapConfirmRequest } from '../api/types';
import { AuthLayout, type ControlStatus } from '../components/auth-layout';
import { PasswordField } from '../components/password-input';

interface BootstrapPageProps {
  onPending: (username: string) => void;
  onComplete: () => void;
  onCancel: () => void;
  controlStatus?: ControlStatus;
}

function usernameError(value: string): string | undefined {
  if (!value) return 'Введите имя пользователя.';
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(value)) return 'Используйте 1–64 латинские буквы, цифры, точку, подчёркивание или дефис.';
  return undefined;
}

function newPasswordError(value: string): string | undefined {
  if (!value) return 'Введите новый пароль.';
  const length = new TextEncoder().encode(value).byteLength;
  if (length < 12 || length > 128) return 'Пароль должен занимать 12–128 байт в UTF-8.';
  return undefined;
}

function totpError(value: string): string | undefined {
  if (!value) return 'Введите код из приложения.';
  if (!/^[0-9]{6}$/.test(value)) return 'Код должен состоять ровно из 6 цифр.';
  return undefined;
}

export function BootstrapPage({ onPending, onComplete, onCancel, controlStatus = 'checking' }: BootstrapPageProps) {
  const [username, setUsername] = useState('');
  const [material, setMaterial] = useState<BootstrapBegin | null>(null);
  const [newPassword, setNewPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [errors, setErrors] = useState<{ username?: string; newPassword?: string; totp?: string }>({});
  const [serverError, setServerError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const submitGuard = useRef(false);
  const operationRef = useRef(0);
  const stepHeadingRef = useRef<HTMLHeadingElement>(null);
  const summaryRef = useRef<HTMLDivElement>(null);
  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);

  useEffect(() => () => {
    operationRef.current += 1;
  }, []);
  useEffect(() => {
    if (material) stepHeadingRef.current?.focus();
  }, [material]);
  useEffect(() => {
    if (serverError) summaryRef.current?.focus();
  }, [serverError]);

  const erase = () => {
    setMaterial(null);
    setNewPassword('');
    setTotp('');
    setErrors({});
    setServerError('');
  };

  const begin = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitGuard.current) return;
    const error = usernameError(username);
    setErrors({ username: error });
    setServerError('');
    if (error) {
      usernameRef.current?.focus();
      return;
    }
    const operation = ++operationRef.current;
    submitGuard.current = true;
    setSubmitting(true);
    try {
      const result = await apiClient<BootstrapBegin>('/api/v1/auth/bootstrap/begin', {
        method: 'POST',
        body: { username },
      });
      if (operation !== operationRef.current) return;
      setMaterial(result);
      onPending(result.username);
    } catch (error) {
      if (operation !== operationRef.current) return;
      if (error instanceof ApiError && error.code === 'bootstrap_unavailable') {
        setServerError('Первичная настройка сейчас недоступна: администратор активен или настройка уже начата. Прежние одноразовые данные повторно не выдаются.');
      } else if (error instanceof ApiError && error.code === 'network_error') {
        setServerError('Не удалось связаться со службой управления. Одноразовые данные не получены.');
      } else {
        setServerError('Не удалось начать настройку. Проверьте имя пользователя и состояние службы.');
      }
    } finally {
      submitGuard.current = false;
      setSubmitting(false);
    }
  };

  const confirm = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!material || submitGuard.current) return;
    const nextErrors = {
      newPassword: newPasswordError(newPassword),
      totp: totpError(totp),
    };
    setErrors(nextErrors);
    setServerError('');
    if (nextErrors.newPassword) {
      passwordRef.current?.focus();
      return;
    }
    if (nextErrors.totp) {
      totpRef.current?.focus();
      return;
    }
    const request: BootstrapConfirmRequest = {
      bootstrap_token: material.bootstrap_token,
      password: material.password,
      new_password: newPassword,
      totp,
    };
    const operation = ++operationRef.current;
    submitGuard.current = true;
    setSubmitting(true);
    try {
      await apiClient<void>('/api/v1/auth/bootstrap/confirm', { method: 'POST', body: request });
      if (operation !== operationRef.current) return;
      erase();
      onComplete();
    } catch (error) {
      if (operation !== operationRef.current) return;
      setNewPassword('');
      setTotp('');
      if (error instanceof ApiError && error.code === 'network_error') {
        setServerError('Соединение прервано. Не повторяйте запрос автоматически: проверьте состояние службы и попробуйте войти с новым паролем.');
      } else {
        setServerError('Подтверждение не выполнено. Проверьте новый пароль и актуальный код TOTP; срок одноразовых данных мог истечь.');
      }
    } finally {
      submitGuard.current = false;
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout controlStatus={controlStatus}>
      <main className="auth-panel bootstrap-panel">
        <p className="page-kicker">Однократная процедура</p>
        <h1 id="content" tabIndex={-1}>Первичная настройка</h1>
        <nav aria-label="Этапы настройки" className="setup-progress">
          <ol aria-label="Этапы настройки">
            <li aria-current={!material ? 'step' : undefined}>Учётная запись</li>
            <li aria-current={material ? 'step' : undefined}>Подтверждение</li>
          </ol>
        </nav>
        {serverError ? <div className="form-summary" role="alert" tabIndex={-1} ref={summaryRef}>{serverError}</div> : null}
        {!material ? (
          <>
            <h2 className="step-heading">Создайте администратора</h2>
            <p className="auth-intro">Служба один раз выдаст пароль и ключ TOTP. Они останутся только в этой вкладке до подтверждения или закрытия.</p>
            <form id="bootstrap-begin-form" aria-labelledby="content" action="/api/v1/auth/bootstrap/begin" method="post" noValidate onSubmit={begin}>
              <div className="field">
                <label htmlFor="bootstrap-admin-username">Имя пользователя<span className="required-mark" aria-hidden="true"> *</span></label>
                <p className="field-help" id="bootstrap-admin-username-help">1–64 латинские буквы, цифры, точка, подчёркивание или дефис.</p>
                <input
                  ref={usernameRef}
                  id="bootstrap-admin-username"
                  name="username"
                  type="text"
                  value={username}
                  autoComplete="username"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="done"
                  required
                  minLength={1}
                  maxLength={64}
                  pattern="[A-Za-z0-9._-]{1,64}"
                  aria-describedby={`bootstrap-admin-username-help${errors.username ? ' bootstrap-admin-username-error' : ''}`}
                  aria-invalid={errors.username ? true : undefined}
                  onChange={(event) => {
                    const value = event.target.value;
                    setUsername(value);
                    if (errors.username && !usernameError(value)) setErrors({ username: undefined });
                  }}
                  onBlur={() => setErrors({ username: usernameError(username) })}
                />
                {errors.username ? <p className="field-error" id="bootstrap-admin-username-error">{errors.username}</p> : null}
              </div>
              <button className="primary-button" type="submit" disabled={submitting}>
                {submitting ? 'Получение…' : 'Получить одноразовые данные'}
              </button>
            </form>
          </>
        ) : (
          <>
            <h2 className="step-heading" ref={stepHeadingRef} tabIndex={-1}>Подтвердите настройку</h2>
            <section className="secret-material" aria-labelledby="one-time-heading">
              <h3 id="one-time-heading">Сохраните одноразовые данные</h3>
              <p>Добавьте ключ в совместимое TOTP-приложение до подтверждения. После закрытия эти значения нельзя получить повторно.</p>
              <dl>
                <div><dt>Одноразовый пароль</dt><dd className="secret-value" id="bootstrap-initial-password">{material.password}</dd></div>
                <div><dt>Ключ TOTP</dt><dd className="secret-value" id="bootstrap-totp-secret">{material.totp_secret}</dd></div>
                <div><dt>URI для аутентификатора</dt><dd className="secret-value" id="bootstrap-totp-uri">{material.totp_uri}</dd></div>
                <div><dt>Действительны до</dt><dd><time dateTime={material.expires_at}>{new Date(material.expires_at).toLocaleString('ru-RU')}</time></dd></div>
              </dl>
            </section>
            <form id="bootstrap-confirm-form" aria-labelledby="one-time-heading" action="/api/v1/auth/bootstrap/confirm" method="post" noValidate onSubmit={confirm}>
              <div className="field">
                <label htmlFor="bootstrap-username">Имя пользователя</label>
                <input id="bootstrap-username" name="username" type="text" value={material.username} autoComplete="username" readOnly />
              </div>
              <PasswordField
                ref={passwordRef}
                id="bootstrap-new-password"
                name="new_password"
                label="Новый пароль"
                value={newPassword}
                autoComplete="new-password"
                helper="12–128 байт; должен отличаться от одноразового пароля."
                enterKeyHint="next"
                error={errors.newPassword}
                onChange={(event) => {
                  const value = event.target.value;
                  setNewPassword(value);
                  if (errors.newPassword && !newPasswordError(value)) setErrors((current) => ({ ...current, newPassword: undefined }));
                }}
                onBlur={() => setErrors((current) => ({ ...current, newPassword: newPasswordError(newPassword) }))}
              />
              <div className="field">
                <label htmlFor="bootstrap-totp">Код из приложения<span className="required-mark" aria-hidden="true"> *</span></label>
                <p className="field-help" id="bootstrap-totp-help">Шесть цифр кода, созданного по выданному ключу.</p>
                <input
                  ref={totpRef}
                  id="bootstrap-totp"
                  name="totp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  autoCapitalize="none"
                  autoCorrect="off"
                  spellCheck={false}
                  enterKeyHint="done"
                  required
                  pattern="[0-9]{6}"
                  maxLength={6}
                  value={totp}
                  aria-describedby={`bootstrap-totp-help${errors.totp ? ' bootstrap-totp-error' : ''}`}
                  aria-invalid={errors.totp ? true : undefined}
                  onChange={(event) => {
                    const value = event.target.value;
                    setTotp(value);
                    if (errors.totp && !totpError(value)) setErrors((current) => ({ ...current, totp: undefined }));
                  }}
                  onBlur={() => setErrors((current) => ({ ...current, totp: totpError(totp) }))}
                />
                {errors.totp ? <p className="field-error" id="bootstrap-totp-error">{errors.totp}</p> : null}
              </div>
              <button className="primary-button" type="submit" disabled={submitting}>
                {submitting ? 'Подтверждение…' : 'Завершить настройку'}
              </button>
            </form>
          </>
        )}
        <button className="close-setup" type="button" onClick={() => { operationRef.current += 1; erase(); onCancel(); }}>Закрыть настройку</button>
      </main>
    </AuthLayout>
  );
}
