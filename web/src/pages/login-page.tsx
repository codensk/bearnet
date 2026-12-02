import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError, apiClient } from '../api/client';
import type { LoginRequest, SessionInfo } from '../api/types';
import { AuthLayout, type ControlStatus } from '../components/auth-layout';
import { PasswordField } from '../components/password-input';
import { RouterLink } from '../router';

interface LoginPageProps {
  onAuthenticated: (info: SessionInfo) => void;
  authenticate?: (request: LoginRequest) => Promise<SessionInfo>;
  controlStatus?: ControlStatus;
  initialError?: string;
  returnTo?: string;
}

function usernameError(value: string): string | undefined {
  if (!value) return 'Введите имя пользователя.';
  if (!/^[A-Za-z0-9._-]{1,64}$/.test(value)) return 'Используйте 1–64 латинские буквы, цифры, точку, подчёркивание или дефис.';
  return undefined;
}

function passwordError(value: string): string | undefined {
  return value ? undefined : 'Введите пароль.';
}

function totpError(value: string): string | undefined {
  if (!value) return 'Введите код из приложения.';
  if (!/^[0-9]{6}$/.test(value)) return 'Код должен состоять ровно из 6 цифр.';
  return undefined;
}

export function LoginPage({
  onAuthenticated,
  authenticate = (request) => apiClient<SessionInfo>('/api/v1/auth/login', { method: 'POST', body: request }),
  controlStatus = 'checking',
  initialError = '',
  returnTo = '/',
}: LoginPageProps) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totp, setTotp] = useState('');
  const [errors, setErrors] = useState<{ username?: string; password?: string; totp?: string }>({});
  const [serverError, setServerError] = useState(initialError);
  const [submitting, setSubmitting] = useState(false);
  const submitGuard = useRef(false);
  const operationRef = useRef(0);
  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const totpRef = useRef<HTMLInputElement>(null);
  const summaryRef = useRef<HTMLDivElement>(null);

  useEffect(() => () => {
    operationRef.current += 1;
  }, []);
  useEffect(() => {
    if (serverError) summaryRef.current?.focus();
  }, [serverError]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitGuard.current) return;
    const nextErrors = {
      username: usernameError(username),
      password: passwordError(password),
      totp: totpError(totp),
    };
    setErrors(nextErrors);
    setServerError('');
    if (nextErrors.username) {
      usernameRef.current?.focus();
      return;
    }
    if (nextErrors.password) {
      passwordRef.current?.focus();
      return;
    }
    if (nextErrors.totp) {
      totpRef.current?.focus();
      return;
    }

    const operation = ++operationRef.current;
    submitGuard.current = true;
    setSubmitting(true);
    try {
      const info = await authenticate({ username, password, totp });
      if (operation !== operationRef.current) return;
      setUsername('');
      setPassword('');
      setTotp('');
      onAuthenticated(info);
    } catch (error) {
      if (operation !== operationRef.current) return;
      setPassword('');
      setTotp('');
      if (error instanceof ApiError && error.code === 'rate_limited') {
        setServerError('Слишком много попыток. Повторите попытку через 15 минут.');
      } else if (error instanceof ApiError && error.code === 'network_error') {
        setServerError('Не удалось связаться со службой управления. Проверьте HTTPS-соединение.');
      } else if (error instanceof ApiError && error.code === 'invalid_response') {
        setServerError('Служба управления вернула некорректный ответ. Вход не выполнен.');
      } else {
        setServerError('Не удалось войти. Проверьте имя пользователя, пароль и код.');
      }
    } finally {
      submitGuard.current = false;
      setSubmitting(false);
    }
  };

  return (
    <AuthLayout controlStatus={controlStatus}>
      <main className="auth-panel">
        <p className="page-kicker">Защищённый доступ</p>
        <h1 id="content" tabIndex={-1}>Вход в панель</h1>
        <p className="auth-intro">Введите учётные данные администратора и текущий код из приложения для аутентификации.</p>
        {serverError ? <div className="form-summary" role="alert" tabIndex={-1} ref={summaryRef}>{serverError}</div> : null}
        <form id="login-form" aria-labelledby="content" action="/api/v1/auth/login" method="post" noValidate onSubmit={submit}>
          <div className="field">
            <label htmlFor="login-username">Имя пользователя<span className="required-mark" aria-hidden="true"> *</span></label>
            <p className="field-help" id="login-username-help">Имя, заданное при первичной настройке.</p>
            <input
              ref={usernameRef}
              id="login-username"
              name="username"
              type="text"
              value={username}
              autoComplete="username"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              enterKeyHint="next"
              required
              minLength={1}
              maxLength={64}
              pattern="[A-Za-z0-9._-]{1,64}"
              aria-describedby={`login-username-help${errors.username ? ' login-username-error' : ''}`}
              aria-invalid={errors.username ? true : undefined}
              onChange={(event) => {
                const value = event.target.value;
                setUsername(value);
                if (errors.username && !usernameError(value)) setErrors((current) => ({ ...current, username: undefined }));
              }}
              onBlur={() => setErrors((current) => ({ ...current, username: usernameError(username) }))}
            />
            {errors.username ? <p className="field-error" id="login-username-error">{errors.username}</p> : null}
          </div>
          <PasswordField
            ref={passwordRef}
            id="login-password"
            name="password"
            label="Пароль"
            value={password}
            autoComplete="current-password"
            helper="Используется только для этого входа."
            enterKeyHint="next"
            error={errors.password}
            onChange={(event) => {
              const value = event.target.value;
              setPassword(value);
              if (errors.password && !passwordError(value)) setErrors((current) => ({ ...current, password: undefined }));
            }}
            onBlur={() => setErrors((current) => ({ ...current, password: passwordError(password) }))}
          />
          <div className="field">
            <label htmlFor="login-totp">Код из приложения<span className="required-mark" aria-hidden="true"> *</span></label>
            <p className="field-help" id="login-totp-help">Шесть цифр текущего кода TOTP; ведущий ноль сохраняется.</p>
            <input
              ref={totpRef}
              id="login-totp"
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
              aria-describedby={`login-totp-help${errors.totp ? ' login-totp-error' : ''}`}
              aria-invalid={errors.totp ? true : undefined}
              onChange={(event) => {
                const value = event.target.value;
                setTotp(value);
                if (errors.totp && !totpError(value)) setErrors((current) => ({ ...current, totp: undefined }));
              }}
              onBlur={() => setErrors((current) => ({ ...current, totp: totpError(totp) }))}
            />
            {errors.totp ? <p className="field-error" id="login-totp-error">{errors.totp}</p> : null}
          </div>
          <button className="primary-button" type="submit" disabled={submitting}>
            {submitting ? 'Вход…' : 'Войти'}
          </button>
        </form>
        <p className="auth-secondary-action">Первый запуск узла? <RouterLink className="text-link" to="/bootstrap" state={{ from: returnTo }}>Первичная настройка</RouterLink></p>
      </main>
    </AuthLayout>
  );
}
