import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { LoginPage } from './login-page';

const session = {
  username: 'Admin',
  csrf_token: 'login-csrf',
  expires_at: '2026-12-02T20:00:00Z',
};

function loginResponse(status = 200): Response {
  return new Response(status === 200 ? JSON.stringify(session) : JSON.stringify({ error: 'authentication failed' }), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function fillCredentials(username = 'Admin', password = 'correct-password', totp = '012345') {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), username);
  await user.type(screen.getByLabelText('Пароль', { exact: false }), password);
  await user.type(screen.getByLabelText('Код из приложения', { exact: false }), totp);
  return user;
}

describe('LoginPage', () => {
  it('exposes stable password-manager fields and an accessible show-password toggle', async () => {
    const user = userEvent.setup();
    render(<LoginPage onAuthenticated={vi.fn()} />);

    const username = screen.getByLabelText('Имя пользователя', { exact: false });
    const password = screen.getByLabelText('Пароль', { exact: false });
    const totp = screen.getByLabelText('Код из приложения', { exact: false });
    expect(username).toMatchObject({ id: 'login-username', name: 'username', type: 'text' });
    expect(username).toHaveAttribute('autocomplete', 'username');
    expect(username).toHaveAttribute('autocapitalize', 'none');
    expect(username).toHaveAttribute('spellcheck', 'false');
    expect(password).toMatchObject({ id: 'login-password', name: 'password', type: 'password' });
    expect(password).toHaveAttribute('autocomplete', 'current-password');
    expect(totp).toMatchObject({ id: 'login-totp', name: 'totp', type: 'text' });
    expect(totp).toHaveAttribute('inputmode', 'numeric');
    expect(totp).toHaveAttribute('autocomplete', 'one-time-code');
    expect(totp).toHaveAttribute('pattern', '[0-9]{6}');
    expect(totp).toHaveAttribute('maxlength', '6');

    const toggle = screen.getByRole('button', { name: 'Показать пароль' });
    expect(toggle).toHaveAttribute('type', 'button');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    await user.click(toggle);
    expect(password).toHaveAttribute('type', 'text');
    expect(screen.getByRole('button', { name: 'Скрыть пароль' })).toHaveAttribute('aria-pressed', 'true');

    await user.click(password);
    await user.paste('pasted-password');
    expect(password).toHaveValue('pasted-password');
  });

  it('requires TOTP before submitting and focuses the missing field', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<LoginPage onAuthenticated={vi.fn()} />);
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.type(screen.getByLabelText('Пароль', { exact: false }), 'correct-password');

    await user.click(screen.getByRole('button', { name: 'Войти' }));

    expect(await screen.findByText('Введите код из приложения.')).toBeVisible();
    expect(screen.getByLabelText('Код из приложения', { exact: false })).toHaveFocus();
    expect(screen.getByLabelText('Код из приложения', { exact: false })).toHaveAttribute('aria-invalid', 'true');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'Войти' })).toBeEnabled();
  });

  it('rejects a malformed TOTP without coercing it to a number', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
    render(<LoginPage onAuthenticated={vi.fn()} />);
    const user = await fillCredentials('Admin', 'correct-password', '12345a');

    await user.click(screen.getByRole('button', { name: 'Войти' }));
    expect(await screen.findByText('Код должен состоять ровно из 6 цифр.')).toBeVisible();
    expect(screen.getByLabelText('Код из приложения', { exact: false })).toHaveValue('12345a');
    expect(screen.getByLabelText('Код из приложения', { exact: false })).toHaveFocus();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('preserves a leading zero in the submitted TOTP and writes no Web Storage secrets', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(loginResponse());
    vi.stubGlobal('fetch', fetchMock);
    const onAuthenticated = vi.fn();
    render(<LoginPage onAuthenticated={onAuthenticated} />);
    const user = await fillCredentials();

    await user.click(screen.getByRole('button', { name: 'Войти' }));

    await waitFor(() => expect(onAuthenticated).toHaveBeenCalledWith(session));
    const [, init] = fetchMock.mock.calls[0];
    expect(JSON.parse(String(init?.body))).toEqual({
      username: 'Admin',
      password: 'correct-password',
      totp: '012345',
    });
    expect(setItem).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('uses one generic invalid-credentials message and clears password and code', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(loginResponse(401)));
    render(<LoginPage onAuthenticated={vi.fn()} />);
    const user = await fillCredentials('Admin', 'wrong-password', '123456');

    await user.click(screen.getByRole('button', { name: 'Войти' }));

    const error = await screen.findByRole('alert');
    expect(error).toHaveTextContent('Не удалось войти. Проверьте имя пользователя, пароль и код.');
    expect(error).not.toHaveTextContent('password');
    expect(error).toHaveFocus();
    expect(screen.getByLabelText('Имя пользователя', { exact: false })).toHaveValue('Admin');
    expect(screen.getByLabelText('Пароль', { exact: false })).toHaveValue('');
    expect(screen.getByLabelText('Код из приложения', { exact: false })).toHaveValue('');
  });

  it('guards double-submit in logic and disables the button only during a valid request', async () => {
    let resolveResponse: ((response: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => { resolveResponse = resolve; });
    const fetchMock = vi.fn<typeof fetch>().mockReturnValue(pending);
    vi.stubGlobal('fetch', fetchMock);
    render(<LoginPage onAuthenticated={vi.fn()} />);
    const user = await fillCredentials();
    const form = screen.getByRole('button', { name: 'Войти' }).closest('form');
    expect(form).not.toBeNull();

    await user.click(screen.getByRole('button', { name: 'Войти' }));
    expect(screen.getByRole('button', { name: 'Вход…' })).toBeDisabled();
    form?.dispatchEvent(new SubmitEvent('submit', { bubbles: true, cancelable: true }));
    expect(fetchMock).toHaveBeenCalledOnce();

    resolveResponse?.(loginResponse());
    await waitFor(() => expect(screen.getByRole('button', { name: 'Войти' })).toBeEnabled());
    expect(fetchMock).toHaveBeenCalledOnce();
  });
});
