import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { BootstrapPage } from './bootstrap-page';

const bootstrap = {
  bootstrap_token: 'one-time-token',
  username: 'Admin',
  password: 'initial-one-time-password',
  totp_secret: 'JBSWY3DPEHPK3PXP',
  totp_uri: 'otpauth://totp/BearNet%3AAdmin?secret=JBSWY3DPEHPK3PXP&issuer=BearNet',
  expires_at: '2026-12-02T20:00:00Z',
};

function response(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('BootstrapPage', () => {
  it('holds pending bootstrap material in the component, confirms once, then erases it', async () => {
    const setItem = vi.spyOn(Storage.prototype, 'setItem');
    const fetchMock = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, bootstrap))
      .mockResolvedValueOnce(response(204));
    vi.stubGlobal('fetch', fetchMock);
    const onPending = vi.fn();
    const onComplete = vi.fn();
    const view = render(<BootstrapPage onPending={onPending} onComplete={onComplete} onCancel={vi.fn()} />);
    const user = userEvent.setup();

    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.click(screen.getByRole('button', { name: 'Получить одноразовые данные' }));

    expect(await screen.findByText('initial-one-time-password')).toBeVisible();
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeVisible();
    expect(onPending).toHaveBeenCalledWith('Admin');
    expect(screen.getByRole('list', { name: 'Этапы настройки' }).querySelector('[aria-current="step"]')).toHaveTextContent('Подтверждение');
    expect(screen.getByRole('heading', { name: 'Подтвердите настройку', level: 2 })).toHaveFocus();

    view.rerender(<BootstrapPage onPending={onPending} onComplete={onComplete} onCancel={vi.fn()} />);
    expect(fetchMock).toHaveBeenCalledOnce();
    await user.type(screen.getByLabelText('Новый пароль', { exact: false }), 'replacement-password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '012345');
    await user.click(screen.getByRole('button', { name: 'Завершить настройку' }));

    await waitFor(() => expect(onComplete).toHaveBeenCalledOnce());
    const [, confirmInit] = fetchMock.mock.calls[1];
    expect(JSON.parse(String(confirmInit?.body))).toEqual({
      bootstrap_token: 'one-time-token',
      password: 'initial-one-time-password',
      new_password: 'replacement-password',
      totp: '012345',
    });
    expect(screen.queryByText('initial-one-time-password')).not.toBeInTheDocument();
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument();
    expect(setItem).not.toHaveBeenCalled();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('erases one-time material on close and never fetches it again', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(response(201, bootstrap));
    vi.stubGlobal('fetch', fetchMock);
    const onCancel = vi.fn();
    render(<BootstrapPage onPending={vi.fn()} onComplete={vi.fn()} onCancel={onCancel} />);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.click(screen.getByRole('button', { name: 'Получить одноразовые данные' }));
    expect(await screen.findByText('initial-one-time-password')).toBeVisible();

    await user.click(screen.getByRole('button', { name: 'Закрыть настройку' }));

    expect(onCancel).toHaveBeenCalledOnce();
    expect(screen.queryByText('initial-one-time-password')).not.toBeInTheDocument();
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('ignores a late begin response after the pending setup was closed', async () => {
    let resolveBegin: ((value: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => { resolveBegin = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockReturnValue(pending));
    const onPending = vi.fn();
    const onCancel = vi.fn();
    render(<BootstrapPage onPending={onPending} onComplete={vi.fn()} onCancel={onCancel} />);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.click(screen.getByRole('button', { name: 'Получить одноразовые данные' }));
    await user.click(screen.getByRole('button', { name: 'Закрыть настройку' }));

    await act(async () => {
      resolveBegin?.(response(201, bootstrap));
      await pending;
    });

    expect(onCancel).toHaveBeenCalledOnce();
    expect(onPending).not.toHaveBeenCalled();
    expect(screen.queryByText('initial-one-time-password')).not.toBeInTheDocument();
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument();
  });

  it('ignores a late confirmation after the pending setup was closed', async () => {
    let resolveConfirm: ((value: Response) => void) | undefined;
    const pending = new Promise<Response>((resolve) => { resolveConfirm = resolve; });
    const fetchMock = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(response(201, bootstrap))
      .mockReturnValueOnce(pending);
    vi.stubGlobal('fetch', fetchMock);
    const onComplete = vi.fn();
    const onCancel = vi.fn();
    render(<BootstrapPage onPending={vi.fn()} onComplete={onComplete} onCancel={onCancel} />);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Имя пользователя', { exact: false }), 'Admin');
    await user.click(screen.getByRole('button', { name: 'Получить одноразовые данные' }));
    await user.type(await screen.findByLabelText('Новый пароль', { exact: false }), 'replacement-password');
    await user.type(screen.getByLabelText('Код из приложения', { exact: false }), '012345');
    await user.click(screen.getByRole('button', { name: 'Завершить настройку' }));
    await user.click(screen.getByRole('button', { name: 'Закрыть настройку' }));

    await act(async () => {
      resolveConfirm?.(response(204));
      await pending;
    });

    expect(onCancel).toHaveBeenCalledOnce();
    expect(onComplete).not.toHaveBeenCalled();
    expect(screen.queryByText('initial-one-time-password')).not.toBeInTheDocument();
  });
});
