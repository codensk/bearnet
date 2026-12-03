import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MAX_ARCHIVE_BYTES } from '../api/backup';
import { BackupPanel } from './backup-panel';

const password = 'admin-current-password';
const passphrase = 'unique-long-archive-passphrase';

function binaryResponse(bytes = new Uint8Array([1, 2, 3, 4])): Response {
  return new Response(bytes, { status: 200, headers: { 'Content-Type': 'application/age' } });
}

function exportRegion(): HTMLElement {
  return screen.getByRole('region', { name: 'Экспорт резервной копии' });
}

function restoreRegion(): HTMLElement {
  return screen.getByRole('region', { name: 'Восстановление резервной копии' });
}

async function fillExport(user: ReturnType<typeof userEvent.setup>): Promise<void> {
  const region = within(exportRegion());
  await user.type(region.getByLabelText('Пароль администратора для экспорта'), password);
  await user.type(region.getByLabelText('Свежий TOTP для экспорта'), '012345');
  await user.type(region.getByLabelText('Парольная фраза архива'), passphrase);
}

async function fillRestore(user: ReturnType<typeof userEvent.setup>, file = new File([new Uint8Array([1, 2, 3])], 'node.age', { type: 'application/age' })): Promise<void> {
  const region = within(restoreRegion());
  await user.upload(region.getByLabelText('Файл age-архива'), file);
  await user.type(region.getByLabelText('Пароль администратора для восстановления'), password);
  await user.type(region.getByLabelText('Свежий TOTP для восстановления'), '012345');
  await user.type(region.getByLabelText('Парольная фраза для восстановления'), passphrase);
}

describe('BackupPanel', () => {
  beforeEach(() => {
    vi.unstubAllGlobals();
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: vi.fn(() => 'blob:bearnet-test') });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  });

  it('requires a distinct passphrase, clears credentials, and revokes the download object URL', async () => {
    let resolveExport: ((response: Response) => void) | undefined;
    const deferred = new Promise<Response>((resolve) => { resolveExport = resolve; });
    const fetchMock = vi.fn<typeof fetch>(() => deferred);
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<BackupPanel csrf="csrf" onRestartRequired={() => {}} />);
    const region = within(exportRegion());
    await user.type(region.getByLabelText('Пароль администратора для экспорта'), password);
    await user.type(region.getByLabelText('Свежий TOTP для экспорта'), '012345');
    await user.type(region.getByLabelText('Парольная фраза архива'), password);
    await user.click(region.getByRole('button', { name: 'Создать резервную копию' }));
    expect(region.getByRole('alert')).toHaveTextContent('отличаться от пароля администратора');
    expect(fetchMock).not.toHaveBeenCalled();

    await user.clear(region.getByLabelText('Парольная фраза архива'));
    await user.type(region.getByLabelText('Парольная фраза архива'), passphrase);
    await user.click(region.getByRole('button', { name: 'Создать резервную копию' }));
    expect(region.getByRole('progressbar', { name: 'Создание резервной копии' })).toBeVisible();
    await act(async () => {
      resolveExport?.(binaryResponse());
      await deferred;
    });

    const download = await region.findByRole('button', { name: 'Скачать age-архив' });
    expect(region.getByLabelText('Пароль администратора для экспорта')).toHaveValue('');
    expect(region.getByLabelText('Свежий TOTP для экспорта')).toHaveValue('');
    expect(region.getByLabelText('Парольная фраза архива')).toHaveValue('');
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    await user.click(download);
    expect(URL.createObjectURL).toHaveBeenCalledTimes(1);
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:bearnet-test');
    expect(region.queryByRole('button', { name: 'Скачать age-архив' })).not.toBeInTheDocument();
  });

  it('erases a late export completion after unmount without creating an object URL', async () => {
    let resolveExport: ((response: Response) => void) | undefined;
    const deferred = new Promise<Response>((resolve) => { resolveExport = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(() => deferred));
    const user = userEvent.setup();
    const { unmount } = render(<BackupPanel csrf="csrf" onRestartRequired={() => {}} />);
    await fillExport(user);
    await user.click(within(exportRegion()).getByRole('button', { name: 'Создать резервную копию' }));
    unmount();
    await act(async () => {
      resolveExport?.(binaryResponse());
      await deferred;
    });
    expect(URL.createObjectURL).not.toHaveBeenCalled();
    expect(URL.revokeObjectURL).not.toHaveBeenCalled();
  });

  it('requires final native confirmation and shows restart, logout, and unknown-health state after restore', async () => {
    const onRestart = vi.fn();
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      restart_required: true, users: 1, profiles: 2,
    }), { status: 200, headers: { 'Content-Type': 'application/json' } })));
    const user = userEvent.setup();
    render(<BackupPanel csrf="csrf" onRestartRequired={onRestart} />);
    await fillRestore(user);
    await user.click(within(restoreRegion()).getByRole('button', { name: 'Восстановить узел' }));
    const dialog = screen.getByRole('dialog', { name: 'Подтвердить восстановление узла?' });
    expect(dialog).toHaveTextContent('перезапуск');
    expect(dialog).toHaveTextContent('сеанс');
    await user.click(within(dialog).getByRole('button', { name: 'Подтвердить восстановление' }));

    expect(await screen.findByText('Восстановление завершено. Требуется полный перезапуск узла и новый вход.')).toBeVisible();
    expect(onRestart).toHaveBeenCalledTimes(1);
    const region = within(restoreRegion());
    expect(region.getByLabelText('Пароль администратора для восстановления')).toHaveValue('');
    expect(region.getByLabelText('Свежий TOTP для восстановления')).toHaveValue('');
    expect(region.getByLabelText('Парольная фраза для восстановления')).toHaveValue('');
    expect(region.getByLabelText('Файл age-архива')).toHaveValue('');
    expect(screen.queryByText('Узел работает нормально')).not.toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('does not apply a late restore after its confirmation closes', async () => {
    let resolveRestore: ((response: Response) => void) | undefined;
    const deferred = new Promise<Response>((resolve) => { resolveRestore = resolve; });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(() => deferred));
    const onRestart = vi.fn();
    const user = userEvent.setup();
    render(<BackupPanel csrf="csrf" onRestartRequired={onRestart} />);
    await fillRestore(user);
    await user.click(within(restoreRegion()).getByRole('button', { name: 'Восстановить узел' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить восстановление' }));
    await user.keyboard('{Escape}');
    await act(async () => {
      resolveRestore?.(new Response(JSON.stringify({ restart_required: true, users: 1, profiles: 1 }), {
        status: 200, headers: { 'Content-Type': 'application/json' },
      }));
      await deferred;
    });
    expect(onRestart).not.toHaveBeenCalled();
    expect(screen.queryByText(/Восстановление завершено/u)).not.toBeInTheDocument();
    expect(within(restoreRegion()).getByLabelText('Пароль администратора для восстановления')).toHaveValue('');
    expect(within(restoreRegion()).getByLabelText('Файл age-архива')).toHaveValue('');
  });

  it('does not reopen a stale restore confirmation after consecutive failures', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => new Response(JSON.stringify({
      code: 'invalid_reauthentication', message: 'Свежий TOTP требуется',
    }), { status: 401, headers: { 'Content-Type': 'application/json' } })));
    const user = userEvent.setup();
    render(<BackupPanel csrf="csrf" onRestartRequired={() => {}} />);
    await fillRestore(user);
    await user.click(within(restoreRegion()).getByRole('button', { name: 'Восстановить узел' }));
    await user.click(screen.getByRole('button', { name: 'Подтвердить восстановление' }));
    await screen.findByText('Свежий TOTP требуется');
    await fillRestore(user);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    await user.click(within(restoreRegion()).getByRole('button', { name: 'Восстановить узел' }));
    expect(screen.getByRole('dialog', { name: 'Подтвердить восстановление узла?' })).toBeVisible();
  });

  it('rejects an oversized file before upload and keeps credentials editable', async () => {
    const fetchMock = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchMock);
    const user = userEvent.setup();
    render(<BackupPanel csrf="csrf" onRestartRequired={() => {}} />);
    const file = new File([new Uint8Array([1])], 'huge.age');
    Object.defineProperty(file, 'size', { value: MAX_ARCHIVE_BYTES + 1 });
    await fillRestore(user, file);
    await user.click(within(restoreRegion()).getByRole('button', { name: 'Восстановить узел' }));
    expect(within(restoreRegion()).getByRole('alert')).toHaveTextContent('превышает');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('revokes an undownloaded archive on unmount', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>(async () => binaryResponse()));
    const user = userEvent.setup();
    const { unmount } = render(<BackupPanel csrf="csrf" onRestartRequired={() => {}} />);
    await fillExport(user);
    await user.click(within(exportRegion()).getByRole('button', { name: 'Создать резервную копию' }));
    await screen.findByRole('button', { name: 'Скачать age-архив' });
    unmount();
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:bearnet-test');
  });
});
