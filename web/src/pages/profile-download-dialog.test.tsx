import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useState } from 'react';
import { ProfileDownloadDialog } from '../components/profile-download-dialog';

const secret = '{"version":1,"profile_private_key":"ONE-TIME-PRIVATE-MATERIAL"}';
const issued = {
  profile: {
    id: '10000000-0000-4000-8000-000000000000',
    user_id: '20000000-0000-4000-8000-000000000000',
    public_key: 'ab'.repeat(32),
    tunnel_ips: ['10.64.0.2', 'fd00::2'],
    created_at: '2026-12-02T20:00:00.000Z',
    revoked_at: null,
  },
  download: { filename: 'operator-one.bearnet', contents: secret },
};

let createObjectURL: ReturnType<typeof vi.fn>;
let revokeObjectURL: ReturnType<typeof vi.fn>;
let originalCreate: PropertyDescriptor | undefined;
let originalRevoke: PropertyDescriptor | undefined;
let clicked: Array<{ download: string; href: string }>;

beforeEach(() => {
  originalCreate = Object.getOwnPropertyDescriptor(URL, 'createObjectURL');
  originalRevoke = Object.getOwnPropertyDescriptor(URL, 'revokeObjectURL');
  createObjectURL = vi.fn(() => 'blob:bearnet-one-time');
  revokeObjectURL = vi.fn();
  Object.defineProperty(URL, 'createObjectURL', { configurable: true, writable: true, value: createObjectURL });
  Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, writable: true, value: revokeObjectURL });
  clicked = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
    clicked.push({ download: this.download, href: this.href });
  });
});

afterEach(() => {
  for (const [name, descriptor] of [['createObjectURL', originalCreate], ['revokeObjectURL', originalRevoke]] as const) {
    if (descriptor) Object.defineProperty(URL, name, descriptor);
    else Reflect.deleteProperty(URL, name);
  }
});

function Harness() {
  const [value, setValue] = useState<typeof issued | null>(issued);
  return <ProfileDownloadDialog issued={value} onClose={() => setValue(null)} />;
}

describe('ProfileDownloadDialog', () => {
  it('warns about private material and downloads only after a user click with the supplied filename', async () => {
    const user = userEvent.setup();
    render(<Harness />);

    const dialog = await screen.findByRole('dialog', { name: 'Скачать секретный профиль' });
    expect(dialog).toHaveTextContent(/приватный ключ/iu);
    expect(dialog).toHaveTextContent(/нельзя восстановить/iu);
    expect(createObjectURL).not.toHaveBeenCalled();
    expect(document.documentElement.innerHTML).not.toContain(secret);
    expect(document.documentElement.innerHTML).not.toContain('ONE-TIME-PRIVATE-MATERIAL');

    await user.click(screen.getByRole('button', { name: 'Скачать .bearnet' }));

    expect(createObjectURL).toHaveBeenCalledOnce();
    const blob = createObjectURL.mock.calls[0][0] as Blob;
    expect(await blob.text()).toBe(secret);
    expect(clicked).toEqual([{ download: 'operator-one.bearnet', href: 'blob:bearnet-one-time' }]);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:bearnet-one-time');
    expect(document.querySelector('a[download]')).toBeNull();
  });

  it('erases the secret and revokes object URLs on Escape, close and unmount without storage or history persistence', async () => {
    const user = userEvent.setup();
    const fetchSpy = vi.fn<typeof fetch>();
    vi.stubGlobal('fetch', fetchSpy);
    const historyState = window.history.state;
    const { unmount } = render(<Harness />);
    await screen.findByRole('dialog');
    window.localStorage.setItem('unrelated', 'keep');
    window.sessionStorage.setItem('unrelated', 'keep');

    await user.click(screen.getByRole('button', { name: 'Скачать .bearnet' }));
    await user.keyboard('{Escape}');

    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(document.documentElement.innerHTML).not.toContain(secret);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:bearnet-one-time');
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(window.history.state).toEqual(historyState);
    expect(Object.fromEntries(Object.entries(window.localStorage))).toEqual({ unrelated: 'keep' });
    expect(Object.fromEntries(Object.entries(window.sessionStorage))).toEqual({ unrelated: 'keep' });

    unmount();
    expect(document.documentElement.innerHTML).not.toContain(secret);
  });

  it('cleans object URLs and private DOM state when the issuing view unmounts', async () => {
    const user = userEvent.setup();
    const { unmount } = render(<Harness />);
    await screen.findByRole('dialog');
    await user.click(screen.getByRole('button', { name: 'Скачать .bearnet' }));

    unmount();

    expect(revokeObjectURL).toHaveBeenCalledWith('blob:bearnet-one-time');
    expect(document.documentElement.innerHTML).not.toContain(secret);
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });
});
