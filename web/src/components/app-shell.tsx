import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { SessionInfo } from '../api/types';
import { DashboardPage } from '../pages/dashboard-page';
import { AuditPage } from '../pages/audit-page';
import { MaintenancePage } from '../pages/maintenance-page';
import { SettingsPage } from '../pages/settings-page';
import { MetricsPage } from '../pages/metrics-page';
import { ProfilesPage } from '../pages/profiles-page';
import { UserDetailPage } from '../pages/user-detail-page';
import { UsersPage } from '../pages/users-page';
import { pathname, RouterLink, useRouter } from '../router';

const navigation = [
  ['/', 'Обзор'],
  ['/users', 'Пользователи'],
  ['/profiles', 'Профили'],
  ['/metrics', 'Метрики'],
  ['/settings', 'Настройки'],
  ['/audit', 'Аудит'],
  ['/maintenance', 'Обслуживание'],
] as const;

export function titleForPath(path: string): string {
  const route = pathname(path);
  if (route === '/') return 'Обзор';
  if (route === '/users') return 'Пользователи';
  if (/^\/users\/[0-9a-f-]{36}$/iu.test(route)) return 'Пользователь';
  if (route === '/profiles') return 'Профили';
  if (route === '/metrics') return 'Метрики';
  if (route === '/settings') return 'Настройки';
  if (route === '/audit') return 'Аудит';
  if (route === '/maintenance') return 'Обслуживание';
  return 'Страница не найдена';
}

export function AppShell({
  info,
  onLogout,
  restartRequired,
  onRestartRequired,
}: {
  info: SessionInfo;
  onLogout: () => Promise<void>;
  restartRequired: boolean;
  onRestartRequired: () => void;
}) {
  const { location } = useRouter();
  const route = pathname(location.path);
  const [menuOpen, setMenuOpen] = useState(false);
  const [logoutPending, setLogoutPending] = useState(false);
  const logoutGuard = useRef(false);
  const [error, setError] = useState('');

  useEffect(() => setMenuOpen(false), [route]);
  useEffect(() => {
    if (!menuOpen) return;
    const close = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMenuOpen(false);
    };
    window.addEventListener('keydown', close);
    return () => window.removeEventListener('keydown', close);
  }, [menuOpen]);

  const logout = async () => {
    if (logoutGuard.current) return;
    logoutGuard.current = true;
    setLogoutPending(true);
    setError('');
    try {
      await onLogout();
    } catch {
      setError('Не удалось завершить сеанс. Проверьте соединение и повторите попытку.');
    } finally {
      logoutGuard.current = false;
      setLogoutPending(false);
    }
  };

  let content: ReactNode;
  const userDetail = /^\/users\/([0-9a-f-]{36})$/iu.exec(route);
  if (route === '/') {
    content = <DashboardPage />;
  } else if (route === '/users') {
    content = <UsersPage csrf={info.csrf_token} />;
  } else if (userDetail) {
    content = <UserDetailPage userId={userDetail[1]} csrf={info.csrf_token} />;
  } else if (route === '/profiles') {
    const query = location.path.split('?', 2)[1] ?? '';
    content = <ProfilesPage csrf={info.csrf_token} initialUserId={new URLSearchParams(query).get('user_id') ?? ''} />;
  } else if (route === '/metrics') {
    content = <MetricsPage />;
  } else if (route === '/settings') {
    content = <SettingsPage csrf={info.csrf_token} onRestartRequired={onRestartRequired} />;
  } else if (route === '/audit') {
    content = <AuditPage />;
  } else if (route === '/maintenance') {
    content = <MaintenancePage
      csrf={info.csrf_token}
      restartRequired={restartRequired}
      onRestartRequired={onRestartRequired}
    />;
  } else {
    content = (
      <>
        <p className="page-kicker">Маршрут не определён</p>
        <h1 id="content" tabIndex={-1}>Страница не найдена</h1>
        <p className="page-intro">Проверьте адрес или перейдите к обзору узла.</p>
        <RouterLink className="text-link" to="/">Перейти к обзору</RouterLink>
      </>
    );
  }

  return (
    <div className="app-shell">
      <a className="skip-link" href="#content">К основному содержимому</a>
      <aside className="shell-sidebar">
        <div className="shell-brand-row">
          <RouterLink className="shell-brand" to="/" aria-label="BearNet Control — обзор">
            <span className="brand-mark" aria-hidden="true">BN</span>
            <span><strong>BearNet</strong><small>Control</small></span>
          </RouterLink>
          <button
            className="menu-toggle"
            type="button"
            aria-expanded={menuOpen}
            aria-controls="primary-navigation"
            onClick={() => setMenuOpen((open) => !open)}
          >
            {menuOpen ? 'Закрыть меню' : 'Меню'}
          </button>
        </div>
        <nav id="primary-navigation" className="shell-nav" data-open={menuOpen} aria-label="Основная навигация">
          <ul>
            {navigation.map(([to, label]) => (
              <li key={to}>
                <RouterLink to={to} aria-current={route === to || (to === '/users' && route.startsWith('/users/')) ? 'page' : undefined}>{label}</RouterLink>
              </li>
            ))}
          </ul>
        </nav>
        <div
          className="sidebar-state"
          data-restart-required={restartRequired}
          role={restartRequired ? 'alert' : undefined}
        >
          <span className="state-dot" aria-hidden="true" />
          <span>{restartRequired ? 'Control перезапускается; состояние не подтверждено' : 'Control подключён'}</span>
        </div>
      </aside>
      <div className="shell-workspace">
        <header className="shell-header">
          <span className="shell-origin">{window.location.host}</span>
          <div className="session-actions">
            <span className="session-user">{info.username}</span>
            <button className="secondary-button" type="button" disabled={logoutPending} onClick={logout}>
              {logoutPending ? 'Выход…' : 'Выйти'}
            </button>
          </div>
        </header>
        {error ? <div className="shell-error" role="alert">{error}</div> : null}
        <main className="shell-main">{content}</main>
      </div>
    </div>
  );
}
