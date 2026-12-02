import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { SessionInfo } from '../api/types';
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

const placeholders: Record<string, { title: string; text: string }> = {
  '/users': { title: 'Пользователи', text: 'Список не загружен; управление пользователями будет реализовано в следующей задаче.' },
  '/profiles': { title: 'Профили', text: 'Профили не загружены; выпуск и отзыв будут реализованы в следующей задаче.' },
  '/metrics': { title: 'Метрики', text: 'Метрики не загружены; этот экран будет реализован в следующей задаче.' },
  '/settings': { title: 'Настройки', text: 'Настройки не загружены и не изменялись; редактор появится в следующей задаче.' },
  '/audit': { title: 'Аудит', text: 'События не загружены; журнал аудита будет реализован в следующей задаче.' },
  '/maintenance': { title: 'Обслуживание', text: 'Операции не запрашивались и не выполнялись; экран обслуживания появится в следующей задаче.' },
};

export function titleForPath(path: string): string {
  const route = pathname(path);
  if (route === '/') return 'Обзор';
  return placeholders[route]?.title ?? 'Страница не найдена';
}

export function AppShell({ info, onLogout }: { info: SessionInfo; onLogout: () => Promise<void> }) {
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
  if (route === '/') {
    content = (
      <>
        <p className="page-kicker">Узел управления</p>
        <h1 id="content" tabIndex={-1}>Обзор узла</h1>
        <p className="page-intro">Сеанс установлен. Экраны рабочих данных будут добавлены отдельными задачами.</p>
        <section className="session-facts" aria-labelledby="session-heading">
          <h2 id="session-heading">Сеанс администратора</h2>
          <dl>
            <div><dt>Учётная запись</dt><dd>{info.username}</dd></div>
            <div><dt>Действует до</dt><dd><time dateTime={info.expires_at}>{new Date(info.expires_at).toLocaleString('ru-RU')}</time></dd></div>
            <div><dt>Канал</dt><dd>{window.location.protocol === 'https:' ? 'HTTPS через доверенный прокси' : 'Требуется HTTPS'}</dd></div>
          </dl>
        </section>
      </>
    );
  } else if (placeholders[route]) {
    const placeholder = placeholders[route];
    content = (
      <>
        <p className="page-kicker">BearNet Control</p>
        <h1 id="content" tabIndex={-1}>{placeholder.title}</h1>
        <section className="honest-placeholder" aria-label="Состояние раздела">
          <p>{placeholder.text}</p>
          <span>Никакие данные не изменялись.</span>
        </section>
      </>
    );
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
                <RouterLink to={to} aria-current={route === to ? 'page' : undefined}>{label}</RouterLink>
              </li>
            ))}
          </ul>
        </nav>
        <div className="sidebar-state">
          <span className="state-dot" aria-hidden="true" />
          <span>Control подключён</span>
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
