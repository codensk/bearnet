import { useEffect } from 'react';
import { SessionProvider, useSession } from './auth/session';
import { AppShell, titleForPath } from './components/app-shell';
import { BootstrapPage } from './pages/bootstrap-page';
import { LoginPage } from './pages/login-page';
import { pathname, RouterProvider, useRouter } from './router';

function validReturnTo(state: unknown): string | undefined {
  if (typeof state !== 'object' || state === null || !('from' in state)) return undefined;
  const from = (state as { from?: unknown }).from;
  if (typeof from !== 'string' || !from.startsWith('/') || from.startsWith('//')) return undefined;
  const route = pathname(from);
  if (route === '/login' || route === '/bootstrap') return undefined;
  return from;
}

function StatusPage({ label }: { label: string }) {
  return <main className="status-page"><h1 id="content" tabIndex={-1}>{label}</h1></main>;
}

function SessionRoutes() {
  const session = useSession();
  const { location, navigate } = useRouter();
  const route = pathname(location.path);
  const returnTo = validReturnTo(location.state) ?? '/';
  const publicRoute = route === '/login' || route === '/bootstrap';

  useEffect(() => {
    const title = route === '/login' ? 'Вход' : route === '/bootstrap' ? 'Первичная настройка' : titleForPath(location.path);
    document.title = `${title} | BearNet`;
  }, [location.path, route]);

  useEffect(() => {
    if (session.state.status === 'pending_bootstrap' && route === '/bootstrap') return;
    document.getElementById('content')?.focus();
  }, [location.path, session.state.status, route]);

  useEffect(() => {
    if (session.state.status === 'unauthenticated' && !publicRoute) {
      navigate('/login', { replace: true, state: { from: location.path } });
    } else if (session.state.status === 'authenticated' && publicRoute) {
      navigate(returnTo, { replace: true });
    } else if (session.state.status === 'pending_bootstrap' && route !== '/bootstrap') {
      navigate('/bootstrap', { replace: true, state: { from: returnTo } });
    }
  }, [session.state.status, publicRoute, route, location.path, navigate, returnTo]);

  const controlStatus = session.state.status === 'loading'
    ? 'checking'
    : session.state.controlReachable
      ? 'reachable'
      : 'unavailable';

  if (session.state.status === 'loading') return <StatusPage label="Проверка сеанса" />;

  if (session.state.status === 'unauthenticated') {
    if (route === '/bootstrap') {
      return (
        <BootstrapPage
          controlStatus={controlStatus}
          onPending={session.setBootstrapPending}
          onComplete={() => {
            session.clearBootstrap();
            navigate('/login', { replace: true, state: { from: returnTo } });
          }}
          onCancel={() => {
            session.clearBootstrap();
            navigate('/login', { replace: true, state: { from: returnTo } });
          }}
        />
      );
    }
    if (route === '/login') {
      return (
        <LoginPage
          controlStatus={controlStatus}
          initialError={session.state.initialError}
          returnTo={returnTo}
          authenticate={session.authenticate}
          onAuthenticated={session.setAuthenticated}
        />
      );
    }
    return <StatusPage label="Перенаправление ко входу" />;
  }

  if (session.state.status === 'pending_bootstrap') {
    if (route !== '/bootstrap') return <StatusPage label="Возврат к настройке" />;
    return (
      <BootstrapPage
        controlStatus="reachable"
        onPending={session.setBootstrapPending}
        onComplete={() => {
          session.clearBootstrap();
          navigate('/login', { replace: true, state: { from: returnTo } });
        }}
        onCancel={() => {
          session.clearBootstrap();
          navigate('/login', { replace: true, state: { from: returnTo } });
        }}
      />
    );
  }

  if (publicRoute) return <StatusPage label="Открытие панели" />;
  return <AppShell
    info={session.state.info}
    onLogout={session.logout}
    restartRequired={session.restartRequired}
    onRestartRequired={session.markRestartRequired}
  />;
}

export function App() {
  return (
    <RouterProvider>
      <SessionProvider>
        <SessionRoutes />
      </SessionProvider>
    </RouterProvider>
  );
}
