import type { ReactNode } from 'react';

export type ControlStatus = 'checking' | 'reachable' | 'unavailable';

export function AuthLayout({
  children,
  controlStatus,
}: {
  children: ReactNode;
  controlStatus: ControlStatus;
}) {
  const https = window.location.protocol === 'https:';
  const controlText = {
    checking: 'Проверка соединения',
    reachable: 'API отвечает',
    unavailable: 'Нет соединения',
  }[controlStatus];

  return (
    <div className="auth-page">
      <a className="skip-link" href="#content">К основному содержимому</a>
      <header className="auth-brand" aria-label="BearNet Control">
        <span className="brand-mark" aria-hidden="true">BN</span>
        <span><strong>BearNet</strong><small>Control</small></span>
      </header>
      <div className="auth-composition">
        {children}
        <aside className="auth-aside" aria-label="Состояние подключения и HTTPS">
          <section className="route-section" aria-labelledby="route-heading">
            <h2 id="route-heading">Маршрут подключения</h2>
            <ol className="route-trace" role="list">
              <li>
                <span>Браузер</span>
                <strong>{window.location.host || 'Локальный адрес'}</strong>
              </li>
              <li>
                <span>HTTPS / Caddy</span>
                <strong className={https ? 'status-ok' : 'status-warning'}>
                  {https ? 'TLS активен' : 'Требуется HTTPS'}
                </strong>
              </li>
              <li>
                <span>Control</span>
                <strong className={controlStatus === 'unavailable' ? 'status-error' : undefined}>
                  {controlText}
                </strong>
              </li>
            </ol>
          </section>
          <details className="https-guide">
            <summary>Проверка HTTPS и отпечатка</summary>
            <p>Для самоподписанного сертификата сравните его SHA-256 отпечаток с выводом установщика по независимому каналу.</p>
            <p>Если отпечаток совпал, импортируйте именно этот сертификат в доверенное хранилище ОС или браузера и откройте панель заново. Не отключайте проверку TLS и не принимайте неизвестный отпечаток.</p>
          </details>
        </aside>
      </div>
    </div>
  );
}
