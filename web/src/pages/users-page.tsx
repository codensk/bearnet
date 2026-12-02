import { useEffect, useRef, useState } from 'react';
import { apiClient } from '../api/client';
import type { User, UserInput, UserPage } from '../api/types';
import { ConfirmDialog } from '../components/confirm-dialog';
import { NativeDialog } from '../components/native-dialog';
import { QuotaBadge } from '../components/quota-badge';
import { UserForm } from '../components/user-form';
import { errorMessage, formatCount, formatUtc, isValidTimestamp, userStatus } from '../format';
import { RouterLink } from '../router';

const pageSize = 20;

export function UsersPage({ csrf }: { csrf: string }) {
  const [data, setData] = useState<UserPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [reload, setReload] = useState(0);
  const [createOpen, setCreateOpen] = useState(false);
  const [disableUser, setDisableUser] = useState<User | null>(null);
  const createOperation = useRef(0);

  useEffect(() => () => {
    createOperation.current += 1;
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    const query = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (search) query.set('search', search);
    apiClient<UserPage>(`/api/v1/users?${query}`)
      .then((result) => {
        if (active) setData(result);
      })
      .catch((cause: unknown) => {
        if (active) setError(errorMessage(cause));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [page, search, reload]);

  const refresh = () => setReload((value) => value + 1);
  const totalPages = data && Number.isSafeInteger(data.total) && data.total >= 0
    ? Math.max(1, Math.ceil(data.total / pageSize))
    : 1;

  const create = async (input: UserInput) => {
    const identity = createOperation.current;
    await apiClient<User>('/api/v1/users', { method: 'POST', body: input, csrf });
    if (identity !== createOperation.current) return;
    setCreateOpen(false);
    if (page !== 1 || search) {
      setPage(1);
      setSearch('');
      setSearchInput('');
    } else {
      refresh();
    }
  };

  const openCreate = () => {
    createOperation.current += 1;
    setCreateOpen(true);
  };
  const closeCreate = () => {
    createOperation.current += 1;
    setCreateOpen(false);
  };

  return (
    <>
      <p className="page-kicker">Доступ и общие ограничения</p>
      <div className="page-heading-row">
        <div>
          <h1 id="content" tabIndex={-1}>Пользователи</h1>
          <p className="page-intro">Квота, срок действия и лимит сессий применяются ко всем профилям пользователя.</p>
        </div>
        <button className="primary-button" type="button" onClick={openCreate}>Новый пользователь</button>
      </div>
      <div className="list-toolbar">
        <form role="search"
          onSubmit={(event) => {
            event.preventDefault();
            setPage(1);
            setSearch(searchInput.trim());
          }}
        >
          <label htmlFor="user-search">Поиск пользователей</label>
          <div className="search-controls">
            <input id="user-search" name="search" type="search" value={searchInput} onChange={(event) => setSearchInput(event.target.value)} />
            <button className="secondary-button" type="submit">Найти</button>
          </div>
        </form>
      </div>
      {error ? (
        <div className="form-summary" role="alert">
          <p>{error}</p>
          <button className="secondary-button" type="button" onClick={refresh}>Повторить загрузку</button>
        </div>
      ) : null}
      {loading && !data ? <p className="loading-state">Загрузка пользователей…</p> : null}
      {data ? (
        <section className="ledger-section" aria-label="Результат списка пользователей">
          <div className="list-meta">
            <span>Всего: {formatCount(data.total)}</span>
            {loading ? <span>Обновление…</span> : null}
          </div>
          {data.users.length === 0 ? (
            <p className="empty-state">{search ? 'По запросу никого не найдено' : 'Пользователей пока нет'}</p>
          ) : (
            <div className="table-wrapper" tabIndex={0} role="region" aria-label="Список пользователей">
              <table className="ledger-table users-table">
                <caption>Список пользователей</caption>
                <thead>
                  <tr><th scope="col">Имя</th><th scope="col">Состояние</th><th scope="col">Срок действия</th><th scope="col">Общая квота</th><th scope="col">Сессии</th><th scope="col">Действия</th></tr>
                </thead>
                <tbody>
                  {data.users.map((user) => (
                    <tr key={user.id}>
                      <th scope="row"><span className="wrapped-name" dir="auto">{user.name}</span></th>
                      <td data-label="Состояние"><span className={`status-label ${user.enabled ? '' : 'status-inactive'}`}>{userStatus(user)}</span></td>
                      <td data-label="Срок действия">
                        {user.expires_at === null ? 'Без срока' : isValidTimestamp(user.expires_at) ? <time dateTime={user.expires_at}>{formatUtc(user.expires_at)}</time> : 'Недоступно'}
                      </td>
                      <td data-label="Общая квота"><QuotaBadge user={user} /></td>
                      <td data-label="Сессии"><span className="numeric">{formatCount(user.max_sessions)}</span><small> общий лимит</small></td>
                      <td data-label="Действия">
                        <div className="row-actions">
                          <RouterLink className="text-link" to={`/users/${user.id}`} aria-label={`Открыть пользователя ${user.name}`}>Открыть</RouterLink>
                          {user.enabled ? <button className="link-button" type="button" aria-label={`Отключить пользователя ${user.name}`} onClick={() => setDisableUser(user)}>Отключить</button> : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <nav className="pagination" aria-label="Страницы пользователей">
            <button className="secondary-button" type="button" disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))}>Назад</button>
            <span>Страница {page} из {totalPages}</span>
            <button className="secondary-button" type="button" disabled={page >= totalPages} onClick={() => setPage((value) => value + 1)}>Вперёд</button>
          </nav>
        </section>
      ) : null}
      {createOpen ? (
        <NativeDialog title="Создать пользователя" onClose={closeCreate}>
          <UserForm submitLabel="Создать пользователя" onSubmit={create} />
        </NativeDialog>
      ) : null}
      {disableUser ? (
        <ConfirmDialog
          title="Отключить пользователя?"
          description={`Доступ всех профилей «${disableUser.name}» будет отключён. Обратного включения через API нет.`}
          confirmLabel="Подтвердить отключение"
          onClose={() => setDisableUser(null)}
          onConfirm={async () => {
            await apiClient<void>(`/api/v1/users/${disableUser.id}/disable`, { method: 'POST', body: {}, csrf });
            refresh();
          }}
        />
      ) : null}
    </>
  );
}
