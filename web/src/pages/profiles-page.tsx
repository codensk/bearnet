import { useEffect, useRef, useState } from 'react';
import { apiClient } from '../api/client';
import type { IssuedProfile, Profile, ProfilePage, UserPage } from '../api/types';
import { ConfirmDialog } from '../components/confirm-dialog';
import { NativeDialog } from '../components/native-dialog';
import { ProfileDownloadDialog } from '../components/profile-download-dialog';
import { errorMessage, formatCount, formatUtc, isValidTimestamp } from '../format';
import { RouterLink } from '../router';

const pageSize = 20;

type ProfileAction = { type: 'reissue' | 'revoke'; profile: Profile };

export function ProfilesPage({ csrf, initialUserId = '' }: { csrf: string; initialUserId?: string }) {
  const [data, setData] = useState<ProfilePage | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [filterInput, setFilterInput] = useState(initialUserId);
  const [filter, setFilter] = useState(initialUserId);
  const [page, setPage] = useState(1);
  const [reload, setReload] = useState(0);
  const [action, setAction] = useState<ProfileAction | null>(null);
  const [issued, setIssued] = useState<IssuedProfile | null>(null);

  const [issueOpen, setIssueOpen] = useState(false);
  const [userInput, setUserInput] = useState('');
  const [userQuery, setUserQuery] = useState<string | null>(null);
  const [userPage, setUserPage] = useState(1);
  const [userReload, setUserReload] = useState(0);
  const [users, setUsers] = useState<UserPage | null>(null);
  const [usersLoading, setUsersLoading] = useState(false);
  const [usersError, setUsersError] = useState('');
  const [selectedUser, setSelectedUser] = useState('');
  const [issuePending, setIssuePending] = useState(false);
  const [issueError, setIssueError] = useState('');
  const issueOperation = useRef(0);
  const actionOperation = useRef(0);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    const query = new URLSearchParams({ page: String(page), page_size: String(pageSize) });
    if (filter) query.set('user_id', filter);
    apiClient<ProfilePage>(`/api/v1/profiles?${query}`)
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
  }, [page, filter, reload]);

  useEffect(() => {
    if (!issueOpen || userQuery === null) return;
    let active = true;
    setUsersLoading(true);
    setUsersError('');
    const query = new URLSearchParams({ page: String(userPage), page_size: String(pageSize) });
    if (userQuery) query.set('search', userQuery);
    apiClient<UserPage>(`/api/v1/users?${query}`)
      .then((result) => {
        if (active) setUsers(result);
      })
      .catch((cause: unknown) => {
        if (active) setUsersError(errorMessage(cause));
      })
      .finally(() => {
        if (active) setUsersLoading(false);
      });
    return () => {
      active = false;
    };
  }, [issueOpen, userQuery, userPage, userReload]);

  useEffect(() => () => {
    issueOperation.current += 1;
    actionOperation.current += 1;
  }, []);

  const refresh = () => setReload((value) => value + 1);
  const totalPages = data && Number.isSafeInteger(data.total) && data.total >= 0 ? Math.max(1, Math.ceil(data.total / pageSize)) : 1;
  const userPages = users && Number.isSafeInteger(users.total) && users.total >= 0 ? Math.max(1, Math.ceil(users.total / pageSize)) : 1;
  const selectedUserVisible = Boolean(selectedUser) && !usersLoading && Boolean(users?.users.some((user) => user.id === selectedUser));

  const closeIssue = () => {
    issueOperation.current += 1;
    setIssueOpen(false);
    setIssuePending(false);
    setIssueError('');
  };

  const openIssue = () => {
    issueOperation.current += 1;
    setUsers(null);
    setUserQuery(null);
    setUserInput('');
    setUserPage(1);
    setSelectedUser('');
    setIssueError('');
    setIssueOpen(true);
  };

  const openAction = (next: ProfileAction) => {
    actionOperation.current += 1;
    setAction(next);
  };

  const issue = async () => {
    if (!selectedUserVisible || issuePending) return;
    const identity = ++issueOperation.current;
    setIssuePending(true);
    setIssueError('');
    try {
      const result = await apiClient<IssuedProfile>('/api/v1/profiles', {
        method: 'POST', body: { user_id: selectedUser }, csrf,
      });
      if (identity !== issueOperation.current) return;
      setIssued(result);
      setIssueOpen(false);
      refresh();
    } catch (cause) {
      if (identity === issueOperation.current) setIssueError(errorMessage(cause));
    } finally {
      if (identity === issueOperation.current) setIssuePending(false);
    }
  };

  return (
    <>
      <p className="page-kicker">Одноразовые конфигурации доступа</p>
      <div className="page-heading-row">
        <div>
          <h1 id="content" tabIndex={-1}>Профили</h1>
          <p className="page-intro">В списке доступны только публичные метаданные. Секрет существует лишь в диалоге создания или перевыпуска.</p>
        </div>
        <button className="primary-button" type="button" onClick={openIssue}>Выдать профиль</button>
      </div>
      <div className="list-toolbar">
        <form role="search" onSubmit={(event) => {
          event.preventDefault();
          setPage(1);
          setFilter(filterInput.trim());
        }}>
          <label htmlFor="profile-user-filter">Фильтр по UUID пользователя</label>
          <div className="search-controls">
            <input id="profile-user-filter" name="user_id" type="text" value={filterInput} onChange={(event) => setFilterInput(event.target.value)} spellCheck={false} />
            <button className="secondary-button" type="submit">Применить фильтр</button>
          </div>
        </form>
      </div>
      {error ? <div className="form-summary" role="alert"><p>{error}</p><button className="secondary-button" type="button" onClick={refresh}>Повторить загрузку</button></div> : null}
      {loading && !data ? <p className="loading-state">Загрузка профилей…</p> : null}
      {data ? (
        <section className="ledger-section" aria-label="Результат списка профилей">
          <div className="list-meta"><span>Всего: {formatCount(data.total)}</span>{loading ? <span>Обновление…</span> : null}</div>
          {data.profiles.length === 0 ? <p className="empty-state">Профилей пока нет</p> : (
            <div className="table-wrapper" tabIndex={0} role="region" aria-label="Список профилей">
              <table className="ledger-table profiles-table">
                <caption>Список профилей</caption>
                <thead><tr><th scope="col">Профиль</th><th scope="col">Пользователь</th><th scope="col">Публичный ключ</th><th scope="col">Tunnel IP</th><th scope="col">Состояние</th><th scope="col">Действия</th></tr></thead>
                <tbody>
                  {data.profiles.map((profile) => (
                    <tr key={profile.id}>
                      <th scope="row"><span className="identifier" title={profile.id}>{profile.id}</span><small>{formatUtc(profile.created_at)}</small></th>
                      <td data-label="Пользователь"><RouterLink className="text-link identifier" to={`/users/${profile.user_id}`}>{profile.user_id}</RouterLink></td>
                      <td data-label="Публичный ключ"><span className="identifier" title={profile.public_key}>{profile.public_key}</span></td>
                      <td data-label="Tunnel IP">{profile.tunnel_ips.map((ip) => <span className="identifier" key={ip}>{ip}</span>)}</td>
                      <td data-label="Состояние">
                        <span className={`status-label ${profile.revoked_at ? 'status-inactive' : ''}`}>{profile.revoked_at ? 'Отозван' : 'Активен'}</span>
                        {profile.revoked_at ? <small>{isValidTimestamp(profile.revoked_at) ? formatUtc(profile.revoked_at) : 'Время отзыва недоступно'}</small> : null}
                      </td>
                      <td data-label="Действия">
                        {!profile.revoked_at ? <div className="row-actions"><button className="link-button" type="button" aria-label={`Перевыпустить профиль ${profile.id}`} onClick={() => openAction({ type: 'reissue', profile })}>Перевыпустить</button><button className="link-button danger-text" type="button" aria-label={`Отозвать профиль ${profile.id}`} onClick={() => openAction({ type: 'revoke', profile })}>Отозвать</button></div> : <span>Только публичные метаданные</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <nav className="pagination" aria-label="Страницы профилей"><button className="secondary-button" type="button" disabled={page <= 1} onClick={() => setPage((value) => Math.max(1, value - 1))}>Назад</button><span>Страница {page} из {totalPages}</span><button className="secondary-button" type="button" disabled={page >= totalPages} onClick={() => setPage((value) => value + 1)}>Вперёд</button></nav>
        </section>
      ) : null}
      {issueOpen ? (
        <NativeDialog title="Выдать профиль" onClose={closeIssue} className="issue-dialog">
          <p>Найдите пользователя по имени и выберите его. Поиск и страницы охватывают весь список, а не только первые 100 записей.</p>
          <div>
            <form role="search" onSubmit={(event) => {
              event.preventDefault();
              setUserPage(1);
              setUserQuery(userInput.trim());
              setSelectedUser('');
              setUsers(null);
              setUserReload((value) => value + 1);
            }}>
              <label htmlFor="issue-user-search">Поиск пользователя для выпуска</label>
              <div className="search-controls"><input id="issue-user-search" type="search" name="search" value={userInput} onChange={(event) => setUserInput(event.target.value)} /><button className="secondary-button" type="submit">Найти пользователя</button></div>
            </form>
          </div>
          {usersError ? <p className="form-summary" role="alert">{usersError}</p> : null}
          {usersLoading ? <p>Загрузка пользователей…</p> : null}
          {users && !usersLoading ? (
            <fieldset className="user-picker">
              <legend>Пользователи</legend>
              {users.users.length === 0 ? <p>По запросу никого не найдено</p> : users.users.map((user) => (
                <label key={user.id}><input type="radio" name="selected_user" value={user.id} checked={selectedUser === user.id} onChange={() => setSelectedUser(user.id)} /> <span dir="auto">{user.name}</span></label>
              ))}
              <nav className="pagination" aria-label="Пользователи для выпуска"><button className="secondary-button" type="button" disabled={userPage <= 1} onClick={() => { setSelectedUser(''); setUserPage((value) => Math.max(1, value - 1)); }}>Предыдущие пользователи</button><span>Страница {userPage} из {userPages}</span><button className="secondary-button" type="button" disabled={userPage >= userPages} onClick={() => { setSelectedUser(''); setUserPage((value) => value + 1); }}>Следующие пользователи</button></nav>
            </fieldset>
          ) : null}
          {issueError ? <p className="form-summary" role="alert">{issueError}</p> : null}
          <div className="dialog-actions"><form method="dialog"><button className="secondary-button" value="cancel" autoFocus>Отмена</button></form><button className="primary-button" type="button" disabled={!selectedUserVisible || issuePending} onClick={issue}>{issuePending ? 'Выпуск…' : 'Выдать выбранному пользователю'}</button></div>
        </NativeDialog>
      ) : null}
      {action ? (
        <ConfirmDialog
          title={action.type === 'reissue' ? 'Перевыпустить профиль?' : 'Отозвать профиль?'}
          description={action.type === 'reissue' ? 'Текущий секрет и публичный ключ будут заменены. Новый секрет появится один раз после операции.' : 'Публичный ключ будет исключён из активного runtime; отозванная запись останется в списке.'}
          confirmLabel={action.type === 'reissue' ? 'Подтвердить перевыпуск' : 'Подтвердить отзыв'}
          onClose={() => {
            actionOperation.current += 1;
            setAction(null);
          }}
          onConfirm={async () => {
            const identity = actionOperation.current;
            if (action.type === 'reissue') {
              const result = await apiClient<IssuedProfile>(`/api/v1/profiles/${action.profile.id}/reissue`, { method: 'POST', body: {}, csrf });
              if (identity !== actionOperation.current) return;
              setIssued(result);
            } else {
              await apiClient<void>(`/api/v1/profiles/${action.profile.id}`, { method: 'DELETE', csrf });
              if (identity !== actionOperation.current) return;
            }
            refresh();
          }}
        />
      ) : null}
      <ProfileDownloadDialog issued={issued} onClose={() => setIssued(null)} />
    </>
  );
}
