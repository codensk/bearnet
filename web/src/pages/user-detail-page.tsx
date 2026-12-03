import { useEffect, useRef, useState } from 'react';
import { apiClient } from '../api/client';
import type { IssuedProfile, User, UserInput } from '../api/types';
import { ConfirmDialog } from '../components/confirm-dialog';
import { ProfileDownloadDialog } from '../components/profile-download-dialog';
import { QuotaBadge } from '../components/quota-badge';
import { UserForm } from '../components/user-form';
import { errorMessage, formatCount, formatUtc, isValidTimestamp, userStatus } from '../format';
import { RouterLink, useRouter } from '../router';

type Action = 'reset' | 'disable' | 'delete';

export function UserDetailPage({ userId, csrf }: { userId: string; csrf: string }) {
  const { navigate } = useRouter();
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [reload, setReload] = useState(0);
  const [editing, setEditing] = useState(false);
  const [action, setAction] = useState<Action | null>(null);
  const [issued, setIssued] = useState<IssuedProfile | null>(null);
  const [issuePending, setIssuePending] = useState(false);
  const issueOperation = useRef(0);
  const actionOperation = useRef(0);
  const editOperation = useRef(0);
  const userIdRef = useRef(userId);
  userIdRef.current = userId;

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    setUser(null);
    setEditing(false);
    setIssued(null);
    setAction(null);
    issueOperation.current += 1;
    actionOperation.current += 1;
    editOperation.current += 1;
    apiClient<User>(`/api/v1/users/${userId}`)
      .then((result) => {
        if (active) setUser(result);
      })
      .catch((cause: unknown) => {
        if (active) setError(errorMessage(cause));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      issueOperation.current += 1;
      actionOperation.current += 1;
      editOperation.current += 1;
    };
  }, [userId, reload]);

  const refresh = () => setReload((value) => value + 1);
  const openAction = (next: Action) => {
    actionOperation.current += 1;
    setAction(next);
  };

  const save = async (input: UserInput) => {
    const identity = editOperation.current;
    const editedUserId = userId;
    const updated = await apiClient<User>(`/api/v1/users/${editedUserId}`, { method: 'PUT', body: input, csrf });
    if (identity !== editOperation.current || userIdRef.current !== editedUserId) return;
    setUser(updated);
    setEditing(false);
  };
  const openEdit = () => {
    editOperation.current += 1;
    setEditing(true);
  };
  const cancelEdit = () => {
    editOperation.current += 1;
    setEditing(false);
  };

  const issue = async () => {
    if (issuePending) return;
    const identity = ++issueOperation.current;
    setIssuePending(true);
    setError('');
    try {
      const result = await apiClient<IssuedProfile>('/api/v1/profiles', {
        method: 'POST', body: { user_id: userId }, csrf,
      });
      if (identity === issueOperation.current) setIssued(result);
    } catch (cause) {
      if (identity === issueOperation.current) setError(errorMessage(cause));
    } finally {
      if (identity === issueOperation.current) setIssuePending(false);
    }
  };

  if (loading && !user) {
    return <><p className="page-kicker">Пользователь</p><h1 id="content" tabIndex={-1}>Загрузка пользователя</h1><p>Загрузка пользователя…</p></>;
  }
  if (!user) {
    return <><p className="page-kicker">Пользователь</p><h1 id="content" tabIndex={-1}>Пользователь недоступен</h1><div className="form-summary" role="alert">{error || 'Пользователь не найден'}</div><RouterLink className="text-link" to="/users">К списку пользователей</RouterLink></>;
  }

  const confirmation = action === 'reset'
    ? { title: 'Сбросить квоту?', description: `Общий расход всех профилей «${user.name}» будет обнулён. Это не изменяет размер квоты.`, label: 'Подтвердить сброс квоты' }
    : action === 'disable'
      ? { title: 'Отключить пользователя?', description: 'Все профили потеряют доступ. Отдельной операции включения в API нет.', label: 'Подтвердить отключение' }
      : { title: 'Удалить пользователя?', description: 'Пользователь и его профили будут удалены. Восстановить одноразовые файлы будет невозможно.', label: 'Подтвердить удаление' };
  const legacyName = Array.from(user.name).length > 200;

  return (
    <>
      <RouterLink className="back-link" to="/users">← Все пользователи</RouterLink>
      <p className="page-kicker">Политика доступа</p>
      <div className="page-heading-row">
        <div>
          <h1 id="content" tabIndex={-1}>{user.name}</h1>
          <p className="page-intro">Создан: {formatUtc(user.created_at)}</p>
        </div>
        <span className="status-label">{userStatus(user)}</span>
      </div>
      {error ? <div className="form-summary" role="alert">{error}</div> : null}
      {legacyName ? <p className="section-note">Имя из прежней версии длиннее 200 символов. Сократите его при редактировании; отключение и удаление остаются доступными.</p> : null}
      {editing ? (
        <section className="raised-panel" aria-labelledby="edit-user-heading">
          <h2 id="edit-user-heading">Редактирование политики</h2>
          <UserForm key={user.id} initial={user} submitLabel="Сохранить изменения" onSubmit={save} onCancel={cancelEdit} />
        </section>
      ) : (
        <section className="detail-ledger" aria-labelledby="policy-heading">
          <h2 id="policy-heading">Общие ограничения</h2>
          <dl>
            <div><dt>Состояние</dt><dd>{userStatus(user)}</dd></div>
            <div><dt>Срок действия</dt><dd>{user.expires_at === null ? 'Без срока' : isValidTimestamp(user.expires_at) ? <time dateTime={user.expires_at}>{formatUtc(user.expires_at)}</time> : 'Недоступно'}</dd></div>
            <div><dt>Квота</dt><dd><QuotaBadge user={user} /><span className="visually-hidden">Общий расход всех профилей</span></dd></div>
            <div><dt>Одновременные сессии</dt><dd>{formatCount(user.max_sessions)} на все профили</dd></div>
            <div><dt>UUID</dt><dd className="identifier">{user.id}</dd></div>
          </dl>
          <div className="management-actions">
            <button className="primary-button" type="button" onClick={openEdit}>Редактировать пользователя</button>
            <button className="secondary-button" type="button" disabled={issuePending} onClick={issue}>{issuePending ? 'Выпуск…' : 'Выдать профиль'}</button>
            <button className="secondary-button" type="button" onClick={() => openAction('reset')}>Сбросить квоту</button>
            {user.enabled ? <button className="danger-button" type="button" onClick={() => openAction('disable')}>Отключить пользователя</button> : null}
            <button className="danger-button" type="button" onClick={() => openAction('delete')}>Удалить пользователя</button>
          </div>
        </section>
      )}
      {action ? (
        <ConfirmDialog
          title={confirmation.title}
          description={confirmation.description}
          confirmLabel={confirmation.label}
          onClose={() => {
            actionOperation.current += 1;
            setAction(null);
          }}
          onConfirm={async () => {
            const identity = actionOperation.current;
            if (action === 'delete') {
              await apiClient<void>(`/api/v1/users/${userId}`, { method: 'DELETE', csrf });
              if (identity === actionOperation.current) navigate('/users');
              return;
            }
            const suffix = action === 'reset' ? 'reset-quota' : 'disable';
            await apiClient<void>(`/api/v1/users/${userId}/${suffix}`, { method: 'POST', body: {}, csrf });
            if (identity === actionOperation.current) refresh();
          }}
        />
      ) : null}
      <ProfileDownloadDialog issued={issued} onClose={() => setIssued(null)} />
    </>
  );
}
