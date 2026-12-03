import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ApiError } from '../api/client';
import {
  MAX_ARCHIVE_BYTES,
  backupFilename,
  exportBackup,
  restoreBackup,
  type BackupCredentials,
} from '../api/backup';
import { ConfirmDialog } from '../components/confirm-dialog';
import { errorMessage } from '../format';

const emptyCredentials: BackupCredentials = { password: '', totp: '', passphrase: '' };

interface PendingDownload {
  bytes: Uint8Array;
  url: string;
  filename: string;
}

interface BackupPanelProps {
  csrf: string;
  onRestartRequired: () => void;
}

export function BackupPanel({ csrf, onRestartRequired }: BackupPanelProps) {
  const [exportCredentials, setExportCredentials] = useState<BackupCredentials>({ ...emptyCredentials });
  const [restoreCredentials, setRestoreCredentials] = useState<BackupCredentials>({ ...emptyCredentials });
  const [exportPending, setExportPending] = useState(false);
  const [restorePending, setRestorePending] = useState(false);
  const [exportError, setExportError] = useState('');
  const [restoreError, setRestoreError] = useState('');
  const [restoreStatus, setRestoreStatus] = useState('');
  const [download, setDownload] = useState<PendingDownload | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [confirmRestore, setConfirmRestore] = useState(false);
  const [restartRequired, setRestartRequired] = useState(false);
  const exportOperation = useRef(0);
  const restoreOperation = useRef(0);
  const downloadRef = useRef<PendingDownload | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const restoreInFlight = useRef(false);

  const eraseDownload = () => {
    const current = downloadRef.current;
    if (current) {
      current.bytes.fill(0);
      URL.revokeObjectURL(current.url);
    }
    downloadRef.current = null;
    setDownload(null);
  };

  useEffect(() => () => {
    exportOperation.current += 1;
    restoreOperation.current += 1;
    const current = downloadRef.current;
    if (current) {
      current.bytes.fill(0);
      URL.revokeObjectURL(current.url);
      downloadRef.current = null;
    }
  }, []);

  const clearExportCredentials = () => setExportCredentials({ ...emptyCredentials });
  const clearRestore = () => {
    setRestoreCredentials({ ...emptyCredentials });
    setFile(null);
    if (fileInput.current) fileInput.current.value = '';
  };

  const validateCredentials = (credentials: BackupCredentials, selected: File | null): string => {
    if (!credentials.password || !/^[0-9]{6}$/u.test(credentials.totp) || !credentials.passphrase) {
      return 'Ошибка: введите пароль администратора, шестизначный свежий TOTP и парольную фразу.';
    }
    if (credentials.password === credentials.passphrase) {
      return 'Ошибка: парольная фраза архива должна отличаться от пароля администратора.';
    }
    if (selected && selected.size > MAX_ARCHIVE_BYTES) {
      return 'Ошибка: размер архива превышает 256 МиБ; выберите другой файл.';
    }
    return '';
  };

  const startExport = async (event: FormEvent) => {
    event.preventDefault();
    if (exportPending || restartRequired) return;
    const validation = validateCredentials(exportCredentials, null);
    if (validation) {
      setExportError(validation);
      return;
    }
    const identity = ++exportOperation.current;
    setExportPending(true);
    setExportError('');
    eraseDownload();
    try {
      const bytes = await exportBackup(exportCredentials, csrf);
      if (identity !== exportOperation.current) {
        bytes.fill(0);
        return;
      }
      const blob = new Blob([bytes.slice().buffer], { type: 'application/age' });
      const item = {
        bytes,
        url: URL.createObjectURL(blob),
        filename: backupFilename(new Date()),
      };
      downloadRef.current = item;
      setDownload(item);
    } catch (cause) {
      if (identity === exportOperation.current) setExportError(errorMessage(cause));
    } finally {
      if (identity === exportOperation.current) {
        clearExportCredentials();
        setExportPending(false);
      }
    }
  };

  const downloadArchive = () => {
    const current = downloadRef.current;
    if (!current) return;
    const anchor = document.createElement('a');
    anchor.href = current.url;
    anchor.download = current.filename;
    anchor.rel = 'noopener';
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    eraseDownload();
  };

  const startRestore = (event: FormEvent) => {
    event.preventDefault();
    if (restorePending || restartRequired) return;
    const validation = !file
      ? 'Ошибка: выберите age-архив для восстановления.'
      : validateCredentials(restoreCredentials, file);
    if (validation) {
      setRestoreError(validation);
      return;
    }
    setRestoreError('');
    setRestoreStatus('');
    setConfirmRestore(true);
  };

  const performRestore = async () => {
    if (!file || restorePending || restartRequired) return;
    const identity = ++restoreOperation.current;
    restoreInFlight.current = true;
    setRestorePending(true);
    setRestoreError('');
    try {
      const report = await restoreBackup(restoreCredentials, file, csrf);
      if (identity !== restoreOperation.current) return;
      if (report.restart_required) {
        setRestartRequired(true);
        setRestoreStatus('Восстановление завершено. Требуется полный перезапуск узла и новый вход.');
        onRestartRequired();
      }
    } catch (cause) {
      if (identity === restoreOperation.current) {
        setRestoreError(errorMessage(cause));
        if (cause instanceof ApiError && cause.code === 'network_error') {
          setRestoreStatus('Ответ не получен. Восстановление могло завершиться; проверяйте узел только после полного перезапуска и нового входа.');
        }
      }
    } finally {
      restoreInFlight.current = false;
      if (identity === restoreOperation.current) {
        clearRestore();
        setRestorePending(false);
        setConfirmRestore(false);
      }
    }
  };

  const closeRestore = () => {
    const uncertain = restoreInFlight.current;
    restoreOperation.current += 1;
    restoreInFlight.current = false;
    setConfirmRestore(false);
    clearRestore();
    if (uncertain) {
      setRestoreStatus('Запрос мог быть отправлен до закрытия. Его результат неизвестен; не повторяйте автоматически и проверьте узел после перезапуска.');
    }
  };

  return (
    <section className="backup-section" aria-label="Резервное копирование и восстановление">
      <h2>Резервное копирование и восстановление</h2>
      <p className="section-note">В архив входят согласованный SQLite snapshot, конфигурация, service token и приватный ключ сервера. При настроенном server_config_path добавляется server.toml с параметрами data-plane. Приватные ключи профилей и выданные bearer credentials там отсутствуют: сервер их не хранит.</p>
      {restartRequired ? (
        <div className="secret-warning" role="status">
          <strong>Состояние узла не подтверждено.</strong>
          <p>{restoreStatus}</p>
          <p>Не используйте дальше текущую панель. Выполните полный перезапуск Control и узла, затем проверьте API и войдите заново.</p>
        </div>
      ) : null}
      <div className="backup-grid">
        <section className="backup-operation" aria-labelledby="backup-export-title">
          <h3 id="backup-export-title">Экспорт резервной копии</h3>
          <p className="secret-warning">Используйте уникальную стойкую парольную фразу. Она не сохраняется; без неё архив невосстановим. Повторная проверка расходует текущий TOTP.</p>
          {exportError ? <p className="form-summary" role="alert">{exportError}</p> : null}
          <form className="backup-form" noValidate onSubmit={startExport}>
            <fieldset disabled={exportPending || restartRequired}>
              <div className="field">
                <label htmlFor="export-password">Пароль администратора для экспорта</label>
                <p className="field-help" id="export-password-hint">Текущий пароль; передаётся только в HTTPS body.</p>
                <input id="export-password" name="password" type="password" required autoComplete="current-password" aria-describedby="export-password-hint" value={exportCredentials.password} onChange={(event) => setExportCredentials((value) => ({ ...value, password: event.target.value }))} />
              </div>
              <div className="field">
                <label htmlFor="export-totp">Свежий TOTP для экспорта</label>
                <p className="field-help" id="export-totp-hint">Одно поле, шесть цифр; повторный код будет отклонён.</p>
                <input id="export-totp" name="totp" type="text" required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} aria-describedby="export-totp-hint" value={exportCredentials.totp} onChange={(event) => setExportCredentials((value) => ({ ...value, totp: event.target.value }))} />
              </div>
              <div className="field">
                <label htmlFor="export-passphrase">Парольная фраза архива</label>
                <p className="field-help" id="export-passphrase-hint">Отдельная фраза для age; не совпадает с паролем администратора.</p>
                <input id="export-passphrase" name="passphrase" type="password" required autoComplete="new-password" maxLength={1024} aria-describedby="export-passphrase-hint" value={exportCredentials.passphrase} onChange={(event) => setExportCredentials((value) => ({ ...value, passphrase: event.target.value }))} />
              </div>
              <button className="primary-button" type="submit">Создать резервную копию</button>
            </fieldset>
          </form>
          {exportPending ? <progress className="operation-progress" aria-label="Создание резервной копии" /> : null}
          {download ? (
            <div className="download-ready">
              <p role="status">Архив создан. Скачивание — отдельное действие; после него локальная копия в памяти панели стирается.</p>
              <button className="secondary-button" type="button" onClick={downloadArchive}>Скачать age-архив</button>
            </div>
          ) : null}
        </section>

        <section className="backup-operation" aria-labelledby="backup-restore-title">
          <h3 id="backup-restore-title">Восстановление резервной копии</h3>
          <p className="secret-warning">Восстановление заменяет Control DB и конфигурацию, отзывает сеансы и требует полного перезапуска. Неверная фраза или повреждение не должны менять активные данные, но reauth всё равно расходует TOTP.</p>
          {restoreError ? <p className="form-summary" role="alert">{restoreError}</p> : null}
          {restoreStatus && !restartRequired ? <p className="secret-warning" role="status">{restoreStatus}</p> : null}
          <form className="backup-form" noValidate onSubmit={startRestore}>
            <fieldset disabled={restorePending || restartRequired}>
              <div className="field">
                <label htmlFor="restore-archive">Файл age-архива</label>
                <p className="field-help" id="restore-archive-hint">До 256 МиБ. Подсказка типа не заменяет серверную проверку.</p>
                <input ref={fileInput} id="restore-archive" name="archive" type="file" required accept=".age,application/age" aria-describedby="restore-archive-hint" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
              </div>
              <div className="field">
                <label htmlFor="restore-password">Пароль администратора для восстановления</label>
                <input id="restore-password" name="password" type="password" required autoComplete="current-password" value={restoreCredentials.password} onChange={(event) => setRestoreCredentials((value) => ({ ...value, password: event.target.value }))} />
              </div>
              <div className="field">
                <label htmlFor="restore-totp">Свежий TOTP для восстановления</label>
                <input id="restore-totp" name="totp" type="text" required inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={restoreCredentials.totp} onChange={(event) => setRestoreCredentials((value) => ({ ...value, totp: event.target.value }))} />
              </div>
              <div className="field">
                <label htmlFor="restore-passphrase">Парольная фраза для восстановления</label>
                <input id="restore-passphrase" name="passphrase" type="password" required autoComplete="off" maxLength={1024} value={restoreCredentials.passphrase} onChange={(event) => setRestoreCredentials((value) => ({ ...value, passphrase: event.target.value }))} />
              </div>
              <button className="danger-button" type="submit">Восстановить узел</button>
            </fieldset>
          </form>
          {restorePending ? <progress className="operation-progress" aria-label="Восстановление резервной копии" /> : null}
        </section>
      </div>
      {confirmRestore && file ? (
        <ConfirmDialog
          title="Подтвердить восстановление узла?"
          description={`Архив «${file.name}» заменит активные DB и конфигурацию после проверки. Все сеансы будут отозваны; потребуется полный перезапуск узла и новый вход. Текущий admin session перестанет быть доверенным, а ответ при обрыве может быть неизвестен.`}
          confirmLabel="Подтвердить восстановление"
          onClose={closeRestore}
          onConfirm={performRestore}
        />
      ) : null}
    </section>
  );
}
