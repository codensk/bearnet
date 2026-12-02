import { useEffect, useRef } from 'react';
import type { IssuedProfile } from '../api/types';
import { formatUtc } from '../format';

interface ProfileDownloadDialogProps {
  issued: IssuedProfile | null;
  onClose: () => void;
}

export function ProfileDownloadDialog({ issued, onClose }: ProfileDownloadDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const objectUrls = useRef(new Set<string>());

  useEffect(() => {
    const dialog = ref.current;
    if (issued && dialog && !dialog.open) dialog.showModal();
  }, [issued]);

  useEffect(() => {
    const urls = objectUrls.current;
    return () => {
      for (const url of urls) URL.revokeObjectURL(url);
      urls.clear();
    };
  }, []);

  if (!issued) return null;

  const download = () => {
    const blob = new Blob([issued.download.contents], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    objectUrls.current.add(url);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = issued.download.filename;
    anchor.style.display = 'none';
    document.body.append(anchor);
    try {
      anchor.click();
    } finally {
      anchor.remove();
      URL.revokeObjectURL(url);
      objectUrls.current.delete(url);
    }
  };

  return (
    <dialog ref={ref} className="native-dialog download-dialog" aria-labelledby="profile-download-title" onClose={onClose}>
      <h1 id="profile-download-title">Скачать секретный профиль</h1>
      <p className="secret-warning">
        Файл <strong>.bearnet</strong> содержит приватный ключ и bearer-материал. После закрытия его нельзя восстановить через панель; потребуется явный перевыпуск.
      </p>
      <dl className="download-facts">
        <div><dt>Имя файла</dt><dd>{issued.download.filename}</dd></div>
        <div><dt>Создан</dt><dd>{formatUtc(issued.profile.created_at)}</dd></div>
      </dl>
      <div className="dialog-actions">
        <button className="secondary-button" type="button" onClick={() => ref.current?.close()}>Закрыть без скачивания</button>
        <button className="primary-button" type="button" onClick={download}>Скачать .bearnet</button>
      </div>
    </dialog>
  );
}
