import { useEffect, useId, useRef, useState } from 'react';
import { errorMessage } from '../format';

interface ConfirmDialogProps {
  title: string;
  description: string;
  confirmLabel: string;
  onConfirm: () => Promise<void>;
  onClose: () => void;
}

export function ConfirmDialog({ title, description, confirmLabel, onConfirm, onClose }: ConfirmDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const operation = useRef(0);
  const titleId = useId();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => {
      operation.current += 1;
    };
  }, []);

  const confirm = async () => {
    if (pending) return;
    const identity = ++operation.current;
    setPending(true);
    setError('');
    try {
      await onConfirm();
      if (identity === operation.current) ref.current?.close();
    } catch (cause) {
      if (identity === operation.current) setError(errorMessage(cause));
    } finally {
      if (identity === operation.current) setPending(false);
    }
  };

  return (
    <dialog
      ref={ref}
      className="native-dialog confirm-dialog"
      aria-labelledby={titleId}
      onClose={() => {
        operation.current += 1;
        onClose();
      }}
    >
      <h1 id={titleId}>{title}</h1>
      <p>{description}</p>
      {error ? <p className="form-summary" role="alert">{error}</p> : null}
      <div className="dialog-actions">
        <form method="dialog">
          <button className="secondary-button" value="cancel" autoFocus>Отмена</button>
        </form>
        <button className="danger-button" type="button" disabled={pending} onClick={confirm}>
          {pending ? 'Выполнение…' : confirmLabel}
        </button>
      </div>
    </dialog>
  );
}
