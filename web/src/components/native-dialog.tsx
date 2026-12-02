import { useEffect, useId, useRef, type ReactNode } from 'react';

interface NativeDialogProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
  className?: string;
}

export function NativeDialog({ title, onClose, children, className = '' }: NativeDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
  }, []);

  return (
    <dialog ref={ref} className={`native-dialog ${className}`} aria-labelledby={titleId} onClose={onClose}>
      <h1 id={titleId}>{title}</h1>
      {children}
    </dialog>
  );
}
