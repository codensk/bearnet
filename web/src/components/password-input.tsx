import { forwardRef, useState, type ChangeEvent, type FocusEvent } from 'react';

interface PasswordFieldProps {
  id: string;
  name: string;
  label: string;
  value: string;
  autoComplete: 'current-password' | 'new-password';
  helper: string;
  enterKeyHint: 'next' | 'done';
  error?: string;
  onChange: (event: ChangeEvent<HTMLInputElement>) => void;
  onBlur: (event: FocusEvent<HTMLInputElement>) => void;
}

export const PasswordField = forwardRef<HTMLInputElement, PasswordFieldProps>(function PasswordField(
  { id, name, label, value, autoComplete, helper, enterKeyHint, error, onChange, onBlur },
  ref,
) {
  const [visible, setVisible] = useState(false);
  const helperId = `${id}-help`;
  const errorId = `${id}-error`;
  const warningId = `${id}-visibility-warning`;
  const describedBy = [helperId, error ? errorId : null].filter(Boolean).join(' ');

  return (
    <div className="field">
      <label htmlFor={id}>{label}<span className="required-mark" aria-hidden="true"> *</span></label>
      <p className="field-help" id={helperId}>{helper}</p>
      <div className="password-control">
        <input
          ref={ref}
          id={id}
          name={name}
          type={visible ? 'text' : 'password'}
          value={value}
          autoComplete={autoComplete}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          enterKeyHint={enterKeyHint}
          required
          aria-describedby={describedBy}
          aria-invalid={error ? true : undefined}
          onChange={onChange}
          onBlur={onBlur}
        />
        <button
          className="password-toggle"
          type="button"
          aria-controls={id}
          aria-pressed={visible}
          aria-describedby={warningId}
          onClick={() => setVisible((current) => !current)}
        >
          {visible ? 'Скрыть пароль' : 'Показать пароль'}
        </button>
        <span className="visually-hidden" id={warningId}>Пароль будет виден на экране.</span>
      </div>
      {error ? <p className="field-error" id={errorId}>{error}</p> : null}
    </div>
  );
});
