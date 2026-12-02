import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach } from 'vitest';

const invokers = new WeakMap<HTMLDialogElement, Element | null>();
let potentialInvoker: Element | null = null;

if (typeof HTMLDialogElement !== 'undefined' && !HTMLDialogElement.prototype.showModal) {
  Object.defineProperties(HTMLDialogElement.prototype, {
    showModal: {
      configurable: true,
      value(this: HTMLDialogElement) {
        invokers.set(this, potentialInvoker ?? document.activeElement);
        potentialInvoker = null;
        this.setAttribute('open', '');
        const target = this.querySelector<HTMLElement>('[autofocus]') ?? this.querySelector<HTMLElement>('button, input, select, textarea, a[href]');
        target?.focus();
      },
    },
    close: {
      configurable: true,
      value(this: HTMLDialogElement, returnValue = '') {
        if (!this.open) return;
        this.returnValue = returnValue;
        this.removeAttribute('open');
        this.dispatchEvent(new Event('close'));
        const invoker = invokers.get(this);
        invokers.delete(this);
        if (invoker instanceof HTMLElement && invoker.isConnected) invoker.focus();
      },
    },
  });

  document.addEventListener('click', (event) => {
    const button = event.target instanceof Element ? event.target.closest('button') : null;
    if (!button) return;
    potentialInvoker = button;
    const form = button.closest('form[method="dialog"]');
    const dialog = form?.closest('dialog');
    if (form && dialog && button.type === 'submit') {
      event.preventDefault();
      dialog.close(button.value);
    }
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    const dialogs = document.querySelectorAll('dialog[open]');
    const dialog = dialogs.item(dialogs.length - 1);
    if (dialog instanceof HTMLDialogElement) {
      event.preventDefault();
      dialog.close();
    }
  });
}

afterEach(() => {
  cleanup();
  potentialInvoker = null;
  window.localStorage.clear();
  window.sessionStorage.clear();
});
