type SessionExpiryListener = () => void;

const listeners = new Set<SessionExpiryListener>();

export function notifySessionExpired(): void {
  for (const listener of [...listeners]) listener();
}

export function subscribeToSessionExpiry(listener: SessionExpiryListener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}
