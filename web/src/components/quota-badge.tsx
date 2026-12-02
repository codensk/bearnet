import type { User } from '../api/types';
import { formatBytes, isSafeCounter } from '../format';

export function QuotaBadge({ user }: { user: User }) {
  const validUsage = isSafeCounter(user.used_bytes);
  const validQuota = user.quota_bytes === null || isSafeCounter(user.quota_bytes);
  const progress = validUsage && isSafeCounter(user.quota_bytes)
    ? user.quota_bytes === 0
      ? user.used_bytes === 0 ? 0 : 100
      : Math.min(100, (user.used_bytes / user.quota_bytes) * 100)
    : null;

  return (
    <div className="quota-badge">
      <span className="numeric">
        {formatBytes(user.used_bytes)} / {user.quota_bytes === null ? 'без лимита' : formatBytes(user.quota_bytes)}
      </span>
      <small>Квота общая для всех профилей</small>
      {progress !== null ? <progress max={100} value={progress} aria-label="Использование общей квоты" /> : null}
      {!validUsage || !validQuota ? <small>Точное значение недоступно</small> : null}
    </div>
  );
}
