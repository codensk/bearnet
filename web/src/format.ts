import type { User } from './api/types';

const integer = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 2 });
const percent = new Intl.NumberFormat('ru-RU', { maximumFractionDigits: 1 });
const utc = new Intl.DateTimeFormat('ru-RU', {
  dateStyle: 'short',
  timeStyle: 'medium',
  timeZone: 'UTC',
});

export function isSafeCounter(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function formatCount(value: unknown): string {
  return isSafeCounter(value) ? integer.format(value) : 'Недоступно';
}

function formatScaled(value: unknown, base: number, units: string[]): string {
  if (!isSafeCounter(value)) return 'Недоступно';
  let tier = 0;
  let scaled = value;
  while (scaled >= base && tier < units.length - 1) {
    scaled /= base;
    tier += 1;
  }
  if (tier === 0) return `${integer.format(value)} ${units[0]}`;
  const rounded = Number(scaled.toFixed(2));
  return `${scaled === rounded ? '' : '≈ '}${decimal.format(scaled)} ${units[tier]}`;
}

export function formatBytes(value: unknown): string {
  return formatScaled(value, 1024, ['Б', 'КиБ', 'МиБ', 'ГиБ', 'ТиБ', 'ПиБ', 'ЭиБ']);
}

export function formatRate(value: unknown): string {
  return formatScaled(value, 1000, ['бит/с', 'кбит/с', 'Мбит/с', 'Гбит/с', 'Тбит/с', 'Пбит/с']);
}

export function formatPercent(value: unknown): string {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100
    ? `${percent.format(value)}%`
    : 'Недоступно';
}

export function isValidTimestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value));
}

export function formatUtc(value: unknown): string {
  return isValidTimestamp(value) ? `${utc.format(new Date(value))} UTC` : 'Недоступно';
}

export function transportLabel(value: unknown): string {
  if (value === 'udp') return 'UDP';
  if (value === 'https') return 'HTTPS';
  return 'Неизвестный транспорт';
}

export function userStatus(user: User, now = Date.now()): string {
  if (!user.enabled) return 'Отключён';
  if (user.expires_at !== null) {
    if (!isValidTimestamp(user.expires_at)) return 'Срок недоступен';
    if (Date.parse(user.expires_at) <= now) return 'Истёк';
  }
  if (
    isSafeCounter(user.quota_bytes) &&
    isSafeCounter(user.used_bytes) &&
    user.used_bytes >= user.quota_bytes
  ) {
    return 'Квота исчерпана';
  }
  return 'Активен';
}

export function errorMessage(error: unknown): string {
  return error instanceof Error && error.message ? error.message : 'Не удалось выполнить запрос';
}

export function bucketLag(seconds: unknown): string {
  if (!isSafeCounter(seconds) || seconds <= 0) return 'неизвестный интервал';
  if (seconds < 3600) return `${formatCount(seconds / 60)} мин`;
  if (seconds < 86_400) return `${formatCount(seconds / 3600)} ч`;
  return `${formatCount(seconds / 86_400)} дн`;
}
