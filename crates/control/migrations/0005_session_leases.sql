ALTER TABLE control_sessions
ADD COLUMN last_heartbeat_at TEXT NOT NULL DEFAULT '1970-01-01T00:00:00.000000Z';

UPDATE control_sessions
SET last_heartbeat_at = started_at;
