CREATE TABLE users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    normalized_name TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    expires_at TEXT,
    quota_bytes INTEGER CHECK (quota_bytes >= 0),
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    max_sessions INTEGER NOT NULL CHECK (max_sessions >= 1),
    created_at TEXT NOT NULL
) STRICT;

CREATE TABLE profiles (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE
) STRICT;

CREATE TABLE profile_usage (
    profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    used_bytes INTEGER NOT NULL DEFAULT 0 CHECK (used_bytes >= 0)
) STRICT;

CREATE TRIGGER profile_usage_after_insert
AFTER INSERT ON profile_usage
WHEN NEW.used_bytes != 0
BEGIN
    UPDATE users
    SET used_bytes = used_bytes + NEW.used_bytes
    WHERE id = (SELECT user_id FROM profiles WHERE id = NEW.profile_id);
END;

CREATE TRIGGER profile_usage_after_update
AFTER UPDATE OF used_bytes ON profile_usage
WHEN NEW.used_bytes != OLD.used_bytes
BEGIN
    UPDATE users
    SET used_bytes = used_bytes - OLD.used_bytes + NEW.used_bytes
    WHERE id = (SELECT user_id FROM profiles WHERE id = NEW.profile_id);
END;

CREATE TRIGGER profiles_before_delete
BEFORE DELETE ON profiles
BEGIN
    UPDATE profile_usage SET used_bytes = 0 WHERE profile_id = OLD.id;
END;

CREATE TRIGGER profile_usage_before_delete
BEFORE DELETE ON profile_usage
WHEN OLD.used_bytes != 0
BEGIN
    UPDATE users
    SET used_bytes = used_bytes - OLD.used_bytes
    WHERE id = (SELECT user_id FROM profiles WHERE id = OLD.profile_id);
END;

CREATE TABLE admins (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL,
    normalized_username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret BLOB NOT NULL CHECK (length(totp_secret) = 20),
    totp_pending INTEGER NOT NULL CHECK (totp_pending IN (0, 1)),
    bootstrap_token_hash BLOB CHECK (
        bootstrap_token_hash IS NULL OR length(bootstrap_token_hash) = 32
    ),
    bootstrap_expires_at TEXT,
    csrf_key BLOB NOT NULL CHECK (length(csrf_key) = 32),
    last_totp_step INTEGER CHECK (last_totp_step IS NULL OR last_totp_step >= 0),
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    window_started_at TEXT NOT NULL,
    locked_until TEXT,
    created_at TEXT NOT NULL,
    CHECK (
        (totp_pending = 1 AND bootstrap_token_hash IS NOT NULL AND bootstrap_expires_at IS NOT NULL)
        OR
        (totp_pending = 0 AND bootstrap_token_hash IS NULL AND bootstrap_expires_at IS NULL)
    )
) STRICT;

CREATE TABLE admin_sessions (
    token_hash BLOB PRIMARY KEY CHECK (length(token_hash) = 32),
    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;

CREATE INDEX admin_sessions_expires_at ON admin_sessions(expires_at);
