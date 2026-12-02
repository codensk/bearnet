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
