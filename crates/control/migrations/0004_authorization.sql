CREATE TABLE control_sessions (
    id TEXT PRIMARY KEY,
    open_request_id TEXT NOT NULL UNIQUE,
    profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    started_at TEXT NOT NULL,
    closed_at TEXT,
    close_request_id TEXT UNIQUE,
    ip_bytes_in INTEGER NOT NULL DEFAULT 0 CHECK (ip_bytes_in >= 0),
    ip_bytes_out INTEGER NOT NULL DEFAULT 0 CHECK (ip_bytes_out >= 0),
    termination TEXT,
    CHECK (
        (closed_at IS NULL AND close_request_id IS NULL AND termination IS NULL)
        OR
        (
            closed_at IS NOT NULL
            AND close_request_id IS NOT NULL
            AND termination IN ('closed', 'disabled', 'expired', 'quota_exceeded', 'revoked')
        )
    )
) STRICT;

CREATE INDEX control_sessions_active_user
ON control_sessions(user_id, closed_at);
CREATE INDEX control_sessions_profile
ON control_sessions(profile_id, closed_at);

CREATE TABLE session_accounting (
    request_id TEXT PRIMARY KEY,
    control_session_id TEXT NOT NULL REFERENCES control_sessions(id) ON DELETE CASCADE,
    operation TEXT NOT NULL CHECK (operation IN ('heartbeat', 'close')),
    ip_bytes_in_delta INTEGER NOT NULL CHECK (ip_bytes_in_delta >= 0),
    ip_bytes_out_delta INTEGER NOT NULL CHECK (ip_bytes_out_delta >= 0)
) STRICT;

CREATE INDEX session_accounting_session
ON session_accounting(control_session_id, request_id);
