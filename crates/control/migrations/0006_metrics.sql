ALTER TABLE control_sessions
ADD COLUMN transport TEXT NOT NULL DEFAULT 'unknown' CHECK (
    transport IN ('udp', 'https', 'unknown')
);

CREATE TABLE metric_rollups (
    bucket_start INTEGER NOT NULL,
    bucket_seconds INTEGER NOT NULL CHECK (bucket_seconds IN (60, 3600)),
    transport TEXT NOT NULL CHECK (transport IN ('udp', 'https')),
    bytes_in INTEGER NOT NULL CHECK (bytes_in >= 0),
    bytes_out INTEGER NOT NULL CHECK (bytes_out >= 0),
    reconnects INTEGER NOT NULL CHECK (reconnects >= 0),
    handshake_errors INTEGER NOT NULL CHECK (handshake_errors >= 0),
    PRIMARY KEY (bucket_start, bucket_seconds, transport)
) STRICT;

CREATE TABLE metric_session_cursors (
    control_session_id TEXT PRIMARY KEY REFERENCES control_sessions(id) ON DELETE CASCADE,
    bytes_in INTEGER NOT NULL CHECK (bytes_in >= 0),
    bytes_out INTEGER NOT NULL CHECK (bytes_out >= 0)
) STRICT;

CREATE TABLE metric_event_cursors (
    source_id TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('udp', 'https')),
    reconnects INTEGER NOT NULL CHECK (reconnects >= 0),
    handshake_errors INTEGER NOT NULL CHECK (handshake_errors >= 0),
    PRIMARY KEY (source_id, transport)
) STRICT;
