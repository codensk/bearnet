CREATE TABLE settings_revisions (
    revision INTEGER PRIMARY KEY CHECK (revision >= 1),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'superseded', 'failed')),
    settings_json TEXT NOT NULL CHECK (length(settings_json) <= 65536 AND json_valid(settings_json)),
    created_at TEXT NOT NULL
) STRICT;

CREATE UNIQUE INDEX settings_one_active
ON settings_revisions(state)
WHERE state = 'active';
CREATE UNIQUE INDEX settings_one_pending
ON settings_revisions(state)
WHERE state = 'pending';

CREATE TABLE audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_id TEXT,
    metadata_json TEXT NOT NULL CHECK (length(metadata_json) <= 4096 AND json_valid(metadata_json))
) STRICT;

CREATE INDEX audit_events_created
ON audit_events(id);
