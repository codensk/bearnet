CREATE TABLE runtime_outbox (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    snapshot TEXT NOT NULL
) STRICT;
