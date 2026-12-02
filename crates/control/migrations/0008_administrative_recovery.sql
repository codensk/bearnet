CREATE TABLE maintenance_operations (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('apply_update', 'rollback')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'completed', 'failed', 'recovery_required')),
    created_at TEXT NOT NULL,
    completed_at TEXT,
    CHECK (
        (state = 'pending' AND completed_at IS NULL)
        OR
        (state != 'pending' AND completed_at IS NOT NULL)
    )
) STRICT;

CREATE INDEX maintenance_operations_recovery
ON maintenance_operations(state, created_at);
