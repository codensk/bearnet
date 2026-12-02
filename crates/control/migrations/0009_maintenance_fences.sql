CREATE TABLE maintenance_operations_v9 (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('apply_update', 'rollback')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'completed', 'failed', 'recovery_required', 'not_received')),
    created_at TEXT NOT NULL,
    completed_at TEXT,
    CHECK (
        (state = 'pending' AND completed_at IS NULL)
        OR
        (state != 'pending' AND completed_at IS NOT NULL)
    )
) STRICT;

INSERT INTO maintenance_operations_v9
SELECT id, actor, operation, state, created_at, completed_at FROM maintenance_operations;
DROP TABLE maintenance_operations;
ALTER TABLE maintenance_operations_v9 RENAME TO maintenance_operations;
CREATE INDEX maintenance_operations_recovery
ON maintenance_operations(state, created_at);
