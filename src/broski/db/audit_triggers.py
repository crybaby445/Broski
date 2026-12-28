"""SQLite triggers enforcing append-only audit_events at the database layer."""

AUDIT_TRIGGER_STATEMENTS: tuple[str, ...] = (
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_update "
    "BEFORE UPDATE ON audit_events BEGIN "
    "SELECT RAISE(ABORT, 'audit_events is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS audit_events_no_delete "
    "BEFORE DELETE ON audit_events BEGIN "
    "SELECT RAISE(ABORT, 'audit_events is append-only'); END",
)
AUDIT_TRIGGER_DROP_STATEMENTS: tuple[str, ...] = (
    "DROP TRIGGER IF EXISTS audit_events_no_update",
    "DROP TRIGGER IF EXISTS audit_events_no_delete",
)
