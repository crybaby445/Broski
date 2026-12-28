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
POSTGRES_AUDIT_TRIGGER_STATEMENTS: tuple[str, ...] = (
    "CREATE OR REPLACE FUNCTION audit_events_append_only() RETURNS trigger AS $$ "
    "BEGIN RAISE EXCEPTION 'audit_events is append-only'; END; $$ LANGUAGE plpgsql",
    "DROP TRIGGER IF EXISTS audit_events_no_write ON audit_events",
    "CREATE TRIGGER audit_events_no_write BEFORE UPDATE OR DELETE ON audit_events "
    "FOR EACH ROW EXECUTE FUNCTION audit_events_append_only()",
)
POSTGRES_AUDIT_TRIGGER_DROP_STATEMENTS: tuple[str, ...] = (
    "DROP TRIGGER IF EXISTS audit_events_no_write ON audit_events",
    "DROP FUNCTION IF EXISTS audit_events_append_only()",
)
