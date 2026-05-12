import json
import sqlite3
from pathlib import Path

from app.core.config import SQLITE_PATH
from app.database.run_migrations import get_database_url, prepare_migration_directory
from yoyo import read_migrations, get_backend


def get_conn() -> sqlite3.Connection:
    SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize database using Yoyo migrations."""
    try:
        # Get database URL and migrations path
        db_url = get_database_url()
        # Initialize yoyo and apply migrations
        backend = get_backend(db_url)
        migrations = read_migrations(str(prepare_migration_directory()))
        
        pending = backend.to_apply(migrations)
        if pending:
            print(f"Applying {len(pending)} migration(s)...")
            for migration in pending:
                print(f"  → {migration.id}")
            backend.apply_migrations(pending)
            print("Database migrations applied successfully")
        else:
            print("No pending migrations")
            
    except Exception as e:
        # Fallback to manual schema creation if migrations fail
        conn = get_conn()
        with conn:
            conn.execute("""
            CREATE TABLE IF NOT EXISTS yoyo_migration (
                id VARCHAR(255) PRIMARY KEY,
                applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """)
        conn.close()
        raise RuntimeError(f"Failed to run migrations: {e}")
    finally:
        if 'backend' in locals():
            backend.connection.close()


def _migrate_legacy_tables(conn: sqlite3.Connection) -> None:
    cols = {row['name'] for row in conn.execute("PRAGMA table_info(oidc_clients)").fetchall()}
    if 'redirect_uri' in cols and 'redirect_uris' not in cols:
        with conn:
            conn.execute("ALTER TABLE oidc_clients ADD COLUMN redirect_uris TEXT")
            rows = conn.execute("SELECT client_id, redirect_uri FROM oidc_clients WHERE redirect_uris IS NULL").fetchall()
            for row in rows:
                conn.execute("UPDATE oidc_clients SET redirect_uris = ? WHERE client_id = ?", (json.dumps([row['redirect_uri']]), row['client_id']))
