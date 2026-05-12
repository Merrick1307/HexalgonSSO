#!/usr/bin/env python3
"""
Database migration runner using yoyo-migrations.

Usage:
    python -m app.database.run_migrations apply      # Apply pending migrations
    python -m app.database.run_migrations rollback   # Rollback last migration
    python -m app.database.run_migrations list       # List all migrations
    python -m app.database.run_migrations status     # Show migration status
    
Environment variables:
    DATABASE_BACKEND: sqlite or postgres
    POSTGRES_DSN: PostgreSQL connection string
    SQLITE_PATH: SQLite database path
"""

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

# Add project root to path for imports
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from yoyo import read_migrations, get_backend
from app.core.config import DATABASE_BACKEND, POSTGRES_DSN, SQLITE_PATH


def get_database_url() -> str:
    """Get database URL based on backend configuration."""
    if DATABASE_BACKEND == 'postgres':
        return POSTGRES_DSN
    elif DATABASE_BACKEND == 'sqlite':
        return f"sqlite:///{SQLITE_PATH}"
    else:
        raise ValueError(f"Unsupported DATABASE_BACKEND: {DATABASE_BACKEND}")


def get_migrations_path() -> Path:
    """Get path to migrations directory."""
    return project_root / "migrations"


def get_migration_sources() -> list[Path]:
    """Return backend-specific migration files in deterministic order."""
    migrations_path = get_migrations_path()
    if DATABASE_BACKEND == "sqlite":
        files = sorted(migrations_path.glob("*_sqlite.sql"))
    else:
        files = sorted(path for path in migrations_path.glob("*.sql") if not path.name.endswith("_sqlite.sql"))
    return files


def prepare_migration_directory() -> Path:
    """
    Yoyo expects a directory source, not individual files.
    Build a temporary directory containing only the backend-specific migrations.
    """
    temp_dir = Path(tempfile.mkdtemp(prefix=f"hexalgon-migrations-{DATABASE_BACKEND}-"))
    for source in get_migration_sources():
        shutil.copy2(source, temp_dir / source.name)
    return temp_dir


def apply_migrations(backend, migrations):
    """Apply all pending migrations."""
    pending = backend.to_apply(migrations)
    if not pending:
        print("No pending migrations")
        return
    
    print(f"Applying {len(pending)} migration(s)...")
    for migration in pending:
        print(f"  → {migration.id}")
    
    backend.apply_migrations(pending)
    print("Migrations applied successfully")


def rollback_migrations(backend, migrations, count: int = 1):
    """Rollback last N migrations."""
    applied = list(backend.to_rollback(migrations))
    if not applied:
        print("No migrations to rollback")
        return
    
    to_rollback = applied[:count]
    print(f"Rolling back {len(to_rollback)} migration(s)...")
    for migration in to_rollback:
        print(f"  ← {migration.id}")
    
    backend.rollback_migrations(to_rollback)
    print("✓ Rollback completed successfully")


def list_migrations(backend, migrations):
    """List all migrations and their status."""
    applied = set(m.id for m in backend.to_rollback(migrations))
    pending = set(m.id for m in backend.to_apply(migrations))
    
    print("\nMigrations:")
    print("-" * 60)
    
    all_migrations = sorted(migrations, key=lambda m: m.id)
    for migration in all_migrations:
        if migration.id in applied:
            status = "applied"
        elif migration.id in pending:
            status = "pending"
        else:
            status = "? unknown"
        print(f"  {status:12} {migration.id}")
    
    print(f"Total: {len(all_migrations)} | Applied: {len(applied)} | Pending: {len(pending)}")


def show_status(backend, migrations):
    """Show current migration status."""
    applied = list(backend.to_rollback(migrations))
    pending = list(backend.to_apply(migrations))

    print(f"\nApplied migrations: {len(applied)}")
    print(f"Pending migrations: {len(pending)}")
    
    if pending:
        print("\nPending:")
        for m in pending[:5]:
            print(f"  ○ {m.id}")
        if len(pending) > 5:
            print(f"  ... and {len(pending) - 5} more")
    
    if applied:
        print("\nLast applied:")
        for m in applied[:3]:
            print(f"  ✓ {m.id}")


def main():
    parser = argparse.ArgumentParser(
        description="HEXALGON SSO Database Migration Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument(
        "command",
        choices=["apply", "rollback", "list", "status"],
        help="Migration command to execute"
    )
    parser.add_argument(
        "-n", "--count",
        type=int,
        default=1,
        help="Number of migrations to rollback (default: 1)"
    )
    parser.add_argument(
        "--database-url",
        help="Database connection URL (overrides config)"
    )
    
    args = parser.parse_args()
    
    # Get database URL
    db_url = args.database_url or get_database_url()
    migrations_path = get_migrations_path()
    
    print(f"Backend: {DATABASE_BACKEND}")
    print(f"Database: {db_url.split('@')[-1] if '@' in db_url else db_url}")
    print(f"Migrations: {migrations_path}")
    
    # Initialize yoyo
    try:
        backend = get_backend(db_url)
        migrations = read_migrations(str(prepare_migration_directory()))
    except Exception as e:
        print(f"Error connecting to database: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Execute command
    try:
        if args.command == "apply":
            apply_migrations(backend, migrations)
        elif args.command == "rollback":
            rollback_migrations(backend, migrations, args.count)
        elif args.command == "list":
            list_migrations(backend, migrations)
        elif args.command == "status":
            show_status(backend, migrations)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    finally:
        backend.connection.close()


if __name__ == "__main__":
    main()
