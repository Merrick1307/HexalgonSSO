import asyncpg
from pathlib import Path
import sys

from app.core.config import POSTGRES_DSN
from app.database.run_migrations import get_database_url, prepare_migration_directory
from yoyo import read_migrations, get_backend

_pool: asyncpg.Pool | None = None


async def get_pool() -> asyncpg.Pool:
    global _pool
    if _pool is None:
        _pool = await asyncpg.create_pool(POSTGRES_DSN, min_size=1, max_size=5)
    return _pool


async def init_db() -> None:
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
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute("""
            CREATE TABLE IF NOT EXISTS yoyo_migration (
                id VARCHAR(255) PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            );
            """)
        raise RuntimeError(f"Failed to run migrations: {e}")
    finally:
        if 'backend' in locals():
            backend.connection.close()


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None
