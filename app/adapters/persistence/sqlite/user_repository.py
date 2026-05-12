from datetime import datetime, timezone
from uuid import uuid4

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.user import User
from app.domain.ports.user_repository import UserRepositoryPort


class SQLiteUserRepository(UserRepositoryPort):
    async def get_by_email(self, email: str) -> User | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM global_users WHERE lower(email) = lower(?) AND is_active = 1", (email,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def get_by_id(self, user_id: str) -> User | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM global_users WHERE id = ? AND is_active = 1", (user_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def create(self, *, email: str, password_hash: str, first_name: str | None, last_name: str | None, email_verified: bool = False) -> User:
        conn = get_conn()
        user_id = str(uuid4())
        with conn:
            conn.execute(
                "INSERT INTO global_users (id, email, password_hash, first_name, last_name, email_verified) VALUES (?, ?, ?, ?, ?, ?)",
                (user_id, email, password_hash, first_name, last_name, int(email_verified)),
            )
        try:
            row = conn.execute("SELECT * FROM global_users WHERE id = ?", (user_id,)).fetchone()
            return self._to_entity(row)
        finally:
            conn.close()

    def _to_entity(self, row) -> User:
        created_at = row['created_at']
        if isinstance(created_at, str) and 'T' in created_at:
            created = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
        else:
            created = datetime.now(timezone.utc)
        return User(
            id=row['id'],
            email=row['email'],
            password_hash=row['password_hash'],
            first_name=row['first_name'],
            last_name=row['last_name'],
            email_verified=bool(row['email_verified']),
            is_active=bool(row['is_active']),
            created_at=created,
        )
