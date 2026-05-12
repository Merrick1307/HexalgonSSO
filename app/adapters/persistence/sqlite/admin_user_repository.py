import json
from datetime import datetime, timezone
from uuid import uuid4

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.admin_user import AdminUser
from app.domain.ports.admin_user_repository import AdminUserRepositoryPort


class SQLiteAdminUserRepository(AdminUserRepositoryPort):
    async def create(self, *, username: str, password_hash: str, permissions: list[str]) -> AdminUser:
        conn = get_conn()
        user_id = str(uuid4())
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO admin_users (id, username, password_hash, permissions, is_active)
                    VALUES (?, ?, ?, ?, 1)
                    """,
                    (user_id, username, password_hash, json.dumps(permissions)),
                )
            row = conn.execute("SELECT * FROM admin_users WHERE id = ?", (user_id,)).fetchone()
            return self._to_entity(row)
        finally:
            conn.close()

    async def get_by_username(self, username: str) -> AdminUser | None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM admin_users WHERE lower(username) = lower(?) AND is_active = 1",
                (username,),
            ).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def get_by_id(self, user_id: str) -> AdminUser | None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM admin_users WHERE id = ? AND is_active = 1",
                (user_id,),
            ).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    def _to_entity(self, row) -> AdminUser:
        return AdminUser(
            id=row["id"],
            username=row["username"],
            password_hash=row["password_hash"],
            permissions=json.loads(row["permissions"]),
            is_active=bool(row["is_active"]),
            created_at=datetime.fromtimestamp(int(row["created_at"]), tz=timezone.utc),
        )
