import json
from uuid import uuid4

from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.admin_user import AdminUser
from app.domain.ports.admin_user_repository import AdminUserRepositoryPort


class PostgresAdminUserRepository(AdminUserRepositoryPort):
    async def create(self, *, username: str, password_hash: str, permissions: list[str]) -> AdminUser:
        pool = await get_pool()
        user_id = str(uuid4())
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO admin_users (id, username, password_hash, permissions, is_active)
                VALUES ($1, $2, $3, $4, TRUE)
                """,
                user_id,
                username,
                password_hash,
                json.dumps(permissions),
            )
            row = await conn.fetchrow("SELECT * FROM admin_users WHERE id = $1", user_id)
        return self._to_entity(row)

    async def get_by_username(self, username: str) -> AdminUser | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM admin_users WHERE lower(username) = lower($1) AND is_active = TRUE",
                username,
            )
        return self._to_entity(row) if row else None

    async def get_by_id(self, user_id: str) -> AdminUser | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM admin_users WHERE id = $1 AND is_active = TRUE",
                user_id,
            )
        return self._to_entity(row) if row else None

    def _to_entity(self, row) -> AdminUser:
        return AdminUser(
            id=row["id"],
            username=row["username"],
            password_hash=row["password_hash"],
            permissions=json.loads(row["permissions"]),
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )
