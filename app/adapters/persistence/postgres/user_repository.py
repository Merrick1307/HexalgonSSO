from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.user import User
from app.domain.ports.user_repository import UserRepositoryPort
from datetime import datetime, timezone
from uuid import uuid4


class PostgresUserRepository(UserRepositoryPort):
    async def get_by_email(self, email: str) -> User | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM global_users WHERE lower(email) = lower($1) AND is_active = TRUE", email)
            return self._to_entity(row) if row else None

    async def get_by_id(self, user_id: str) -> User | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM global_users WHERE id = $1 AND is_active = TRUE", user_id)
            return self._to_entity(row) if row else None

    async def create(self, *, email: str, password_hash: str, first_name: str | None, last_name: str | None, email_verified: bool = False) -> User:
        user_id = str(uuid4())
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO global_users (id, email, password_hash, first_name, last_name, email_verified) VALUES ($1,$2,$3,$4,$5,$6)",
                user_id, email, password_hash, first_name, last_name, email_verified,
            )
            row = await conn.fetchrow("SELECT * FROM global_users WHERE id = $1", user_id)
            return self._to_entity(row)

    def _to_entity(self, row) -> User:
        return User(id=row['id'], email=row['email'], password_hash=row['password_hash'], first_name=row['first_name'], last_name=row['last_name'], email_verified=bool(row['email_verified']), is_active=bool(row['is_active']), created_at=row['created_at'])
