from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.session import Session
from app.domain.ports.session_repository import SessionRepositoryPort
from datetime import datetime


class PostgresSessionRepository(SessionRepositoryPort):
    async def create(self, *, session_id: str, user_id: str, session_jti: str, created_at: datetime, expires_at: datetime) -> Session:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute("INSERT INTO global_sessions (id, user_id, session_jti, created_at, expires_at) VALUES ($1,$2,$3,$4,$5)", session_id, user_id, session_jti, created_at, expires_at)
        return Session(id=session_id, user_id=user_id, session_jti=session_jti, created_at=created_at, expires_at=expires_at)

    async def get_by_id(self, session_id: str) -> Session | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM global_sessions WHERE id = $1", session_id)
            return self._to_entity(row) if row else None

    async def revoke(self, session_id: str, revoked_at: datetime) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute("UPDATE global_sessions SET revoked_at = $2 WHERE id = $1", session_id, revoked_at)

    async def revoke_all_for_user(self, user_id: str, revoked_at: datetime) -> int:
        pool = await get_pool()
        async with pool.acquire() as conn:
            status = await conn.execute("UPDATE global_sessions SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL", user_id, revoked_at)
            return int(status.split()[-1])

    async def delete_expired(self, now: datetime) -> int:
        pool = await get_pool()
        async with pool.acquire() as conn:
            status = await conn.execute("DELETE FROM global_sessions WHERE expires_at <= $1", now)
            return int(status.split()[-1])

    def _to_entity(self, row) -> Session:
        return Session(id=row['id'], user_id=row['user_id'], session_jti=row['session_jti'], created_at=row['created_at'], expires_at=row['expires_at'], revoked_at=row['revoked_at'])
