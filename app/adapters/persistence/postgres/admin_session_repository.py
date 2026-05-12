from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.admin_session import AdminSession
from app.domain.ports.admin_session_repository import AdminSessionRepositoryPort


class PostgresAdminSessionRepository(AdminSessionRepositoryPort):
    async def create(self, session: AdminSession) -> AdminSession:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO admin_sessions (id, admin_user_id, created_at, expires_at, revoked_at)
                VALUES ($1, $2, $3, $4, $5)
                """,
                session.id,
                session.admin_user_id,
                session.created_at,
                session.expires_at,
                session.revoked_at,
            )
        return session

    async def get_by_id(self, session_id: str) -> AdminSession | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM admin_sessions WHERE id = $1", session_id)
        return self._to_entity(row) if row else None

    async def revoke(self, session_id: str, revoked_at) -> bool:
        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await conn.execute(
                "UPDATE admin_sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL",
                revoked_at,
                session_id,
            )
        return result == "UPDATE 1"

    def _to_entity(self, row) -> AdminSession:
        return AdminSession(
            id=row["id"],
            admin_user_id=row["admin_user_id"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            revoked_at=row["revoked_at"],
        )
