from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.admin_session import AdminSession
from app.domain.ports.admin_session_repository import AdminSessionRepositoryPort


class SQLiteAdminSessionRepository(AdminSessionRepositoryPort):
    async def create(self, session: AdminSession) -> AdminSession:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO admin_sessions (id, admin_user_id, created_at, expires_at, revoked_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        session.id,
                        session.admin_user_id,
                        int(session.created_at.timestamp()),
                        int(session.expires_at.timestamp()),
                        int(session.revoked_at.timestamp()) if session.revoked_at else None,
                    ),
                )
            return session
        finally:
            conn.close()

    async def get_by_id(self, session_id: str) -> AdminSession | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM admin_sessions WHERE id = ?", (session_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def revoke(self, session_id: str, revoked_at: datetime) -> bool:
        conn = get_conn()
        try:
            with conn:
                cursor = conn.execute(
                    "UPDATE admin_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                    (int(revoked_at.timestamp()), session_id),
                )
            return cursor.rowcount > 0
        finally:
            conn.close()

    def _to_entity(self, row) -> AdminSession:
        return AdminSession(
            id=row["id"],
            admin_user_id=row["admin_user_id"],
            created_at=datetime.fromtimestamp(int(row["created_at"]), tz=timezone.utc),
            expires_at=datetime.fromtimestamp(int(row["expires_at"]), tz=timezone.utc),
            revoked_at=datetime.fromtimestamp(int(row["revoked_at"]), tz=timezone.utc) if row["revoked_at"] else None,
        )
