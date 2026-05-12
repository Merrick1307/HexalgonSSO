from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.session import Session
from app.domain.ports.session_repository import SessionRepositoryPort


class SQLiteSessionRepository(SessionRepositoryPort):
    async def create(self, *, session_id: str, user_id: str, session_jti: str, created_at: datetime, expires_at: datetime) -> Session:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    "INSERT INTO global_sessions (id, user_id, session_jti, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                    (session_id, user_id, session_jti, int(created_at.timestamp()), int(expires_at.timestamp())),
                )
            return Session(id=session_id, user_id=user_id, session_jti=session_jti, created_at=created_at, expires_at=expires_at)
        finally:
            conn.close()

    async def get_by_id(self, session_id: str) -> Session | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM global_sessions WHERE id = ?", (session_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def revoke(self, session_id: str, revoked_at: datetime) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute("UPDATE global_sessions SET revoked_at = ? WHERE id = ?", (int(revoked_at.timestamp()), session_id))
        finally:
            conn.close()

    async def revoke_all_for_user(self, user_id: str, revoked_at: datetime) -> int:
        conn = get_conn()
        try:
            with conn:
                cur = conn.execute("UPDATE global_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (int(revoked_at.timestamp()), user_id))
            return cur.rowcount
        finally:
            conn.close()

    async def delete_expired(self, now: datetime) -> int:
        conn = get_conn()
        try:
            with conn:
                cur = conn.execute("DELETE FROM global_sessions WHERE expires_at <= ?", (int(now.timestamp()),))
            return cur.rowcount
        finally:
            conn.close()

    def _to_entity(self, row) -> Session:
        return Session(
            id=row['id'], user_id=row['user_id'], session_jti=row['session_jti'],
            created_at=datetime.fromtimestamp(int(row['created_at']), timezone.utc),
            expires_at=datetime.fromtimestamp(int(row['expires_at']), timezone.utc),
            revoked_at=datetime.fromtimestamp(int(row['revoked_at']), timezone.utc) if row['revoked_at'] else None,
        )
