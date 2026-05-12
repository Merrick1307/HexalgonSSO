import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.domain.entities.refresh_token import RefreshToken
from app.domain.ports.refresh_token_repository import RefreshTokenRepositoryPort


class SQLiteRefreshTokenRepository(RefreshTokenRepositoryPort):
    """SQLite implementation of refresh token repository."""

    def _get_connection(self) -> sqlite3.Connection:
        from app.adapters.persistence.sqlite.db import get_conn
        return get_conn()
    
    def _row_to_refresh_token(self, row: Any) -> RefreshToken:
        """Convert database row to RefreshToken entity."""
        return RefreshToken(
            id=row['id'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            token_jti=row['token_jti'],
            created_at=datetime.fromtimestamp(row['created_at'], tz=timezone.utc),
            expires_at=datetime.fromtimestamp(row['expires_at'], tz=timezone.utc),
            revoked_at=datetime.fromtimestamp(row['revoked_at'], tz=timezone.utc) if row['revoked_at'] else None,
            rotation_reason=row['rotation_reason'],
            rotated_from_id=row['rotated_from_id']
        )
    
    async def create(self, refresh_token: RefreshToken) -> RefreshToken:
        conn = self._get_connection()
        try:
            with conn:
                conn.execute("""
                    INSERT INTO refresh_tokens (
                        id, user_id, client_id, token_jti, created_at, expires_at,
                        revoked_at, rotation_reason, rotated_from_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    refresh_token.id,
                    refresh_token.user_id,
                    refresh_token.client_id,
                    refresh_token.token_jti,
                    int(refresh_token.created_at.timestamp()),
                    int(refresh_token.expires_at.timestamp()),
                    int(refresh_token.revoked_at.timestamp()) if refresh_token.revoked_at else None,
                    refresh_token.rotation_reason,
                    refresh_token.rotated_from_id
                ))
            return refresh_token
        finally:
            conn.close()
    
    async def get_by_id(self, token_id: str) -> RefreshToken | None:
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT * FROM refresh_tokens WHERE id = ?",
                (token_id,)
            ).fetchone()
            return self._row_to_refresh_token(row) if row else None
        finally:
            conn.close()
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> list[RefreshToken]:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            rows = conn.execute("""
                SELECT * FROM refresh_tokens 
                WHERE user_id = ? AND client_id = ? 
                AND expires_at > ? AND revoked_at IS NULL
                ORDER BY created_at DESC
            """, (user_id, client_id, now)).fetchall()
            return [self._row_to_refresh_token(row) for row in rows]
        finally:
            conn.close()
    
    async def revoke(self, token_id: str, reason: str) -> bool:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE refresh_tokens 
                    SET revoked_at = ?, rotation_reason = ?
                    WHERE id = ? AND revoked_at IS NULL
                """, (now, reason, token_id))
            return cursor.rowcount > 0
        finally:
            conn.close()
    
    async def revoke_by_user_client(self, user_id: str, client_id: str, reason: str) -> int:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE refresh_tokens 
                    SET revoked_at = ?, rotation_reason = ?
                    WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL
                """, (now, reason, user_id, client_id))
            return cursor.rowcount
        finally:
            conn.close()
    
    async def revoke_expired(self) -> int:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE refresh_tokens 
                    SET revoked_at = ?, rotation_reason = 'rotation'
                    WHERE expires_at <= ? AND revoked_at IS NULL
                """, (now, now))
            return cursor.rowcount
        finally:
            conn.close()
