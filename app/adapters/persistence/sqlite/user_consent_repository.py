import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from app.domain.entities.user_consent import UserConsent
from app.domain.ports.user_consent_repository import UserConsentRepositoryPort


class SQLiteUserConsentRepository(UserConsentRepositoryPort):
    """SQLite implementation of user consent repository."""

    def _get_connection(self) -> sqlite3.Connection:
        from app.adapters.persistence.sqlite.db import get_conn
        return get_conn()
    
    def _row_to_consent(self, row: Any) -> UserConsent:
        """Convert database row to UserConsent entity."""
        return UserConsent(
            id=row['id'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            scopes=json.loads(row['scopes']),
            granted_at=datetime.fromtimestamp(row['granted_at'], tz=timezone.utc),
            revoked_at=datetime.fromtimestamp(row['revoked_at'], tz=timezone.utc) if row['revoked_at'] else None
        )
    
    async def create(self, consent: UserConsent) -> UserConsent:
        conn = self._get_connection()
        try:
            with conn:
                conn.execute("""
                    INSERT INTO user_consents (
                        id, user_id, client_id, scopes, granted_at, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    consent.id,
                    consent.user_id,
                    consent.client_id,
                    json.dumps(consent.scopes),
                    int(consent.granted_at.timestamp()),
                    int(consent.revoked_at.timestamp()) if consent.revoked_at else None
                ))
            return consent
        finally:
            conn.close()
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> UserConsent | None:
        conn = self._get_connection()
        try:
            row = conn.execute("""
                SELECT * FROM user_consents 
                WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL
                ORDER BY granted_at DESC
                LIMIT 1
            """, (user_id, client_id)).fetchone()
            return self._row_to_consent(row) if row else None
        finally:
            conn.close()
    
    async def get_by_user(self, user_id: str) -> list[UserConsent]:
        conn = self._get_connection()
        try:
            rows = conn.execute("""
                SELECT * FROM user_consents 
                WHERE user_id = ? 
                ORDER BY granted_at DESC
            """, (user_id,)).fetchall()
            return [self._row_to_consent(row) for row in rows]
        finally:
            conn.close()
    
    async def revoke(self, consent_id: str) -> bool:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE user_consents 
                    SET revoked_at = ?
                    WHERE id = ? AND revoked_at IS NULL
                """, (now, consent_id))
            return cursor.rowcount > 0
        finally:
            conn.close()
    
    async def revoke_by_user_client(self, user_id: str, client_id: str) -> bool:
        conn = self._get_connection()
        now = int(datetime.now(timezone.utc).timestamp())
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE user_consents 
                    SET revoked_at = ?
                    WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL
                """, (now, user_id, client_id))
            return cursor.rowcount > 0
        finally:
            conn.close()
    
    async def update_scopes(self, consent_id: str, scopes: list[str]) -> bool:
        conn = self._get_connection()
        try:
            with conn:
                cursor = conn.execute("""
                    UPDATE user_consents 
                    SET scopes = ?
                    WHERE id = ? AND revoked_at IS NULL
                """, (json.dumps(scopes), consent_id))
            return cursor.rowcount > 0
        finally:
            conn.close()
