import asyncpg
import json
from datetime import datetime, timezone
from typing import Any

from app.domain.entities.user_consent import UserConsent
from app.domain.ports.user_consent_repository import UserConsentRepositoryPort


class PostgresUserConsentRepository(UserConsentRepositoryPort):
    """PostgreSQL implementation of user consent repository."""
    
    def __init__(self):
        self.pool = None
    
    async def _get_pool(self) -> asyncpg.Pool:
        from app.adapters.persistence.postgres.db import get_pool
        if self.pool is None:
            self.pool = await get_pool()
        return self.pool
    
    def _row_to_consent(self, row: Any) -> UserConsent:
        """Convert database row to UserConsent entity."""
        return UserConsent(
            id=row['id'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            scopes=json.loads(row['scopes']),
            granted_at=row['granted_at'],
            revoked_at=row['revoked_at']
        )
    
    async def create(self, consent: UserConsent) -> UserConsent:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO user_consents (
                    id, user_id, client_id, scopes, granted_at, revoked_at
                ) VALUES ($1, $2, $3, $4, $5, $6)
            """, (
                consent.id,
                consent.user_id,
                consent.client_id,
                json.dumps(consent.scopes),
                consent.granted_at,
                consent.revoked_at
            ))
        return consent
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> UserConsent | None:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("""
                SELECT * FROM user_consents 
                WHERE user_id = $1 AND client_id = $2 AND revoked_at IS NULL
                ORDER BY granted_at DESC
                LIMIT 1
            """, user_id, client_id)
            return self._row_to_consent(row) if row else None
    
    async def get_by_user(self, user_id: str) -> list[UserConsent]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("""
                SELECT * FROM user_consents 
                WHERE user_id = $1 
                ORDER BY granted_at DESC
            """, user_id)
            return [self._row_to_consent(row) for row in rows]
    
    async def revoke(self, consent_id: str) -> bool:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            result = await conn.execute("""
                UPDATE user_consents 
                SET revoked_at = $1
                WHERE id = $2 AND revoked_at IS NULL
            """, now, consent_id)
            return result == "UPDATE 1"
    
    async def revoke_by_user_client(self, user_id: str, client_id: str) -> bool:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            result = await conn.execute("""
                UPDATE user_consents 
                SET revoked_at = $1
                WHERE user_id = $2 AND client_id = $3 AND revoked_at IS NULL
            """, now, user_id, client_id)
            return int(result.split()[1]) > 0 if result else False
    
    async def update_scopes(self, consent_id: str, scopes: list[str]) -> bool:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            result = await conn.execute("""
                UPDATE user_consents 
                SET scopes = $1
                WHERE id = $2 AND revoked_at IS NULL
            """, json.dumps(scopes), consent_id)
            return result == "UPDATE 1"
