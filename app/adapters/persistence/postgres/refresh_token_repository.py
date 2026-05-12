import asyncpg
from datetime import datetime, timezone
from typing import Any

from app.domain.entities.refresh_token import RefreshToken
from app.domain.ports.refresh_token_repository import RefreshTokenRepositoryPort


class PostgresRefreshTokenRepository(RefreshTokenRepositoryPort):
    """PostgreSQL implementation of refresh token repository."""
    
    def __init__(self):
        self.pool = None
    
    async def _get_pool(self) -> asyncpg.Pool:
        from app.adapters.persistence.postgres.db import get_pool
        if self.pool is None:
            self.pool = await get_pool()
        return self.pool
    
    def _row_to_refresh_token(self, row: Any) -> RefreshToken:
        """Convert database row to RefreshToken entity."""
        return RefreshToken(
            id=row['id'],
            user_id=row['user_id'],
            client_id=row['client_id'],
            token_jti=row['token_jti'],
            created_at=row['created_at'],
            expires_at=row['expires_at'],
            revoked_at=row['revoked_at'],
            rotation_reason=row['rotation_reason'],
            rotated_from_id=row['rotated_from_id']
        )
    
    async def create(self, refresh_token: RefreshToken) -> RefreshToken:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            await conn.execute("""
                INSERT INTO refresh_tokens (
                    id, user_id, client_id, token_jti, created_at, expires_at,
                    revoked_at, rotation_reason, rotated_from_id
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """, (
                refresh_token.id,
                refresh_token.user_id,
                refresh_token.client_id,
                refresh_token.token_jti,
                refresh_token.created_at,
                refresh_token.expires_at,
                refresh_token.revoked_at,
                refresh_token.rotation_reason,
                refresh_token.rotated_from_id
            ))
        return refresh_token
    
    async def get_by_id(self, token_id: str) -> RefreshToken | None:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM refresh_tokens WHERE id = $1",
                token_id
            )
            return self._row_to_refresh_token(row) if row else None
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> list[RefreshToken]:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            rows = await conn.fetch("""
                SELECT * FROM refresh_tokens 
                WHERE user_id = $1 AND client_id = $2 
                AND expires_at > $3 AND revoked_at IS NULL
                ORDER BY created_at DESC
            """, user_id, client_id, now)
            return [self._row_to_refresh_token(row) for row in rows]
    
    async def revoke(self, token_id: str, reason: str) -> bool:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            result = await conn.execute("""
                UPDATE refresh_tokens 
                SET revoked_at = $1, rotation_reason = $2
                WHERE id = $3 AND revoked_at IS NULL
            """, now, reason, token_id)
            return result == "UPDATE 1"
    
    async def revoke_by_user_client(self, user_id: str, client_id: str, reason: str) -> int:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            result = await conn.execute("""
                UPDATE refresh_tokens 
                SET revoked_at = $1, rotation_reason = $2
                WHERE user_id = $3 AND client_id = $4 AND revoked_at IS NULL
            """, now, reason, user_id, client_id)
            return int(result.split()[1]) if result else 0
    
    async def revoke_expired(self) -> int:
        pool = await self._get_pool()
        async with pool.acquire() as conn:
            now = datetime.now(timezone.utc)
            result = await conn.execute("""
                UPDATE refresh_tokens 
                SET revoked_at = $1, rotation_reason = 'rotation'
                WHERE expires_at <= $1 AND revoked_at IS NULL
            """, now)
            return int(result.split()[1]) if result else 0
