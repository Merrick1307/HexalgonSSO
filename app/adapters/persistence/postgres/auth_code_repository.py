from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.auth_code import AuthorizationCode
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort
from datetime import datetime, timezone


class PostgresAuthorizationCodeRepository(AuthorizationCodeRepositoryPort):
    async def create(self, code: AuthorizationCode) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, nonce, scope, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                code.code, code.client_id, code.user_id, code.redirect_uri, code.code_challenge, code.code_challenge_method, code.nonce, code.scope, code.expires_at,
            )

    async def get(self, code: str) -> AuthorizationCode | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM authorization_codes WHERE code = $1", code)
            return self._to_entity(row) if row else None

    async def consume(self, *, code: str, client_id: str, redirect_uri: str) -> AuthorizationCode | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM authorization_codes WHERE code = $1 AND client_id = $2 AND redirect_uri = $3 AND used_at IS NULL", code, client_id, redirect_uri)
            if not row:
                return None
            await conn.execute("UPDATE authorization_codes SET used_at = NOW() WHERE code = $1 AND used_at IS NULL", code)
            return self._to_entity(row)

    async def delete_expired(self) -> int:
        pool = await get_pool()
        async with pool.acquire() as conn:
            status = await conn.execute("DELETE FROM authorization_codes WHERE expires_at <= NOW()")
            return int(status.split()[-1])

    def _to_entity(self, row) -> AuthorizationCode:
        return AuthorizationCode(code=row['code'], client_id=row['client_id'], user_id=row['user_id'], redirect_uri=row['redirect_uri'], scope=row['scope'] or '', nonce=row['nonce'], code_challenge=row['code_challenge'], code_challenge_method=row['code_challenge_method'], expires_at=row['expires_at'], used_at=row['used_at'])
