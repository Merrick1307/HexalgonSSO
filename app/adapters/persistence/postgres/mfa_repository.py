from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.mfa_challenge import MFAChallenge
from app.domain.ports.mfa_repository import MFARepositoryPort
from app.domain.ports.secret_cipher import SecretCipherPort


class PostgresMFARepository(MFARepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def get_totp_secret(self, user_id: str) -> str | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT encrypted_secret FROM user_totp_secrets WHERE user_id = $1", user_id)
            return self.cipher.decrypt(row['encrypted_secret']) if row else None

    async def upsert_totp_secret(self, user_id: str, secret: str) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO user_totp_secrets (user_id, encrypted_secret) VALUES ($1,$2) ON CONFLICT (user_id) DO UPDATE SET encrypted_secret = EXCLUDED.encrypted_secret, updated_at = NOW()",
                user_id, self.cipher.encrypt(secret),
            )

    async def create_challenge(self, challenge: MFAChallenge) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO mfa_challenges (id, user_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
                challenge.id, challenge.user_id, challenge.client_id, challenge.redirect_uri, challenge.scope, challenge.state, challenge.nonce, challenge.code_challenge, challenge.code_challenge_method, challenge.expires_at,
            )

    async def consume_challenge(self, challenge_id: str) -> MFAChallenge | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM mfa_challenges WHERE id = $1 AND used_at IS NULL", challenge_id)
            if not row:
                return None
            await conn.execute("UPDATE mfa_challenges SET used_at = NOW() WHERE id = $1 AND used_at IS NULL", challenge_id)
            return MFAChallenge(id=row['id'], user_id=row['user_id'], client_id=row['client_id'], redirect_uri=row['redirect_uri'], scope=row['scope'], state=row['state'], nonce=row['nonce'], code_challenge=row['code_challenge'], code_challenge_method=row['code_challenge_method'], expires_at=row['expires_at'], used_at=row['used_at'])
