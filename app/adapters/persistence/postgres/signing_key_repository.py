from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.signing_key import SigningKey
from app.domain.ports.secret_cipher import SecretCipherPort
from app.domain.ports.signing_key_repository import SigningKeyRepositoryPort


class PostgresSigningKeyRepository(SigningKeyRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def create(self, signing_key: SigningKey) -> SigningKey:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO signing_keys (id, algorithm, public_key, private_key, created_at, expires_at, is_active, is_primary)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """,
                signing_key.id,
                signing_key.algorithm,
                signing_key.public_key,
                self.cipher.encrypt(signing_key.private_key),
                signing_key.created_at,
                signing_key.expires_at,
                signing_key.is_active,
                signing_key.is_primary,
            )
        return signing_key

    async def get_primary(self) -> SigningKey | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM signing_keys WHERE is_primary = TRUE AND is_active = TRUE ORDER BY created_at DESC LIMIT 1"
            )
            return self._to_entity(row) if row else None

    async def get_by_id(self, key_id: str) -> SigningKey | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM signing_keys WHERE id = $1", key_id)
            return self._to_entity(row) if row else None

    async def list_active(self) -> list[SigningKey]:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM signing_keys WHERE is_active = TRUE ORDER BY is_primary DESC, created_at DESC"
            )
            return [self._to_entity(row) for row in rows]

    async def demote_primary(self) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute("UPDATE signing_keys SET is_primary = FALSE WHERE is_primary = TRUE")

    async def delete_expired(self, now) -> int:
        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await conn.execute("DELETE FROM signing_keys WHERE expires_at <= $1", now)
        return int(result.split()[1]) if result else 0

    def _to_entity(self, row) -> SigningKey:
        return SigningKey(
            id=row["id"],
            algorithm=row["algorithm"],
            public_key=row["public_key"],
            private_key=self.cipher.decrypt(row["private_key"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            is_active=bool(row["is_active"]),
            is_primary=bool(row["is_primary"]),
        )
