import json
from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.oidc_client import OIDCClient
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.secret_cipher import SecretCipherPort


class PostgresClientRepository(ClientRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def get_by_client_id(self, client_id: str) -> OIDCClient | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM oidc_clients WHERE client_id = $1", client_id)
            return self._to_entity(row) if row else None

    async def create_or_update(self, *, client_id: str, client_secret: str, redirect_uris: list[str], name: str | None = None) -> OIDCClient:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO oidc_clients (client_id, client_secret, name, redirect_uris, is_active)
                VALUES ($1,$2,$3,$4::jsonb, TRUE)
                ON CONFLICT (client_id) DO UPDATE SET client_secret = EXCLUDED.client_secret, name = EXCLUDED.name, redirect_uris = EXCLUDED.redirect_uris
                """,
                client_id, self.cipher.encrypt(client_secret), name or client_id, json.dumps(redirect_uris),
            )
            row = await conn.fetchrow("SELECT * FROM oidc_clients WHERE client_id = $1", client_id)
            return self._to_entity(row)

    def _to_entity(self, row) -> OIDCClient:
        redirect_uris = row['redirect_uris'] if isinstance(row['redirect_uris'], list) else json.loads(row['redirect_uris'])
        return OIDCClient(client_id=row['client_id'], client_secret=self.cipher.decrypt(row['client_secret']), redirect_uris=redirect_uris, name=row['name'], is_active=bool(row['is_active']))
