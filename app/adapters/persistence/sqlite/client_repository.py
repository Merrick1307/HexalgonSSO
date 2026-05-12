import json
from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.oidc_client import OIDCClient
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.secret_cipher import SecretCipherPort


class SQLiteClientRepository(ClientRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def get_by_client_id(self, client_id: str) -> OIDCClient | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM oidc_clients WHERE client_id = ?", (client_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def create_or_update(self, *, client_id: str, client_secret: str, redirect_uris: list[str], name: str | None = None) -> OIDCClient:
        conn = get_conn()
        enc_secret = self.cipher.encrypt(client_secret)
        with conn:
            conn.execute(
                """
                INSERT INTO oidc_clients (client_id, client_secret, name, redirect_uris, is_active)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(client_id) DO UPDATE SET client_secret = excluded.client_secret, name = excluded.name, redirect_uris = excluded.redirect_uris
                """,
                (client_id, enc_secret, name or client_id, json.dumps(redirect_uris)),
            )
        try:
            row = conn.execute("SELECT * FROM oidc_clients WHERE client_id = ?", (client_id,)).fetchone()
            return self._to_entity(row)
        finally:
            conn.close()

    def _to_entity(self, row) -> OIDCClient:
        redirect_uris = json.loads(row['redirect_uris']) if isinstance(row['redirect_uris'], str) else row['redirect_uris']
        return OIDCClient(
            client_id=row['client_id'],
            client_secret=self.cipher.decrypt(row['client_secret']),
            redirect_uris=redirect_uris,
            name=row['name'],
            is_active=bool(row['is_active']),
        )
