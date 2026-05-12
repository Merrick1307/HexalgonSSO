from datetime import datetime, timezone
from uuid import uuid4

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.upstream_auth_transaction import UpstreamAuthTransaction
from app.domain.entities.upstream_provider import UpstreamOIDCProvider
from app.domain.ports.secret_cipher import SecretCipherPort
from app.domain.ports.upstream_provider_repository import UpstreamProviderRepositoryPort


class SQLiteUpstreamProviderRepository(UpstreamProviderRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def create_or_update_provider(self, *, provider_id: str, name: str, issuer_url: str, client_id: str, client_secret: str, discovery_url: str | None, authorization_endpoint: str | None, token_endpoint: str | None, userinfo_endpoint: str | None, jwks_uri: str | None, scopes: str, token_endpoint_auth_method: str, enabled: bool = True) -> UpstreamOIDCProvider:
        conn = get_conn()
        pid = provider_id or str(uuid4())
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO upstream_oidc_providers (id, name, issuer_url, client_id, client_secret, discovery_url, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, scopes, token_endpoint_auth_method, enabled)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET name=excluded.name, issuer_url=excluded.issuer_url, client_id=excluded.client_id, client_secret=excluded.client_secret, discovery_url=excluded.discovery_url, authorization_endpoint=excluded.authorization_endpoint, token_endpoint=excluded.token_endpoint, userinfo_endpoint=excluded.userinfo_endpoint, jwks_uri=excluded.jwks_uri, scopes=excluded.scopes, token_endpoint_auth_method=excluded.token_endpoint_auth_method, enabled=excluded.enabled
                    """,
                    (pid, name, issuer_url, client_id, self.cipher.encrypt(client_secret), discovery_url, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, scopes, token_endpoint_auth_method, int(enabled)),
                )
            row = conn.execute("SELECT * FROM upstream_oidc_providers WHERE id = ?", (pid,)).fetchone()
            return self._to_entity(row)
        finally:
            conn.close()

    async def list_enabled_providers(self) -> list[UpstreamOIDCProvider]:
        conn = get_conn()
        try:
            rows = conn.execute("SELECT * FROM upstream_oidc_providers WHERE enabled = 1 ORDER BY created_at ASC").fetchall()
            return [self._to_entity(row) for row in rows]
        finally:
            conn.close()

    async def list_providers(self) -> list[UpstreamOIDCProvider]:
        conn = get_conn()
        try:
            rows = conn.execute("SELECT * FROM upstream_oidc_providers ORDER BY created_at ASC").fetchall()
            return [self._to_entity(row) for row in rows]
        finally:
            conn.close()

    async def get_provider(self, provider_id: str) -> UpstreamOIDCProvider | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM upstream_oidc_providers WHERE id = ?", (provider_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def get_provider_by_issuer(self, issuer_url: str) -> UpstreamOIDCProvider | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM upstream_oidc_providers WHERE issuer_url = ?", (issuer_url,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def delete_provider(self, provider_id: str) -> bool:
        conn = get_conn()
        try:
            with conn:
                cursor = conn.execute("DELETE FROM upstream_oidc_providers WHERE id = ?", (provider_id,))
            return cursor.rowcount > 0
        finally:
            conn.close()

    async def create_transaction(self, txn: UpstreamAuthTransaction) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO upstream_auth_transactions (id, provider_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, upstream_state, upstream_nonce, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (txn.id, txn.provider_id, txn.client_id, txn.redirect_uri, txn.scope, txn.state, txn.nonce, txn.code_challenge, txn.code_challenge_method, txn.upstream_state, txn.upstream_nonce, int(txn.expires_at.timestamp())),
                )
        finally:
            conn.close()

    async def get_transaction_by_state(self, provider_id: str, upstream_state: str) -> UpstreamAuthTransaction | None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM upstream_auth_transactions WHERE provider_id = ? AND upstream_state = ? AND used_at IS NULL",
                (provider_id, upstream_state),
            ).fetchone()
            if not row:
                return None
            return UpstreamAuthTransaction(
                id=row['id'], provider_id=row['provider_id'], client_id=row['client_id'], redirect_uri=row['redirect_uri'],
                scope=row['scope'], state=row['state'], nonce=row['nonce'], code_challenge=row['code_challenge'], code_challenge_method=row['code_challenge_method'],
                upstream_state=row['upstream_state'], upstream_nonce=row['upstream_nonce'], expires_at=datetime.fromtimestamp(int(row['expires_at']), timezone.utc), used_at=None,
            )
        finally:
            conn.close()

    async def consume_transaction(self, transaction_id: str) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute("UPDATE upstream_auth_transactions SET used_at = strftime('%s','now') WHERE id = ?", (transaction_id,))
        finally:
            conn.close()

    async def get_linked_user_id(self, provider_id: str, external_subject: str) -> str | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT user_id FROM upstream_identity_links WHERE provider_id = ? AND external_subject = ?", (provider_id, external_subject)).fetchone()
            return row['user_id'] if row else None
        finally:
            conn.close()

    async def link_user(self, provider_id: str, user_id: str, external_subject: str, external_email: str | None) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO upstream_identity_links (provider_id, external_subject, user_id, external_email)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(provider_id, external_subject) DO UPDATE SET user_id = excluded.user_id, external_email = excluded.external_email
                    """,
                    (provider_id, external_subject, user_id, external_email),
                )
        finally:
            conn.close()

    def _to_entity(self, row) -> UpstreamOIDCProvider:
        created = datetime.now(timezone.utc)
        return UpstreamOIDCProvider(
            id=row['id'], name=row['name'], issuer_url=row['issuer_url'], client_id=row['client_id'],
            client_secret=self.cipher.decrypt(row['client_secret']), discovery_url=row['discovery_url'],
            authorization_endpoint=row['authorization_endpoint'], token_endpoint=row['token_endpoint'], userinfo_endpoint=row['userinfo_endpoint'], jwks_uri=row['jwks_uri'],
            scopes=row['scopes'] or 'openid profile email', token_endpoint_auth_method=row['token_endpoint_auth_method'] or 'client_secret_post', enabled=bool(row['enabled']), created_at=created,
        )
