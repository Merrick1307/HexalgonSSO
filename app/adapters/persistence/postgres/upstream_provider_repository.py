from app.adapters.persistence.postgres.db import get_pool
from app.domain.entities.upstream_auth_transaction import UpstreamAuthTransaction
from app.domain.entities.upstream_provider import UpstreamOIDCProvider
from app.domain.ports.secret_cipher import SecretCipherPort
from app.domain.ports.upstream_provider_repository import UpstreamProviderRepositoryPort
from datetime import datetime, timezone


class PostgresUpstreamProviderRepository(UpstreamProviderRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def create_or_update_provider(self, *, provider_id: str, name: str, issuer_url: str, client_id: str, client_secret: str, discovery_url: str | None, authorization_endpoint: str | None, token_endpoint: str | None, userinfo_endpoint: str | None, jwks_uri: str | None, scopes: str, token_endpoint_auth_method: str, enabled: bool = True) -> UpstreamOIDCProvider:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO upstream_oidc_providers (id, name, issuer_url, client_id, client_secret, discovery_url, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, scopes, token_endpoint_auth_method, enabled)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, issuer_url=EXCLUDED.issuer_url, client_id=EXCLUDED.client_id, client_secret=EXCLUDED.client_secret, discovery_url=EXCLUDED.discovery_url, authorization_endpoint=EXCLUDED.authorization_endpoint, token_endpoint=EXCLUDED.token_endpoint, userinfo_endpoint=EXCLUDED.userinfo_endpoint, jwks_uri=EXCLUDED.jwks_uri, scopes=EXCLUDED.scopes, token_endpoint_auth_method=EXCLUDED.token_endpoint_auth_method, enabled=EXCLUDED.enabled
                """,
                provider_id, name, issuer_url, client_id, self.cipher.encrypt(client_secret), discovery_url, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, scopes, token_endpoint_auth_method, enabled,
            )
            row = await conn.fetchrow("SELECT * FROM upstream_oidc_providers WHERE id = $1", provider_id)
            return self._to_entity(row)

    async def list_enabled_providers(self) -> list[UpstreamOIDCProvider]:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM upstream_oidc_providers WHERE enabled = TRUE ORDER BY created_at ASC")
            return [self._to_entity(r) for r in rows]

    async def list_providers(self) -> list[UpstreamOIDCProvider]:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch("SELECT * FROM upstream_oidc_providers ORDER BY created_at ASC")
            return [self._to_entity(r) for r in rows]

    async def get_provider(self, provider_id: str) -> UpstreamOIDCProvider | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM upstream_oidc_providers WHERE id = $1", provider_id)
            return self._to_entity(row) if row else None

    async def get_provider_by_issuer(self, issuer_url: str) -> UpstreamOIDCProvider | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM upstream_oidc_providers WHERE issuer_url = $1", issuer_url)
            return self._to_entity(row) if row else None

    async def delete_provider(self, provider_id: str) -> bool:
        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await conn.execute("DELETE FROM upstream_oidc_providers WHERE id = $1", provider_id)
        return result == "DELETE 1"

    async def create_transaction(self, txn: UpstreamAuthTransaction) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO upstream_auth_transactions (id, provider_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, upstream_state, upstream_nonce, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
                txn.id, txn.provider_id, txn.client_id, txn.redirect_uri, txn.scope, txn.state, txn.nonce, txn.code_challenge, txn.code_challenge_method, txn.upstream_state, txn.upstream_nonce, txn.expires_at,
            )

    async def get_transaction_by_state(self, provider_id: str, upstream_state: str) -> UpstreamAuthTransaction | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT * FROM upstream_auth_transactions WHERE provider_id = $1 AND upstream_state = $2 AND used_at IS NULL", provider_id, upstream_state)
            return UpstreamAuthTransaction(id=row['id'], provider_id=row['provider_id'], client_id=row['client_id'], redirect_uri=row['redirect_uri'], scope=row['scope'], state=row['state'], nonce=row['nonce'], code_challenge=row['code_challenge'], code_challenge_method=row['code_challenge_method'], upstream_state=row['upstream_state'], upstream_nonce=row['upstream_nonce'], expires_at=row['expires_at'], used_at=row['used_at']) if row else None

    async def consume_transaction(self, transaction_id: str) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute("UPDATE upstream_auth_transactions SET used_at = NOW() WHERE id = $1", transaction_id)

    async def get_linked_user_id(self, provider_id: str, external_subject: str) -> str | None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            row = await conn.fetchrow("SELECT user_id FROM upstream_identity_links WHERE provider_id = $1 AND external_subject = $2", provider_id, external_subject)
            return row['user_id'] if row else None

    async def link_user(self, provider_id: str, user_id: str, external_subject: str, external_email: str | None) -> None:
        pool = await get_pool()
        async with pool.acquire() as conn:
            await conn.execute(
                "INSERT INTO upstream_identity_links (provider_id, external_subject, user_id, external_email) VALUES ($1,$2,$3,$4) ON CONFLICT (provider_id, external_subject) DO UPDATE SET user_id = EXCLUDED.user_id, external_email = EXCLUDED.external_email",
                provider_id, external_subject, user_id, external_email,
            )

    def _to_entity(self, row) -> UpstreamOIDCProvider:
        return UpstreamOIDCProvider(id=row['id'], name=row['name'], issuer_url=row['issuer_url'], client_id=row['client_id'], client_secret=self.cipher.decrypt(row['client_secret']), discovery_url=row['discovery_url'], authorization_endpoint=row['authorization_endpoint'], token_endpoint=row['token_endpoint'], userinfo_endpoint=row['userinfo_endpoint'], jwks_uri=row['jwks_uri'], scopes=row['scopes'], token_endpoint_auth_method=row['token_endpoint_auth_method'], enabled=bool(row['enabled']), created_at=row['created_at'])
