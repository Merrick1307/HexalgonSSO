import base64
import secrets
from datetime import timedelta
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

import httpx
import jwt

from app.application.services.helpers import build_redirect_url, validate_redirect_uri
from app.domain.entities.auth_code import AuthorizationCode
from app.domain.entities.upstream_auth_transaction import UpstreamAuthTransaction
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.password_hasher import PasswordHasherPort
from app.domain.ports.session_repository import SessionRepositoryPort
from app.domain.ports.upstream_provider_repository import UpstreamProviderRepositoryPort
from app.domain.ports.user_repository import UserRepositoryPort


_DISCOVERY_CACHE: dict[str, dict[str, Any]] = {}


class UpstreamFederationService:
    def __init__(self, *, provider_repo: UpstreamProviderRepositoryPort, user_repo: UserRepositoryPort, client_repo: ClientRepositoryPort, session_repo: SessionRepositoryPort, auth_code_repo: AuthorizationCodeRepositoryPort, password_hasher: PasswordHasherPort, clock: ClockPort, audit_log: AuditLogPort, app_base_url: str, session_ttl_seconds: int, auth_code_ttl_seconds: int, upstream_auth_ttl_seconds: int) -> None:
        self.provider_repo = provider_repo
        self.user_repo = user_repo
        self.client_repo = client_repo
        self.session_repo = session_repo
        self.auth_code_repo = auth_code_repo
        self.password_hasher = password_hasher
        self.clock = clock
        self.audit_log = audit_log
        self.app_base_url = app_base_url.rstrip('/')
        self.session_ttl_seconds = session_ttl_seconds
        self.auth_code_ttl_seconds = auth_code_ttl_seconds
        self.upstream_auth_ttl_seconds = upstream_auth_ttl_seconds

    async def list_enabled_providers(self):
        return await self.provider_repo.list_enabled_providers()

    async def begin_authorization(self, *, provider_id: str, client_id: str, redirect_uri: str, scope: str, state: str | None, nonce: str | None, code_challenge: str | None, code_challenge_method: str | None) -> str:
        client = await self.client_repo.get_by_client_id(client_id)
        if not client or not validate_redirect_uri(client, redirect_uri):
            raise ValueError('Invalid client or redirect URI')
        provider = await self.provider_repo.get_provider(provider_id)
        if not provider or not provider.enabled:
            raise ValueError('Unknown provider')
        upstream_state = secrets.token_urlsafe(24)
        upstream_nonce = secrets.token_urlsafe(24)
        txn = UpstreamAuthTransaction(id=str(uuid4()), provider_id=provider.id, client_id=client_id, redirect_uri=redirect_uri, scope=scope, state=state, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method, upstream_state=upstream_state, upstream_nonce=upstream_nonce, expires_at=self.clock.now() + timedelta(seconds=self.upstream_auth_ttl_seconds), used_at=None)
        await self.provider_repo.create_transaction(txn)
        authz_endpoint = provider.authorization_endpoint or (await self._resolve_discovery(provider)).get('authorization_endpoint')
        if not authz_endpoint:
            raise ValueError('Provider missing authorization endpoint')
        params = {
            'client_id': provider.client_id,
            'redirect_uri': f"{self.app_base_url}/oidc/upstream/callback/{provider.id}",
            'response_type': 'code',
            'scope': provider.scopes or 'openid profile email',
            'state': upstream_state,
            'nonce': upstream_nonce,
        }
        return f"{authz_endpoint}?{urlencode(params)}"

    async def complete_authorization(self, *, provider_id: str, code: str, state: str) -> tuple[str, str]:
        provider = await self.provider_repo.get_provider(provider_id)
        if not provider or not provider.enabled:
            raise ValueError('Unknown provider')
        txn = await self.provider_repo.get_transaction_by_state(provider_id, state)
        if not txn or txn.expires_at <= self.clock.now():
            raise ValueError('Invalid or expired upstream transaction')
        await self.provider_repo.consume_transaction(txn.id)
        tokens = await self._exchange_code(provider, code)
        claims = await self._resolve_claims(provider, tokens)
        user = await self._find_or_create_user(provider.id, claims)
        now = self.clock.now()
        session_id = secrets.token_urlsafe(32)
        await self.session_repo.create(session_id=session_id, user_id=user.id, session_jti=secrets.token_urlsafe(24), created_at=now, expires_at=now + timedelta(seconds=self.session_ttl_seconds))
        auth_code = AuthorizationCode(code=secrets.token_urlsafe(32), client_id=txn.client_id, user_id=user.id, redirect_uri=txn.redirect_uri, scope=txn.scope, nonce=txn.nonce, code_challenge=txn.code_challenge, code_challenge_method=txn.code_challenge_method, expires_at=now + timedelta(seconds=self.auth_code_ttl_seconds))
        await self.auth_code_repo.create(auth_code)
        await self.audit_log.emit('oidc.upstream.success', {'provider_id': provider.id, 'user_id': user.id, 'client_id': txn.client_id})
        return build_redirect_url(txn.redirect_uri, auth_code.code, txn.state), session_id

    async def _resolve_discovery(self, provider):
        if provider.issuer_url in _DISCOVERY_CACHE:
            return _DISCOVERY_CACHE[provider.issuer_url]
        discovery_url = provider.discovery_url or provider.issuer_url.rstrip('/') + '/.well-known/openid-configuration'
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get(discovery_url)
            res.raise_for_status()
            data = res.json()
        _DISCOVERY_CACHE[provider.issuer_url] = data
        return data

    async def _exchange_code(self, provider, code: str) -> dict[str, Any]:
        discovery = await self._resolve_discovery(provider)
        token_endpoint = provider.token_endpoint or discovery.get('token_endpoint')
        headers = {'Accept': 'application/json'}
        data = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': f"{self.app_base_url}/oidc/upstream/callback/{provider.id}",
        }
        method = provider.token_endpoint_auth_method or discovery.get('token_endpoint_auth_methods_supported', ['client_secret_post'])[0]
        if method == 'client_secret_basic':
            headers['Authorization'] = 'Basic ' + base64.b64encode(f"{provider.client_id}:{provider.client_secret}".encode()).decode()
            data['client_id'] = provider.client_id
        else:
            data['client_id'] = provider.client_id
            data['client_secret'] = provider.client_secret
        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.post(token_endpoint, data=data, headers=headers)
            res.raise_for_status()
            return res.json()

    async def _resolve_claims(self, provider, tokens: dict[str, Any]) -> dict[str, Any]:
        discovery = await self._resolve_discovery(provider)
        id_token = tokens.get('id_token')
        if id_token:
            jwks_uri = provider.jwks_uri or discovery.get('jwks_uri')
            signing_key = jwt.PyJWKClient(jwks_uri).get_signing_key_from_jwt(id_token)
            return jwt.decode(id_token, signing_key.key, algorithms=['RS256','RS384','RS512','ES256','ES384','ES512','HS256','HS384','HS512'], audience=provider.client_id, issuer=provider.issuer_url)
        access_token = tokens.get('access_token')
        userinfo_endpoint = provider.userinfo_endpoint or discovery.get('userinfo_endpoint')
        if access_token and userinfo_endpoint:
            async with httpx.AsyncClient(timeout=10.0) as client:
                res = await client.get(userinfo_endpoint, headers={'Authorization': f'Bearer {access_token}', 'Accept': 'application/json'})
                res.raise_for_status()
                return res.json()
        raise ValueError('Provider did not return verifiable identity claims')

    async def _find_or_create_user(self, provider_id: str, claims: dict[str, Any]):
        sub = claims['sub']
        linked_id = await self.provider_repo.get_linked_user_id(provider_id, sub)
        if linked_id:
            user = await self.user_repo.get_by_id(linked_id)
            if user:
                return user
        email = claims.get('email')
        if email and claims.get('email_verified'):
            existing = await self.user_repo.get_by_email(email)
            if existing:
                await self.provider_repo.link_user(provider_id, existing.id, sub, email)
                return existing
        random_password = self.password_hasher.hash(secrets.token_urlsafe(24))
        name = claims.get('name') or ''
        first_name = claims.get('given_name') or (name.split(' ')[0] if name else 'Federated')
        last_name = claims.get('family_name') or (' '.join(name.split(' ')[1:]) if len(name.split(' ')) > 1 else 'User')
        user = await self.user_repo.create(email=email or f'{sub}@federated.local', password_hash=random_password, first_name=first_name, last_name=last_name, email_verified=bool(claims.get('email_verified', bool(email))))
        await self.provider_repo.link_user(provider_id, user.id, sub, email)
        return user
