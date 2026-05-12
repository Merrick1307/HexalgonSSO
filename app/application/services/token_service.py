import base64
import uuid
from datetime import datetime, timezone, timedelta

from app.application.dto.token_exchange import ExchangeAuthorizationCodeCommand, ExchangeAuthorizationCodeResult
from app.application.dto.refresh_token_exchange import ExchangeRefreshTokenCommand, ExchangeRefreshTokenResult
from app.core.config import ID_TOKEN_TTL_SECONDS, REFRESH_TOKEN_TTL_SECONDS
from app.core.jwt_utils import pkce_challenge
from app.domain.entities.refresh_token import RefreshToken
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.key_rotator import KeyRotatorPort
from app.domain.ports.refresh_token_repository import RefreshTokenRepositoryPort
from app.domain.ports.token_signer import TokenSignerPort
from app.domain.ports.user_repository import UserRepositoryPort


class TokenService:
    def __init__(self, *, client_repo: ClientRepositoryPort, user_repo: UserRepositoryPort, auth_code_repo: AuthorizationCodeRepositoryPort, token_signer: TokenSignerPort, clock: ClockPort, audit_log: AuditLogPort, refresh_token_repo: RefreshTokenRepositoryPort, key_rotator: KeyRotatorPort, access_token_ttl_seconds: int, id_token_ttl_seconds: int = ID_TOKEN_TTL_SECONDS, refresh_token_ttl_seconds: int = REFRESH_TOKEN_TTL_SECONDS) -> None:
        self.client_repo = client_repo
        self.user_repo = user_repo
        self.auth_code_repo = auth_code_repo
        self.token_signer = token_signer
        self.clock = clock
        self.audit_log = audit_log
        self.refresh_token_repo = refresh_token_repo
        self.key_rotator = key_rotator
        self.access_token_ttl_seconds = access_token_ttl_seconds
        self.id_token_ttl_seconds = id_token_ttl_seconds
        self.refresh_token_ttl_seconds = refresh_token_ttl_seconds

    @staticmethod
    def parse_client_auth(authorization_header: str | None, form_client_id: str | None, form_client_secret: str | None) -> tuple[str | None, str | None]:
        if authorization_header and authorization_header.startswith('Basic '):
            raw = base64.b64decode(authorization_header[6:]).decode()
            client_id, client_secret = raw.split(':', 1)
            return client_id, client_secret
        return form_client_id, form_client_secret

    async def exchange_authorization_code(self, cmd: ExchangeAuthorizationCodeCommand) -> ExchangeAuthorizationCodeResult:
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or client.client_secret != (cmd.client_secret or ''):
            raise PermissionError('Invalid client')

        row = await self.auth_code_repo.consume(code=cmd.code, client_id=cmd.client_id, redirect_uri=cmd.redirect_uri)
        if not row or row.expires_at <= self.clock.now():
            raise ValueError('Invalid or expired code')
        if row.code_challenge:
            if row.code_challenge_method == 'S256':
                if pkce_challenge(cmd.code_verifier or '') != row.code_challenge:
                    raise ValueError('Invalid code_verifier')
            elif (cmd.code_verifier or '') != row.code_challenge:
                raise ValueError('Invalid code_verifier')

        user = await self.user_repo.get_by_id(row.user_id)
        if not user or not user.is_active:
            raise ValueError('User not found')

        # Rotate existing refresh tokens for this user:client pair
        await self.key_rotator.rotate(
            key_type="refresh_token",
            identifier=f"{user.id}:{cmd.client_id}",
            context={"rotation_reason": "login"}
        )

        # Create new refresh token
        refresh_token = RefreshToken(
            id=str(uuid.uuid4()),
            user_id=user.id,
            client_id=cmd.client_id,
            token_jti=str(uuid.uuid4()),
            created_at=self.clock.now(),
            expires_at=self.clock.now() + timedelta(seconds=self.refresh_token_ttl_seconds),
            rotation_reason="login"
        )
        await self.refresh_token_repo.create(refresh_token)

        # Sign refresh token
        refresh_token_claims = {
            'jti': refresh_token.token_jti,
            'token_type': 'refresh',
            'user_id': user.id,
            'client_id': cmd.client_id
        }
        refresh_token_jwt = await self.token_signer.sign_access_token(
            subject=refresh_token.id,
            audience=cmd.client_id,
            claims=refresh_token_claims,
            expires_in=self.refresh_token_ttl_seconds
        )

        common_claims = {
            'email': user.email,
            'name': ' '.join(part for part in [user.first_name, user.last_name] if part),
            'given_name': user.first_name,
            'family_name': user.last_name,
            'email_verified': user.email_verified,
        }
        access_token = await self.token_signer.sign_access_token(subject=user.id, audience=cmd.client_id, claims=common_claims, expires_in=self.access_token_ttl_seconds)
        id_token_claims = dict(common_claims)
        if row.nonce:
            id_token_claims['nonce'] = row.nonce
        id_token = await self.token_signer.sign_id_token(subject=user.id, audience=cmd.client_id, claims=id_token_claims, expires_in=self.id_token_ttl_seconds)
        
        await self.audit_log.emit('oidc.token.issued', {'client_id': cmd.client_id, 'user_id': user.id, 'grant_type': 'authorization_code'})
        return ExchangeAuthorizationCodeResult(
            access_token=access_token, 
            id_token=id_token, 
            refresh_token=refresh_token_jwt,
            token_type='Bearer', 
            expires_in=self.access_token_ttl_seconds, 
            scope=row.scope
        )

    async def exchange_refresh_token(self, cmd: ExchangeRefreshTokenCommand) -> ExchangeRefreshTokenResult:
        """Exchange refresh token for new access token."""
        # Verify client
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or client.client_secret != (cmd.client_secret or ''):
            raise PermissionError('Invalid client')

        # Verify and decode refresh token
        try:
            token_payload = await self.token_signer.verify_token(cmd.refresh_token, cmd.client_id)
        except Exception:
            raise ValueError('Invalid refresh token')

        # Extract refresh token ID and verify it exists and is active
        refresh_token_id = token_payload.get('sub')
        if not refresh_token_id:
            raise ValueError('Invalid refresh token format')

        refresh_token = await self.refresh_token_repo.get_by_id(refresh_token_id)
        if not refresh_token or not refresh_token.is_active:
            raise ValueError('Refresh token not found or expired')

        # Verify user and client match
        if (refresh_token.user_id != token_payload.get('user_id') or 
            refresh_token.client_id != token_payload.get('client_id') or
            refresh_token.client_id != cmd.client_id):
            raise ValueError('Refresh token does not match user/client')

        # Get user
        user = await self.user_repo.get_by_id(refresh_token.user_id)
        if not user or not user.is_active:
            raise ValueError('User not found')

        # Rotate the refresh token
        await self.key_rotator.rotate(
            key_type="refresh_token",
            identifier=f"{refresh_token.user_id}:{refresh_token.client_id}",
            context={"rotation_reason": "rotation"}
        )

        # Create new refresh token
        new_refresh_token = RefreshToken(
            id=str(uuid.uuid4()),
            user_id=refresh_token.user_id,
            client_id=refresh_token.client_id,
            token_jti=str(uuid.uuid4()),
            created_at=self.clock.now(),
            expires_at=self.clock.now() + timedelta(seconds=self.refresh_token_ttl_seconds),
            rotation_reason="rotation",
            rotated_from_id=refresh_token.id
        )
        await self.refresh_token_repo.create(new_refresh_token)

        # Sign new refresh token
        new_refresh_token_claims = {
            'jti': new_refresh_token.token_jti,
            'token_type': 'refresh',
            'user_id': new_refresh_token.user_id,
            'client_id': new_refresh_token.client_id
        }
        new_refresh_token_jwt = await self.token_signer.sign_access_token(
            subject=new_refresh_token.id,
            audience=new_refresh_token.client_id,
            claims=new_refresh_token_claims,
            expires_in=self.refresh_token_ttl_seconds
        )

        # Create new access token
        common_claims = {
            'email': user.email,
            'name': ' '.join(part for part in [user.first_name, user.last_name] if part),
            'given_name': user.first_name,
            'family_name': user.last_name,
            'email_verified': user.email_verified,
        }
        access_token = await self.token_signer.sign_access_token(
            subject=user.id, 
            audience=cmd.client_id, 
            claims=common_claims, 
            expires_in=self.access_token_ttl_seconds
        )
        
        # Create ID token
        id_token_claims = dict(common_claims)
        id_token = await self.token_signer.sign_id_token(
            subject=user.id, 
            audience=cmd.client_id, 
            claims=id_token_claims, 
            expires_in=self.id_token_ttl_seconds
        )

        await self.audit_log.emit('oidc.token.refreshed', {
            'client_id': cmd.client_id, 
            'user_id': user.id, 
            'old_refresh_token_id': refresh_token.id,
            'new_refresh_token_id': new_refresh_token.id
        })

        return ExchangeRefreshTokenResult(
            access_token=access_token,
            id_token=id_token,
            refresh_token=new_refresh_token_jwt,
            token_type='Bearer',
            expires_in=self.access_token_ttl_seconds,
            scope=cmd.scope
        )
