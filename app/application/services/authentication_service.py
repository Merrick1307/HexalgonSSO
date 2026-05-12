import secrets
from datetime import timedelta

from app.application.dto.authentication import AuthenticateUserCommand, AuthenticateUserResult, CompleteMFACommand, CompleteMFAResult
from app.application.services.helpers import build_redirect_url, validate_redirect_uri
from app.core.totp import verify_totp
from app.domain.entities.auth_code import AuthorizationCode
from app.domain.entities.mfa_challenge import MFAChallenge
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.mfa_repository import MFARepositoryPort
from app.domain.ports.password_hasher import PasswordHasherPort
from app.domain.ports.session_repository import SessionRepositoryPort
from app.domain.ports.user_consent_repository import UserConsentRepositoryPort
from app.domain.ports.user_repository import UserRepositoryPort


class AuthenticationService:
    def __init__(self, *, user_repo: UserRepositoryPort, client_repo: ClientRepositoryPort, session_repo: SessionRepositoryPort, auth_code_repo: AuthorizationCodeRepositoryPort, mfa_repo: MFARepositoryPort, password_hasher: PasswordHasherPort, clock: ClockPort, audit_log: AuditLogPort, consent_repo: UserConsentRepositoryPort, session_ttl_seconds: int, auth_code_ttl_seconds: int, mfa_challenge_ttl_seconds: int) -> None:
        self.user_repo = user_repo
        self.client_repo = client_repo
        self.session_repo = session_repo
        self.auth_code_repo = auth_code_repo
        self.mfa_repo = mfa_repo
        self.password_hasher = password_hasher
        self.clock = clock
        self.audit_log = audit_log
        self.consent_repo = consent_repo
        self.session_ttl_seconds = session_ttl_seconds
        self.auth_code_ttl_seconds = auth_code_ttl_seconds
        self.mfa_challenge_ttl_seconds = mfa_challenge_ttl_seconds

    async def authenticate_user(self, cmd: AuthenticateUserCommand) -> AuthenticateUserResult:
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or not validate_redirect_uri(client, cmd.redirect_uri):
            raise ValueError('Invalid client')

        user = await self.user_repo.get_by_email(cmd.email)
        if not user or not user.is_active or not self.password_hasher.verify(cmd.password, user.password_hash):
            raise ValueError('Invalid credentials')

        totp_secret = await self.mfa_repo.get_totp_secret(user.id)
        if totp_secret:
            challenge_id = secrets.token_urlsafe(24)
            await self.mfa_repo.create_challenge(MFAChallenge(
                id=challenge_id,
                user_id=user.id,
                client_id=cmd.client_id,
                redirect_uri=cmd.redirect_uri,
                scope=cmd.scope,
                state=cmd.state,
                nonce=cmd.nonce,
                code_challenge=cmd.code_challenge,
                code_challenge_method=cmd.code_challenge_method,
                expires_at=self.clock.now() + timedelta(seconds=self.mfa_challenge_ttl_seconds),
            ))
            await self.audit_log.emit('oidc.login.mfa_required', {'client_id': cmd.client_id, 'user_id': user.id})
            return AuthenticateUserResult(redirect_url=None, session_id=None, mfa_required=True, challenge_id=challenge_id)

        return await self._finalize_login(user.id, cmd.client_id, cmd.redirect_uri, cmd.scope, cmd.state, cmd.nonce, cmd.code_challenge, cmd.code_challenge_method)

    async def complete_totp_login(self, cmd: CompleteMFACommand) -> CompleteMFAResult:
        challenge = await self.mfa_repo.consume_challenge(cmd.challenge_id)
        if not challenge or challenge.expires_at <= self.clock.now():
            raise ValueError('Invalid or expired MFA challenge')
        secret = await self.mfa_repo.get_totp_secret(challenge.user_id)
        if not secret or not verify_totp(secret, cmd.otp_code):
            raise ValueError('Invalid authenticator code')
        result = await self._finalize_login(challenge.user_id, challenge.client_id, challenge.redirect_uri, challenge.scope, challenge.state, challenge.nonce, challenge.code_challenge, challenge.code_challenge_method)
        return CompleteMFAResult(
            redirect_url=result.redirect_url,
            session_id=result.session_id or '',
            consent_required=result.consent_required,
            consent_context=result.consent_context,
        )

    async def _finalize_login(self, user_id: str, client_id: str, redirect_uri: str, scope: str, state: str | None, nonce: str | None, code_challenge: str | None, code_challenge_method: str | None) -> AuthenticateUserResult:
        now = self.clock.now()
        session_id = secrets.token_urlsafe(32)
        session_jti = secrets.token_urlsafe(24)
        await self.session_repo.create(session_id=session_id, user_id=user_id, session_jti=session_jti, created_at=now, expires_at=now + timedelta(seconds=self.session_ttl_seconds))

        requested_scopes = scope.split() if scope else []
        existing_consent = await self.consent_repo.get_active_by_user_client(user_id, client_id)
        if not existing_consent or not existing_consent.has_scopes(requested_scopes):
            client = await self.client_repo.get_by_client_id(client_id)
            return AuthenticateUserResult(
                redirect_url=None,
                session_id=session_id,
                consent_required=True,
                consent_context={
                    'client_id': client_id,
                    'client_name': client.name if client and client.name else client_id,
                    'redirect_uri': redirect_uri,
                    'requested_scopes': requested_scopes,
                    'scope': scope,
                    'existing_scopes': existing_consent.scopes if existing_consent else [],
                    'state': state,
                    'nonce': nonce,
                    'code_challenge': code_challenge,
                    'code_challenge_method': code_challenge_method,
                },
            )

        code = AuthorizationCode(code=secrets.token_urlsafe(32), client_id=client_id, user_id=user_id, redirect_uri=redirect_uri, scope=scope, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method, expires_at=now + timedelta(seconds=self.auth_code_ttl_seconds))
        await self.auth_code_repo.create(code)
        await self.audit_log.emit('oidc.login.success', {'client_id': client_id, 'user_id': user_id})
        return AuthenticateUserResult(redirect_url=build_redirect_url(redirect_uri, code.code, state), session_id=session_id)
