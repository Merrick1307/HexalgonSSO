import secrets
import uuid
from datetime import timedelta

from app.application.dto.authorization import StartAuthorizationCommand, StartAuthorizationResult
from app.application.dto.consent import ConsentResult, DenyConsentCommand, GrantConsentCommand
from app.application.services.helpers import build_error_redirect_url, build_redirect_url, validate_redirect_uri
from app.application.services.session_service import SessionService
from app.domain.entities.auth_code import AuthorizationCode
from app.domain.entities.user_consent import UserConsent
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort
from app.domain.ports.client_repository import ClientRepositoryPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.user_consent_repository import UserConsentRepositoryPort


class AuthorizationService:
    def __init__(self, *, client_repo: ClientRepositoryPort, session_service: SessionService, auth_code_repo: AuthorizationCodeRepositoryPort, clock: ClockPort, audit_log: AuditLogPort, consent_repo: UserConsentRepositoryPort, auth_code_ttl_seconds: int) -> None:
        self.client_repo = client_repo
        self.session_service = session_service
        self.auth_code_repo = auth_code_repo
        self.clock = clock
        self.audit_log = audit_log
        self.consent_repo = consent_repo
        self.auth_code_ttl_seconds = auth_code_ttl_seconds

    async def start_authorization(self, cmd: StartAuthorizationCommand) -> StartAuthorizationResult:
        if cmd.response_type != 'code':
            raise ValueError('Unsupported response_type')
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or not validate_redirect_uri(client, cmd.redirect_uri):
            raise ValueError('Unknown client or redirect_uri')

        session = await self.session_service.get_active_session(cmd.session_id)
        if not session:
            return StartAuthorizationResult(login_required=True, login_context={
                'client_id': cmd.client_id,
                'redirect_uri': cmd.redirect_uri,
                'scope': cmd.scope,
                'state': cmd.state,
                'nonce': cmd.nonce,
                'code_challenge': cmd.code_challenge,
                'code_challenge_method': cmd.code_challenge_method,
            })

        # Check for existing consent
        requested_scopes = cmd.scope.split() if cmd.scope else []
        existing_consent = await self.consent_repo.get_active_by_user_client(session.user_id, cmd.client_id)
        
        # If no consent or scopes have changed, show consent screen
        if not existing_consent or not existing_consent.has_scopes(requested_scopes):
            return StartAuthorizationResult(
                consent_required=True,
                consent_context={
                    'client_id': cmd.client_id,
                    'client_name': client.name,
                    'redirect_uri': cmd.redirect_uri,
                    'requested_scopes': requested_scopes,
                    'scope': cmd.scope,
                    'existing_scopes': existing_consent.scopes if existing_consent else [],
                    'state': cmd.state,
                    'nonce': cmd.nonce,
                    'code_challenge': cmd.code_challenge,
                    'code_challenge_method': cmd.code_challenge_method,
                }
            )

        # User has consent, proceed with authorization
        code = AuthorizationCode(
            code=secrets.token_urlsafe(32),
            client_id=cmd.client_id,
            user_id=session.user_id,
            redirect_uri=cmd.redirect_uri,
            scope=cmd.scope,
            nonce=cmd.nonce,
            code_challenge=cmd.code_challenge,
            code_challenge_method=cmd.code_challenge_method,
            expires_at=self.clock.now() + timedelta(seconds=self.auth_code_ttl_seconds),
        )
        await self.auth_code_repo.create(code)
        await self.audit_log.emit('oidc.authorization.started', {'client_id': cmd.client_id, 'user_id': session.user_id})
        return StartAuthorizationResult(login_required=False, redirect_url=build_redirect_url(cmd.redirect_uri, code.code, cmd.state))

    async def grant_consent(self, cmd: GrantConsentCommand) -> ConsentResult:
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or not validate_redirect_uri(client, cmd.redirect_uri):
            raise ValueError('Invalid client')
        if not cmd.user_id:
            raise ValueError('Missing user context')

        consent = UserConsent(
            id=str(uuid.uuid4()),
            user_id=cmd.user_id,
            client_id=cmd.client_id,
            scopes=cmd.scopes or (cmd.scope.split() if cmd.scope else []),
            granted_at=self.clock.now()
        )
        await self.consent_repo.revoke_by_user_client(cmd.user_id, cmd.client_id)
        await self.consent_repo.create(consent)

        code = AuthorizationCode(
            code=secrets.token_urlsafe(32),
            client_id=cmd.client_id,
            user_id=cmd.user_id,
            redirect_uri=cmd.redirect_uri,
            scope=cmd.scope or " ".join(cmd.scopes),
            nonce=cmd.nonce,
            code_challenge=cmd.code_challenge,
            code_challenge_method=cmd.code_challenge_method,
            expires_at=self.clock.now() + timedelta(seconds=self.auth_code_ttl_seconds),
        )
        await self.auth_code_repo.create(code)
        await self.audit_log.emit('oidc.consent.granted', {
            'client_id': cmd.client_id, 
            'user_id': cmd.user_id, 
            'scopes': cmd.scopes
        })

        return ConsentResult(success=True, redirect_url=build_redirect_url(cmd.redirect_uri, code.code, cmd.state))

    async def deny_consent(self, cmd: DenyConsentCommand) -> ConsentResult:
        client = await self.client_repo.get_by_client_id(cmd.client_id)
        if not client or not client.is_active or not validate_redirect_uri(client, cmd.redirect_uri):
            raise ValueError('Invalid client')
        if not cmd.user_id:
            raise ValueError('Missing user context')

        await self.audit_log.emit('oidc.consent.denied', {
            'client_id': cmd.client_id, 
            'user_id': cmd.user_id
        })

        return ConsentResult(
            success=True,
            redirect_url=build_error_redirect_url(cmd.redirect_uri, 'access_denied', cmd.state),
        )
