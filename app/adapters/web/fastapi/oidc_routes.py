import secrets

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from app.adapters.web.fastapi.dependencies import (
    get_admin_auth_service,
    get_authentication_service,
    get_authorization_service,
    get_client_repo,
    get_database_audit_log,
    get_mfa_repo,
    get_password_hasher,
    get_token_service,
    get_token_signer,
    get_upstream_federation_service,
    get_upstream_provider_repo,
    get_user_repo,
    get_userinfo_service,
)
from app.application.dto.authentication import AuthenticateUserCommand, CompleteMFACommand
from app.application.dto.authorization import StartAuthorizationCommand
from app.application.dto.consent import GrantConsentCommand, DenyConsentCommand
from app.application.dto.token_exchange import ExchangeAuthorizationCodeCommand
from app.application.dto.refresh_token_exchange import ExchangeRefreshTokenCommand
from app.adapters.web.fastapi.template_utils import TEMPLATES
from app.application.services.helpers import build_provider_links
from app.core.config import (
    ADMIN_SESSION_COOKIE_NAME,
    ADMIN_SESSION_COOKIE_SAMESITE,
    ADMIN_SESSION_COOKIE_SECURE,
    APP_BASE_URL,
    ENABLE_DEV_ENDPOINTS,
    ENABLE_LOCAL_LOGIN,
    ISSUER,
    SESSION_COOKIE_NAME,
    SESSION_COOKIE_SAMESITE,
    SESSION_COOKIE_SECURE,
    SESSION_TTL_SECONDS,
)
from app.core.totp import generate_totp_secret
from app.models import (
    AdminLoginRequest,
    AdminProviderUpsertRequest,
    DevClientCreate,
    DevClientGenerateRequest,
    DevEnrollTotpRequest,
    DevUpstreamProviderCreate,
    DevUserCreate,
)

router = APIRouter()


def _set_session_cookie(response: Response, session_id: str) -> None:
    response.set_cookie(
        SESSION_COOKIE_NAME,
        session_id,
        httponly=True,
        secure=SESSION_COOKIE_SECURE,
        samesite=SESSION_COOKIE_SAMESITE,
        path='/',
        max_age=SESSION_TTL_SECONDS,
    )


def _set_admin_session_cookie(response: Response, session_id: str) -> None:
    response.set_cookie(
        ADMIN_SESSION_COOKIE_NAME,
        session_id,
        httponly=True,
        secure=ADMIN_SESSION_COOKIE_SECURE,
        samesite=ADMIN_SESSION_COOKIE_SAMESITE,
        path='/',
    )


async def _require_admin(request: Request, permission: str | None = None):
    admin_user = await get_admin_auth_service().get_authenticated_admin(request.cookies.get(ADMIN_SESSION_COOKIE_NAME))
    if not admin_user:
        raise HTTPException(status_code=401, detail='Admin authentication required')
    if permission and not admin_user.has_permission(permission):
        raise HTTPException(status_code=403, detail='Admin permission denied')
    return admin_user


async def _get_authorized_session(request: Request):
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    session = await get_authorization_service().session_service.get_active_session(session_id)
    if not session:
        raise HTTPException(status_code=401, detail='Authentication required')
    return session


def _serialize_provider(provider) -> dict:
    return {
        'id': provider.id,
        'name': provider.name,
        'issuer_url': provider.issuer_url,
        'client_id': provider.client_id,
        'discovery_url': provider.discovery_url,
        'authorization_endpoint': provider.authorization_endpoint,
        'token_endpoint': provider.token_endpoint,
        'userinfo_endpoint': provider.userinfo_endpoint,
        'jwks_uri': provider.jwks_uri,
        'scopes': provider.scopes,
        'token_endpoint_auth_method': provider.token_endpoint_auth_method,
        'enabled': provider.enabled,
        'created_at': provider.created_at.isoformat(),
    }


@router.get('/.well-known/openid-configuration')
async def discovery() -> dict:
    jwks = await get_token_signer().jwks()
    algorithms = sorted({key['alg'] for key in jwks['keys']})
    return {
        'issuer': ISSUER,
        'authorization_endpoint': f'{APP_BASE_URL}/oidc/authorize',
        'token_endpoint': f'{APP_BASE_URL}/oidc/token',
        'userinfo_endpoint': f'{APP_BASE_URL}/oidc/userinfo',
        'jwks_uri': f'{APP_BASE_URL}/oidc/jwks',
        'response_types_supported': ['code'],
        'subject_types_supported': ['public'],
        'id_token_signing_alg_values_supported': algorithms,
        'token_endpoint_auth_methods_supported': ['client_secret_basic', 'client_secret_post'],
        'grant_types_supported': ['authorization_code', 'refresh_token'],
        'code_challenge_methods_supported': ['S256', 'plain'],
        'scopes_supported': ['openid', 'profile', 'email'],
    }


@router.get('/oidc/jwks')
async def jwks_endpoint() -> dict:
    return await get_token_signer().jwks()


@router.post('/dev/users')
async def dev_users(payload: DevUserCreate):
    if not ENABLE_DEV_ENDPOINTS:
        raise HTTPException(status_code=404, detail='Not found')
    hasher = get_password_hasher()
    user = await get_user_repo().create(email=str(payload.email), password_hash=hasher.hash(payload.password), first_name=payload.first_name, last_name=payload.last_name, email_verified=True)
    return {'id': user.id, 'email': user.email}


@router.post('/dev/clients')
async def dev_clients(payload: DevClientCreate):
    if not ENABLE_DEV_ENDPOINTS:
        raise HTTPException(status_code=404, detail='Not found')
    client = await get_client_repo().create_or_update(client_id=payload.client_id, client_secret=payload.client_secret, name=payload.name, redirect_uris=[str(payload.redirect_uri)])
    return {'client_id': client.client_id, 'name': client.name, 'redirect_uris': list(client.redirect_uris)}


@router.post('/dev/clients/generate')
async def dev_clients_generate(payload: DevClientGenerateRequest):
    if not ENABLE_DEV_ENDPOINTS:
        raise HTTPException(status_code=404, detail='Not found')
    client_id = f"client_{secrets.token_hex(16)}"
    client_secret = secrets.token_urlsafe(32)
    client = await get_client_repo().create_or_update(
        client_id=client_id,
        client_secret=client_secret,
        name=payload.name,
        redirect_uris=[str(payload.redirect_uri)],
    )
    return {
        'client_id': client.client_id,
        'client_secret': client_secret,
        'name': client.name,
        'redirect_uris': list(client.redirect_uris),
    }


@router.post('/dev/providers')
async def dev_providers(payload: DevUpstreamProviderCreate):
    if not ENABLE_DEV_ENDPOINTS:
        raise HTTPException(status_code=404, detail='Not found')
    repo = get_upstream_provider_repo()
    provider = await repo.create_or_update_provider(provider_id=payload.client_id + '-' + payload.name.lower().replace(' ', '-'), name=payload.name, issuer_url=str(payload.issuer_url), client_id=payload.client_id, client_secret=payload.client_secret, discovery_url=str(payload.discovery_url) if payload.discovery_url else None, authorization_endpoint=str(payload.authorization_endpoint) if payload.authorization_endpoint else None, token_endpoint=str(payload.token_endpoint) if payload.token_endpoint else None, userinfo_endpoint=str(payload.userinfo_endpoint) if payload.userinfo_endpoint else None, jwks_uri=str(payload.jwks_uri) if payload.jwks_uri else None, scopes=payload.scopes, token_endpoint_auth_method=payload.token_endpoint_auth_method, enabled=payload.enabled)
    return {'id': provider.id, 'name': provider.name, 'issuer_url': provider.issuer_url}


@router.post('/dev/mfa/totp/enroll')
async def dev_enroll_totp(payload: DevEnrollTotpRequest):
    if not ENABLE_DEV_ENDPOINTS:
        raise HTTPException(status_code=404, detail='Not found')
    user = await get_user_repo().get_by_email(str(payload.email))
    if not user:
        raise HTTPException(status_code=404, detail='User not found')
    secret = generate_totp_secret()
    await get_mfa_repo().upsert_totp_secret(user.id, secret)
    return {'user_id': user.id, 'secret': secret, 'otpauth_uri': f'otpauth://totp/HEXALGON%20SSO:{user.email}?secret={secret}&issuer=HEXALGON%20SSO'}


@router.get('/oidc/authorize')
async def authorize(request: Request, client_id: str, redirect_uri: str, response_type: str = 'code', scope: str = 'openid profile email', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = 'S256'):
    cmd = StartAuthorizationCommand(client_id=client_id, redirect_uri=redirect_uri, response_type=response_type, scope=scope, state=state, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method, session_id=request.cookies.get(SESSION_COOKIE_NAME))
    try:
        result = await get_authorization_service().start_authorization(cmd)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if result.login_required:
        providers = await get_upstream_federation_service().list_enabled_providers()
        provider_links = build_provider_links(client_id=client_id, redirect_uri=redirect_uri, scope=scope, state=state, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method, providers=providers)
        return TEMPLATES.TemplateResponse(request, 'oidc/login.html', {
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'scope': scope,
            'state': state,
            'nonce': nonce,
            'code_challenge': code_challenge,
            'code_challenge_method': code_challenge_method,
            'providers': provider_links,
            'enable_local_login': ENABLE_LOCAL_LOGIN,
        })
    return RedirectResponse(result.redirect_url, status_code=302)


@router.post('/oidc/login')
async def login(request: Request, email: str = Form(...), password: str = Form(...), client_id: str = Form(...), redirect_uri: str = Form(...), scope: str = Form('openid profile email'), state: str = Form(''), nonce: str = Form(''), code_challenge: str = Form(''), code_challenge_method: str = Form('S256')):
    cmd = AuthenticateUserCommand(email=email, password=password, client_id=client_id, redirect_uri=redirect_uri, scope=scope, state=state or None, nonce=nonce or None, code_challenge=code_challenge or None, code_challenge_method=code_challenge_method or None)
    try:
        result = await get_authentication_service().authenticate_user(cmd)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if result.mfa_required and result.challenge_id:
        return TEMPLATES.TemplateResponse(request, 'oidc/mfa.html', {'challenge_id': result.challenge_id})
    
    if result.consent_required and result.consent_context:
        response = TEMPLATES.TemplateResponse(request, 'oidc/consent.html', result.consent_context)
        _set_session_cookie(response, result.session_id)
        return response
    
    response = RedirectResponse(result.redirect_url, status_code=302)
    _set_session_cookie(response, result.session_id)
    return response


@router.post('/oidc/mfa/totp')
async def complete_totp(request: Request, challenge_id: str = Form(...), otp_code: str = Form(...)):
    try:
        result = await get_authentication_service().complete_totp_login(CompleteMFACommand(challenge_id=challenge_id, otp_code=otp_code))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if result.consent_required and result.consent_context:
        response = TEMPLATES.TemplateResponse(request, 'oidc/consent.html', result.consent_context)
        _set_session_cookie(response, result.session_id)
        return response
    response = RedirectResponse(result.redirect_url, status_code=302)
    _set_session_cookie(response, result.session_id)
    return response


@router.get('/oidc/upstream/start')
async def upstream_start(provider_id: str, client_id: str, redirect_uri: str, scope: str = 'openid profile email', state: str | None = None, nonce: str | None = None, code_challenge: str | None = None, code_challenge_method: str | None = 'S256'):
    try:
        url = await get_upstream_federation_service().begin_authorization(provider_id=provider_id, client_id=client_id, redirect_uri=redirect_uri, scope=scope, state=state, nonce=nonce, code_challenge=code_challenge, code_challenge_method=code_challenge_method)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return RedirectResponse(url, status_code=302)


@router.get('/oidc/upstream/callback/{provider_id}')
async def upstream_callback(provider_id: str, code: str | None = None, state: str | None = None, error: str | None = None):
    if error:
        raise HTTPException(status_code=400, detail=error)
    if not code or not state:
        raise HTTPException(status_code=400, detail='Missing code or state')
    try:
        redirect_url, session_id = await get_upstream_federation_service().complete_authorization(provider_id=provider_id, code=code, state=state)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    response = RedirectResponse(redirect_url, status_code=302)
    response.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, secure=SESSION_COOKIE_SECURE, samesite=SESSION_COOKIE_SAMESITE, path='/', max_age=SESSION_TTL_SECONDS)
    return response


@router.post('/oidc/token')
async def token(request: Request):
    form = await request.form()
    data = dict(form)
    grant_type = data.get('grant_type')
    client_id, client_secret = get_token_service().parse_client_auth(request.headers.get('Authorization'), data.get('client_id'), data.get('client_secret'))
    
    try:
        if grant_type == 'authorization_code':
            cmd = ExchangeAuthorizationCodeCommand(code=data.get('code') or '', client_id=client_id or '', client_secret=client_secret, redirect_uri=data.get('redirect_uri') or '', code_verifier=data.get('code_verifier'))
            result = await get_token_service().exchange_authorization_code(cmd)
            return JSONResponse({
                'access_token': result.access_token, 
                'token_type': result.token_type, 
                'expires_in': result.expires_in, 
                'id_token': result.id_token, 
                'refresh_token': result.refresh_token,
                'scope': result.scope
            })
        elif grant_type == 'refresh_token':
            cmd = ExchangeRefreshTokenCommand(
                refresh_token=data.get('refresh_token') or '',
                client_id=client_id or '',
                client_secret=client_secret,
                scope=data.get('scope')
            )
            result = await get_token_service().exchange_refresh_token(cmd)
            return JSONResponse({
                'access_token': result.access_token, 
                'token_type': result.token_type, 
                'expires_in': result.expires_in, 
                'id_token': result.id_token, 
                'refresh_token': result.refresh_token,
                'scope': result.scope
            })
        else:
            raise HTTPException(status_code=400, detail='Only authorization_code and refresh_token grants are supported')
    except PermissionError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post('/oidc/consent/grant')
async def grant_consent(request: Request, client_id: str = Form(...), redirect_uri: str = Form(...), scopes: str = Form(...), scope: str = Form(''), state: str = Form(''), nonce: str = Form(''), code_challenge: str = Form(''), code_challenge_method: str = Form('')):
    session = await _get_authorized_session(request)
    cmd = GrantConsentCommand(
        client_id=client_id,
        redirect_uri=redirect_uri,
        scopes=scopes.split(),
        scope=scope or scopes,
        user_id=session.user_id,
        state=state or None,
        nonce=nonce or None,
        code_challenge=code_challenge or None,
        code_challenge_method=code_challenge_method or None
    )
    try:
        result = await get_authorization_service().grant_consent(cmd)
        if result.success and result.redirect_url:
            return RedirectResponse(result.redirect_url, status_code=302)
        else:
            raise HTTPException(status_code=400, detail=result.error or "Consent grant failed")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post('/oidc/consent/deny')
async def deny_consent(request: Request, client_id: str = Form(...), redirect_uri: str = Form(...), state: str = Form('')):
    session = await _get_authorized_session(request)
    cmd = DenyConsentCommand(user_id=session.user_id, client_id=client_id, redirect_uri=redirect_uri, state=state or None)
    try:
        result = await get_authorization_service().deny_consent(cmd)
        if not result.success or not result.redirect_url:
            raise HTTPException(status_code=400, detail=result.error or "Consent denial failed")
        return RedirectResponse(result.redirect_url, status_code=302)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post('/oidc/logout')
async def logout(request: Request):
    session_id = request.cookies.get(SESSION_COOKIE_NAME)
    if session_id:
        await get_authorization_service().session_service.logout(session_id)
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE_NAME, path='/')
    return response


@router.get('/oidc/userinfo')
async def userinfo(request: Request):
    auth = request.headers.get('Authorization', '')
    if not auth.startswith('Bearer '):
        raise HTTPException(status_code=401, detail='Missing bearer token')
    return await get_userinfo_service().build_userinfo(auth[7:])


@router.get('/oidc/audit/logs')
async def get_audit_logs(
    request: Request,
    user_id: str | None = None,
    client_id: str | None = None,
    event_type: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None,
    limit: int = 100
):
    """Get audit logs with optional filters."""
    from datetime import datetime
    from app.application.dto.audit_log_query import AuditLogQuery
    await _require_admin(request, 'view_audit_logs')
    
    # Parse date parameters
    start_dt = None
    end_dt = None
    if start_date:
        try:
            start_dt = datetime.fromisoformat(start_date)
        except ValueError:
            raise HTTPException(status_code=400, detail='Invalid start_date format')
    if end_date:
        try:
            end_dt = datetime.fromisoformat(end_date)
        except ValueError:
            raise HTTPException(status_code=400, detail='Invalid end_date format')
    
    query = AuditLogQuery(
        user_id=user_id,
        client_id=client_id,
        event_type=event_type,
        start_date=start_dt,
        end_date=end_dt,
        limit=min(limit, 1000)  # Cap at 1000 for performance
    )
    
    logs = await get_database_audit_log().audit_repo.search(
        user_id=query.user_id,
        client_id=query.client_id,
        event_type=query.event_type,
        start_date=query.start_date,
        end_date=query.end_date,
        limit=query.limit
    )
    
    return {
        'logs': [log.to_dict() for log in logs],
        'total': len(logs),
        'limit': query.limit,
        'filters': {
            'user_id': query.user_id,
            'client_id': query.client_id,
            'event_type': query.event_type,
            'start_date': query.start_date.isoformat() if query.start_date else None,
            'end_date': query.end_date.isoformat() if query.end_date else None
        }
    }


@router.get('/oidc/audit/logs/count')
async def get_audit_logs_count(
    request: Request,
    user_id: str | None = None,
    client_id: str | None = None,
    event_type: str | None = None,
    start_date: str | None = None,
    end_date: str | None = None
):
    """Get count of audit logs with filters."""
    from datetime import datetime
    from app.application.dto.audit_log_query import AuditLogQuery
    await _require_admin(request, 'view_audit_logs')
    
    # Parse date parameters
    start_dt = None
    end_dt = None
    if start_date:
        try:
            start_dt = datetime.fromisoformat(start_date)
        except ValueError:
            raise HTTPException(status_code=400, detail='Invalid start_date format')
    if end_date:
        try:
            end_dt = datetime.fromisoformat(end_date)
        except ValueError:
            raise HTTPException(status_code=400, detail='Invalid end_date format')
    
    query = AuditLogQuery(
        user_id=user_id,
        client_id=client_id,
        event_type=event_type,
        start_date=start_dt,
        end_date=end_dt
    )
    
    count = await get_database_audit_log().audit_repo.count(
        user_id=query.user_id,
        client_id=query.client_id,
        event_type=query.event_type,
        start_date=query.start_date,
        end_date=query.end_date
    )
    
    return {
        'count': count,
        'filters': {
            'user_id': query.user_id,
            'client_id': query.client_id,
            'event_type': query.event_type,
            'start_date': query.start_date.isoformat() if query.start_date else None,
            'end_date': query.end_date.isoformat() if query.end_date else None
        }
    }


@router.post('/admin/login')
async def admin_login(payload: AdminLoginRequest):
    try:
        admin_user, session = await get_admin_auth_service().login(username=payload.username, password=payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    response = JSONResponse({
        'id': admin_user.id,
        'username': admin_user.username,
        'permissions': admin_user.permissions,
    })
    _set_admin_session_cookie(response, session.id)
    return response


@router.post('/admin/logout')
async def admin_logout(request: Request):
    session_id = request.cookies.get(ADMIN_SESSION_COOKIE_NAME)
    if session_id:
        await get_admin_auth_service().logout(session_id)
    response = Response(status_code=204)
    response.delete_cookie(ADMIN_SESSION_COOKIE_NAME, path='/')
    return response


@router.get('/admin/providers')
async def admin_list_providers(request: Request):
    await _require_admin(request, 'manage_providers')
    providers = await get_upstream_provider_repo().list_providers()
    return {'providers': [_serialize_provider(provider) for provider in providers]}


@router.post('/admin/providers')
async def admin_create_provider(request: Request, payload: AdminProviderUpsertRequest):
    await _require_admin(request, 'manage_providers')
    provider_id = payload.provider_id or f"{payload.client_id}-{payload.name.lower().replace(' ', '-')}"
    provider = await get_upstream_provider_repo().create_or_update_provider(
        provider_id=provider_id,
        name=payload.name,
        issuer_url=str(payload.issuer_url),
        client_id=payload.client_id,
        client_secret=payload.client_secret,
        discovery_url=str(payload.discovery_url) if payload.discovery_url else None,
        authorization_endpoint=str(payload.authorization_endpoint) if payload.authorization_endpoint else None,
        token_endpoint=str(payload.token_endpoint) if payload.token_endpoint else None,
        userinfo_endpoint=str(payload.userinfo_endpoint) if payload.userinfo_endpoint else None,
        jwks_uri=str(payload.jwks_uri) if payload.jwks_uri else None,
        scopes=payload.scopes,
        token_endpoint_auth_method=payload.token_endpoint_auth_method,
        enabled=payload.enabled,
    )
    return _serialize_provider(provider)


@router.put('/admin/providers/{provider_id}')
async def admin_update_provider(request: Request, provider_id: str, payload: AdminProviderUpsertRequest):
    await _require_admin(request, 'manage_providers')
    existing = await get_upstream_provider_repo().get_provider(provider_id)
    if not existing:
        raise HTTPException(status_code=404, detail='Provider not found')
    provider = await get_upstream_provider_repo().create_or_update_provider(
        provider_id=provider_id,
        name=payload.name,
        issuer_url=str(payload.issuer_url),
        client_id=payload.client_id,
        client_secret=payload.client_secret,
        discovery_url=str(payload.discovery_url) if payload.discovery_url else None,
        authorization_endpoint=str(payload.authorization_endpoint) if payload.authorization_endpoint else None,
        token_endpoint=str(payload.token_endpoint) if payload.token_endpoint else None,
        userinfo_endpoint=str(payload.userinfo_endpoint) if payload.userinfo_endpoint else None,
        jwks_uri=str(payload.jwks_uri) if payload.jwks_uri else None,
        scopes=payload.scopes,
        token_endpoint_auth_method=payload.token_endpoint_auth_method,
        enabled=payload.enabled,
    )
    return _serialize_provider(provider)


@router.delete('/admin/providers/{provider_id}')
async def admin_delete_provider(request: Request, provider_id: str):
    await _require_admin(request, 'manage_providers')
    deleted = await get_upstream_provider_repo().delete_provider(provider_id)
    if not deleted:
        raise HTTPException(status_code=404, detail='Provider not found')
    return Response(status_code=204)
