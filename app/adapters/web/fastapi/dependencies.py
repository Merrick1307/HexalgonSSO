from functools import lru_cache

from app.adapters.audit.noop_audit_log import NoopAuditLog
from app.adapters.persistence.sqlite.auth_code_repository import SQLiteAuthorizationCodeRepository
from app.adapters.persistence.sqlite.admin_session_repository import SQLiteAdminSessionRepository
from app.adapters.persistence.sqlite.admin_user_repository import SQLiteAdminUserRepository
from app.adapters.persistence.sqlite.audit_log_repository import SQLiteAuditLogRepository
from app.adapters.persistence.sqlite.client_repository import SQLiteClientRepository
from app.adapters.persistence.sqlite.db import init_db as init_sqlite_db
from app.adapters.persistence.sqlite.mfa_repository import SQLiteMFARepository
from app.adapters.persistence.sqlite.refresh_token_repository import SQLiteRefreshTokenRepository
from app.adapters.persistence.sqlite.session_repository import SQLiteSessionRepository
from app.adapters.persistence.sqlite.signing_key_repository import SQLiteSigningKeyRepository
from app.adapters.persistence.sqlite.user_consent_repository import SQLiteUserConsentRepository
from app.adapters.persistence.sqlite.upstream_provider_repository import SQLiteUpstreamProviderRepository
from app.adapters.persistence.sqlite.user_repository import SQLiteUserRepository
from app.adapters.security.asymmetric_token_signer import AsymmetricTokenSigner
from app.adapters.security.bcrypt_hasher import BcryptPasswordHasher
from app.adapters.security.fernet_secret_cipher import FernetSecretCipher
from app.adapters.security.synchronous_key_rotator import SynchronousKeyRotator
from app.adapters.time.system_clock import SystemClock
from app.application.services.admin_auth_service import AdminAuthService
from app.application.services.authentication_service import AuthenticationService
from app.application.services.authorization_service import AuthorizationService
from app.application.services.session_service import SessionService
from app.application.services.token_service import TokenService
from app.application.services.upstream_federation_service import UpstreamFederationService
from app.application.services.userinfo_service import UserInfoService
from app.core.config import ACCESS_TOKEN_TTL_SECONDS, ADMIN_BOOTSTRAP_PASSWORD, ADMIN_BOOTSTRAP_PERMISSIONS, ADMIN_BOOTSTRAP_USERNAME, ADMIN_SESSION_TTL_SECONDS, APP_BASE_URL, AUTH_CODE_TTL_SECONDS, DATABASE_BACKEND, ID_TOKEN_TTL_SECONDS, MFA_CHALLENGE_TTL_SECONDS, SESSION_TTL_SECONDS, UPSTREAM_AUTH_TTL_SECONDS, REFRESH_TOKEN_TTL_SECONDS


@lru_cache(maxsize=1)
def get_secret_cipher() -> FernetSecretCipher:
    return FernetSecretCipher()


@lru_cache(maxsize=1)
def get_user_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteUserRepository()
    from app.adapters.persistence.postgres.user_repository import PostgresUserRepository
    return PostgresUserRepository()


@lru_cache(maxsize=1)
def get_client_repo():
    cipher = get_secret_cipher()
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteClientRepository(cipher)
    from app.adapters.persistence.postgres.client_repository import PostgresClientRepository
    return PostgresClientRepository(cipher)


@lru_cache(maxsize=1)
def get_auth_code_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteAuthorizationCodeRepository()
    from app.adapters.persistence.postgres.auth_code_repository import PostgresAuthorizationCodeRepository
    return PostgresAuthorizationCodeRepository()


@lru_cache(maxsize=1)
def get_session_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteSessionRepository()
    from app.adapters.persistence.postgres.session_repository import PostgresSessionRepository
    return PostgresSessionRepository()


@lru_cache(maxsize=1)
def get_mfa_repo():
    cipher = get_secret_cipher()
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteMFARepository(cipher)
    from app.adapters.persistence.postgres.mfa_repository import PostgresMFARepository
    return PostgresMFARepository(cipher)


@lru_cache(maxsize=1)
def get_upstream_provider_repo():
    cipher = get_secret_cipher()
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteUpstreamProviderRepository(cipher)
    from app.adapters.persistence.postgres.upstream_provider_repository import PostgresUpstreamProviderRepository
    return PostgresUpstreamProviderRepository(cipher)


@lru_cache(maxsize=1)
def get_refresh_token_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteRefreshTokenRepository()
    from app.adapters.persistence.postgres.refresh_token_repository import PostgresRefreshTokenRepository
    return PostgresRefreshTokenRepository()


@lru_cache(maxsize=1)
def get_consent_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteUserConsentRepository()
    from app.adapters.persistence.postgres.user_consent_repository import PostgresUserConsentRepository
    return PostgresUserConsentRepository()


@lru_cache(maxsize=1)
def get_audit_log_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteAuditLogRepository()
    from app.adapters.persistence.postgres.audit_log_repository import PostgresAuditLogRepository
    return PostgresAuditLogRepository()


@lru_cache(maxsize=1)
def get_signing_key_repo():
    cipher = get_secret_cipher()
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteSigningKeyRepository(cipher)
    from app.adapters.persistence.postgres.signing_key_repository import PostgresSigningKeyRepository
    return PostgresSigningKeyRepository(cipher)


@lru_cache(maxsize=1)
def get_admin_user_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteAdminUserRepository()
    from app.adapters.persistence.postgres.admin_user_repository import PostgresAdminUserRepository
    return PostgresAdminUserRepository()


@lru_cache(maxsize=1)
def get_admin_session_repo():
    if DATABASE_BACKEND == 'sqlite':
        return SQLiteAdminSessionRepository()
    from app.adapters.persistence.postgres.admin_session_repository import PostgresAdminSessionRepository
    return PostgresAdminSessionRepository()


@lru_cache(maxsize=1)
def get_key_rotator() -> SynchronousKeyRotator:
    return SynchronousKeyRotator(
        user_repo=get_user_repo(),
        auth_code_repo=get_auth_code_repo(),
        token_signer=get_token_signer(),
        signing_key_repo=get_signing_key_repo(),
        clock=get_clock(),
        session_repo=get_session_repo(),
        refresh_token_repo=get_refresh_token_repo()
    )


@lru_cache(maxsize=1)
def get_password_hasher() -> BcryptPasswordHasher:
    return BcryptPasswordHasher()


@lru_cache(maxsize=1)
def get_token_signer() -> AsymmetricTokenSigner:
    return AsymmetricTokenSigner(signing_key_repo=get_signing_key_repo(), clock=get_clock())


@lru_cache(maxsize=1)
def get_clock() -> SystemClock:
    return SystemClock()


@lru_cache(maxsize=1)
def get_audit_log() -> NoopAuditLog:
    return NoopAuditLog()


@lru_cache(maxsize=1)
def get_session_service() -> SessionService:
    return SessionService(session_repo=get_session_repo(), clock=get_clock(), audit_log=get_audit_log())


@lru_cache(maxsize=1)
def get_authorization_service() -> AuthorizationService:
    return AuthorizationService(
        client_repo=get_client_repo(), 
        session_service=get_session_service(), 
        auth_code_repo=get_auth_code_repo(), 
        clock=get_clock(), 
        audit_log=get_audit_log(), 
        consent_repo=get_consent_repo(),
        auth_code_ttl_seconds=AUTH_CODE_TTL_SECONDS
    )


@lru_cache(maxsize=1)
def get_database_audit_log():
    from app.adapters.audit.database_audit_log import DatabaseAuditLog
    return DatabaseAuditLog(audit_repo=get_audit_log_repo())


@lru_cache(maxsize=1)
def get_authentication_service() -> AuthenticationService:
    return AuthenticationService(user_repo=get_user_repo(), client_repo=get_client_repo(), session_repo=get_session_repo(), auth_code_repo=get_auth_code_repo(), mfa_repo=get_mfa_repo(), password_hasher=get_password_hasher(), clock=get_clock(), audit_log=get_database_audit_log(), consent_repo=get_consent_repo(), session_ttl_seconds=SESSION_TTL_SECONDS, auth_code_ttl_seconds=AUTH_CODE_TTL_SECONDS, mfa_challenge_ttl_seconds=MFA_CHALLENGE_TTL_SECONDS)


@lru_cache(maxsize=1)
def get_token_service() -> TokenService:
    return TokenService(
        client_repo=get_client_repo(), 
        user_repo=get_user_repo(), 
        auth_code_repo=get_auth_code_repo(), 
        token_signer=get_token_signer(), 
        clock=get_clock(), 
        audit_log=get_database_audit_log(), 
        refresh_token_repo=get_refresh_token_repo(),
        key_rotator=get_key_rotator(),
        access_token_ttl_seconds=ACCESS_TOKEN_TTL_SECONDS, 
        id_token_ttl_seconds=ID_TOKEN_TTL_SECONDS,
        refresh_token_ttl_seconds=REFRESH_TOKEN_TTL_SECONDS
    )


@lru_cache(maxsize=1)
def get_userinfo_service() -> UserInfoService:
    return UserInfoService(token_signer=get_token_signer())


@lru_cache(maxsize=1)
def get_upstream_federation_service() -> UpstreamFederationService:
    return UpstreamFederationService(provider_repo=get_upstream_provider_repo(), user_repo=get_user_repo(), client_repo=get_client_repo(), session_repo=get_session_repo(), auth_code_repo=get_auth_code_repo(), password_hasher=get_password_hasher(), clock=get_clock(), audit_log=get_database_audit_log(), app_base_url=APP_BASE_URL, session_ttl_seconds=SESSION_TTL_SECONDS, auth_code_ttl_seconds=AUTH_CODE_TTL_SECONDS, upstream_auth_ttl_seconds=UPSTREAM_AUTH_TTL_SECONDS)


@lru_cache(maxsize=1)
def get_admin_auth_service() -> AdminAuthService:
    return AdminAuthService(
        admin_user_repo=get_admin_user_repo(),
        admin_session_repo=get_admin_session_repo(),
        password_hasher=get_password_hasher(),
        clock=get_clock(),
        audit_log=get_database_audit_log(),
        session_ttl_seconds=ADMIN_SESSION_TTL_SECONDS,
    )


async def init_persistence() -> None:
    if DATABASE_BACKEND == 'sqlite':
        init_sqlite_db()
    else:
        from app.adapters.persistence.postgres.db import init_db as init_postgres_db
        await init_postgres_db()


async def init_runtime() -> None:
    await init_persistence()
    await get_token_signer().jwks()
    await get_admin_auth_service().ensure_bootstrap_admin(
        username=ADMIN_BOOTSTRAP_USERNAME,
        password=ADMIN_BOOTSTRAP_PASSWORD,
        permissions=ADMIN_BOOTSTRAP_PERMISSIONS,
    )


async def close_runtime() -> None:
    if DATABASE_BACKEND != 'sqlite':
        from app.adapters.persistence.postgres.db import close_pool as close_postgres_pool
        await close_postgres_pool()
