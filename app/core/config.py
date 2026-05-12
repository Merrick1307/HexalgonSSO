import os
from pathlib import Path

APP_NAME = os.getenv("APP_NAME", "HEXALGON SSO")
APP_BASE_URL = os.getenv("APP_BASE_URL", "http://localhost:8100")
ISSUER = os.getenv("ISSUER", APP_BASE_URL)
DATA_DIR = Path(os.getenv("DATA_DIR", ".data"))
DATABASE_BACKEND = os.getenv("DATABASE_BACKEND", "sqlite").strip().lower()
POSTGRES_DSN = os.getenv("POSTGRES_DSN", "postgresql://postgres:postgres@localhost:5432/hexalgon_sso")
SQLITE_PATH = DATA_DIR / "hexalgon_sso.db"
PRIVATE_KEY_PATH = DATA_DIR / "sso_private.pem"
PUBLIC_KEY_PATH = DATA_DIR / "sso_public.pem"
MASTER_KEY_PATH = DATA_DIR / "enc.key"
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")
SESSION_COOKIE_NAME = os.getenv("SESSION_COOKIE_NAME", "hex_sso_session")
SESSION_COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
SESSION_COOKIE_SAMESITE = os.getenv("SESSION_COOKIE_SAMESITE", "lax")
ADMIN_SESSION_COOKIE_NAME = os.getenv("ADMIN_SESSION_COOKIE_NAME", "hex_sso_admin_session")
ADMIN_SESSION_COOKIE_SECURE = os.getenv("ADMIN_SESSION_COOKIE_SECURE", "false").lower() == "true"
ADMIN_SESSION_COOKIE_SAMESITE = os.getenv("ADMIN_SESSION_COOKIE_SAMESITE", "lax")
ACCESS_TOKEN_TTL_SECONDS = int(os.getenv("ACCESS_TOKEN_TTL_SECONDS", "3600"))
ID_TOKEN_TTL_SECONDS = int(os.getenv("ID_TOKEN_TTL_SECONDS", str(ACCESS_TOKEN_TTL_SECONDS)))
REFRESH_TOKEN_TTL_SECONDS = int(os.getenv("REFRESH_TOKEN_TTL_SECONDS", "2592000"))  # 30 days
AUTH_CODE_TTL_SECONDS = int(os.getenv("AUTH_CODE_TTL_SECONDS", "600"))
SESSION_TTL_SECONDS = int(os.getenv("SESSION_TTL_SECONDS", "43200"))
ADMIN_SESSION_TTL_SECONDS = int(os.getenv("ADMIN_SESSION_TTL_SECONDS", "43200"))
MFA_CHALLENGE_TTL_SECONDS = int(os.getenv("MFA_CHALLENGE_TTL_SECONDS", "300"))
UPSTREAM_AUTH_TTL_SECONDS = int(os.getenv("UPSTREAM_AUTH_TTL_SECONDS", "600"))
SIGNING_KEY_ALGORITHM = os.getenv("SIGNING_KEY_ALGORITHM", "RS256").strip().upper()
SIGNING_KEY_ROTATION_DAYS = int(os.getenv("SIGNING_KEY_ROTATION_DAYS", "90"))
ENABLE_DEV_ENDPOINTS = os.getenv("ENABLE_DEV_ENDPOINTS", "true").lower() == "true"
ENABLE_LOCAL_LOGIN = os.getenv("ENABLE_LOCAL_LOGIN", "true").lower() == "true"
DEFAULT_UPSTREAM_SCOPE = os.getenv("DEFAULT_UPSTREAM_SCOPE", "openid profile email")
ADMIN_BOOTSTRAP_USERNAME = os.getenv("ADMIN_BOOTSTRAP_USERNAME", "").strip()
ADMIN_BOOTSTRAP_PASSWORD = os.getenv("ADMIN_BOOTSTRAP_PASSWORD", "")
ADMIN_BOOTSTRAP_PERMISSIONS = [
    permission.strip()
    for permission in os.getenv("ADMIN_BOOTSTRAP_PERMISSIONS", "manage_providers,view_audit_logs").split(",")
    if permission.strip()
]
CORS_ORIGINS = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "http://localhost:3000,http://localhost:5173").split(",") if origin.strip()]
