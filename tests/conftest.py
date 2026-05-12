import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

TEST_DATA_DIR = Path(tempfile.mkdtemp(prefix="hexalgon-sso-tests-", dir=PROJECT_ROOT))

os.environ["DATABASE_BACKEND"] = "sqlite"
os.environ["ENABLE_DEV_ENDPOINTS"] = "true"
os.environ["DATA_DIR"] = str(TEST_DATA_DIR)
os.environ["ADMIN_BOOTSTRAP_USERNAME"] = "admin"
os.environ["ADMIN_BOOTSTRAP_PASSWORD"] = "admin-pass"


def _clear_dependency_caches() -> None:
    from app.adapters.web.fastapi import dependencies

    for name in (
        "get_secret_cipher",
        "get_user_repo",
        "get_client_repo",
        "get_auth_code_repo",
        "get_session_repo",
        "get_mfa_repo",
        "get_upstream_provider_repo",
        "get_refresh_token_repo",
        "get_consent_repo",
        "get_audit_log_repo",
        "get_signing_key_repo",
        "get_admin_user_repo",
        "get_admin_session_repo",
        "get_key_rotator",
        "get_password_hasher",
        "get_token_signer",
        "get_clock",
        "get_audit_log",
        "get_session_service",
        "get_authorization_service",
        "get_database_audit_log",
        "get_authentication_service",
        "get_token_service",
        "get_userinfo_service",
        "get_upstream_federation_service",
        "get_admin_auth_service",
    ):
        getattr(dependencies, name).cache_clear()


@pytest.fixture(scope="session", autouse=True)
def isolate_test_data():
    TEST_DATA_DIR.mkdir(parents=True, exist_ok=True)
    _clear_dependency_caches()
    yield
    _clear_dependency_caches()
    shutil.rmtree(TEST_DATA_DIR, ignore_errors=True)
