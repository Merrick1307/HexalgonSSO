"""Compatibility helpers backed by the asymmetric token signer adapter."""

import base64
import hashlib
from typing import Any

from app.adapters.persistence.postgres.signing_key_repository import PostgresSigningKeyRepository
from app.adapters.persistence.sqlite.signing_key_repository import SQLiteSigningKeyRepository
from app.adapters.security.asymmetric_token_signer import AsymmetricTokenSigner
from app.adapters.security.fernet_secret_cipher import FernetSecretCipher
from app.adapters.time.system_clock import SystemClock
from app.core.config import DATABASE_BACKEND


def _build_signer() -> AsymmetricTokenSigner:
    cipher = FernetSecretCipher()
    if DATABASE_BACKEND == "sqlite":
        signing_key_repo = SQLiteSigningKeyRepository(cipher)
    else:
        signing_key_repo = PostgresSigningKeyRepository(cipher)
    return AsymmetricTokenSigner(signing_key_repo=signing_key_repo, clock=SystemClock())


_SIGNER = _build_signer()


def ensure_keys() -> None:
    import asyncio

    asyncio.run(_SIGNER.jwks())


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")


async def create_access_token_async(*, sub: str, email: str, client_id: str, extra: dict[str, Any] | None = None) -> str:
    claims = {"email": email, **(extra or {})}
    return await _SIGNER.sign_access_token(subject=sub, audience=client_id, claims=claims, expires_in=3600)


def create_access_token(*, sub: str, email: str, client_id: str, extra: dict[str, Any] | None = None) -> str:
    import asyncio
    return asyncio.run(create_access_token_async(sub=sub, email=email, client_id=client_id, extra=extra))


def decode_access_token(token: str, audience: str | None = None) -> dict[str, Any]:
    import asyncio
    return asyncio.run(_SIGNER.verify_token(token, audience=audience))


def jwks() -> dict[str, Any]:
    import asyncio
    return asyncio.run(_SIGNER.jwks())
