import base64
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.core.config import (
    ACCESS_TOKEN_TTL_SECONDS,
    ID_TOKEN_TTL_SECONDS,
    ISSUER,
    PRIVATE_KEY_PATH,
    PUBLIC_KEY_PATH,
    REFRESH_TOKEN_TTL_SECONDS,
    SIGNING_KEY_ALGORITHM,
    SIGNING_KEY_ROTATION_DAYS,
)
from app.domain.entities.signing_key import SigningKey
from app.domain.ports.clock import ClockPort
from app.domain.ports.signing_key_repository import SigningKeyRepositoryPort
from app.domain.ports.token_signer import TokenSignerPort


class AsymmetricTokenSigner(TokenSignerPort):
    def __init__(
        self,
        *,
        signing_key_repo: SigningKeyRepositoryPort,
        clock: ClockPort,
        preferred_algorithm: str = SIGNING_KEY_ALGORITHM,
        rotation_days: int = SIGNING_KEY_ROTATION_DAYS,
    ) -> None:
        self.signing_key_repo = signing_key_repo
        self.clock = clock
        self.preferred_algorithm = self._normalize_algorithm(preferred_algorithm)
        self.rotation_days = rotation_days
        self.retention_seconds = max(ACCESS_TOKEN_TTL_SECONDS, ID_TOKEN_TTL_SECONDS, REFRESH_TOKEN_TTL_SECONDS)

    async def sign_access_token(
        self,
        *,
        subject: str,
        audience: str,
        claims: Mapping[str, Any],
        expires_in: int,
    ) -> str:
        signing_key = await self._get_signing_key_for_issue()
        return self._sign(
            signing_key=signing_key,
            subject=subject,
            audience=audience,
            claims=claims,
            expires_in=expires_in,
            token_use="access_token",
        )

    async def sign_id_token(
        self,
        *,
        subject: str,
        audience: str,
        claims: Mapping[str, Any],
        expires_in: int,
    ) -> str:
        signing_key = await self._get_signing_key_for_issue()
        enriched_claims = dict(claims)
        enriched_claims["token_use"] = "id_token"
        return self._sign(
            signing_key=signing_key,
            subject=subject,
            audience=audience,
            claims=enriched_claims,
            expires_in=expires_in,
            token_use="id_token",
        )

    async def verify_token(self, token: str, audience: str | None = None) -> dict[str, Any]:
        header = jwt.get_unverified_header(token)
        key_id = header.get("kid")
        if not key_id:
            raise ValueError("Missing key id")
        signing_key = await self.signing_key_repo.get_by_id(key_id)
        if not signing_key or not signing_key.is_active:
            raise ValueError("Unknown signing key")

        kwargs: dict[str, Any] = {"algorithms": [signing_key.algorithm], "issuer": ISSUER}
        if audience:
            kwargs["audience"] = audience
        else:
            kwargs["options"] = {"verify_aud": False}
        return jwt.decode(token, signing_key.public_key, **kwargs)

    async def jwks(self) -> dict[str, Any]:
        await self._ensure_keys()
        keys = await self.signing_key_repo.list_active()
        now = self.clock.now()
        visible_keys = [key for key in keys if key.is_active and not key.is_expired(now)]
        return {"keys": [self._to_jwk(key) for key in visible_keys]}

    async def _get_signing_key_for_issue(self) -> SigningKey:
        await self._ensure_keys()
        signing_key = await self.signing_key_repo.get_primary()
        if not signing_key:
            raise RuntimeError("No primary signing key configured")
        return signing_key

    async def _ensure_keys(self) -> None:
        now = self.clock.now()
        primary = await self.signing_key_repo.get_primary()
        if primary is None:
            primary = await self._bootstrap_or_create_primary(now)
        elif self._rotation_due(primary, now):
            primary = await self._rotate_primary(now)
        await self.signing_key_repo.delete_expired(now)

    async def _bootstrap_or_create_primary(self, now: datetime) -> SigningKey:
        legacy_key = self._load_legacy_file_key(now)
        await self.signing_key_repo.demote_primary()
        if legacy_key:
            await self.signing_key_repo.create(legacy_key)
            return legacy_key
        new_key = self._generate_signing_key(self.preferred_algorithm, now)
        await self.signing_key_repo.create(new_key)
        return new_key

    async def _rotate_primary(self, now: datetime) -> SigningKey:
        await self.signing_key_repo.demote_primary()
        new_key = self._generate_signing_key(self.preferred_algorithm, now)
        await self.signing_key_repo.create(new_key)
        return new_key

    def _rotation_due(self, signing_key: SigningKey, now: datetime) -> bool:
        return signing_key.created_at + timedelta(days=self.rotation_days) <= now

    def _generate_signing_key(self, algorithm: str, now: datetime) -> SigningKey:
        key_id = f"sig-{now.strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:8]}"
        expires_at = now + timedelta(days=self.rotation_days, seconds=self.retention_seconds)

        if algorithm == "RS256":
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        elif algorithm == "ES256":
            private_key = ec.generate_private_key(ec.SECP256R1())
        else:
            raise ValueError(f"Unsupported signing algorithm: {algorithm}")

        public_key = private_key.public_key()
        return SigningKey(
            id=key_id,
            algorithm=algorithm,
            public_key=public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("utf-8"),
            private_key=private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ).decode("utf-8"),
            created_at=now,
            expires_at=expires_at,
            is_active=True,
            is_primary=True,
        )

    def _load_legacy_file_key(self, now: datetime) -> SigningKey | None:
        if not PRIVATE_KEY_PATH.exists() or not PUBLIC_KEY_PATH.exists():
            return None
        return SigningKey(
            id="hexalgon-sso-rs256-1",
            algorithm="RS256",
            public_key=PUBLIC_KEY_PATH.read_text(encoding="utf-8"),
            private_key=PRIVATE_KEY_PATH.read_text(encoding="utf-8"),
            created_at=now,
            expires_at=now + timedelta(days=self.rotation_days, seconds=self.retention_seconds),
            is_active=True,
            is_primary=True,
        )

    def _sign(
        self,
        *,
        signing_key: SigningKey,
        subject: str,
        audience: str,
        claims: Mapping[str, Any],
        expires_in: int,
        token_use: str,
    ) -> str:
        now = datetime.now(timezone.utc)
        payload = {
            "iss": ISSUER,
            "sub": subject,
            "aud": audience,
            "iat": now,
            "exp": now + timedelta(seconds=expires_in),
            **dict(claims),
            "token_use": token_use,
        }
        return jwt.encode(
            payload,
            signing_key.private_key,
            algorithm=signing_key.algorithm,
            headers={"kid": signing_key.id},
        )

    def _to_jwk(self, signing_key: SigningKey) -> dict[str, Any]:
        public_key = serialization.load_pem_public_key(signing_key.public_key.encode("utf-8"))
        numbers = public_key.public_numbers()
        if signing_key.algorithm == "RS256":
            return {
                "kty": "RSA",
                "use": "sig",
                "alg": signing_key.algorithm,
                "kid": signing_key.id,
                "n": self._b64(numbers.n),
                "e": self._b64(numbers.e),
            }
        if signing_key.algorithm == "ES256":
            return {
                "kty": "EC",
                "use": "sig",
                "alg": signing_key.algorithm,
                "kid": signing_key.id,
                "crv": "P-256",
                "x": self._b64(numbers.x),
                "y": self._b64(numbers.y),
            }
        raise ValueError(f"Unsupported signing algorithm: {signing_key.algorithm}")

    @staticmethod
    def _b64(number: int) -> str:
        raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
        return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")

    @staticmethod
    def _normalize_algorithm(algorithm: str) -> str:
        normalized = algorithm.strip().upper()
        mapping = {"RSA": "RS256", "ECDSA": "ES256"}
        return mapping.get(normalized, normalized)
