import base64
from datetime import timedelta
from typing import Any, Mapping

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.core.config import ISSUER, PRIVATE_KEY_PATH, PUBLIC_KEY_PATH
from app.domain.ports.token_signer import TokenSignerPort
from datetime import datetime, timezone


class RSATokenSigner(TokenSignerPort):
    def __init__(self, kid: str = "hexalgon-sso-rs256-1") -> None:
        self.kid = kid
        self._ensure_keys()

    def _ensure_keys(self) -> None:
        PRIVATE_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
        if PRIVATE_KEY_PATH.exists() and PUBLIC_KEY_PATH.exists():
            return
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        PRIVATE_KEY_PATH.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        PUBLIC_KEY_PATH.write_bytes(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    def _private_key(self) -> bytes:
        return PRIVATE_KEY_PATH.read_bytes()

    def _public_key(self) -> bytes:
        return PUBLIC_KEY_PATH.read_bytes()

    async def sign_access_token(self, *, subject: str, audience: str, claims: Mapping[str, Any], expires_in: int) -> str:
        return self._sign(subject=subject, audience=audience, claims=claims, expires_in=expires_in, token_use="access_token")

    async def sign_id_token(self, *, subject: str, audience: str, claims: Mapping[str, Any], expires_in: int) -> str:
        enriched = dict(claims)
        enriched["token_use"] = "id_token"
        return self._sign(subject=subject, audience=audience, claims=enriched, expires_in=expires_in, token_use="id_token")

    def _sign(self, *, subject: str, audience: str, claims: Mapping[str, Any], expires_in: int, token_use: str) -> str:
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
        return jwt.encode(payload, self._private_key(), algorithm="RS256", headers={"kid": self.kid})

    async def verify_token(self, token: str, audience: str | None = None) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"algorithms": ["RS256"], "issuer": ISSUER}
        if audience:
            kwargs["audience"] = audience
        else:
            kwargs["options"] = {"verify_aud": False}
        return jwt.decode(token, self._public_key(), **kwargs)

    async def jwks(self) -> dict[str, Any]:
        pub = serialization.load_pem_public_key(self._public_key())
        numbers = pub.public_numbers()

        def b64(n: int) -> str:
            raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")

        return {
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": self.kid,
                "n": b64(numbers.n),
                "e": b64(numbers.e),
            }]
        }
