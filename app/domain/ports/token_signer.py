from typing import Any, Mapping, Protocol


class TokenSignerPort(Protocol):
    async def sign_access_token(
        self,
        *,
        subject: str,
        audience: str,
        claims: Mapping[str, Any],
        expires_in: int,
    ) -> str: ...

    async def sign_id_token(
        self,
        *,
        subject: str,
        audience: str,
        claims: Mapping[str, Any],
        expires_in: int,
    ) -> str: ...

    async def verify_token(self, token: str, audience: str | None = None) -> dict[str, Any]: ...
    async def jwks(self) -> dict[str, Any]: ...
