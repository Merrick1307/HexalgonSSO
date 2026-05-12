from typing import Protocol

from app.domain.entities.auth_code import AuthorizationCode


class AuthorizationCodeRepositoryPort(Protocol):
    async def create(self, code: AuthorizationCode) -> None: ...
    async def get(self, code: str) -> AuthorizationCode | None: ...
    async def consume(
        self,
        *,
        code: str,
        client_id: str,
        redirect_uri: str,
    ) -> AuthorizationCode | None: ...
    async def delete_expired(self, now_epoch: int) -> int: ...
