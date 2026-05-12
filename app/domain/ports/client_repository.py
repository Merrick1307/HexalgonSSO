from typing import Protocol

from app.domain.entities.oidc_client import OIDCClient


class ClientRepositoryPort(Protocol):
    async def get_by_client_id(self, client_id: str) -> OIDCClient | None: ...
    async def create_or_update(
        self,
        *,
        client_id: str,
        client_secret: str,
        redirect_uris: list[str],
        name: str | None = None,
    ) -> OIDCClient: ...
