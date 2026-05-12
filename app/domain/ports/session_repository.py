from datetime import datetime
from typing import Protocol

from app.domain.entities.session import Session


class SessionRepositoryPort(Protocol):
    async def create(
        self,
        *,
        session_id: str,
        user_id: str,
        session_jti: str,
        created_at: datetime,
        expires_at: datetime,
    ) -> Session: ...

    async def get_by_id(self, session_id: str) -> Session | None: ...
    async def revoke(self, session_id: str, revoked_at: datetime) -> None: ...
    async def revoke_all_for_user(self, user_id: str, revoked_at: datetime) -> int: ...
    async def delete_expired(self, now: datetime) -> int: ...
