from datetime import datetime
from typing import Protocol

from app.domain.entities.admin_session import AdminSession


class AdminSessionRepositoryPort(Protocol):
    async def create(self, session: AdminSession) -> AdminSession: ...
    async def get_by_id(self, session_id: str) -> AdminSession | None: ...
    async def revoke(self, session_id: str, revoked_at: datetime) -> bool: ...
