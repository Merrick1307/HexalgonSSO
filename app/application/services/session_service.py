from datetime import datetime

from app.domain.entities.session import Session
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.session_repository import SessionRepositoryPort


class SessionService:
    def __init__(
        self,
        *,
        session_repo: SessionRepositoryPort,
        clock: ClockPort,
        audit_log: AuditLogPort,
    ) -> None:
        self.session_repo = session_repo
        self.clock = clock
        self.audit_log = audit_log

    async def get_active_session(self, session_id: str | None) -> Session | None:
        if not session_id:
            return None
        session = await self.session_repo.get_by_id(session_id)
        if not session:
            return None
        now = self.clock.now()
        if session.revoked_at is not None or session.expires_at <= now:
            return None
        return session

    async def logout(self, session_id: str) -> None:
        now = self.clock.now()
        await self.session_repo.revoke(session_id, now)
        await self.audit_log.emit("session.logout", {"session_id": session_id, "revoked_at": now.isoformat()})

    async def logout_user_everywhere(self, user_id: str) -> int:
        now = self.clock.now()
        count = await self.session_repo.revoke_all_for_user(user_id, now)
        await self.audit_log.emit("session.logout_all", {"user_id": user_id, "count": count, "revoked_at": now.isoformat()})
        return count
