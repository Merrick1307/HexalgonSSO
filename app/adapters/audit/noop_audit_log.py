from typing import Any, Mapping

from app.domain.ports.audit_log import AuditLogPort


class NoopAuditLog(AuditLogPort):
    async def emit(self, event_type: str, payload: Mapping[str, Any]) -> None:
        return None
