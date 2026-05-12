import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from app.domain.entities.audit_log import AuditLog
from app.domain.ports.audit_log import AuditLogPort


class DatabaseAuditLog(AuditLogPort):
    """Database-backed audit log implementation."""
    
    def __init__(self, audit_repo):
        self.audit_repo = audit_repo
    
    async def emit(self, event_type: str, payload: Mapping[str, Any]) -> None:
        """Emit an audit log event."""
        audit_log = AuditLog(
            id=str(uuid.uuid4()),
            event_type=event_type,
            user_id=payload.get('user_id'),
            client_id=payload.get('client_id'),
            ip_address=payload.get('ip_address'),
            user_agent=payload.get('user_agent'),
            details=payload.get('details'),
            created_at=datetime.now(timezone.utc)
        )
        
        # Store in database
        await self.audit_repo.create(audit_log)
