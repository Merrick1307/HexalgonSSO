from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict


@dataclass(slots=True)
class AuditLog:
    id: str
    event_type: str
    created_at: datetime
    user_id: str | None = None
    client_id: str | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    details: Dict[str, Any] | None = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert audit log to dictionary for logging."""
        return {
            'id': self.id,
            'event_type': self.event_type,
            'user_id': self.user_id,
            'client_id': self.client_id,
            'ip_address': self.ip_address,
            'user_agent': self.user_agent,
            'details': self.details,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }
