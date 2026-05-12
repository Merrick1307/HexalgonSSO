from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass(slots=True)
class AuditLogQuery:
    user_id: Optional[str] = None
    client_id: Optional[str] = None
    event_type: Optional[str] = None
    start_date: Optional[datetime] = None
    end_date: Optional[datetime] = None
    limit: int = 100
