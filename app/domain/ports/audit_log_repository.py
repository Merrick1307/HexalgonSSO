from typing import Protocol, Any, Dict, List, Optional

from app.domain.entities.audit_log import AuditLog


class AuditLogRepositoryPort(Protocol):
    """Repository for managing audit logs."""
    
    async def create(self, audit_log: AuditLog) -> AuditLog:
        """Create a new audit log entry."""
        ...
    
    async def get_by_id(self, log_id: str) -> AuditLog | None:
        """Get audit log by ID."""
        ...
    
    async def get_by_user(self, user_id: str, limit: int = 100) -> List[AuditLog]:
        """Get audit logs for a specific user."""
        ...
    
    async def get_by_client(self, client_id: str, limit: int = 100) -> List[AuditLog]:
        """Get audit logs for a specific client."""
        ...
    
    async def get_by_event_type(self, event_type: str, limit: int = 100) -> List[AuditLog]:
        """Get audit logs by event type."""
        ...
    
    async def search(self, 
                  user_id: Optional[str] = None,
                  client_id: Optional[str] = None,
                  event_type: Optional[str] = None,
                  start_date: Optional[datetime] = None,
                  end_date: Optional[datetime] = None,
                  limit: int = 100) -> List[AuditLog]:
        """Search audit logs with multiple filters."""
        ...
    
    async def count(self,
                   user_id: Optional[str] = None,
                   client_id: Optional[str] = None,
                   event_type: Optional[str] = None,
                   start_date: Optional[datetime] = None,
                   end_date: Optional[datetime] = None) -> int:
        """Count audit logs with filters."""
        ...
