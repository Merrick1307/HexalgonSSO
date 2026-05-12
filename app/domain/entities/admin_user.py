from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class AdminUser:
    id: str
    username: str
    password_hash: str
    permissions: list[str]
    is_active: bool
    created_at: datetime

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions
