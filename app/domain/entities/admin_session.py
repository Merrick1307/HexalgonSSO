from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class AdminSession:
    id: str
    admin_user_id: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    def is_active(self, now: datetime) -> bool:
        return self.revoked_at is None and self.expires_at > now
