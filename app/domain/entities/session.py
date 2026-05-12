from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class Session:
    id: str
    user_id: str
    session_jti: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None
