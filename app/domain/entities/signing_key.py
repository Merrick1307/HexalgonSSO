from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class SigningKey:
    id: str
    algorithm: str
    public_key: str
    private_key: str
    created_at: datetime
    expires_at: datetime
    is_active: bool
    is_primary: bool

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at <= now
