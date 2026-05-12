from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal


@dataclass(slots=True)
class RefreshToken:
    id: str
    user_id: str
    client_id: str
    token_jti: str
    created_at: datetime
    expires_at: datetime
    revoked_at: datetime | None = None
    rotation_reason: Literal["login", "rotation", "revoke"] | None = None
    rotated_from_id: str | None = None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None and self.expires_at > datetime.now(timezone.utc)

    @property
    def is_expired(self) -> bool:
        return self.expires_at <= datetime.now(timezone.utc)

    @property
    def is_revoked(self) -> bool:
        return self.revoked_at is not None
