from dataclasses import dataclass
from datetime import datetime
from typing import List


@dataclass(slots=True)
class UserConsent:
    id: str
    user_id: str
    client_id: str
    scopes: List[str]  # List of granted scopes
    granted_at: datetime
    revoked_at: datetime | None = None

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def has_scopes(self, scopes: List[str]) -> bool:
        return all(scope in self.scopes for scope in scopes)
