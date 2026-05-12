from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class User:
    id: str
    email: str
    password_hash: str
    first_name: str | None
    last_name: str | None
    email_verified: bool
    is_active: bool
    created_at: datetime
