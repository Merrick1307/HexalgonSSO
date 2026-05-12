from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class MFAChallenge:
    id: str
    user_id: str
    client_id: str
    redirect_uri: str
    scope: str
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None
    expires_at: datetime
    used_at: datetime | None = None
