from dataclasses import dataclass
from datetime import datetime


@dataclass(slots=True)
class UpstreamAuthTransaction:
    id: str
    provider_id: str
    client_id: str
    redirect_uri: str
    scope: str
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None
    upstream_state: str
    upstream_nonce: str | None
    expires_at: datetime
    used_at: datetime | None = None
