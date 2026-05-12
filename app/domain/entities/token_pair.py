from dataclasses import dataclass


@dataclass(slots=True)
class TokenPair:
    access_token: str
    id_token: str | None
    token_type: str = "Bearer"
    expires_in: int = 3600
    scope: str | None = None
