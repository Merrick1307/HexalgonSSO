from dataclasses import dataclass


@dataclass(slots=True)
class ExchangeRefreshTokenCommand:
    refresh_token: str
    client_id: str
    client_secret: str | None
    scope: str | None = None


@dataclass(slots=True)
class ExchangeRefreshTokenResult:
    access_token: str
    id_token: str | None
    refresh_token: str | None
    token_type: str
    expires_in: int
    scope: str | None = None
