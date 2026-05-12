from dataclasses import dataclass


@dataclass(slots=True)
class ExchangeAuthorizationCodeCommand:
    code: str
    client_id: str
    client_secret: str | None
    redirect_uri: str
    code_verifier: str | None


@dataclass(slots=True)
class ExchangeAuthorizationCodeResult:
    access_token: str
    id_token: str | None
    refresh_token: str | None
    token_type: str
    expires_in: int
    scope: str | None = None
