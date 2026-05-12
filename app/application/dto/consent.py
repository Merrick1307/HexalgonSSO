from dataclasses import dataclass
from typing import List


@dataclass(slots=True)
class GrantConsentCommand:
    client_id: str
    redirect_uri: str
    scopes: List[str]
    user_id: str | None = None
    scope: str | None = None
    state: str | None = None
    nonce: str | None = None
    code_challenge: str | None = None
    code_challenge_method: str | None = None


@dataclass(slots=True)
class DenyConsentCommand:
    client_id: str
    redirect_uri: str
    user_id: str | None = None
    state: str | None = None


@dataclass(slots=True)
class ConsentResult:
    success: bool
    redirect_url: str | None = None
    error: str | None = None
