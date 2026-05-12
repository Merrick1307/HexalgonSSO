from dataclasses import dataclass


@dataclass(slots=True)
class StartAuthorizationCommand:
    client_id: str
    redirect_uri: str
    response_type: str
    scope: str
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None
    session_id: str | None


@dataclass(slots=True)
class StartAuthorizationResult:
    login_required: bool
    redirect_url: str | None = None
    login_context: dict | None = None
    consent_required: bool = False
    consent_context: dict | None = None
