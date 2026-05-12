from dataclasses import dataclass


@dataclass(slots=True)
class AuthenticateUserCommand:
    email: str
    password: str
    client_id: str
    redirect_uri: str
    scope: str
    state: str | None
    nonce: str | None
    code_challenge: str | None
    code_challenge_method: str | None


@dataclass(slots=True)
class AuthenticateUserResult:
    redirect_url: str | None
    session_id: str | None
    mfa_required: bool = False
    challenge_id: str | None = None
    consent_required: bool = False
    consent_context: dict | None = None


@dataclass(slots=True)
class CompleteMFACommand:
    challenge_id: str
    otp_code: str


@dataclass(slots=True)
class CompleteMFAResult:
    redirect_url: str | None
    session_id: str
    consent_required: bool = False
    consent_context: dict | None = None
