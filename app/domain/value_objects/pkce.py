from dataclasses import dataclass


@dataclass(slots=True)
class PKCEVerifierResult:
    valid: bool
    reason: str | None = None
