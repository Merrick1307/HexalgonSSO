from dataclasses import dataclass
from typing import Sequence


@dataclass(slots=True)
class OIDCClient:
    client_id: str
    client_secret: str
    redirect_uris: Sequence[str]
    name: str | None = None
    is_active: bool = True
