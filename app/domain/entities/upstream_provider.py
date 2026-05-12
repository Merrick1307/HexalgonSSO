from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass(slots=True)
class UpstreamOIDCProvider:
    id: str
    name: str
    issuer_url: str
    client_id: str
    client_secret: str
    discovery_url: Optional[str]
    authorization_endpoint: Optional[str]
    token_endpoint: Optional[str]
    userinfo_endpoint: Optional[str]
    jwks_uri: Optional[str]
    scopes: str
    token_endpoint_auth_method: str
    enabled: bool
    created_at: datetime
