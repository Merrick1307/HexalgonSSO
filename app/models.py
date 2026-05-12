from pydantic import BaseModel, EmailStr, HttpUrl


class DevUserCreate(BaseModel):
    email: EmailStr
    password: str
    first_name: str
    last_name: str


class DevClientCreate(BaseModel):
    client_id: str
    client_secret: str
    name: str
    redirect_uri: HttpUrl


class DevClientGenerateRequest(BaseModel):
    name: str
    redirect_uri: HttpUrl


class DevUpstreamProviderCreate(BaseModel):
    name: str
    issuer_url: HttpUrl
    client_id: str
    client_secret: str
    discovery_url: HttpUrl | None = None
    authorization_endpoint: HttpUrl | None = None
    token_endpoint: HttpUrl | None = None
    userinfo_endpoint: HttpUrl | None = None
    jwks_uri: HttpUrl | None = None
    scopes: str = "openid profile email"
    token_endpoint_auth_method: str = "client_secret_post"
    enabled: bool = True


class DevEnrollTotpRequest(BaseModel):
    email: EmailStr


class AdminLoginRequest(BaseModel):
    username: str
    password: str


class AdminProviderUpsertRequest(BaseModel):
    provider_id: str | None = None
    name: str
    issuer_url: HttpUrl
    client_id: str
    client_secret: str
    discovery_url: HttpUrl | None = None
    authorization_endpoint: HttpUrl | None = None
    token_endpoint: HttpUrl | None = None
    userinfo_endpoint: HttpUrl | None = None
    jwks_uri: HttpUrl | None = None
    scopes: str = "openid profile email"
    token_endpoint_auth_method: str = "client_secret_post"
    enabled: bool = True
