from urllib.parse import urlencode

from app.domain.entities.oidc_client import OIDCClient
from app.domain.entities.upstream_provider import UpstreamOIDCProvider


def validate_redirect_uri(client: OIDCClient, redirect_uri: str) -> bool:
    return redirect_uri in set(client.redirect_uris)


def build_redirect_url(redirect_uri: str, code: str, state: str | None) -> str:
    params = {"code": code}
    if state:
        params["state"] = state
    return f"{redirect_uri}?{urlencode(params)}"


def build_error_redirect_url(redirect_uri: str, error: str, state: str | None) -> str:
    params = {"error": error}
    if state:
        params["state"] = state
    return f"{redirect_uri}?{urlencode(params)}"


def build_provider_links(*, client_id: str, redirect_uri: str, scope: str, state: str | None, nonce: str | None, code_challenge: str | None, code_challenge_method: str | None, providers: list[UpstreamOIDCProvider]) -> list[dict]:
    links: list[dict] = []
    for provider in providers:
        href = '/oidc/upstream/start?' + urlencode({
            'provider_id': provider.id,
            'client_id': client_id,
            'redirect_uri': redirect_uri,
            'scope': scope,
            'state': state or '',
            'nonce': nonce or '',
            'code_challenge': code_challenge or '',
            'code_challenge_method': code_challenge_method or 'S256',
        })
        links.append({'id': provider.id, 'name': provider.name, 'href': href})
    return links
