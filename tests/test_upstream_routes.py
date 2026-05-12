import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app.main import app
from app.adapters.web.fastapi import oidc_routes


class _FakeUpstreamService:
    async def begin_authorization(self, **kwargs):
        return 'https://accounts.example.com/authorize?state=abc'

    async def complete_authorization(self, **kwargs):
        return ('http://localhost:3000/callback?code=from-upstream', 'opaque-session-id')


def test_upstream_route_plumbing(monkeypatch):
    monkeypatch.setattr(oidc_routes, 'get_upstream_federation_service', lambda: _FakeUpstreamService())
    with TestClient(app) as client:
        r = client.get('/oidc/upstream/start', params={
            'provider_id': 'google',
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
        }, follow_redirects=False)
        assert r.status_code == 302
        assert r.headers['location'].startswith('https://accounts.example.com/authorize')

        r = client.get('/oidc/upstream/callback/google', params={'code': 'abc', 'state': 'st'}, follow_redirects=False)
        assert r.status_code == 302
        assert r.headers['location'].startswith('http://localhost:3000/callback?code=from-upstream')
        assert 'hex_sso_session=' in r.headers.get('set-cookie', '')
