import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi.testclient import TestClient

from app.main import app


def test_admin_provider_management_and_jwks():
    with TestClient(app) as client:
        login = client.post('/admin/login', json={'username': 'admin', 'password': 'admin-pass'})
        assert login.status_code == 200
        assert login.json()['permissions'] == ['manage_providers', 'view_audit_logs']

        create = client.post('/admin/providers', json={
            'provider_id': 'google-admin',
            'name': 'Google',
            'issuer_url': 'https://accounts.google.com',
            'client_id': 'google-client',
            'client_secret': 'super-secret',
            'discovery_url': 'https://accounts.google.com/.well-known/openid-configuration',
            'scopes': 'openid profile email',
            'token_endpoint_auth_method': 'client_secret_post',
            'enabled': True,
        })
        assert create.status_code == 200
        assert create.json()['id'] == 'google-admin'

        listing = client.get('/admin/providers')
        assert listing.status_code == 200
        assert listing.json()['providers'][0]['id'] == 'google-admin'
        assert 'client_secret' not in listing.json()['providers'][0]

        jwks = client.get('/oidc/jwks')
        assert jwks.status_code == 200
        payload = jwks.json()
        assert 'keys' in payload
        assert payload['keys'][0]['kid']
        assert payload['keys'][0]['alg'] in {'RS256', 'ES256'}


def test_admin_access_control_and_logout():
    with TestClient(app) as client:
        unauthorized = client.get('/admin/providers')
        assert unauthorized.status_code == 401

        bad_login = client.post('/admin/login', json={'username': 'admin', 'password': 'wrong-pass'})
        assert bad_login.status_code == 401

        login = client.post('/admin/login', json={'username': 'admin', 'password': 'admin-pass'})
        assert login.status_code == 200

        logs = client.get('/oidc/audit/logs/count')
        assert logs.status_code == 200
        assert 'count' in logs.json()

        logout = client.post('/admin/logout')
        assert logout.status_code == 204

        after_logout = client.get('/admin/providers')
        assert after_logout.status_code == 401
