from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from app.main import app


def _bootstrap_user_and_client(client: TestClient, *, email: str) -> None:
    user = client.post('/dev/users', json={
        'email': email,
        'password': 'pass1234',
        'first_name': 'Edge',
        'last_name': 'Case',
    })
    assert user.status_code == 200

    downstream = client.post('/dev/clients', json={
        'client_id': 'hexshare',
        'client_secret': 'shh',
        'name': 'HexShare',
        'redirect_uri': 'http://localhost:3000/callback',
    })
    assert downstream.status_code == 200


def _grant_initial_consent(client: TestClient, *, email: str) -> dict:
    _bootstrap_user_and_client(client, email=email)

    login = client.post('/oidc/login', data={
        'email': email,
        'password': 'pass1234',
        'client_id': 'hexshare',
        'redirect_uri': 'http://localhost:3000/callback',
        'scope': 'openid profile email',
        'state': 'state-1',
    }, follow_redirects=False)
    assert login.status_code == 200
    assert 'Review access request' in login.text

    consent = client.post('/oidc/consent/grant', data={
        'client_id': 'hexshare',
        'redirect_uri': 'http://localhost:3000/callback',
        'scope': 'openid profile email',
        'scopes': 'openid profile email',
        'state': 'state-1',
    }, follow_redirects=False)
    assert consent.status_code == 302
    return parse_qs(urlparse(consent.headers['location']).query)


def test_consent_deny_redirects_to_client_error():
    with TestClient(app) as client:
        email = 'edge-deny@example.com'
        _bootstrap_user_and_client(client, email=email)

        login = client.post('/oidc/login', data={
            'email': email,
            'password': 'pass1234',
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
            'state': 'deny-state',
        }, follow_redirects=False)
        assert login.status_code == 200
        assert 'Review access request' in login.text

        deny = client.post('/oidc/consent/deny', data={
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'state': 'deny-state',
        }, follow_redirects=False)
        assert deny.status_code == 302
        params = parse_qs(urlparse(deny.headers['location']).query)
        assert params['error'] == ['access_denied']
        assert params['state'] == ['deny-state']


def test_refresh_token_rotation_rejects_reuse():
    with TestClient(app) as client:
        consent_params = _grant_initial_consent(client, email='edge-refresh@example.com')
        code = consent_params['code'][0]

        token = client.post('/oidc/token', data={
            'grant_type': 'authorization_code',
            'code': code,
            'client_id': 'hexshare',
            'client_secret': 'shh',
            'redirect_uri': 'http://localhost:3000/callback',
        })
        assert token.status_code == 200
        first_refresh = token.json()['refresh_token']

        refresh = client.post('/oidc/token', data={
            'grant_type': 'refresh_token',
            'refresh_token': first_refresh,
            'client_id': 'hexshare',
            'client_secret': 'shh',
        })
        assert refresh.status_code == 200
        second_refresh = refresh.json()['refresh_token']
        assert second_refresh != first_refresh

        replay = client.post('/oidc/token', data={
            'grant_type': 'refresh_token',
            'refresh_token': first_refresh,
            'client_id': 'hexshare',
            'client_secret': 'shh',
        })
        assert replay.status_code == 400


def test_existing_consent_skips_repeat_prompt():
    with TestClient(app) as client:
        email = 'edge-repeat@example.com'
        _grant_initial_consent(client, email=email)

        second_login = client.post('/oidc/login', data={
            'email': email,
            'password': 'pass1234',
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
            'state': 'state-2',
        }, follow_redirects=False)
        assert second_login.status_code == 302
        params = parse_qs(urlparse(second_login.headers['location']).query)
        assert 'code' in params
        assert params['state'] == ['state-2']
