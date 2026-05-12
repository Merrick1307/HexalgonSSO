import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import re
import time
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from app.core.totp import _hotp
from app.main import app


def test_local_oidc_and_totp_smoke():
    with TestClient(app) as client:
        r = client.post('/dev/users', json={
            'email': 'alice1@example.com',
            'password': 'pass1234',
            'first_name': 'Alice',
            'last_name': 'Doe',
        })
        assert r.status_code == 200

        r = client.post('/dev/clients', json={
            'client_id': 'hexshare',
            'client_secret': 'shh',
            'name': 'HexShare',
            'redirect_uri': 'http://localhost:3000/callback',
        })
        assert r.status_code == 200

        r = client.get('/oidc/authorize', params={
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
        })
        assert r.status_code == 200
        assert 'Welcome back' in r.text

        r = client.post('/oidc/login', data={
            'email': 'alice1@example.com',
            'password': 'pass1234',
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
        }, follow_redirects=False)
        assert r.status_code == 200
        assert 'Review access request' in r.text

        r = client.post('/oidc/consent/grant', data={
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
            'scopes': 'openid profile email',
        }, follow_redirects=False)
        assert r.status_code == 302
        code = parse_qs(urlparse(r.headers['location']).query)['code'][0]

        r = client.post('/oidc/token', data={
            'grant_type': 'authorization_code',
            'code': code,
            'client_id': 'hexshare',
            'client_secret': 'shh',
            'redirect_uri': 'http://localhost:3000/callback',
        })
        assert r.status_code == 200
        assert 'access_token' in r.json()
        assert 'id_token' in r.json()

        r = client.post('/dev/mfa/totp/enroll', json={'email': 'alice1@example.com'})
        assert r.status_code == 200
        secret = r.json()['secret']

        r = client.post('/oidc/login', data={
            'email': 'alice1@example.com',
            'password': 'pass1234',
            'client_id': 'hexshare',
            'redirect_uri': 'http://localhost:3000/callback',
            'scope': 'openid profile email',
        }, follow_redirects=False)
        assert r.status_code == 200
        assert 'Verify your sign-in' in r.text
        match = re.search(r'name="challenge_id" value="([^"]+)"', r.text)
        assert match
        challenge_id = match.group(1)

        otp = _hotp(secret, int(time.time() // 30))
        r = client.post('/oidc/mfa/totp', data={'challenge_id': challenge_id, 'otp_code': otp}, follow_redirects=False)
        assert r.status_code == 302
        assert 'code=' in r.headers['location']
