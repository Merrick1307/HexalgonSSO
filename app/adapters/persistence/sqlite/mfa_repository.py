from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.mfa_challenge import MFAChallenge
from app.domain.ports.mfa_repository import MFARepositoryPort
from app.domain.ports.secret_cipher import SecretCipherPort


class SQLiteMFARepository(MFARepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def get_totp_secret(self, user_id: str) -> str | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT encrypted_secret FROM user_totp_secrets WHERE user_id = ?", (user_id,)).fetchone()
            return self.cipher.decrypt(row['encrypted_secret']) if row else None
        finally:
            conn.close()

    async def upsert_totp_secret(self, user_id: str, secret: str) -> None:
        conn = get_conn()
        enc = self.cipher.encrypt(secret)
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO user_totp_secrets (user_id, encrypted_secret, updated_at) VALUES (?, ?, strftime('%s','now'))
                    ON CONFLICT(user_id) DO UPDATE SET encrypted_secret = excluded.encrypted_secret, updated_at = strftime('%s','now')
                    """,
                    (user_id, enc),
                )
        finally:
            conn.close()

    async def create_challenge(self, challenge: MFAChallenge) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO mfa_challenges (id, user_id, client_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        challenge.id, challenge.user_id, challenge.client_id, challenge.redirect_uri, challenge.scope,
                        challenge.state, challenge.nonce, challenge.code_challenge, challenge.code_challenge_method,
                        int(challenge.expires_at.timestamp()),
                    ),
                )
        finally:
            conn.close()

    async def consume_challenge(self, challenge_id: str) -> MFAChallenge | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM mfa_challenges WHERE id = ? AND used_at IS NULL", (challenge_id,)).fetchone()
            if not row:
                return None
            with conn:
                conn.execute("UPDATE mfa_challenges SET used_at = ? WHERE id = ? AND used_at IS NULL", (int(datetime.now(timezone.utc).timestamp()), challenge_id))
            return MFAChallenge(
                id=row['id'], user_id=row['user_id'], client_id=row['client_id'], redirect_uri=row['redirect_uri'], scope=row['scope'],
                state=row['state'], nonce=row['nonce'], code_challenge=row['code_challenge'], code_challenge_method=row['code_challenge_method'],
                expires_at=datetime.fromtimestamp(int(row['expires_at']), timezone.utc),
                used_at=None,
            )
        finally:
            conn.close()
