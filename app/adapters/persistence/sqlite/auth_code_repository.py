from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.auth_code import AuthorizationCode
from app.domain.ports.auth_code_repository import AuthorizationCodeRepositoryPort


class SQLiteAuthorizationCodeRepository(AuthorizationCodeRepositoryPort):
    async def create(self, code: AuthorizationCode) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, code_challenge, code_challenge_method, nonce, scope, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        code.code, code.client_id, code.user_id, code.redirect_uri, code.code_challenge,
                        code.code_challenge_method, code.nonce, code.scope, int(code.expires_at.timestamp())
                    ),
                )
        finally:
            conn.close()

    async def get(self, code: str) -> AuthorizationCode | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM authorization_codes WHERE code = ?", (code,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def consume(self, *, code: str, client_id: str, redirect_uri: str) -> AuthorizationCode | None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM authorization_codes WHERE code = ? AND client_id = ? AND redirect_uri = ? AND used_at IS NULL",
                (code, client_id, redirect_uri),
            ).fetchone()
            if not row:
                return None
            with conn:
                conn.execute("UPDATE authorization_codes SET used_at = ? WHERE code = ? AND used_at IS NULL", (int(datetime.now(timezone.utc).timestamp()), code))
            return self._to_entity(row)
        finally:
            conn.close()

    async def delete_expired(self) -> int:
        conn = get_conn()
        try:
            with conn:
                cur = conn.execute("DELETE FROM authorization_codes WHERE expires_at <= ?", (int(datetime.now(timezone.utc).timestamp()),))
            return cur.rowcount
        finally:
            conn.close()

    def _to_entity(self, row) -> AuthorizationCode:
        return AuthorizationCode(
            code=row['code'], client_id=row['client_id'], user_id=row['user_id'], redirect_uri=row['redirect_uri'],
            scope=row['scope'] or '', nonce=row['nonce'], code_challenge=row['code_challenge'],
            code_challenge_method=row['code_challenge_method'],
            expires_at=datetime.fromtimestamp(int(row['expires_at']), timezone.utc),
            used_at=datetime.fromtimestamp(int(row['used_at']), timezone.utc) if row['used_at'] else None,
        )
