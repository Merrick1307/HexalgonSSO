from datetime import datetime, timezone

from app.adapters.persistence.sqlite.db import get_conn
from app.domain.entities.signing_key import SigningKey
from app.domain.ports.signing_key_repository import SigningKeyRepositoryPort
from app.domain.ports.secret_cipher import SecretCipherPort


class SQLiteSigningKeyRepository(SigningKeyRepositoryPort):
    def __init__(self, cipher: SecretCipherPort) -> None:
        self.cipher = cipher

    async def create(self, signing_key: SigningKey) -> SigningKey:
        conn = get_conn()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO signing_keys (id, algorithm, public_key, private_key, created_at, expires_at, is_active, is_primary)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        signing_key.id,
                        signing_key.algorithm,
                        signing_key.public_key,
                        self.cipher.encrypt(signing_key.private_key),
                        int(signing_key.created_at.timestamp()),
                        int(signing_key.expires_at.timestamp()),
                        int(signing_key.is_active),
                        int(signing_key.is_primary),
                    ),
                )
            return signing_key
        finally:
            conn.close()

    async def get_primary(self) -> SigningKey | None:
        conn = get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM signing_keys WHERE is_primary = 1 AND is_active = 1 ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def get_by_id(self, key_id: str) -> SigningKey | None:
        conn = get_conn()
        try:
            row = conn.execute("SELECT * FROM signing_keys WHERE id = ?", (key_id,)).fetchone()
            return self._to_entity(row) if row else None
        finally:
            conn.close()

    async def list_active(self) -> list[SigningKey]:
        conn = get_conn()
        try:
            rows = conn.execute(
                "SELECT * FROM signing_keys WHERE is_active = 1 ORDER BY is_primary DESC, created_at DESC"
            ).fetchall()
            return [self._to_entity(row) for row in rows]
        finally:
            conn.close()

    async def demote_primary(self) -> None:
        conn = get_conn()
        try:
            with conn:
                conn.execute("UPDATE signing_keys SET is_primary = 0 WHERE is_primary = 1")
        finally:
            conn.close()

    async def delete_expired(self, now: datetime) -> int:
        conn = get_conn()
        try:
            with conn:
                cursor = conn.execute(
                    "DELETE FROM signing_keys WHERE expires_at <= ?",
                    (int(now.timestamp()),),
                )
            return cursor.rowcount
        finally:
            conn.close()

    def _to_entity(self, row) -> SigningKey:
        return SigningKey(
            id=row["id"],
            algorithm=row["algorithm"],
            public_key=row["public_key"],
            private_key=self.cipher.decrypt(row["private_key"]),
            created_at=datetime.fromtimestamp(int(row["created_at"]), tz=timezone.utc),
            expires_at=datetime.fromtimestamp(int(row["expires_at"]), tz=timezone.utc),
            is_active=bool(row["is_active"]),
            is_primary=bool(row["is_primary"]),
        )
