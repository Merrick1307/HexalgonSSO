import base64
import hashlib
import hmac
import os

from app.domain.ports.password_hasher import PasswordHasherPort

try:  # pragma: no cover - optional dependency path
    import bcrypt  # type: ignore
except Exception:  # pragma: no cover
    bcrypt = None


class BcryptPasswordHasher(PasswordHasherPort):
    def hash(self, password: str) -> str:
        if bcrypt is not None:
            return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        salt = os.urandom(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
        return "pbkdf2_sha256$600000$%s$%s" % (
            base64.urlsafe_b64encode(salt).decode("ascii"),
            base64.urlsafe_b64encode(digest).decode("ascii"),
        )

    def verify(self, password: str, password_hash: str) -> bool:
        if password_hash.startswith("pbkdf2_sha256$"):
            _, iterations_s, salt_b64, digest_b64 = password_hash.split("$", 3)
            salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
            expected = base64.urlsafe_b64decode(digest_b64.encode("ascii"))
            actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations_s))
            return hmac.compare_digest(actual, expected)
        if bcrypt is None:
            return False
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
