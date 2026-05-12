"""Compatibility helpers backed by the bcrypt adapter."""

from app.adapters.security.bcrypt_hasher import BcryptPasswordHasher

_hasher = BcryptPasswordHasher()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return _hasher.verify(password, password_hash)
