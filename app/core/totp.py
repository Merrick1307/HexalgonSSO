import base64
import hashlib
import hmac
import os
import struct
import time


def generate_totp_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().replace('=', '')


def _normalize_secret(secret: str) -> bytes:
    padding = '=' * (-len(secret) % 8)
    return base64.b32decode(secret + padding, casefold=True)


def _hotp(secret: str, counter: int, digits: int = 6) -> str:
    key = _normalize_secret(secret)
    msg = struct.pack('>Q', counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack('>I', digest[offset:offset+4])[0] & 0x7fffffff
    return str(code % (10 ** digits)).zfill(digits)


def verify_totp(secret: str, code: str, period: int = 30, skew: int = 1) -> bool:
    now_counter = int(time.time() // period)
    for delta in range(-skew, skew + 1):
        if hmac.compare_digest(_hotp(secret, now_counter + delta), code.strip()):
            return True
    return False
