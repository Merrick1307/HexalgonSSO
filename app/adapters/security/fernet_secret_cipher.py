from cryptography.fernet import Fernet

from app.core.config import DATA_DIR, ENCRYPTION_KEY, MASTER_KEY_PATH
from app.domain.ports.secret_cipher import SecretCipherPort


class FernetSecretCipher(SecretCipherPort):
    def __init__(self) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if ENCRYPTION_KEY:
            key = ENCRYPTION_KEY.encode()
        elif MASTER_KEY_PATH.exists():
            key = MASTER_KEY_PATH.read_bytes().strip()
        else:
            key = Fernet.generate_key()
            MASTER_KEY_PATH.write_bytes(key)
        self.fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self.fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, ciphertext: str) -> str:
        return self.fernet.decrypt(ciphertext.encode()).decode()
