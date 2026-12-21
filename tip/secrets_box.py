"""Encryption at rest for API keys and connector credentials."""
import base64
import hashlib
import json

from cryptography.fernet import Fernet, InvalidToken


class SecretBox:
    def __init__(self, secret_key):
        digest = hashlib.sha256(b"tip-secrets:" + secret_key.encode()).digest()
        self.fernet = Fernet(base64.urlsafe_b64encode(digest))

    def seal(self, value):
        return self.fernet.encrypt(json.dumps(value).encode()).decode()

    def open(self, token):
        try:
            return json.loads(self.fernet.decrypt(token.encode()))
        except InvalidToken as exc:
            raise ValueError("stored secret cannot be decrypted; was TIP_SECRET_KEY changed?") from exc
