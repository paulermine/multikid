"""Credentials, encryption and signed policies; keys never live in source."""
import base64
import hashlib
import hmac
import json
import os
import secrets
from passlib.hash import scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def password_hash(password):
    if not isinstance(password, str) or not 10 <= len(password) <= 256:
        raise ValueError("Password must contain 10–256 characters")
    return scrypt.using(rounds=14).hash(password)


def password_verify(password, encoded):
    try:
        return scrypt.verify(password, encoded)
    except (ValueError, TypeError):
        return False


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sign_policy(policy, key):
    return hmac.new(base64.b64decode(key), canonical(policy), hashlib.sha256).hexdigest()


class Cipher:
    def __init__(self, key):
        raw = base64.b64decode(key, validate=True)
        if len(raw) != 32:
            raise ValueError("MULTIKID_MASTER_KEY must be base64 of 32 random bytes")
        self.aes = AESGCM(raw)

    def encrypt(self, value):
        nonce = os.urandom(12)
        return base64.b64encode(nonce + self.aes.encrypt(nonce, value.encode(), b"multikid-v1")).decode()

    def decrypt(self, value):
        raw = base64.b64decode(value)
        return self.aes.decrypt(raw[:12], raw[12:], b"multikid-v1").decode()


def token():
    return secrets.token_urlsafe(32)
