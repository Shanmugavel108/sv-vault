import hashlib
import hmac
import os
from datetime import datetime, timedelta, timezone
import jwt
from cryptography.fernet import Fernet

KEY_FILE = "secret.key"
JWT_SECRET = os.environ.get("SECURECLOUD_JWT_SECRET", "change-this-in-production-securecloudpg-2026")
JWT_ALGO = "HS256"

def load_or_create_key():
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    return key

cipher = Fernet(load_or_create_key())

def get_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def encrypt_data(data: bytes) -> bytes:
    return cipher.encrypt(data)

def decrypt_data(data: bytes) -> bytes:
    return cipher.decrypt(data)

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return f"{salt.hex()}:{pwd_hash.hex()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split(":")
        salt = bytes.fromhex(salt_hex)
        pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
        return hmac.compare_digest(pwd_hash.hex(), hash_hex)
    except Exception:
        return False

def create_token(username: str) -> str:
    payload = {
        "sub": username,
        "exp": datetime.now(timezone.utc) + timedelta(hours=12)
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)

def decode_token(token: str) -> str | None:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None