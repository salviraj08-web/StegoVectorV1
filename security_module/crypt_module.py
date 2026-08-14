import hmac
import hashlib
from Crypto.Cipher import ChaCha20
from Crypto.Random import get_random_bytes

# --- Key Derivation ---
def derive_key(user_key: str) -> bytes:
    """Derive a 32-byte key from any user input string."""
    return hashlib.sha256(user_key.encode()).digest()

# --- HMAC ---
def compute_hmac(data: bytes, key: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

def verify_hmac(data: bytes, key: bytes, digest: bytes) -> bool:
    return hmac.compare_digest(compute_hmac(data, key), digest)

# --- Encryption ---
def encrypt_data(data: bytes, user_key: str) -> bytes:
    key = derive_key(user_key)  # ensure 32 bytes
    digest = compute_hmac(data, key)
    payload = data + digest

    nonce = get_random_bytes(12)
    cipher = ChaCha20.new(key=key, nonce=nonce)
    ciphertext = cipher.encrypt(payload)

    return nonce + ciphertext

def decrypt_data(token: bytes, user_key: str) -> bytes:
    key = derive_key(user_key)  # ensure 32 bytes
    nonce = token[:12]
    ciphertext = token[12:]

    cipher = ChaCha20.new(key=key, nonce=nonce)
    payload = cipher.decrypt(ciphertext)

    data, digest = payload[:-32], payload[-32:]
    if not verify_hmac(data, key, digest):
        raise ValueError("HMAC verification failed!")

    return data
