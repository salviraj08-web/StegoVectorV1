"""
engine/crypt_module.py
======================

Authenticated encryption for StegoVECTOR.

Wire Format v2 (default — RFC 8439 ChaCha20-Poly1305 AEAD):
    [1B  version = 0x02]
    [16B random salt]
    [12B random nonce]
    [N B ciphertext]
    [16B Poly1305 authentication tag]

    Associated Data (AAD): b"StegoVECTOR_v2" + version + salt
    Key Derivation:        scrypt(user_key, salt, n=2**14, r=8, p=1, dklen=32)

    Plaintext framing (inside AEAD ciphertext):
        [2B big-endian filename_len] [filename UTF-8] [1B flags] [body]
        flags & 0x01 == 1 -> body is zlib-compressed (fail closed on corruption)

Legacy Wire Format v1 (read-only backward compatibility when allow_legacy=True):
    [12B nonce] [ChaCha20(zlib(plaintext) + HMAC-SHA256)]
    Derived with static salt STEGO_KDF_SALT via PBKDF2-HMAC-SHA256 (100,000 iters).
"""

import hashlib
import hmac
import os
import struct
import zlib
from Crypto.Cipher import ChaCha20, ChaCha20_Poly1305
from Crypto.Random import get_random_bytes

# --- Constants ---
TOKEN_VERSION_V2 = 0x02
V2_SALT_LEN = 16
V2_NONCE_LEN = 12
V2_TAG_LEN = 16
V2_MIN_TOKEN_LEN = 1 + V2_SALT_LEN + V2_NONCE_LEN + 3 + V2_TAG_LEN  # 48 bytes
V2_AAD_PREFIX = b"StegoVECTOR_v2"
FLAG_ZLIB = 0x01

# Legacy v1 constant (kept strictly for decrypting older v1 SVGs)
STEGO_KDF_SALT = b"StegoVECTOR_PBKDF2_Salt_v1"


# --- Key Derivation ---
def derive_key(
    user_key: str,
    salt: bytes = STEGO_KDF_SALT,
    iterations: int = 100_000,
) -> bytes:
    """
    Legacy-compatible PBKDF2-HMAC-SHA256 key derivation (32-byte key).
    Use `derive_key_v2()` for new encryptions (memory-hard scrypt + per-file salt).
    """
    key_bytes = user_key.encode("utf-8") if isinstance(user_key, str) else bytes(user_key)
    return hashlib.pbkdf2_hmac("sha256", key_bytes, salt, iterations, dklen=32)


def derive_key_v2(user_key: str, salt: bytes) -> bytes:
    """Derive a 32-byte key using memory-hard scrypt with a per-file random salt."""
    if len(salt) != V2_SALT_LEN:
        raise ValueError(f"v2 salt must be {V2_SALT_LEN} bytes, got {len(salt)}.")
    key_bytes = user_key.encode("utf-8") if isinstance(user_key, str) else bytes(user_key)
    return hashlib.scrypt(key_bytes, salt=salt, n=2**14, r=8, p=1, dklen=32)


# --- Legacy HMAC helpers (kept for v1 verification & external callers) ---
def compute_hmac(data: bytes, key: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def verify_hmac(data: bytes, key: bytes, digest: bytes) -> bool:
    return hmac.compare_digest(compute_hmac(data, key), digest)


def _sanitize_filename(filename: str) -> str:
    if not filename:
        return ""
    return os.path.basename(filename.replace("\\", "/"))[:255]


# --- Encryption (v2 RFC 8439 ChaCha20-Poly1305 AEAD) ---
def encrypt_data(data: bytes, user_key: str, filename: str = "") -> bytes:
    """Encrypt data using RFC 8439 ChaCha20-Poly1305 AEAD with per-file random salt."""
    if isinstance(data, str):
        data = data.encode("utf-8")

    compressed = zlib.compress(data, level=1)
    if len(compressed) < len(data):
        flags = FLAG_ZLIB
        body = compressed
    else:
        flags = 0x00
        body = bytes(data)

    clean_name = _sanitize_filename(filename).encode("utf-8")
    framed = struct.pack(">H", len(clean_name)) + clean_name + bytes([flags]) + body

    version_byte = bytes([TOKEN_VERSION_V2])
    salt = get_random_bytes(V2_SALT_LEN)
    nonce = get_random_bytes(V2_NONCE_LEN)
    key = derive_key_v2(user_key, salt)
    aad = V2_AAD_PREFIX + version_byte + salt

    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(framed)

    return version_byte + salt + nonce + ciphertext + tag


def encrypt_data_v1_legacy(data: bytes, user_key: str) -> bytes:
    """Legacy v1 encoder kept strictly for backward-compatibility tests."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    compressed = zlib.compress(data, level=1)
    key = derive_key(user_key)
    digest = compute_hmac(compressed, key)
    payload = compressed + digest
    nonce = get_random_bytes(12)
    cipher = ChaCha20.new(key=key, nonce=nonce)
    return nonce + cipher.encrypt(payload)


# --- Decryption (v2 default + optional v1 legacy fallback) ---
def _decrypt_v2(token: bytes, user_key: str) -> dict:
    if len(token) < V2_MIN_TOKEN_LEN:
        raise ValueError(
            f"v2 token is too short ({len(token)} bytes). "
            f"Minimum valid v2 token size is {V2_MIN_TOKEN_LEN} bytes."
        )

    version_byte = token[:1]
    salt = token[1 : 1 + V2_SALT_LEN]
    nonce_start = 1 + V2_SALT_LEN
    nonce = token[nonce_start : nonce_start + V2_NONCE_LEN]
    ciphertext = token[nonce_start + V2_NONCE_LEN : -V2_TAG_LEN]
    tag = token[-V2_TAG_LEN:]

    key = derive_key_v2(user_key, salt)
    aad = V2_AAD_PREFIX + version_byte + salt

    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(aad)
    try:
        framed = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError(
            "Poly1305 tag verification failed (wrong key or tampered data)."
        ) from exc

    if len(framed) < 3:
        raise ValueError("Corrupted decrypted frame header.")

    fname_len = struct.unpack(">H", framed[:2])[0]
    if 2 + fname_len + 1 > len(framed):
        raise ValueError("Corrupted filename length in decrypted frame.")

    filename = _sanitize_filename(framed[2 : 2 + fname_len].decode("utf-8", errors="replace"))
    flags = framed[2 + fname_len]
    body = framed[2 + fname_len + 1 :]

    if flags & FLAG_ZLIB:
        try:
            data = zlib.decompress(body)
        except zlib.error as exc:
            raise ValueError("Corrupted compressed payload.") from exc
    else:
        data = body

    return {
        "data": data,
        "filename": filename,
        "version": "v2-chacha20-poly1305",
    }


def _decrypt_v1_legacy(token: bytes, user_key: str) -> dict:
    if len(token) < 44:
        raise ValueError(
            f"Token is too short ({len(token)} bytes). Minimum valid token size is 44 bytes "
            f"(12-byte nonce + 32-byte HMAC)."
        )
    key = derive_key(user_key)
    nonce = token[:12]
    ciphertext = token[12:]

    cipher = ChaCha20.new(key=key, nonce=nonce)
    payload = cipher.decrypt(ciphertext)

    compressed, digest = payload[:-32], payload[-32:]
    if not verify_hmac(compressed, key, digest):
        raise ValueError("HMAC verification failed!")

    try:
        data = zlib.decompress(compressed)
    except zlib.error as exc:
        raise ValueError("Corrupted legacy compressed payload.") from exc

    return {
        "data": data,
        "filename": "",
        "version": "v1-legacy-chacha20-hmac",
    }


def decrypt_data_with_meta(
    token: bytes, user_key: str, allow_legacy: bool = True
) -> dict:
    """Decrypt a v2 AEAD token (or v1 legacy token if allow_legacy=True) and return metadata."""
    if not isinstance(token, (bytes, bytearray)):
        raise TypeError(f"token must be bytes, got {type(token).__name__}")
    token_bytes = bytes(token)
    if not token_bytes:
        raise ValueError("Token is empty.")

    if token_bytes[0] == TOKEN_VERSION_V2:
        try:
            return _decrypt_v2(token_bytes, user_key)
        except ValueError as v2_err:
            # Extremely rare 1/256 collision where a legacy v1 nonce starts with 0x02
            if allow_legacy and "Poly1305 tag verification failed" in str(v2_err):
                try:
                    return _decrypt_v1_legacy(token_bytes, user_key)
                except ValueError:
                    pass
            raise

    if not allow_legacy:
        raise ValueError(
            f"Unsupported token version byte: 0x{token_bytes[0]:02x}. "
            f"Legacy v1 tokens are disabled."
        )
    return _decrypt_v1_legacy(token_bytes, user_key)


def decrypt_data(token: bytes, user_key: str, allow_legacy: bool = True) -> bytes:
    """Decrypt token bytes and return raw plaintext bytes."""
    return decrypt_data_with_meta(token, user_key, allow_legacy=allow_legacy)["data"]
