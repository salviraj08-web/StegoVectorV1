"""
engine/decoder.py
=================

Decodes an encrypted payload embedded in a StegoVector SVG.

This module provides the primary extraction and decryption interfaces
for the StegoVector project, ensuring full compatibility with vector_engine
and crypt_module.
"""

import logging
import os
from typing import Optional

from engine.vector_engine import decode_from_svg
from engine.crypt_module import decrypt_data

logger = logging.getLogger(__name__)


def extract_data(svg_path: str,
                 encryption_key: Optional[str] = None,
                 required_bits: Optional[int] = None,
                 bits_per_coord: int = 8) -> bytes:
    """
    Extract embedded raw token bytes (nonce + ciphertext + HMAC) from an SVG.

    Note:
        encryption_key and required_bits are accepted for backward compatibility
        with earlier interface drafts, but the modern StegoVector format embeds
        a 4-byte length header directly inside the coordinate y-values.
    """
    if not os.path.isfile(svg_path):
        raise FileNotFoundError(f"SVG file not found: {svg_path!r}")

    token = decode_from_svg(svg_path)
    logger.debug("Successfully extracted %d token bytes from %r", len(token), svg_path)
    return token


def decode_svg(svg_path: str,
               primary_key: str,
               output_path: str = "recovered_output.bin") -> str:
    """
    Extract, authenticate, and decrypt the payload embedded in `svg_path`.

    Args:
        svg_path:    Path to the stego SVG file.
        primary_key: Secret key string used during encryption.
        output_path: Destination path where decrypted plaintext is written.

    Returns:
        output_path  (the path of the successfully written file).

    Raises:
        FileNotFoundError: If svg_path does not exist.
        ValueError: If SVG extraction fails, token is corrupted, or HMAC fails.
    """
    if not os.path.isfile(svg_path):
        raise FileNotFoundError(f"SVG not found: {svg_path!r}")

    # Strip surrounding whitespace from key symmetrically with encoder
    primary_key = primary_key.strip()

    # Step 1: Extract raw token
    try:
        token = decode_from_svg(svg_path)
    except ValueError as exc:
        raise ValueError(f"SVG extraction failed: {exc}") from exc

    logger.info("Extracted token: %d bytes from %r", len(token), svg_path)

    # Step 2: Decrypt & verify HMAC
    plaintext = decrypt_data(token, primary_key)
    logger.info("Decryption succeeded: %d plaintext bytes", len(plaintext))

    # Step 3: Write recovered output
    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[+] Recovered {len(plaintext):,} bytes -> {output_path!r}")
    return output_path
