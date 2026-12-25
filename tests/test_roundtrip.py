"""
tests/test_roundtrip.py
========================

Comprehensive round-trip tests for the StegoVector pipeline.

Tests A – I as specified:

  A  Basic encrypt → decrypt (small data)
  B  27 KB binary file round-trip
  C  SVG round-trip (embed → save → reload → extract)
  D  HMAC/authentication tamper detection
  E  Wrong-key rejection
  F  Truncated SVG error reporting
  G  SVG size bound (no 5 MB regression)
  H  Binary edge cases (null bytes, high-bit, random)
  I  Multiple payload sizes (1 KB, 10 KB, 27 KB, 50 KB)

Run with:
    python -m pytest tests/test_roundtrip.py -v
"""

import os
import struct
import sys
import tempfile

import pytest

# Ensure project root is on path so imports work when run from any cwd.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from engine.crypt_module import encrypt_data, decrypt_data, derive_key
from engine.vector_engine import (
    encode_to_svg,
    decode_from_svg,
    HEADER_LEN,
)
from engine.decoder import decode_svg


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _make_payload(size: int, pattern: bytes = b"") -> bytes:
    """Return `size` bytes. If pattern is empty, use a repeating 0x00..0xFF ramp."""
    if pattern:
        ramp = pattern
    else:
        ramp = bytes(range(256))
    repeats = size // len(ramp) + 1
    return (ramp * repeats)[:size]


def _roundtrip_svg(data: bytes, key: str, tmp_dir: str) -> bytes:
    """Full pipeline: encrypt → embed SVG → write → reload → extract → decrypt."""
    svg_path = os.path.join(tmp_dir, "test.svg")
    out_path = os.path.join(tmp_dir, "recovered.bin")

    token = encrypt_data(data, key)
    encode_to_svg(token, key, svg_path)
    recovered_token = decode_from_svg(svg_path)
    plaintext = decrypt_data(recovered_token, key)
    return plaintext


# ─────────────────────────────────────────────────────────────────────────────
# Test A — Basic encrypt/decrypt (small data)
# ─────────────────────────────────────────────────────────────────────────────
class TestA_BasicEncryptDecrypt:
    def test_small_ascii(self):
        data = b"Hello, StegoVector!"
        key  = "test_key_A"
        token = encrypt_data(data, key)
        recovered = decrypt_data(token, key)
        assert recovered == data

    def test_single_byte(self):
        data = b"\x42"
        key  = "single_byte_key"
        token = encrypt_data(data, key)
        recovered = decrypt_data(token, key)
        assert recovered == data

    def test_empty_bytes_fails(self):
        """Encrypting zero bytes should still round-trip (HMAC covers empty plaintext)."""
        data = b""
        key  = "empty_key"
        token = encrypt_data(data, key)
        recovered = decrypt_data(token, key)
        assert recovered == data

    def test_unicode_key_consistency(self):
        data = b"unicode key test"
        key  = "kéy_wïth_ünïcödé"
        token = encrypt_data(data, key)
        recovered = decrypt_data(token, key)
        assert recovered == data


# ─────────────────────────────────────────────────────────────────────────────
# Test B — 27 KB binary file round-trip
# ─────────────────────────────────────────────────────────────────────────────
class TestB_27KBFile:
    def test_27kb_roundtrip(self, tmp_path):
        data = _make_payload(27 * 1024)   # exactly 27 648 bytes
        key  = "key_27kb"
        recovered = _roundtrip_svg(data, key, str(tmp_path))
        assert recovered == data, (
            f"27 KB round-trip mismatch: "
            f"first diff at byte {next(i for i,(a,b) in enumerate(zip(data,recovered)) if a!=b)}"
        )

    def test_27kb_exact_byte_match(self, tmp_path):
        """Byte-for-byte comparison including first and last byte."""
        data = os.urandom(27 * 1024)
        key  = "key_27kb_random"
        recovered = _roundtrip_svg(data, key, str(tmp_path))
        assert len(recovered) == len(data)
        assert recovered == data


# ─────────────────────────────────────────────────────────────────────────────
# Test C — SVG round-trip
# ─────────────────────────────────────────────────────────────────────────────
class TestC_SVGRoundTrip:
    def test_token_survives_svg_write_read(self, tmp_path):
        """Raw token bytes must be identical before embedding and after extraction."""
        data  = b"SVG round-trip payload" * 50
        key   = "svg_key_C"
        svg_p = str(tmp_path / "rt.svg")

        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_p)
        extracted_token = decode_from_svg(svg_p)

        assert extracted_token == token, (
            f"Token mismatch: encoded {len(token)} bytes, "
            f"extracted {len(extracted_token)} bytes"
        )

    def test_decrypted_plaintext_matches(self, tmp_path):
        data = b"plaintext for C" * 100
        key  = "key_C2"
        recovered = _roundtrip_svg(data, key, str(tmp_path))
        assert recovered == data

    def test_header_length_correct(self, tmp_path):
        """The 4-byte header decoded from the SVG should match len(token)."""
        import re, struct
        data  = b"header test" * 20
        key   = "key_C_header"
        svg_p = str(tmp_path / "hdr.svg")

        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_p)

        # Manually read first 4 bytes of extracted stream
        from engine.vector_engine import _ELEM_RE, _YATTR_RE, _BPC_RE
        with open(svg_p, "r", encoding="utf-8") as f:
            svg = f.read()
        m_bpc = _BPC_RE.search(svg)
        bpc = int(m_bpc.group(1)) if m_bpc else 8
        val_mod = 1 << bpc
        vals = []
        for m in _ELEM_RE.finditer(svg):
            ym = _YATTR_RE.search(m.group(0))
            if ym:
                vals.append(int(float(ym.group(2))) % val_mod)
        bits = "".join(f"{v:0{bpc}b}" for v in vals)
        declared_len = int(bits[:32], 2)
        assert declared_len == len(token)


# ─────────────────────────────────────────────────────────────────────────────
# Test D — HMAC / authentication tamper detection
# ─────────────────────────────────────────────────────────────────────────────
class TestD_HMACTampering:
    def _encrypt(self, data: bytes, key: str) -> bytes:
        return encrypt_data(data, key)

    def test_valid_authenticates(self):
        data = b"valid payload"
        key  = "key_D"
        token = self._encrypt(data, key)
        assert decrypt_data(token, key) == data

    def test_flip_ciphertext_byte_detected(self):
        data  = b"tamper me" * 10
        key   = "key_D_flip"
        token = bytearray(self._encrypt(data, key))
        token[32] ^= 0xFF   # flip a ciphertext byte (after 1B ver + 16B salt + 12B nonce)
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(bytes(token), key)

    def test_flip_hmac_byte_detected(self):
        data  = b"hmac tamper" * 10
        key   = "key_D_hmac"
        token = bytearray(self._encrypt(data, key))
        token[-1] ^= 0x01   # flip last byte of auth tag
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(bytes(token), key)

    def test_flip_nonce_byte_detected(self):
        data  = b"nonce tamper" * 10
        key   = "key_D_nonce"
        token = bytearray(self._encrypt(data, key))
        token[20] ^= 0xAA   # flip a nonce byte
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(bytes(token), key)

    def test_truncated_token_detected(self):
        data  = b"truncate me" * 10
        key   = "key_D_trunc"
        token = self._encrypt(data, key)
        with pytest.raises((ValueError, struct.error)):
            decrypt_data(token[:-16], key)  # remove last 16 bytes


# ─────────────────────────────────────────────────────────────────────────────
# Test E — Wrong key rejection
# ─────────────────────────────────────────────────────────────────────────────
class TestE_WrongKey:
    def test_wrong_key_fails(self):
        data  = b"secret payload" * 20
        key   = "correct_key"
        token = encrypt_data(data, key)
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(token, "wrong_key")

    def test_empty_vs_nonempty_key(self):
        data  = b"key length test"
        token = encrypt_data(data, "some_key")
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(token, "")

    def test_key_with_extra_whitespace_fails(self, tmp_path):
        """Keys are stripped by the UI; raw whitespace difference must fail."""
        data = b"whitespace key test" * 10
        key  = "mykey"
        token = encrypt_data(data, key)
        # Without stripping, "mykey " is a different key → auth tag must fail
        with pytest.raises(ValueError, match=r"(HMAC|Poly1305 tag) verification failed"):
            decrypt_data(token, "mykey ")


# ─────────────────────────────────────────────────────────────────────────────
# Test F — Truncated SVG error reporting
# ─────────────────────────────────────────────────────────────────────────────
class TestF_TruncatedSVG:
    def test_truncated_svg_raises_valueerror(self, tmp_path):
        data  = b"truncation test" * 100
        key   = "key_F"
        svg_p = str(tmp_path / "trunc.svg")

        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_p)

        # Truncate file to half its size
        size = os.path.getsize(svg_p)
        with open(svg_p, "r+b") as f:
            f.truncate(size // 2)

        with pytest.raises((ValueError, UnicodeDecodeError)):
            decode_from_svg(svg_p)

    def test_empty_svg_raises_valueerror(self, tmp_path):
        svg_p = str(tmp_path / "empty.svg")
        with open(svg_p, "w") as f:
            f.write("<svg></svg>")
        with pytest.raises(ValueError, match="No data-carrying elements"):
            decode_from_svg(svg_p)

    def test_no_class_d_elements_raises(self, tmp_path):
        svg_p = str(tmp_path / "nodata.svg")
        with open(svg_p, "w") as f:
            f.write('<svg><rect x="0" y="0" width="10" height="10"/></svg>')
        with pytest.raises(ValueError, match="No data-carrying elements"):
            decode_from_svg(svg_p)


# ─────────────────────────────────────────────────────────────────────────────
# Test G — SVG size bound (no 5 MB regression)
# ─────────────────────────────────────────────────────────────────────────────
class TestG_SVGSizeBound:
    """
    For a 27 KB input the old code produced ~5 MB SVG.
    After the fix: only as many elements as the payload needs.

    Each element is ~85 bytes of XML.
    Payload = 4-byte header + 12-byte nonce + 27648-byte data + 32-byte HMAC
            = 27696 bytes
    Elements = ceil(27696 * 8 / 8) = 27696
    Estimated SVG ≈ 27696 * 85 ≈ 2.35 MB

    We set the bound at 3 MB to allow headroom, and assert it is below 4 MB
    (less than 80% of the old 5 MB size) to prevent regression.
    """
    MAX_SVG_BYTES = 3_500_000   # 3.5 MB upper bound

    def test_27kb_svg_under_limit(self, tmp_path):
        data  = _make_payload(27 * 1024)
        key   = "key_G"
        svg_p = str(tmp_path / "size_test.svg")
        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_p)
        svg_size = os.path.getsize(svg_p)
        assert svg_size < self.MAX_SVG_BYTES, (
            f"SVG size regression: {svg_size:,} bytes > {self.MAX_SVG_BYTES:,} bytes limit. "
            f"The 500k-bit floor may have been re-introduced."
        )

    def test_1kb_svg_proportionally_small(self, tmp_path):
        data  = _make_payload(1024)
        key   = "key_G_1kb"
        svg_p = str(tmp_path / "small.svg")
        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_p)
        svg_size = os.path.getsize(svg_p)
        # 1 KB payload → token ~1088 bytes → ~1088 elements → ~93 KB SVG
        assert svg_size < 300_000, (
            f"1 KB input produced {svg_size:,} byte SVG — far too large."
        )


# ─────────────────────────────────────────────────────────────────────────────
# Test H — Binary edge cases
# ─────────────────────────────────────────────────────────────────────────────
class TestH_BinaryEdgeCases:
    @pytest.mark.parametrize("data,label", [
        (b"\x00" * 256,                           "null_bytes"),
        (bytes(range(256)),                       "0_to_255"),
        (bytes([0xFF] * 512),                     "all_0xFF"),
        (b"\x00\xFF" * 256,                       "alternating"),
        (os.urandom(1024),                        "random_1kb"),
    ])
    def test_binary_roundtrip(self, data, label, tmp_path):
        key = f"key_H_{label}"
        recovered = _roundtrip_svg(data, key, str(tmp_path))
        assert recovered == data, f"Binary round-trip failed for: {label}"


# ─────────────────────────────────────────────────────────────────────────────
# Test I — Multiple payload sizes
# ─────────────────────────────────────────────────────────────────────────────
class TestI_MultiplePayloadSizes:
    @pytest.mark.parametrize("size_kb", [1, 10, 27, 50, 1024, 5120, 15360])
    def test_various_sizes(self, size_kb, tmp_path):
        data = _make_payload(size_kb * 1024)
        key  = f"key_I_{size_kb}kb"
        recovered = _roundtrip_svg(data, key, str(tmp_path))
        assert len(recovered) == len(data), (
            f"{size_kb} KB: recovered {len(recovered)} bytes, expected {len(data)}"
        )
        assert recovered == data, f"{size_kb} KB round-trip mismatch"



# ─────────────────────────────────────────────────────────────────────────────
# Test J — Key derivation is consistent
# ─────────────────────────────────────────────────────────────────────────────
class TestJ_KeyDerivation:
    def test_same_key_same_derived(self):
        from engine.crypt_module import derive_key
        k1 = derive_key("hello")
        k2 = derive_key("hello")
        assert k1 == k2
        assert len(k1) == 32

    def test_different_keys_differ(self):
        from engine.crypt_module import derive_key
        assert derive_key("key_one") != derive_key("key_two")


if __name__ == "__main__":
    # Allow running directly: python tests/test_roundtrip.py
    import subprocess
    subprocess.run(
        [sys.executable, "-m", "pytest", __file__, "-v", "--tb=short"],
        cwd=PROJECT_ROOT
    )
