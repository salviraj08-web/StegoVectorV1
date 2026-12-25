"""
tests/test_week1_foundation.py
==============================

Verification suite for Week 1 Gate G1 foundation deliverables:
  1. ai.contracts.schemas frozen dataclasses & protocol
  2. RFC 8439 ChaCha20-Poly1305 AEAD v2 (unique salt, AAD, filename meta, fail-closed)
  3. Backward compatibility with legacy v1 tokens
  4. Polygon x/y leak removal in `mosaic` style + lossless round-trip across all 4 styles
  5. engine.analyzer.parse_svg compatibility with clean <polygon points="..."> elements
"""

import os
import re
import sys

import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from ai.contracts import (
    PayloadProfile,
    RoutingDecision,
    SteganalysisReport,
    VectorPrimitive,
)
from engine.vector_engine import decode_from_svg, encode_to_svg
from engine.crypt_module import (
    TOKEN_VERSION_V2,
    decrypt_data,
    decrypt_data_with_meta,
    encrypt_data,
    encrypt_data_v1_legacy,
)
from engine.analyzer import parse_svg


class TestContracts:
    def test_frozen_dataclasses(self):
        profile = PayloadProfile(
            size_bytes=2048,
            shannon_entropy=7.1,
            mime_hint="application/pdf",
            compression_ratio=0.82,
        )
        assert profile.stealth_priority == 0.7
        with pytest.raises(Exception):
            profile.size_bytes = 0  # type: ignore[misc]

        decision = RoutingDecision(
            style="botanical",
            bits_per_coord=4,
            mode="single",
            packing="element",
            element_budget=4200,
            confidence=0.91,
            rationale="Test decision",
        )
        assert decision.style == "botanical"

        prim = VectorPrimitive(
            tag="polygon",
            layer="back",
            coords=[(10.0, 20.0), (30.0, 40.0), (50.0, 20.0)],
            fill="#f59e0b",
        )
        assert prim.tag == "polygon"

        report = SteganalysisReport(
            stego_probability=0.12,
            risk_level="LOW",
            tabular_score=0.10,
            seq_cnn_score=0.14,
            raster_score=None,
            chi_square_p_value=0.45,
            shannon_entropy=5.8,
            entropy_ratio=72.5,
            top_anomalies=[],
            histogram_256=[0] * 256,
            model_version="mock-v0",
        )
        assert report.risk_level == "LOW"


class TestCryptoV2AEAD:
    def test_v2_magic_and_random_salt(self):
        t1 = encrypt_data(b"same data", "same key")
        t2 = encrypt_data(b"same data", "same key")
        assert t1[0] == TOKEN_VERSION_V2
        assert t2[0] == TOKEN_VERSION_V2
        assert t1[1:17] != t2[1:17]  # per-file random salt
        assert t1[17:29] != t2[17:29]  # per-file random nonce

    def test_filename_metadata_roundtrip_and_sanitization(self):
        token = encrypt_data(b"hello secret pdf", "StrongKey#2026", filename="../../evil/report.pdf")
        meta = decrypt_data_with_meta(token, "StrongKey#2026")
        assert meta["data"] == b"hello secret pdf"
        assert meta["filename"] == "report.pdf"
        assert meta["version"] == "v2-chacha20-poly1305"

    def test_salt_tamper_rejected(self):
        token = bytearray(encrypt_data(b"aad salt check", "key123"))
        token[3] ^= 0x01  # flip byte inside salt/AAD
        with pytest.raises(ValueError, match="Poly1305 tag verification failed"):
            decrypt_data(bytes(token), "key123")

    def test_version_tamper_rejected(self):
        token = bytearray(encrypt_data(b"version byte check", "key123"))
        token[0] = 0x01
        with pytest.raises(ValueError):
            decrypt_data(bytes(token), "key123", allow_legacy=False)

    def test_legacy_v1_backward_compat(self):
        payload = b"legacy payload v1 roundtrip" * 5
        legacy_tok = encrypt_data_v1_legacy(payload, "old_key")
        meta = decrypt_data_with_meta(legacy_tok, "old_key", allow_legacy=True)
        assert meta["data"] == payload
        assert meta["version"] == "v1-legacy-chacha20-hmac"

    def test_incompressible_random_payload(self):
        raw = os.urandom(4096)
        token = encrypt_data(raw, "rand_key", filename="blob.bin")
        meta = decrypt_data_with_meta(token, "rand_key")
        assert meta["data"] == raw
        assert meta["filename"] == "blob.bin"


class TestPolygonHygieneAndStyles:
    @pytest.mark.parametrize("style", ["mosaic", "botanical", "isometric", "skyline"])
    def test_all_styles_roundtrip_lossless(self, style, tmp_path):
        data = b"Style roundtrip check 0123456789 " * 30
        key = f"style_key_{style}"
        svg_path = str(tmp_path / f"{style}.svg")
        token = encrypt_data(data, key, filename=f"{style}.txt")
        encode_to_svg(token, key, svg_path, style=style)
        recovered_tok = decode_from_svg(svg_path)
        meta = decrypt_data_with_meta(recovered_tok, key)
        assert meta["data"] == data
        assert meta["filename"] == f"{style}.txt"

    def test_mosaic_has_no_fake_xy_on_polygon(self, tmp_path):
        data = b"No fake x/y polygon attrs!" * 20
        key = "mosaic_clean_key"
        svg_path = str(tmp_path / "mosaic_clean.svg")
        token = encrypt_data(data, key)
        encode_to_svg(token, key, svg_path, style="mosaic")

        with open(svg_path, "r", encoding="utf-8") as f:
            svg_text = f.read()

        data_polygons = re.findall(r'<polygon\s[^>]*class="d"[^>]*/>', svg_text)
        assert len(data_polygons) > 0
        for poly in data_polygons:
            assert ' x="' not in poly
            assert ' y="' not in poly

        # Ensure engine.analyzer still parses polygon elements cleanly
        parsed = parse_svg(svg_text)
        assert len(parsed["elements"]) == len(token) + 4

    def test_svgz_compression_and_lossless_roundtrip(self, tmp_path):
        data = b"SVGZ Enterprise Compression Test! " * 200
        key = "svgz_key_2026"
        svg_path = str(tmp_path / "plain.svg")
        svgz_path = str(tmp_path / "compressed.svgz")
        token = encrypt_data(data, key, filename="demo.txt")

        encode_to_svg(token, key, svg_path, style="skyline", compress_svgz=False)
        encode_to_svg(token, key, svgz_path, style="skyline", compress_svgz=True)

        assert os.path.getsize(svgz_path) < os.path.getsize(svg_path) * 0.4
        recovered_tok = decode_from_svg(svgz_path)
        meta = decrypt_data_with_meta(recovered_tok, key)
        assert meta["data"] == data
        assert meta["filename"] == "demo.txt"
