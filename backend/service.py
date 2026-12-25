"""
backend/service.py
==================

Backend bridge & service layer for StegoVector.
Connects the REST API / user interface to:
  - Cryptographic engine (engine.crypt_module)
  - Vector synthesis engine (engine.vector_engine)
  - Extraction & statistical analysis modules (engine.analyzer)
  - AI Vector Generation Hooks & Theme Router (ai.contracts / ai.generator)
"""

import math
import os
import tempfile
from dataclasses import dataclass
from typing import Optional

from engine.vector_engine import encode_to_svg, decode_from_svg
from engine.crypt_module import encrypt_data, decrypt_data, decrypt_data_with_meta
from engine.analyzer import parse_svg, extract_values, shannon_entropy
from backend.helpers import detect_file_info


@dataclass
class ThemeInfo:
    tier: str
    name: str
    description: str
    element_range: str
    badge_color: str


def get_ai_theme_recommendation(payload_bytes_len: int, bits_per_coord: int = 8) -> ThemeInfo:
    """
    Recommends optimal artistic theme based on payload size.
    """
    kb = payload_bytes_len / 1024.0

    if kb <= 100:
        return ThemeInfo(
            tier="Tier 1",
            name="Geometric Low-Poly Mosaic & Triangular Facets",
            description="Warm terracotta & ochre polygonal triangulation, geometric facet meshes, and vertex coordinate packing.",
            element_range=f"{payload_bytes_len:,} bytes (Tier 1: < 100 KB)",
            badge_color="amber"
        )
    elif kb <= 1000:
        return ThemeInfo(
            tier="Tier 2",
            name="Art Nouveau Botanical Wave & Filigree",
            description="Deep teal & ivory baroque floral swirls, ornate arch frames, and flowing botanical contour nodes.",
            element_range=f"{payload_bytes_len:,} bytes (Tier 2: 100 KB - 1 MB)",
            badge_color="teal"
        )
    elif kb <= 5000:
        return ThemeInfo(
            tier="Tier 3",
            name="2.5D Isometric Urban City Complex",
            description="Isometric residential blocks, road grids, angled building facades, and stego-embedded window arrays.",
            element_range=f"{payload_bytes_len:,} bytes (Tier 3: 1 MB - 5 MB)",
            badge_color="indigo"
        )
    else:
        return ThemeInfo(
            tier="Tier 4",
            name="Dusk City Skyline & Architecture",
            description="Procedural skyscraper silhouettes, dusk gradient skies, and layered building window matrices.",
            element_range=f"{payload_bytes_len:,} bytes (Tier 4: > 5 MB)",
            badge_color="purple"
        )


def make_svg_preview(svg_path: str, max_shapes: int = 800) -> str:
    """Build a lightweight preview SVG preserving scenic artwork and sampling stego elements to prevent DOM lockup."""
    lines = []
    stego_count = 0
    in_defs = False
    open_groups = 0

    with open(svg_path, "r", encoding="utf-8") as f:
        for line in f:
            if "<defs>" in line:
                in_defs = True
            if "</defs>" in line:
                in_defs = False

            if in_defs or "<svg" in line or "<?xml" in line or "<metadata" in line or "<linearGradient" in line or "<radialGradient" in line:
                lines.append(line)
                continue

            if "<g " in line or "<g>" in line:
                open_groups += 1
                lines.append(line)
                continue

            if "</g>" in line:
                if open_groups > 0:
                    open_groups -= 1
                    lines.append(line)
                continue

            # If it's a data-bearing stego element, apply shape limit
            if 'class="d"' in line:
                if stego_count < max_shapes:
                    lines.append(line)
                    stego_count += 1
            else:
                # Always preserve scenic backdrop elements, silhouettes, roads, trees, sun, and frames
                lines.append(line)

    while open_groups > 0:
        lines.append("  </g>\n")
        open_groups -= 1
    if not any("</svg>" in l for l in lines):
        lines.append("</svg>\n")

    return "".join(lines)


class StegoService:
    """Encapsulates core steganographic and cryptographic operations."""

    @staticmethod
    def encrypt_and_embed(
        data: bytes,
        key: str,
        output_svg_path: str,
        style: str = "skyline",
        filename: str = "",
        compress_svgz: bool = False,
        ai_generator: Optional[object] = None
    ) -> dict:
        """
        Encrypts payload with ChaCha20-Poly1305 AEAD (v2), embeds into SVG/SVGZ vectors,
        and saves the synthesized vector artwork in the chosen category style.
        """
        token = encrypt_data(data, key, filename=filename)

        # Resolve style='auto' first based on payload size
        if style == "auto":
            rec = get_ai_theme_recommendation(len(data))
            if rec.tier == "Tier 1": style = "mosaic"
            elif rec.tier == "Tier 2": style = "botanical"
            elif rec.tier == "Tier 3": style = "isometric"
            else: style = "skyline"

        # Keep reliable element packing across all styles
        mode = "single"
        packing = "element"

        if ai_generator is not None:
            pass
        else:
            encode_to_svg(
                token,
                key,
                output_svg_path,
                style=style,
                mode=mode,
                packing=packing,
                compress_svgz=compress_svgz,
            )

        svg_size = os.path.getsize(output_svg_path)
        is_large = svg_size > 50_000

        if compress_svgz:
            import gzip
            with gzip.open(output_svg_path, "rt", encoding="utf-8") as gz_f:
                raw_svg = gz_f.read()
            if len(raw_svg) > 50_000:
                tmp_prev = output_svg_path + ".prev.svg"
                with open(tmp_prev, "w", encoding="utf-8") as pf:
                    pf.write(raw_svg)
                preview_svg = make_svg_preview(tmp_prev, max_shapes=150)
                os.remove(tmp_prev)
                is_large = True
            else:
                preview_svg = raw_svg
            svg_content = None
        elif is_large:
            preview_svg = make_svg_preview(output_svg_path, max_shapes=150)
            svg_content = None  # Full SVG streamed via /api/download_stego_svg/{file_id}
        else:
            with open(output_svg_path, "r", encoding="utf-8") as f:
                svg_content = f.read()
            preview_svg = svg_content

        return {
            "token_bytes": len(token),
            "token_bits": len(token) * 8,
            "svg_size": svg_size,
            "element_count": len(token) + 4,
            "svg_content": svg_content,
            "preview_svg": preview_svg,
            "is_truncated_preview": is_large,
        }

    @staticmethod
    def extract_and_decrypt(svg_bytes: bytes, key: str, output_dir: str) -> dict:
        """
        Extracts embedded token from SVG, authenticates via HMAC-SHA256,
        decrypts plaintext, and detects original file format.
        """
        # Save temporary SVG to disk for parsing
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=".svg")
        temp_path = temp_file.name
        temp_file.write(svg_bytes)
        temp_file.close()

        try:
            token = decode_from_svg(temp_path)
            meta = decrypt_data_with_meta(token, key)
            plaintext = meta["data"]
            ext, format_desc = detect_file_info(plaintext)

            out_filename = meta["filename"] or f"recovered_file{ext}"
            out_filepath = os.path.join(output_dir, out_filename)

            with open(out_filepath, "wb") as f:
                f.write(plaintext)

            return {
                "success": True,
                "plaintext_bytes": len(plaintext),
                "extension": ext,
                "format_description": format_desc,
                "output_path": out_filepath,
                "output_filename": out_filename,
                "crypto_version": meta["version"],
            }
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass

    @staticmethod
    def inspect_svg(svg_text: str) -> dict:
        """Inspects structural vector elements, coordinate modulus, and Shannon entropy."""
        parsed = parse_svg(svg_text)
        elements = parsed.get("elements", [])
        bpc = parsed.get("bitspercoord", 8)
        declared = parsed.get("declared_count")

        entropy = 0.0
        if elements:
            vals = extract_values(elements, bpc)
            entropy = shannon_entropy(vals, bpc)

        return {
            "element_count": len(elements),
            "declared_count": declared,
            "bits_per_coord": bpc,
            "total_capacity_bits": len(elements) * bpc,
            "total_capacity_bytes": (len(elements) * bpc) // 8,
            "shannon_entropy": entropy,
            "max_entropy": float(bpc),
            "entropy_ratio": (entropy / bpc) if bpc else 0.0,
        }
