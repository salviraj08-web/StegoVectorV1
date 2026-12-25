"""
backend/helpers.py
==================

Utility functions for StegoVector backend:
  - Magic-byte file format identification
  - Cryptographic key normalization and generation
"""

import secrets
import string


def detect_file_info(data: bytes) -> tuple[str, str]:
    """
    Detect file extension and human-readable format description from raw magic bytes.
    Returns: (extension_with_dot, format_name)
    """
    if not data:
        return (".bin", "Binary Data")

    # Documents
    if data.startswith(b"%PDF"):
        return (".pdf", "Adobe PDF Document")

    # Images
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return (".png", "PNG Image")
    if data.startswith(b"\xff\xd8\xff"):
        return (".jpg", "JPEG Image")
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return (".gif", "GIF Animation/Image")
    if data.startswith(b"BM"):
        return (".bmp", "Bitmap Image")
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return (".webp", "WebP Image")

    # Audio
    if data.startswith(b"ID3") or data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return (".mp3", "MP3 Audio File")
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return (".wav", "WAV Audio File")
    if data.startswith(b"fLaC"):
        return (".flac", "FLAC Lossless Audio")
    if data.startswith(b"OggS"):
        return (".ogg", "OGG Audio/Video Stream")

    # Video
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return (".mp4", "MP4 Video File")
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"AVI ":
        return (".avi", "AVI Video File")
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return (".mkv", "Matroska (MKV/WebM) Video File")

    # CAD
    if data.startswith(b"AC10"):
        return (".dwg", "AutoCAD Drawing (DWG)")
    if b"SECTION" in data[:100] and b"HEADER" in data[:200]:
        return (".dxf", "AutoCAD Drawing Exchange (DXF)")

    # Archives & Office Documents
    if data.startswith(b"PK\x03\x04"):
        head = data[:2048]
        if b"[Content_Types].xml" in head:
            if b"word/" in head:
                return (".docx", "Microsoft Word Document")
            if b"xl/" in head:
                return (".xlsx", "Microsoft Excel Spreadsheet")
            if b"ppt/" in head:
                return (".pptx", "Microsoft PowerPoint Presentation")
        return (".zip", "ZIP Compressed Archive")

    if data.startswith(b"<?xml") or b"<svg" in data[:300]:
        return (".svg", "SVG Vector Artwork")

    # Plaintext / JSON heuristic
    try:
        sample = data[:2048].decode("utf-8")
        stripped = sample.strip()
        if (stripped.startswith("{") and stripped.endswith("}")) or (stripped.startswith("[") and stripped.endswith("]")):
            return (".json", "JSON Data File")
        if all(32 <= ord(c) < 127 or c in "\n\r\t" for c in sample):
            return (".txt", "UTF-8 Plaintext Document")
    except Exception:
        pass

    return (".bin", "Generic Binary Stream")


def normalize_key(raw: str) -> str:
    """Clean and strip surrounding whitespace from user keys."""
    return raw.strip() if raw else ""


def generate_secure_key(length: int = 24) -> str:
    """Generate high-entropy random key for encryption."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    return "".join(secrets.choice(alphabet) for _ in range(length))
