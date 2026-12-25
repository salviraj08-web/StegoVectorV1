"""
SVG Steganographic Skyline Generator
=====================================

Generates a city-skyline-at-dusk SVG that hides encrypted ciphertext
inside the mathematical coordinates of the artwork.

Design:
  * Bits live in the INTEGER part of each coord's y-value:
        val = int(y) % (2 ** bitspercoord)
    The fractional part is deterministic visual jitter (sub-pixel offset)
    and carries no data.
  * x carries no data — it only spreads elements horizontally.
  * random is seeded from SHA-256(encryptionkey) in generate_scenery, so
    the same key produces the same layout every time.
  * A 4-byte big-endian length header is prepended to the token before
    embedding so the decoder knows exactly how many bytes to extract.
    Without this header the decoder over-reads garbage bytes, corrupting
    the HMAC and causing "HMAC verification failed".

Payload wire format (embedded in coord y-values):
  [4 bytes: big-endian uint32 = token length] [token bytes]
  where token = nonce(12) + ciphertext + hmac(32)

Python 3 standard library + pycryptodome only.
"""

import gzip
import hashlib
import logging
import math
import random
import re
import struct

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────────────────────
# Canvas & layout
# ─────────────────────────────────────────────────────────────────────────────
CANVAS_W = 2000
CANVAS_H = 2000

# Section proportions of the coord list (must match _split_sections exactly).
FRAC_BACK    = 0.15
FRAC_MID     = 0.35
FRAC_FRONT   = 0.35
FRAC_WINDOWS = 0.10
# stars = remainder (~0.05)

# Length-header size prepended to every embedded payload (bytes).
HEADER_LEN = 4   # big-endian uint32

# ─────────────────────────────────────────────────────────────────────────────
# Warm dusk palette
# ─────────────────────────────────────────────────────────────────────────────
COLOR_SKY_TOP    = "#1a1440"
COLOR_SKY_MID    = "#c94a2c"
COLOR_SKY_BOTTOM = "#f7a3b1"
COLOR_SUN        = "#ffd76b"
COLOR_BACK_BLDG  = "#3a2a52"
COLOR_MID_BLDG   = "#1f1533"
COLOR_FRONT_BLDG = "#0a0619"
COLOR_WINDOW     = "#ffcf6e"
COLOR_STAR       = "#f8ecc9"


# ─────────────────────────────────────────────────────────────────────────────
# Core embedding
# ─────────────────────────────────────────────────────────────────────────────
def _embed_bits_into_coords(payload_input, bitspercoord: int = 8, mode: str = "single") -> list:
    """
    Convert payload (bytes or binary string) into a list of (x, y) coord
    tuples ready to be rendered as SVG elements.

    In mode='single': Each coord encodes `bitspercoord` bits in integer part of y.
    In mode='dual': Each coord encodes 1 byte in x and 1 byte in y (2 bytes per point).

    NOTE: `random` must have been seeded by the caller.
    """
    if isinstance(payload_input, (bytes, bytearray)):
        payload_bytes = bytes(payload_input)
        if len(payload_bytes) == 0:
            raise ValueError("payload is empty")
        num_coords = len(payload_bytes) if bitspercoord == 8 else math.ceil((len(payload_bytes) * 8) / bitspercoord)
        is_bytes = True
    elif isinstance(payload_input, str):
        binarypayload = payload_input
        if len(binarypayload) == 0:
            raise ValueError("binarypayload is empty")
        num_coords = math.ceil(len(binarypayload) / bitspercoord)
        is_bytes = False
    else:
        raise TypeError(f"Unsupported payload type: {type(payload_input)}")

    if mode == "dual" and is_bytes:
        num_coords = (len(payload_bytes) + 1) // 2
        coords = [None] * num_coords
        s_choices = [0, 256, 512, 768, 1024, 1280, 1536]

        for i in range(num_coords):
            vx = payload_bytes[i * 2]
            vy = payload_bytes[i * 2 + 1] if (i * 2 + 1) < len(payload_bytes) else 0
            base_x = s_choices[i % 7]
            base_y = s_choices[(i * 3) % 7]
            x = base_x + vx + random.uniform(0.0, 0.999)
            y = base_y + vy + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))
        return coords

    num_coords = len(payload_bytes) if bitspercoord == 8 else math.ceil((len(payload_bytes) * 8) / bitspercoord)
    val_mod = 1 << bitspercoord   # 2 ** bitspercoord

    if CANVAS_H < val_mod:
        raise ValueError(
            "bitspercoord too large: 2**bitspercoord must fit inside CANVAS_H"
        )

    # Section boundary indices (kept in sync with _split_sections).
    b1 = int(num_coords * FRAC_BACK)
    b2 = b1 + int(num_coords * FRAC_MID)
    b3 = b2 + int(num_coords * FRAC_FRONT)
    b4 = b3 + int(num_coords * FRAC_WINDOWS)

    def _slots_for_section(i):
        if i < b1:
            return [1280, 1536]           # back layer
        elif i < b2:
            return [1024, 1280]           # mid layer
        elif i < b3:
            return [768, 1024, 1280]      # front layer
        elif i < b4:
            return [1024, 1280, 1536]     # windows
        else:
            return [0, 256, 512]          # stars

    coords = [None] * num_coords

    if is_bytes and bitspercoord == 8:
        s1 = (1280, 1536)
        s2 = (1024, 1280)
        s3 = (768, 1024, 1280)
        s4 = (1024, 1280, 1536)
        s5 = (0, 256, 512)

        for i in range(0, b1):
            val = payload_bytes[i]
            x_slot = random.randint(0, 7)
            x = x_slot * 250 + random.uniform(0.0, 249.999999)
            base_y = s1[0] if random.random() < 0.5 else s1[1]
            y = base_y + val + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))

        for i in range(b1, b2):
            val = payload_bytes[i]
            x_slot = random.randint(0, 7)
            x = x_slot * 250 + random.uniform(0.0, 249.999999)
            base_y = s2[0] if random.random() < 0.5 else s2[1]
            y = base_y + val + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))

        for i in range(b2, b3):
            val = payload_bytes[i]
            x_slot = random.randint(0, 7)
            x = x_slot * 250 + random.uniform(0.0, 249.999999)
            r = random.random()
            base_y = s3[0] if r < 0.3333333 else (s3[1] if r < 0.6666666 else s3[2])
            y = base_y + val + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))

        for i in range(b3, b4):
            val = payload_bytes[i]
            x_slot = random.randint(0, 7)
            x = x_slot * 250 + random.uniform(0.0, 249.999999)
            r = random.random()
            base_y = s4[0] if r < 0.3333333 else (s4[1] if r < 0.6666666 else s4[2])
            y = base_y + val + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))

        for i in range(b4, num_coords):
            val = payload_bytes[i]
            x_slot = random.randint(0, 7)
            x = x_slot * 250 + random.uniform(0.0, 249.999999)
            r = random.random()
            base_y = s5[0] if r < 0.3333333 else (s5[1] if r < 0.6666666 else s5[2])
            y = base_y + val + random.uniform(0.0, 0.999)
            coords[i] = (round(x, 3), round(y, 3))
    else:
        if is_bytes:
            binarypayload = "".join(f"{b:08b}" for b in payload_bytes)
        def _slots_for_section(i):
            if i < b1: return [1280, 1536]
            elif i < b2: return [1024, 1280]
            elif i < b3: return [768, 1024, 1280]
            elif i < b4: return [1024, 1280, 1536]
            else: return [0, 256, 512]

        for i in range(num_coords):
            start = i * bitspercoord
            chunk = binarypayload[start: start + bitspercoord]
            if len(chunk) < bitspercoord:
                chunk = chunk + "0" * (bitspercoord - len(chunk))
            val = int(chunk, 2)

            x_slot   = random.randint(0, 7)
            base_x   = x_slot * (CANVAS_W // 8)
            x_jitter = random.uniform(0.0, (CANVAS_W / 8) - 0.000001)
            x = base_x + x_jitter

            slot_choices = _slots_for_section(i)
            base_y   = random.choice(slot_choices)
            y_jitter = random.uniform(0.0, 0.999999)
            y = base_y + val + y_jitter

            coords[i] = (round(x, 3), round(y, 3))

    return coords


def generate_scenery(encryptionkey: str,
                     token: bytes,
                     bitspercoord: int = 8,
                     mode: str = "single") -> list:
    """
    Seed the RNG deterministically from SHA-256(encryptionkey), prepend the
    4-byte length header to `token`, convert to a bit string or bytes, embed into
    coords, log the counters block, and return the coord list.
    """
    if not isinstance(token, (bytes, bytearray)):
        raise TypeError(f"token must be bytes, got {type(token)}")

    key_hash = hashlib.sha256(encryptionkey.encode("utf-8")).digest()
    random.seed(int.from_bytes(key_hash, "big"))

    token_len = len(token)
    header = struct.pack(">I", token_len)   # 4 bytes, big-endian uint32
    payload_bytes = header + bytes(token)

    coords = _embed_bits_into_coords(payload_bytes, bitspercoord, mode=mode)

    payload_bits  = len(payload_bytes) * 8
    svg_capacity  = len(coords) * bitspercoord

    logger.info("--- COUNTERS ---")
    logger.info("Token size        : %d bytes  (%d bits)", token_len, token_len * 8)
    logger.info("Payload (hdr+tok) : %d bytes  (%d bits)", len(payload_bytes), payload_bits)
    logger.info("SVG elements      : %d", len(coords))
    logger.info("SVG capacity      : %d bits  (%d bytes)", svg_capacity, svg_capacity // 8)

    print("--- COUNTERS ---")
    print(f"Token size        : {token_len} bytes  ({token_len * 8} bits)")
    print(f"Payload (hdr+tok) : {len(payload_bytes)} bytes  ({payload_bits} bits)")
    print(f"SVG elements      : {len(coords)}")
    print(f"SVG capacity      : {svg_capacity} bits  ({svg_capacity // 8} bytes)")

    return coords


# ─────────────────────────────────────────────────────────────────────────────
# SVG rendering
# ─────────────────────────────────────────────────────────────────────────────
def _split_sections(coords: list) -> tuple:
    """Return (back, mid, front, windows, stars) — must match _embed_bits… splits."""
    n = len(coords)
    b1 = int(n * FRAC_BACK)
    b2 = b1 + int(n * FRAC_MID)
    b3 = b2 + int(n * FRAC_FRONT)
    b4 = b3 + int(n * FRAC_WINDOWS)
    return coords[:b1], coords[b1:b2], coords[b2:b3], coords[b3:b4], coords[b4:]


def write_svg(coords: list, filename: str, bitspercoord: int = 8, style: str = "skyline", mode: str = "single", packing: str = "element") -> None:
    """
    Render the coord list as a category-themed SVG artwork.
    Supports 4 artistic styles:
      - 'mosaic'           : Geometric Low-Poly Mosaic & Triangular Facets
      - 'botanical'        : Art Nouveau Botanical Wave & Filigree
      - 'isometric'        : 2.5D Isometric Urban City Complex
      - 'skyline'          : Dusk City Skyline & Architecture (default)

    Every data-carrying element is marked class="d" in exact sequence order.
    """
    back, mid, front, windows, stars = _split_sections(coords)
    n = len(coords)

    # Dynamic visual scaling for high-density element counts
    if n > 10000:
        scale = max(0.1, math.sqrt(10000.0 / n))
        w_back, w_mid, w_front = max(0.2, 3.0 * scale), max(0.2, 4.0 * scale), max(0.2, 5.0 * scale)
        win_size, star_r = max(0.2, 2.0 * scale), max(0.2, 1.5 * scale)
        op_back, op_mid, op_front = max(0.05, 0.30 * scale), max(0.08, 0.45 * scale), max(0.10, 0.85 * scale)
    else:
        w_back, w_mid, w_front = 3.0, 4.0, 5.0
        win_size, star_r = 2.0, 1.5
        op_back, op_mid, op_front = 0.30, 0.45, 0.85

    with open(filename, "w", encoding="utf-8", buffering=4*1024*1024) as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {CANVAS_W} {CANVAS_H}" width="{CANVAS_W}" height="{CANVAS_H}">\n')
        f.write(f'  <metadata id="stego" data-count="{n}" data-bits-per-coord="{bitspercoord}" data-style="{style}" data-mode="{mode}" data-packing="{packing}"/>\n')
        f.write('  <defs>\n')

        chunk = []
        def _flush():
            if chunk:
                f.write("".join(chunk))
                chunk.clear()

        if style == "mosaic":
            # ─── STYLE 1: GEOMETRIC LOW-POLY MOSAIC & TRIANGULAR FACETS ──
            f.write('    <linearGradient id="mosaicBg" x1="0" y1="0" x2="1" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#f59e0b"/>\n')
            f.write('      <stop offset="40%" stop-color="#ea580c"/>\n')
            f.write('      <stop offset="70%" stop-color="#b91c1c"/>\n')
            f.write('      <stop offset="100%" stop-color="#1c1917"/>\n')
            f.write('    </linearGradient>\n')
            f.write('  </defs>\n')
            f.write(f'  <rect x="0" y="0" width="{CANVAS_W}" height="{CANVAS_H}" fill="url(#mosaicBg)"/>\n')

            # Stylized geometric hair/face background silhouette shapes
            f.write('  <g opacity="0.4" stroke="#000" stroke-width="1">\n')
            f.write(f'    <polygon points="400,100 1600,100 1800,700 200,700" fill="#1c1917"/>\n')
            f.write(f'    <polygon points="600,700 1400,700 1200,1600 800,1600" fill="#78350f"/>\n')
            f.write(f'    <polygon points="300,1400 800,1600 600,2000 100,2000" fill="#93c5fd"/>\n')
            f.write(f'    <polygon points="1700,1400 1200,1600 1400,2000 1900,2000" fill="#dc2626"/>\n')
            f.write('  </g>\n')

            mosaic_palette = [
                "#451a03", "#78350f", "#9a3412", "#c2410c", "#ea580c",
                "#d97706", "#b45309", "#f59e0b", "#fde047", "#fef3c7",
                "#1e293b", "#334155", "#64748b", "#93c5fd", "#3b82f6"
            ]

            f.write(f'  <g id="back" stroke="#000000" stroke-width="0.8" opacity="{op_back:.2f}">\n')
            for idx, (x, y) in enumerate(back):
                color = mosaic_palette[idx % len(mosaic_palette)]
                sz = max(4.0, w_back * 4.0)
                chunk.append(f'    <polygon class="d" points="{x:.3f},{y:.3f} {x+sz:.3f},{y+sz*1.5:.3f} {x-sz*0.8:.3f},{y+sz*1.2:.3f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write(f'  <g id="mid" stroke="#1c1917" stroke-width="0.6" opacity="{op_mid:.2f}">\n')
            for idx, (x, y) in enumerate(mid):
                color = mosaic_palette[(idx * 3) % len(mosaic_palette)]
                sz = max(3.0, w_mid * 3.0)
                chunk.append(f'    <polygon class="d" points="{x:.3f},{y:.3f} {x+sz*1.2:.3f},{y-sz*0.8:.3f} {x+sz*0.6:.3f},{y+sz*1.4:.3f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write(f'  <g id="front" stroke="#000" stroke-width="0.5" opacity="{op_front:.2f}">\n')
            for idx, (x, y) in enumerate(front):
                color = mosaic_palette[(idx * 7) % len(mosaic_palette)]
                sz = max(2.5, w_front * 2.5)
                chunk.append(f'    <polygon class="d" points="{x:.3f},{y:.3f} {x-sz*1.4:.3f},{y+sz:.3f} {x+sz:.3f},{y+sz*1.2:.3f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write('  <g id="windows" stroke="#451a03" stroke-width="0.5" opacity="0.95">\n')
            for idx, (x, y) in enumerate(windows):
                color = mosaic_palette[(idx * 2) % len(mosaic_palette)]
                sz = max(2.0, win_size * 2.2)
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{sz:.2f}" height="{sz*1.3:.2f}" fill="{color}" transform="rotate({(idx*37)%60-30} {x} {y})"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write('  <g id="stars" fill="#fffbeb" stroke="#000" stroke-width="0.4">\n')
            for idx, (x, y) in enumerate(stars):
                sz = max(1.5, star_r * 2.0)
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{sz:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

        elif style == "botanical":
            # ─── STYLE 2: ART NOUVEAU BOTANICAL WAVE & FILIGREE ───────────
            f.write('    <linearGradient id="nouveauBg" x1="0" y1="0" x2="0" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#082026"/>\n')
            f.write('      <stop offset="50%" stop-color="#0f3d48"/>\n')
            f.write('      <stop offset="100%" stop-color="#06181d"/>\n')
            f.write('    </linearGradient>\n')
            f.write('  </defs>\n')
            f.write(f'  <rect x="0" y="0" width="{CANVAS_W}" height="{CANVAS_H}" fill="url(#nouveauBg)"/>\n')

            # Ornate Art Nouveau background frame & arch
            f.write('  <g stroke="#f5ecd5" stroke-width="2.5" fill="none" opacity="0.45">\n')
            f.write(f'    <rect x="80" y="80" width="{CANVAS_W-160}" height="{CANVAS_H-160}" rx="30"/>\n')
            f.write(f'    <circle cx="{CANVAS_W/2}" cy="700" r="500"/>\n')
            f.write(f'    <circle cx="{CANVAS_W/2}" cy="700" r="420" stroke-dasharray="8 6"/>\n')
            f.write(f'    <circle cx="{CANVAS_W/2}" cy="700" r="340"/>\n')
            f.write(f'    <path d="M 200 1800 C 400 1200, 700 800, {CANVAS_W/2} 600 C 1300 800, 1600 1200, 1800 1800" stroke-width="3"/>\n')
            f.write('  </g>\n')

            nouveau_colors = ["#12434f", "#1b5a69", "#297789", "#439aa8", "#8ec5ce", "#f7f1e3", "#ecdcb9", "#cbb389"]

            f.write(f'  <g id="back" stroke="#082026" stroke-width="0.8" opacity="{op_back:.2f}">\n')
            for idx, (x, y) in enumerate(back):
                color = nouveau_colors[idx % len(nouveau_colors)]
                r = max(2.5, star_r * 3.5)
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{r:.2f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write(f'  <g id="mid" stroke="#0e3843" stroke-width="0.7" opacity="{op_mid:.2f}">\n')
            for idx, (x, y) in enumerate(mid):
                color = nouveau_colors[(idx * 2) % len(nouveau_colors)]
                sz = max(3.0, w_mid * 2.5)
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{sz*1.8:.2f}" height="{sz:.2f}" rx="{sz/2:.2f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write(f'  <g id="front" stroke="#082026" stroke-width="0.6" opacity="{op_front:.2f}">\n')
            for idx, (x, y) in enumerate(front):
                color = nouveau_colors[(idx * 5) % len(nouveau_colors)]
                r = max(2.0, star_r * 2.2)
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{r:.2f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write('  <g id="windows" fill="#f7f1e3" stroke="#12434f" stroke-width="0.5" opacity="0.95">\n')
            for idx, (x, y) in enumerate(windows):
                sz = max(2.0, win_size * 2.5)
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{sz:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            f.write('  <g id="stars" fill="#ecdcb9">\n')
            for (x, y) in stars:
                r = max(1.2, star_r * 1.5)
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{r:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

        elif style == "isometric":
            # ─── STYLE 3: 2.5D ISOMETRIC URBAN CITY COMPLEX (UPGRADED) ────
            f.write('    <linearGradient id="isoGrass" x1="0" y1="0" x2="1" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#14532d"/>\n')
            f.write('      <stop offset="45%" stop-color="#166534"/>\n')
            f.write('      <stop offset="100%" stop-color="#0f3f22"/>\n')
            f.write('    </linearGradient>\n')
            f.write('    <linearGradient id="isoRoad" x1="0" y1="0" x2="1" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#334155"/>\n')
            f.write('      <stop offset="100%" stop-color="#1e293b"/>\n')
            f.write('    </linearGradient>\n')
            f.write('  </defs>\n')
            f.write(f'  <rect x="0" y="0" width="{CANVAS_W}" height="{CANVAS_H}" fill="url(#isoGrass)"/>\n')

            # 1. Isometric Ground Grid & Plaza Paver Stones
            f.write('  <g stroke="#1e3a2b" stroke-width="1" opacity="0.4" fill="none">\n')
            for gy in range(-400, 2600, 200):
                f.write(f'    <line x1="-200" y1="{gy}" x2="2200" y2="{gy + 1386}"/>\n')
                f.write(f'    <line x1="2200" y1="{gy}" x2="-200" y2="{gy + 1386}"/>\n')
            f.write('  </g>\n')

            # 2. Main Isometric Avenues & Cross Streets (along 30° and 150° axes)
            # 30 deg axis: dx = cos(30°)=0.866, dy = sin(30°)=0.5
            # 150 deg axis: dx = -cos(30°)=-0.866, dy = sin(30°)=0.5
            f.write('  <g stroke="url(#isoRoad)" stroke-width="70" fill="none" stroke-linecap="round">\n')
            f.write('    <line x1="-300" y1="500" x2="2300" y2="2001"/>\n')
            f.write('    <line x1="-300" y1="1200" x2="2300" y2="2701"/>\n')
            f.write('    <line x1="2300" y1="500" x2="-300" y2="2001"/>\n')
            f.write('  </g>\n')
            # Road curbs
            f.write('  <g stroke="#64748b" stroke-width="2" fill="none">\n')
            f.write('    <line x1="-300" y1="465" x2="2300" y2="1966"/>\n')
            f.write('    <line x1="-300" y1="535" x2="2300" y2="2036"/>\n')
            f.write('    <line x1="-300" y1="1165" x2="2300" y2="2666"/>\n')
            f.write('    <line x1="-300" y1="1235" x2="2300" y2="2736"/>\n')
            f.write('    <line x1="2300" y1="465" x2="-300" y2="1966"/>\n')
            f.write('    <line x1="2300" y1="535" x2="-300" y2="2036"/>\n')
            f.write('  </g>\n')
            # Center lane dash markings
            f.write('  <g stroke="#f8fafc" stroke-width="2.5" stroke-dasharray="24 16" fill="none" opacity="0.85">\n')
            f.write('    <line x1="-300" y1="500" x2="2300" y2="2001"/>\n')
            f.write('    <line x1="-300" y1="1200" x2="2300" y2="2701"/>\n')
            f.write('    <line x1="2300" y1="500" x2="-300" y2="2001"/>\n')
            f.write('  </g>\n')

            # 3. Procedural Isometric Residential & Commercial Tower Complexes (9 complexes)
            # Defined by: (front_roof_x, front_roof_y, length_right, height_down, depth_left)
            iso_complexes = [
                # (cx, cy, blen, bh, bdepth) - ordered back-to-front for proper depth sorting
                (1000, 320, 340, 240, 180),
                (450, 420, 320, 220, 160),
                (1550, 440, 320, 250, 170),
                (950, 800, 360, 270, 200),
                (350, 880, 340, 260, 180),
                (1600, 920, 350, 260, 190),
                (1050, 1350, 380, 280, 200),
                (400, 1420, 350, 270, 190),
                (1650, 1460, 360, 280, 200),
            ]

            f.write('  <!-- Procedural 2.5D Isometric Buildings -->\n')
            for cx, cy, blen, bh, bdepth in iso_complexes:
                dx_r = blen * 0.866
                dy_r = blen * 0.500
                dx_l = bdepth * 0.866
                dy_l = bdepth * 0.500

                # 1. Left Shadow Wall (facing -150 deg, shaded)
                f.write(f'  <polygon points="{cx:.1f},{cy:.1f} {cx-dx_l:.1f},{cy-dy_l:.1f} {cx-dx_l:.1f},{cy-dy_l+bh:.1f} {cx:.1f},{cy+bh:.1f}" fill="#475569" stroke="#1e293b" stroke-width="1.2"/>\n')
                # 2. Right Sunlit Wall (facing +30 deg, sunlit)
                f.write(f'  <polygon points="{cx:.1f},{cy:.1f} {cx+dx_r:.1f},{cy-dy_r:.1f} {cx+dx_r:.1f},{cy-dy_r+bh:.1f} {cx:.1f},{cy+bh:.1f}" fill="#94a3b8" stroke="#334155" stroke-width="1.2"/>\n')
                # 3. Top Roof Rhombus (facing sky, brightest)
                f.write(f'  <polygon points="{cx:.1f},{cy:.1f} {cx+dx_r:.1f},{cy-dy_r:.1f} {cx+dx_r-dx_l:.1f},{cy-dy_r-dy_l:.1f} {cx-dx_l:.1f},{cy-dy_l:.1f}" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1.2"/>\n')
                # 4. Rooftop Mechanical Penthouse / Elevator Shaft
                pw_r, pw_l, ph = blen * 0.35, bdepth * 0.35, 40.0
                pdx_r, pdy_r = pw_r * 0.866, pw_r * 0.5
                pdx_l, pdy_l = pw_l * 0.866, pw_l * 0.5
                pcx = cx + (dx_r - dx_l) * 0.35
                pcy = cy - (dy_r + dy_l) * 0.35
                f.write(f'  <polygon points="{pcx:.1f},{pcy:.1f} {pcx-pdx_l:.1f},{pcy-pdy_l:.1f} {pcx-pdx_l:.1f},{pcy-pdy_l-ph:.1f} {pcx:.1f},{pcy-ph:.1f}" fill="#334155"/>\n')
                f.write(f'  <polygon points="{pcx:.1f},{pcy:.1f} {pcx+pdx_r:.1f},{pcy-pdy_r:.1f} {pcx+pdx_r:.1f},{pcy-pdy_r-ph:.1f} {pcx:.1f},{pcy-ph:.1f}" fill="#64748b"/>\n')
                f.write(f'  <polygon points="{pcx:.1f},{pcy-ph:.1f} {pcx+pdx_r:.1f},{pcy-pdy_r-ph:.1f} {pcx+pdx_r-pdx_l:.1f},{pcy-pdy_r-pdy_l-ph:.1f} {pcx-pdx_l:.1f},{pcy-pdy_l-ph:.1f}" fill="#cbd5e1"/>\n')

            # 4. Stego Data Elements Embedded as Aligned Isometric Facade Windows
            total_elements = len(coords)
            f.write('  <g id="iso-stego-elements">\n')
            for i, (orig_x, orig_y) in enumerate(coords):
                b_idx = i % len(iso_complexes)
                cx, cy, blen, bh, bdepth = iso_complexes[b_idx]

                # Distribute between right sunlit facade (65%) and left shadow facade (35%)
                on_right = ((i // len(iso_complexes)) % 3) != 0

                if on_right:
                    cols = max(4, int(blen / 38))
                    rows = max(3, int(bh / 36))
                    slot = (i // len(iso_complexes)) % (cols * rows)
                    col = slot % cols
                    row = slot // cols

                    # Isometric projection on right facade: dx = +0.866, dy = -0.5, down = +row*dy
                    fx = cx + 25 + col * 32 * 0.866
                    fy = cy + 20 - col * 32 * 0.500 + row * 28

                    ww = max(8.0, 14.0 * (1.0 if total_elements < 5000 else 0.75))
                    wh = max(10.0, 16.0 * (1.0 if total_elements < 5000 else 0.75))
                    w_dx = ww * 0.866
                    w_dy = ww * 0.500

                    # TODO(M1): Remove non-standard x/y on <polygon> once isometric window geometry encodes payload directly without distorting facade layout.
                    chunk.append(f'    <polygon class="d" points="{fx:.1f},{fy:.1f} {fx+w_dx:.1f},{fy-w_dy:.1f} {fx+w_dx:.1f},{fy-w_dy+wh:.1f} {fx:.1f},{fy+wh:.1f}" x="{orig_x:.3f}" y="{orig_y:.3f}" fill="#38bdf8" stroke="#0284c7" stroke-width="0.8"/>\n')
                else:
                    cols = max(3, int(bdepth / 38))
                    rows = max(3, int(bh / 36))
                    slot = (i // len(iso_complexes)) % (cols * rows)
                    col = slot % cols
                    row = slot // cols

                    # Isometric projection on left facade: dx = -0.866, dy = -0.5, down = +row*dy
                    fx = cx - 25 - col * 32 * 0.866
                    fy = cy + 20 - col * 32 * 0.500 + row * 28

                    ww = max(8.0, 14.0 * (1.0 if total_elements < 5000 else 0.75))
                    wh = max(10.0, 16.0 * (1.0 if total_elements < 5000 else 0.75))
                    w_dx = ww * 0.866
                    w_dy = ww * 0.500

                    chunk.append(f'    <polygon class="d" points="{fx:.1f},{fy:.1f} {fx-w_dx:.1f},{fy-w_dy:.1f} {fx-w_dx:.1f},{fy-w_dy+wh:.1f} {fx:.1f},{fy+wh:.1f}" x="{orig_x:.3f}" y="{orig_y:.3f}" fill="#67e8f9" stroke="#0e7490" stroke-width="0.8"/>\n')

                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # 5. Isometric Landscaping Trees & Urban Foliage
            iso_trees = [
                (180, 280), (320, 360), (750, 480), (1350, 480), (1850, 520),
                (200, 720), (700, 920), (1300, 960), (1900, 1020),
                (180, 1260), (750, 1480), (1350, 1520), (1850, 1580),
                (220, 1800), (800, 1900), (1400, 1950)
            ]
            f.write('  <!-- Isometric Trees & Plaza Foliage -->\n')
            f.write('  <g stroke="#052e16" stroke-width="0.8">\n')
            for tx, ty in iso_trees:
                # Cast shadow on ground (isometric ellipse)
                f.write(f'    <ellipse cx="{tx+6}" cy="{ty+8}" rx="18" ry="9" fill="#052e16" opacity="0.35"/>\n')
                # Tree trunk
                f.write(f'    <rect x="{tx-3}" y="{ty-6}" width="6" height="16" fill="#78350f"/>\n')
                # Isometric layered canopy
                f.write(f'    <circle cx="{tx}" cy="{ty-14}" r="17" fill="#15803d"/>\n')
                f.write(f'    <circle cx="{tx+3}" cy="{ty-18}" r="12" fill="#22c55e" opacity="0.85"/>\n')
                f.write(f'    <circle cx="{tx-3}" cy="{ty-20}" r="7" fill="#86efac" opacity="0.6"/>\n')
            f.write('  </g>\n')

        else:
            # ─── STYLE 4: DUSK CITY SKYLINE & ARCHITECTURE (UPGRADED) ───────
            f.write('    <!-- Sunset / Dusk Sky Gradient -->\n')
            f.write('    <linearGradient id="skyGradient" x1="0" y1="0" x2="0" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#0b0819"/>\n')
            f.write('      <stop offset="35%" stop-color="#1e1035"/>\n')
            f.write('      <stop offset="55%" stop-color="#4a1538"/>\n')
            f.write('      <stop offset="72%" stop-color="#8b253b"/>\n')
            f.write('      <stop offset="85%" stop-color="#c84d32"/>\n')
            f.write('      <stop offset="94%" stop-color="#f59e0b"/>\n')
            f.write('      <stop offset="100%" stop-color="#fef08a"/>\n')
            f.write('    </linearGradient>\n')
            f.write('    <radialGradient id="sunGlow" cx="0.5" cy="0.5" r="0.5">\n')
            f.write('      <stop offset="0%" stop-color="#ffd76b" stop-opacity="0.95"/>\n')
            f.write('      <stop offset="40%" stop-color="#f59e0b" stop-opacity="0.45"/>\n')
            f.write('      <stop offset="100%" stop-color="#f59e0b" stop-opacity="0"/>\n')
            f.write('    </radialGradient>\n')
            f.write('    <linearGradient id="waterGrad" x1="0" y1="0" x2="0" y2="1">\n')
            f.write('      <stop offset="0%" stop-color="#11071f"/>\n')
            f.write('      <stop offset="40%" stop-color="#090310"/>\n')
            f.write('      <stop offset="100%" stop-color="#030106"/>\n')
            f.write('    </linearGradient>\n')
            f.write('  </defs>\n')
            # 1. Canvas Background Sky & Radiant Sun
            f.write(f'  <rect x="0" y="0" width="{CANVAS_W}" height="{CANVAS_H}" fill="url(#skyGradient)"/>\n')
            f.write('  <circle cx="1400" cy="1150" r="500" fill="url(#sunGlow)"/>\n')
            f.write('  <circle cx="1400" cy="1150" r="135" fill="#fef08a"/>\n')

            # 2. Permanent Procedural Skyline Silhouettes (Distant, Mid, Foreground)
            # Distant Layer (Deep Indigo Silhouettes)
            f.write('  <!-- Distant Skyline Silhouettes -->\n')
            f.write('  <g fill="#25163e" opacity="0.75">\n')
            distant_skyscrapers = [
                (40, 720, 90), (150, 640, 80), (250, 780, 110), (380, 580, 95), (490, 750, 85),
                (600, 660, 105), (730, 540, 100), (850, 710, 90), (960, 620, 115), (1100, 750, 95),
                (1220, 560, 105), (1350, 680, 85), (1460, 720, 100), (1580, 610, 110), (1710, 730, 90),
                (1820, 650, 105), (1940, 740, 80)
            ]
            for bx, by, bw in distant_skyscrapers:
                f.write(f'    <rect x="{bx}" y="{by}" width="{bw}" height="{CANVAS_H - by}"/>\n')
                # Communication spire
                f.write(f'    <line x1="{bx + bw/2:.1f}" y1="{by}" x2="{bx + bw/2:.1f}" y2="{by - 60}" stroke="#25163e" stroke-width="2.5"/>\n')
            f.write('  </g>\n')

            # Midground Layer (Dense Downtown Silhouette Cluster)
            f.write('  <!-- Midground Skyline Silhouettes -->\n')
            f.write('  <g fill="#170c29" opacity="0.9">\n')
            mid_skyscrapers = [
                (0, 900, 120), (140, 820, 110), (270, 960, 130), (420, 840, 120), (560, 920, 140),
                (720, 790, 130), (870, 880, 120), (1010, 810, 135), (1160, 940, 115), (1290, 830, 130),
                (1440, 890, 125), (1580, 820, 135), (1730, 910, 130), (1880, 850, 120)
            ]
            for bx, by, bw in mid_skyscrapers:
                f.write(f'    <rect x="{bx}" y="{by}" width="{bw}" height="{CANVAS_H - by}"/>\n')
                # Art deco stepped top
                f.write(f'    <rect x="{bx + 15}" y="{by - 25}" width="{bw - 30}" height="25"/>\n')
                f.write(f'    <line x1="{bx + bw/2:.1f}" y1="{by - 25}" x2="{bx + bw/2:.1f}" y2="{by - 80}" stroke="#170c29" stroke-width="3"/>\n')
            f.write('  </g>\n')

            # 3. Dynamic Stego Data Elements (Back, Mid, Front Towers, Illuminated Windows, Stars)
            # Dynamic width computation ensuring high visibility across small and large payloads
            if n > 10000:
                scale = max(0.12, math.sqrt(10000.0 / n))
                bldg_w_back = max(8.0, 24.0 * scale)
                bldg_w_mid  = max(10.0, 32.0 * scale)
                bldg_w_front = max(14.0, 42.0 * scale)
                stego_win_sz = max(2.5, 6.0 * scale)
                stego_star_r = max(1.5, 3.0 * scale)
            else:
                bldg_w_back = max(18.0, min(36.0, 1800.0 / max(1, len(back))))
                bldg_w_mid  = max(22.0, min(48.0, 2400.0 / max(1, len(mid))))
                bldg_w_front = max(28.0, min(64.0, 2800.0 / max(1, len(front))))
                stego_win_sz = 8.0
                stego_star_r = 3.2

            # Stego Back Towers
            f.write(f'  <g id="back" fill="#3b2257" stroke="#4c2c70" stroke-width="0.8" opacity="0.85">\n')
            for (x, y) in back:
                h = max(CANVAS_H - y, 20.0)
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{bldg_w_back:.2f}" height="{h:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # Stego Mid Towers
            f.write(f'  <g id="mid" fill="#201138" stroke="#301b52" stroke-width="0.8" opacity="0.95">\n')
            for (x, y) in mid:
                h = max(CANVAS_H - y, 20.0)
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{bldg_w_mid:.2f}" height="{h:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # Stego Front Towers
            f.write(f'  <g id="front" fill="#0c0517" stroke="#1c0c33" stroke-width="1.0" opacity="1.0">\n')
            for (x, y) in front:
                h = max(CANVAS_H - y, 20.0)
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{bldg_w_front:.2f}" height="{h:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # Stego Glowing Windows (Illuminating the cityscape)
            window_palette = ["#fef08a", "#fde047", "#fed7aa", "#67e8f9", "#ffffff"]
            f.write('  <g id="windows" opacity="0.95">\n')
            for idx, (x, y) in enumerate(windows):
                color = window_palette[idx % len(window_palette)]
                chunk.append(f'    <rect class="d" x="{x:.3f}" y="{y:.3f}" width="{stego_win_sz:.2f}" height="{stego_win_sz:.2f}" fill="{color}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # Stego Stars (Twinkling in upper dusk sky)
            f.write('  <g id="stars" fill="#fef9c3">\n')
            for (x, y) in stars:
                chunk.append(f'    <circle class="d" cx="{x:.3f}" cy="{y:.3f}" r="{stego_star_r:.2f}"/>\n')
                if len(chunk) >= 50000: _flush()
            _flush()
            f.write('  </g>\n')

            # 4. Urban Waterfront Baseline & Reflections
            f.write(f'  <!-- Waterfront Harbor Baseline -->\n')
            f.write(f'  <rect x="0" y="1930" width="{CANVAS_W}" height="70" fill="url(#waterGrad)"/>\n')
            f.write(f'  <line x1="0" y1="1930" x2="{CANVAS_W}" y2="1930" stroke="#f59e0b" stroke-width="2" opacity="0.45"/>\n')

        f.write('</svg>\n')

    import os
    size = os.path.getsize(filename)
    print(f"SVG written       : {filename}  ({size:,} bytes = {size/1024/1024:.2f} MB)")


# ─────────────────────────────────────────────────────────────────────────────
# Decoding
# ─────────────────────────────────────────────────────────────────────────────
_ELEM_RE  = re.compile(r'<(rect|circle|path|polygon)\s[^>]*?class="d"[^>]*?/>')
_YATTR_RE = re.compile(r'\b(y|cy)="([\d.]+)"')
_BPC_RE   = re.compile(r'data-bits-per-coord="(\d+)"')


def decode_svg(filename: str) -> bytes:
    """
    Recover embedded token bytes from SVG or gzipped SVGZ.
    Supports single/dual mode and element/path packing seamlessly.
    """
    bitspercoord = 8
    val_mod = 256
    mode = "single"
    packing = "element"
    values = []

    with open(filename, "rb") as raw_f:
        magic = raw_f.read(2)
    opener = gzip.open if magic == b"\x1f\x8b" else open

    with opener(filename, "rt", encoding="utf-8") as f:
        for line in f:
            if 'data-bits-per-coord="' in line:
                try:
                    idx = line.find('data-bits-per-coord="') + len('data-bits-per-coord="')
                    end_idx = line.find('"', idx)
                    bitspercoord = int(line[idx:end_idx])
                    val_mod = 1 << bitspercoord
                except Exception:
                    pass
                if 'data-mode="' in line:
                    try:
                        m_idx = line.find('data-mode="') + len('data-mode="')
                        mode = line[m_idx: line.find('"', m_idx)]
                    except Exception:
                        pass
                if 'data-packing="' in line:
                    try:
                        p_idx = line.find('data-packing="') + len('data-packing="')
                        packing = line[p_idx: line.find('"', p_idx)]
                    except Exception:
                        pass

            if 'class="d"' in line:
                if packing == "path" or '<path ' in line:
                    pairs = re.findall(r'([\d.]+),([\d.]+)', line)
                    for x_str, y_str in pairs:
                        if mode == "dual":
                            values.append(int(x_str.split('.', 1)[0]) % val_mod)
                            values.append(int(y_str.split('.', 1)[0]) % val_mod)
                        else:
                            values.append(int(y_str.split('.', 1)[0]) % val_mod)
                else:
                    if mode == "dual":
                        x_str = None
                        y_str = None
                        if ' x="' in line:
                            x_str = line.split(' x="', 1)[1].split('"', 1)[0]
                        elif ' cx="' in line:
                            x_str = line.split(' cx="', 1)[1].split('"', 1)[0]

                        if ' y="' in line:
                            y_str = line.split(' y="', 1)[1].split('"', 1)[0]
                        elif ' cy="' in line:
                            y_str = line.split(' cy="', 1)[1].split('"', 1)[0]

                        if x_str is None and y_str is None and ' points="' in line:
                            pts_str = line.split(' points="', 1)[1].split('"', 1)[0].strip()
                            first_pt = pts_str.split(' ', 1)[0]
                            if ',' in first_pt:
                                x_str, y_str = first_pt.split(',', 1)

                        if x_str is not None and y_str is not None:
                            try:
                                values.append(int(x_str.split('.', 1)[0]) % val_mod)
                                values.append(int(y_str.split('.', 1)[0]) % val_mod)
                            except ValueError:
                                continue
                    else:
                        if ' y="' in line:
                            val_str = line.split(' y="', 1)[1].split('"', 1)[0]
                        elif ' cy="' in line:
                            val_str = line.split(' cy="', 1)[1].split('"', 1)[0]
                        elif ' points="' in line:
                            pts_str = line.split(' points="', 1)[1].split('"', 1)[0].strip()
                            first_pt = pts_str.split(' ', 1)[0]
                            if ',' not in first_pt:
                                continue
                            val_str = first_pt.split(',', 1)[1]
                        else:
                            continue
                        try:
                            values.append(int(val_str.split('.', 1)[0]) % val_mod)
                        except ValueError:
                            continue

    if not values:
        raise ValueError("No data-carrying elements found in SVG — is this a valid stego SVG?")

    if bitspercoord == 8:
        if len(values) < HEADER_LEN:
            raise ValueError(
                f"SVG payload is truncated: need {HEADER_LEN} bytes for the length header, "
                f"got {len(values)} elements total."
            )

        header_bytes = bytes(values[:HEADER_LEN])
        token_len = struct.unpack(">I", header_bytes)[0]

        total_required = HEADER_LEN + token_len
        if len(values) < total_required:
            raise ValueError(
                f"SVG payload is truncated: header declares {token_len} bytes "
                f"({total_required} bytes needed including header), "
                f"but only {len(values)} elements are available."
            )

        token = bytes(values[HEADER_LEN:total_required])
    else:
        bits = "".join(f"{v:0{bitspercoord}b}" for v in values)
        header_bits = HEADER_LEN * 8
        if len(bits) < header_bits:
            raise ValueError(
                f"SVG payload is truncated: need {header_bits} bits for length header, "
                f"got {len(bits)} bits total."
            )

        header_byte_string = bits[:header_bits]
        token_len = int(header_byte_string, 2)

        total_payload_bits = header_bits + token_len * 8
        if len(bits) < total_payload_bits:
            raise ValueError(
                f"SVG payload is truncated: header declares {token_len} bytes "
                f"({total_payload_bits} bits needed including header), "
                f"but only {len(bits)} bits are available."
            )

        token_bits = bits[header_bits: total_payload_bits]
        token = bytes(
            int(token_bits[i: i + 8], 2)
            for i in range(0, len(token_bits), 8)
        )

    logger.debug("decode_svg: extracted %d-byte token from %d elements", len(token), len(values))
    return token


# ─────────────────────────────────────────────────────────────────────────────
# High-level API (used by UI and decoder)
# ─────────────────────────────────────────────────────────────────────────────
def encode_to_svg(token: bytes,
                  encryptionkey: str,
                  filename: str,
                  bitspercoord: int = 8,
                  style: str = "skyline",
                  mode: str = "single",
                  packing: str = "element",
                  compress_svgz: bool = False) -> None:
    """
    End-to-end encode: embed `token` into a category-themed SVG (or gzipped .svgz) and write it to disk.
    """
    coords = generate_scenery(encryptionkey, token, bitspercoord, mode=mode)
    if compress_svgz or filename.lower().endswith(".svgz"):
        tmp_svg = filename + ".tmp.svg"
        write_svg(coords, tmp_svg, bitspercoord, style=style, mode=mode, packing=packing)
        with open(tmp_svg, "rb") as f_in, gzip.open(filename, "wb", compresslevel=6) as f_out:
            f_out.writelines(f_in)
        import os
        os.remove(tmp_svg)
    else:
        write_svg(coords, filename, bitspercoord, style=style, mode=mode, packing=packing)


def decode_from_svg(filename: str) -> bytes:
    """
    End-to-end decode: extract and return the raw token bytes from `filename`.
    """
    return decode_svg(filename)


# ─────────────────────────────────────────────────────────────────────────────
# Standalone driver (for quick manual testing)
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import os
    import sys

    encryptionkey = "REPLACE_WITH_YOUR_KEY"

    # Replace this with real bytes from your encryption engine.
    # e.g. ciphertext = b"\x9a\xf3\x12\x00\x7c…"
    ciphertext = None

    if ciphertext is None:
        print("[skyline_gen] No ciphertext provided.")
        print("[skyline_gen] Set `ciphertext = <bytes>` and re-run.")
        sys.exit(0)

    encode_to_svg(ciphertext, encryptionkey, "skyline.svg")
    print(f"[skyline_gen] Wrote skyline.svg ({os.path.getsize('skyline.svg'):,} bytes)")

    # Round-trip sanity check
    recovered_token = decode_from_svg("skyline.svg")
    ok = recovered_token == ciphertext
    print(f"[skyline_gen] Round-trip token OK: {ok}")