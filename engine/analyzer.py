"""
engine/analyzer.py
==================

Deep analysis of a stego SVG produced by `engine.vector_engine`.

Given a stego SVG file this script reports:

  • File & structural stats (size, element count, canvas dims)
  • Layer breakdown (back / mid / front / windows / stars)
  • Steganographic capacity (bits & bytes)
  • Occupancy — detects the cyclic period in the extracted bit stream
      to recover the true ciphertext length and padding ratio
  • Byte-value distribution (histogram, min/max, mean)
  • Shannon entropy of the recovered stream
      (≈ 8.0 for genuine encrypted/random data, lower for plaintext)
  • Coordinate spread across the 2000×2000 canvas
  • Hex preview of the first N recovered bytes
  • Optionally: dump the full recovered ciphertext to a .bin file

USAGE
-----
    python -m engine.analyzer path/to/stego.svg
    python -m engine.analyzer path/to/stego.svg --show-bytes 128
    python -m engine.analyzer path/to/stego.svg --dump recovered.bin
    python -m engine.analyzer path/to/stego.svg --json report.json

Python 3 standard library only.
"""

import argparse
import json
import math
import os
import re
import sys
from collections import Counter

# Configure stdout and stderr for Windows console UTF-8 support
if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
if hasattr(sys.stderr, 'reconfigure'):
    try:
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass


# ──────────────────────────────────────────────────────────────────────────
# Regexes matching the output of skyline_gen.write_svg
# ──────────────────────────────────────────────────────────────────────────
_BPC_RE          = re.compile(r'data-bits-per-coord="(\d+)"')
_COUNT_RE        = re.compile(r'data-count="(\d+)"')
_VIEWBOX_RE      = re.compile(r'viewBox="([\d.\s]+)"')
_GROUP_OPEN_RE   = re.compile(r'<g\s+id="(back|mid|front|windows|stars)"[^>]*>')
_GROUP_CLOSE_RE  = re.compile(r'</g>')
_DATA_ELEM_RE    = re.compile(r'<(rect|circle|polygon|path)\s[^>]*?class="d"[^>]*?/>')
_XY_RE           = re.compile(r'\b(x|y|cx|cy)="([\-\d.]+)"')


# ──────────────────────────────────────────────────────────────────────────
# SVG parsing
# ──────────────────────────────────────────────────────────────────────────
def parse_svg(svg_text):
    """
    Walk the SVG and pull out, in document order:
        elements = [(layer, x, y), …]

    Also returns bitspercoord and the declared element count from
    <metadata data-count=… data-bits-per-coord=…/>.
    """
    bitspercoord = 8
    declared_count = None
    viewbox = None
    elements = []
    layer_stack = []

    header_sample = svg_text[:4096]
    m = _BPC_RE.search(header_sample)
    if m:
        bitspercoord = int(m.group(1))

    m = _COUNT_RE.search(header_sample)
    if m:
        declared_count = int(m.group(1))

    m = _VIEWBOX_RE.search(header_sample)
    if m:
        viewbox = tuple(float(v) for v in m.group(1).split())

    for line in svg_text.splitlines():
        if '<g id="' in line:
            idx = line.find('<g id="') + len('<g id="')
            end = line.find('"', idx)
            if end != -1:
                layer_stack.append(line[idx:end])
        elif '</g>' in line and layer_stack:
            layer_stack.pop()

        if 'class="d"' in line:
            layer = layer_stack[-1] if layer_stack else "unknown"
            x = 0.0
            y = 0.0

            x_idx = line.find(' x="')
            if x_idx != -1:
                end_x = line.find('"', x_idx + 4)
                if end_x != -1:
                    x = float(line[x_idx + 4 : end_x])
            else:
                cx_idx = line.find(' cx="')
                if cx_idx != -1:
                    end_cx = line.find('"', cx_idx + 5)
                    if end_cx != -1:
                        x = float(line[cx_idx + 5 : end_cx])

            y_idx = line.find(' y="')
            if y_idx != -1:
                end_y = line.find('"', y_idx + 4)
                if end_y != -1:
                    y = float(line[y_idx + 4 : end_y])
            else:
                cy_idx = line.find(' cy="')
                if cy_idx != -1:
                    end_cy = line.find('"', cy_idx + 5)
                    if end_cy != -1:
                        y = float(line[cy_idx + 5 : end_cy])

            if x_idx == -1 and y_idx == -1 and ' cx="' not in line and ' cy="' not in line and ' points="' in line:
                pts_idx = line.find(' points="') + len(' points="')
                pts_end = line.find('"', pts_idx)
                if pts_end != -1:
                    first_pt = line[pts_idx:pts_end].strip().split(' ', 1)[0]
                    if ',' in first_pt:
                        px_s, py_s = first_pt.split(',', 1)
                        x = float(px_s)
                        y = float(py_s)

            elements.append((layer, x, y))

    return {
        "bitspercoord": bitspercoord,
        "declared_count": declared_count,
        "viewbox": viewbox,
        "elements": elements,
    }


# ──────────────────────────────────────────────────────────────────────────
# Analysis helpers
# ──────────────────────────────────────────────────────────────────────────
def extract_values(elements, bitspercoord):
    """From each (layer, x, y) triple, compute the encoded value int(y) % 2**bpc."""
    mod = 1 << bitspercoord
    return [int(y) % mod for (_, _, y) in elements]


def bits_from_values(values, bitspercoord):
    return "".join(f"{v:0{bitspercoord}b}" for v in values)


def detect_payload_length_bits(bitstring, min_period=8):
    """
    embedbitsintocoords wraps a short payload cyclically to fill capacity.
    The shortest repeat period equals the original payload length in bits.

    Returns period_bits or None if no clean repeat found (payload filled
    capacity exactly).
    """
    n = len(bitstring)
    if n < 2 * min_period:
        return None
    # Only periods that divide n cleanly (last chunk always wraps to fill).
    # But padding wraps modularly, so check all periods p where the entire
    # tail equals bitstring[:tail_len] rotations.
    for p in range(min_period, n // 2 + 1):
        # Fast rejection using first repeat block
        if bitstring[:p] != bitstring[p : 2 * p]:
            continue
        # Full verification: every full window equal, and remainder equals prefix.
        ok = True
        i = p
        while i + p <= n:
            if bitstring[i : i + p] != bitstring[:p]:
                ok = False
                break
            i += p
        if ok and bitstring[i:] == bitstring[: n - i]:
            return p
    return None


def shannon_entropy(values, symbol_bits):
    """Shannon entropy in bits per symbol. Max = symbol_bits."""
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def chi_square_uniform(values, num_symbols):
    """Chi-square statistic vs uniform distribution over [0, num_symbols)."""
    if not values:
        return 0.0
    counts = Counter(values)
    expected = len(values) / num_symbols
    chi = 0.0
    for s in range(num_symbols):
        c = counts.get(s, 0)
        chi += (c - expected) ** 2 / expected
    return chi


def canvas_coverage(elements, viewbox):
    """Fraction of canvas quadrants that contain at least one element."""
    if not elements or not viewbox:
        return None
    _, _, w, h = viewbox
    grid = 8
    seen = set()
    for _, x, y in elements:
        gx = min(int(x / w * grid), grid - 1)
        gy = min(int(y / h * grid), grid - 1)
        seen.add((gx, gy))
    return len(seen) / (grid * grid)


# ──────────────────────────────────────────────────────────────────────────
# Report rendering
# ──────────────────────────────────────────────────────────────────────────
def human_bytes(n):
    for unit in ["B", "KB", "MB", "GB"]:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def hex_preview(byte_data, n):
    view = byte_data[:n]
    lines = []
    for i in range(0, len(view), 16):
        chunk = view[i : i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:08x}  {hex_part:<47}  |{ascii_part}|")
    return "\n".join(lines)


def analyze(svg_path, show_bytes=64, dump_path=None, json_path=None):
    file_size = os.path.getsize(svg_path)
    with open(svg_path, "r", encoding="utf-8") as f:
        svg_text = f.read()

    parsed = parse_svg(svg_text)
    elements     = parsed["elements"]
    bitspercoord = parsed["bitspercoord"]
    viewbox      = parsed["viewbox"]

    if not elements:
        print("[!] No data-carrying elements found. Is this really a "
              "skyline_gen.py SVG?", file=sys.stderr)
        return 1

    # ── Layer breakdown ──────────────────────────────────────────────
    layer_counts = Counter(layer for layer, _, _ in elements)

    # ── Value / bit extraction ───────────────────────────────────────
    values = extract_values(elements, bitspercoord)
    bitstring = bits_from_values(values, bitspercoord)

    # Payload occupancy: check for modern 4-byte length header or cyclic repetition
    wire_format_detected = False
    detected = False
    payload_byte_len = 0

    if len(bitstring) >= 32:
        declared_bytes = int(bitstring[:32], 2)
        declared_total_bits = (4 + declared_bytes) * 8
        if 0 < declared_total_bits <= len(bitstring):
            payload_bits = declared_total_bits
            payload_byte_len = declared_bytes
            payload_bytes = int(bitstring[32 : 32 + declared_bytes * 8], 2).to_bytes(
                declared_bytes, "big"
            ) if declared_bytes else b""
            detected = True
            wire_format_detected = True

    if not wire_format_detected:
        payload_bits = detect_payload_length_bits(bitstring)
        if payload_bits is None:
            payload_bits = len(bitstring)     # no repetition → payload fills capacity
            detected = False
        else:
            detected = True
        payload_byte_len = payload_bits // 8
        payload_bytes = int(bitstring[: payload_byte_len * 8], 2).to_bytes(
            payload_byte_len, "big"
        ) if payload_byte_len else b""

    padding_bits = len(bitstring) - payload_bits
    occupancy_pct = 100.0 * payload_bits / len(bitstring)

    # ── Statistical properties ───────────────────────────────────────
    mod = 1 << bitspercoord
    entropy = shannon_entropy(values, bitspercoord)
    chi = chi_square_uniform(values, mod)

    xs = [x for _, x, _ in elements]
    ys = [y for _, _, y in elements]
    coverage = canvas_coverage(elements, viewbox)

    # ── Print human report ───────────────────────────────────────────
    print("═" * 68)
    print(" SKYLINE SVG — DEEP STEGO ANALYSIS ".center(68, "═"))
    print("═" * 68)

    print(f"\n[FILE]")
    print(f"  Path                 : {svg_path}")
    print(f"  Size                 : {human_bytes(file_size)}  ({file_size:,} bytes)")
    if viewbox:
        print(f"  Canvas (viewBox)     : {viewbox[2]:g} × {viewbox[3]:g}")

    print(f"\n[STRUCTURE]")
    print(f"  Data-carrying elems  : {len(elements):,}")
    if parsed["declared_count"] is not None:
        match = "match" if parsed["declared_count"] == len(elements) else "MISMATCH"
        print(f"  Declared count       : {parsed['declared_count']:,}   [{match}]")
    print(f"  Bits per coord       : {bitspercoord}")
    for layer in ("back", "mid", "front", "windows", "stars"):
        c = layer_counts.get(layer, 0)
        pct = 100.0 * c / len(elements) if elements else 0
        print(f"    {layer:8s}           : {c:>7,}   ({pct:5.1f}%)")

    print(f"\n[CAPACITY]")
    cap_bits  = len(elements) * bitspercoord
    cap_bytes = cap_bits // 8
    print(f"  Total capacity       : {cap_bits:,} bits   ({cap_bytes:,} bytes,"
          f" {human_bytes(cap_bytes)})")
    print(f"  Guarantee (≥500 kb)  : {'PASS' if cap_bits >= 500_000 else 'FAIL'}")

    print(f"\n[OCCUPANCY]")
    if wire_format_detected:
        print(f"  Wire format          : Modern (4-byte length header)")
        print(f"  Embedded token size  : {payload_byte_len:,} bytes   ({payload_byte_len * 8:,} bits)")
        print(f"  Total payload bits   : {payload_bits:,} bits   (header + token)")
    elif detected:
        print(f"  Detected payload len : {payload_bits:,} bits   "
              f"({payload_byte_len:,} bytes)   ← cyclic period found")
    else:
        print(f"  Detected payload len : {payload_bits:,} bits   "
              f"(no cyclic repeat — payload fills capacity)")
    print(f"  Padding (wrap fill)  : {padding_bits:,} bits   "
          f"({100 - occupancy_pct:5.2f}% of capacity)")
    print(f"  Real occupancy       : {occupancy_pct:5.2f}% of capacity")

    print(f"\n[STATISTICS]  (over {len(values):,} extracted values, 0..{mod - 1})")
    print(f"  Shannon entropy      : {entropy:.4f} bits / symbol   "
          f"(max = {bitspercoord}.0000)")
    print(f"  Entropy ratio        : {100 * entropy / bitspercoord:5.2f}%   "
          f"→ {'looks random / encrypted' if entropy / bitspercoord > 0.98 else 'structured / low entropy'}")
    print(f"  Chi² vs uniform      : {chi:,.1f}   "
          f"(expected ≈ {mod - 1} for uniform)")
    if values:
        print(f"  Value min / max      : {min(values)} / {max(values)}")
        print(f"  Value mean           : {sum(values) / len(values):.2f}   "
              f"(uniform expected: {(mod - 1) / 2:.2f})")

    print(f"\n[COORD SPREAD]")
    print(f"  x range              : {min(xs):8.2f} .. {max(xs):8.2f}")
    print(f"  y range              : {min(ys):8.2f} .. {max(ys):8.2f}")
    if coverage is not None:
        print(f"  Canvas coverage      : {coverage * 100:5.1f}% of 8×8 grid cells")

    if show_bytes > 0 and payload_bytes:
        print(f"\n[PAYLOAD PREVIEW — first {min(show_bytes, len(payload_bytes))} bytes]")
        print(hex_preview(payload_bytes, show_bytes))

    print("\n" + "═" * 68)

    # ── Optional dumps ───────────────────────────────────────────────
    if dump_path and payload_bytes:
        with open(dump_path, "wb") as f:
            f.write(payload_bytes)
        print(f"[+] Wrote recovered payload → {dump_path}  "
              f"({len(payload_bytes):,} bytes)")

    if json_path:
        report = {
            "file": {"path": svg_path, "size_bytes": file_size},
            "canvas": {"viewbox": viewbox},
            "structure": {
                "elements": len(elements),
                "declared_count": parsed["declared_count"],
                "bitspercoord": bitspercoord,
                "layers": dict(layer_counts),
            },
            "capacity": {
                "bits": cap_bits,
                "bytes": cap_bytes,
                "meets_500k_guarantee": cap_bits >= 500_000,
            },
            "occupancy": {
                "detected_payload_bits": payload_bits,
                "detected_payload_bytes": payload_byte_len,
                "cyclic_period_detected": detected,
                "padding_bits": padding_bits,
                "real_occupancy_pct": occupancy_pct,
            },
            "statistics": {
                "shannon_entropy_bits": entropy,
                "entropy_max": float(bitspercoord),
                "chi_square_vs_uniform": chi,
                "value_min": min(values) if values else None,
                "value_max": max(values) if values else None,
                "value_mean": sum(values) / len(values) if values else None,
            },
            "coords": {
                "x_min": min(xs),
                "x_max": max(xs),
                "y_min": min(ys),
                "y_max": max(ys),
                "canvas_coverage_8x8": coverage,
            },
        }
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Wrote JSON report      → {json_path}")

    return 0


# ──────────────────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────────────────
def main():
    p = argparse.ArgumentParser(
        description="Deep analysis of skyline_gen.py stego SVGs."
    )
    p.add_argument("svg", help="Path to the SVG file to analyze.")
    p.add_argument("--show-bytes", type=int, default=64,
                   help="How many recovered bytes to hex-preview (default 64, "
                        "use 0 to skip).")
    p.add_argument("--dump", metavar="PATH",
                   help="Write the recovered payload bytes to PATH.")
    p.add_argument("--json", metavar="PATH",
                   help="Write a machine-readable JSON report to PATH.")
    args = p.parse_args()

    if not os.path.isfile(args.svg):
        print(f"[!] File not found: {args.svg}", file=sys.stderr)
        sys.exit(2)

    sys.exit(analyze(args.svg, args.show_bytes, args.dump, args.json))


if __name__ == "__main__":
    main()
