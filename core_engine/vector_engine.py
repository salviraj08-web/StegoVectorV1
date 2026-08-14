import hashlib
import random

def embed_bits_into_coords(binary_payload, bits_per_coord=8):
    """Map binary payload into coordinates, each carrying bits_per_coord bits."""
    coords = []
    for i in range(0, len(binary_payload), bits_per_coord):
        chunk = binary_payload[i:i+bits_per_coord]
        val = int(chunk, 2)
        # Spread across canvas
        x = (i // bits_per_coord) % 1000
        y = (val * random.uniform(0.8, 1.2)) % 1000
        coords.extend([x, y])
    return coords

def generate_scenery(encryption_key, ciphertext, bits_per_coord=8):
    """Generate scenery coordinates embedding actual ciphertext bits."""
    binary_payload = ''.join(format(byte, '08b') for byte in ciphertext)
    key_hash = int(hashlib.sha256(encryption_key.encode()).hexdigest(), 16)
    random.seed(key_hash)

    coords = embed_bits_into_coords(binary_payload, bits_per_coord)

    svg_capacity_bits = len(coords) * bits_per_coord
    print(f"--- COUNTERS ---")
    print(f"Ciphertext size (bits): {len(binary_payload)}")
    print(f"Required bits: {len(binary_payload)}")
    print(f"SVG capacity (bits): {svg_capacity_bits}")

    return coords

def write_svg(coords, filename):
    """Write SVG with embedded coordinates."""
    with open(filename, "w", encoding="utf-8") as f:
        f.write("<svg xmlns='http://www.w3.org/2000/svg' width='1000' height='1000'>\n")
        f.write("<rect width='100%' height='100%' fill='#b0e0e6'/>\n")
        f.write("<polyline points='")
        for i in range(0, len(coords), 2):
            f.write(f"{coords[i]:.2f},{coords[i+1]:.2f} ")
        f.write("' stroke='#0b3d2e' stroke-width='0.5' fill='none'/>\n</svg>")
