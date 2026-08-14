import re
from core_engine.vector_engine import generate_scenery

def get_reference_coords(encryption_key, required_bits, bits_per_coord=8):
    """
    Generate the same reference coordinates as the encoder.
    Uses required_bits to stay in sync.
    """
    # Generate dummy bytes of the right length to drive scenery
    dummy_ciphertext = bytes(required_bits // 8)
    return generate_scenery(encryption_key, dummy_ciphertext, bits_per_coord)

def extract_data(svg_path, encryption_key, required_bits, bits_per_coord=8):
    """
    Extract embedded ciphertext from the SVG using reference coordinates.
    """
    with open(svg_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Grab all floating point values from SVG (formatted with 2–4 decimals)
    found_values = [float(m.group(1)) for m in re.finditer(r'(\d+\.\d{2,4})', content)]

    # Generate reference coordinates identical to encoder
    clean_list = get_reference_coords(encryption_key, required_bits, bits_per_coord)

    print(f"--- SYNC CHECK ---")
    print(f"Found in SVG: {len(found_values)} | Reference Generated: {len(clean_list)}")
    print(f"SVG capacity (bits): {len(clean_list) * bits_per_coord}")
    print(f"Ciphertext extracted (bits): {len(found_values) * bits_per_coord}")

    binary_string = ""
    limit = min(len(found_values), len(clean_list))

    # Compare coordinate values to reconstruct bits
    for i in range(limit):
        if found_values[i] > (clean_list[i] + 0.00005):
            binary_string += "1"
        else:
            binary_string += "0"

    # Trim to full bytes
    byte_len = (len(binary_string) // 8) * 8
    binary_string = binary_string[:byte_len]

    byte_array = bytearray()
    for i in range(0, len(binary_string), 8):
        byte_array.append(int(binary_string[i:i+8], 2))

    extracted = bytes(byte_array)
    print(f"DEBUG: Successfully extracted {len(extracted)} bytes from SVG vectors.")
    return extracted
