import os
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from nicegui import ui, app
from security_module.crypt_module import encrypt_data, decrypt_data
from decoder_module.decoder import extract_data
from core_engine.vector_engine import generate_scenery, write_svg
import traceback

encoder_storage = {"bytes": None}
uploaded_svg_data = {"bytes": None}
required_bits = 0  # global tracker

def main():
    ui.add_head_html('<style>body { background-image: url("/static/background.png"); background-size: cover; background-attachment: fixed; }</style>')

    with ui.column().classes('w-full items-center justify-center p-6'):
        ui.label('StegoVector - Secure Steganography').classes('text-white text-4xl font-bold mb-8')

        # --- ENCODER CARD ---
        with ui.card().classes('w-full max-w-lg bg-white/20 p-6 rounded-2xl mb-8'):
            ui.label('Stego-Encoder').classes('text-white text-xl font-bold mb-4')

            async def handle_upload(e):
                encoder_storage["bytes"] = await e.file.read()
                ui.notify("File loaded!", type='positive')

            ui.upload(label="Upload File", on_upload=handle_upload).classes('w-full')
            custom_key = ui.input(label='Optional: Secret Key').classes('w-full')
            
            async def run_encryption():
                global required_bits
                if encoder_storage["bytes"] is None:
                    return

                key_str = custom_key.value if custom_key.value else "default_secret"

                # Encrypt the file
                encrypted = encrypt_data(encoder_storage["bytes"], key_str)
                ciphertext_bits = len(encrypted) * 8
                required_bits = ciphertext_bits

                # Generate scenery with actual ciphertext
                coords = generate_scenery(key_str, encrypted, bits_per_coord=8)
                write_svg(coords, "secure_art.svg")

                svg_capacity_bits = len(coords) * 8

                print(f"--- COUNTERS ---")
                print(f"Ciphertext size (bits): {ciphertext_bits}")
                print(f"Required bits: {required_bits}")
                print(f"SVG capacity (bits): {svg_capacity_bits}")

                if svg_capacity_bits < required_bits:
                    print("⚠️ Warning: Payload truncated. SVG too small to hold full ciphertext.")
                else:
                    print("✅ Full payload embedded successfully.")

                ui.download("secure_art.svg")
                ui.notify(f"Encrypted successfully! Key used: {key_str}", type='positive')

            ui.button('ENCRYPT & DOWNLOAD', on_click=run_encryption).classes('w-full')

        # --- DECODER CARD ---
        with ui.card().classes('w-full max-w-lg bg-white/20 p-6 rounded-2xl'):
            ui.label('Stego-Decoder').classes('text-white text-xl font-bold mb-4')

            async def handle_svg_upload(e):
                uploaded_svg_data["bytes"] = await e.file.read()
                with open("secure_art.svg", "wb") as f:
                    f.write(uploaded_svg_data["bytes"])
                ui.notify("SVG loaded!", type='positive')
            
            ui.upload(label="Upload Secure SVG", on_upload=handle_svg_upload).classes('w-full')
            key_input = ui.input(label='Enter Secret Key').classes('w-full')

            async def run_decryption():
                global required_bits
                if not uploaded_svg_data["bytes"]:
                    return
                try:
                    key_str = key_input.value

                    # Extract ciphertext bits from SVG
                    encrypted_data = extract_data("secure_art.svg", key_str, required_bits, bits_per_coord=8)
                    print(f"DEBUG: Attempting to decrypt {len(encrypted_data)} bytes")

                    # Decrypt and verify HMAC
                    decrypted = decrypt_data(encrypted_data, key_str)
                    with open("decrypted_file.txt", "wb") as f:
                        f.write(decrypted)

                    ui.download("decrypted_file.txt")
                    ui.notify("Success! File decrypted.", type='positive')

                except Exception as e:
                    traceback.print_exc()
                    ui.notify("Decryption failed. Check key or file match.", type='negative')

            ui.button('EXTRACT DATA', on_click=run_decryption).classes('w-full')

app.add_static_files('/static', 'static')
if __name__ in {"__main__", "__mp_main__"}:
    main()
    ui.run(port=8080)
