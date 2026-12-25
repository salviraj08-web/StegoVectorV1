"""
backend/api.py
==============

Lightweight FastAPI backend serving the StegoVector REST API:
  - POST /api/encode: Encrypts data (v2 ChaCha20-Poly1305 AEAD) and synthesizes stego vector SVG
  - POST /api/decode: Extracts and decrypts original data with filename + format detection
  - POST /api/inspect: Structural and Shannon entropy analysis of any SVG
  - GET  /api/theme: AI Theme Bifurcation recommendation based on payload size
  - Serves the compiled React frontend from frontend/dist
"""

import base64
import math
import os
import sys
import tempfile
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Ensure project root is in python path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from engine.vector_engine import encode_to_svg, decode_from_svg
from engine.crypt_module import encrypt_data, decrypt_data_with_meta
from engine.analyzer import parse_svg, extract_values, shannon_entropy
from backend.helpers import detect_file_info
from backend.service import get_ai_theme_recommendation, StegoService

app = FastAPI(title="StegoVector API", version="1.2")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "engine": "StegoVector-v1.2"}


COLOR_MAP = {"indigo": "#6366f1", "purple": "#8b5cf6", "teal": "#10b981", "amber": "#f59e0b"}



@app.get("/api/theme")
def get_theme_recommendation(size: int = 0):
    """Return AI theme bifurcation info based on payload byte length."""
    info = get_ai_theme_recommendation(size)
    elements_needed = math.ceil(((size + 48) * 8) / 8)
    return {
        "tier": info.tier,
        "name": info.name,
        "description": info.description,
        "elements_needed": elements_needed,
        "badge_color": COLOR_MAP.get(info.badge_color, "#6366f1"),
    }



import time
import socket
import uuid
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse

ENCODED_STORAGE = {}    # file_id -> {"path": str, "created_at": float}
DECRYPTED_STORAGE = {}  # file_id -> {"path": str, "filename": str, "created_at": float}


def cleanup_expired_files(max_age_seconds: int = 3600):
    """Evict files older than max_age_seconds from memory and disk."""
    now = time.time()
    for storage in (ENCODED_STORAGE, DECRYPTED_STORAGE):
        expired = [fid for fid, data in storage.items() if (now - data.get("created_at", 0)) > max_age_seconds]
        for fid in expired:
            entry = storage.pop(fid, None)
            if entry and os.path.exists(entry.get("path", "")):
                try:
                    os.remove(entry["path"])
                except Exception:
                    pass


def get_local_ip() -> str:
    """Detect local LAN/hotspot IP address of this machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('10.255.255.255', 1))
        ip = s.getsockname()[0]
    except Exception:
        ip = '127.0.0.1'
    finally:
        s.close()
    return ip


@app.get("/api/download_stego_svg/{file_id}")
def download_stego_svg(file_id: str):
    entry = ENCODED_STORAGE.get(file_id)
    file_path = entry["path"] if isinstance(entry, dict) else entry
    if not file_path or not os.path.exists(file_path):
        raise HTTPException(status_code=404, detail="Stego SVG file not found or expired.")
    is_svgz = file_path.lower().endswith(".svgz")
    dl_name = "secure_art.svgz" if is_svgz else "secure_art.svg"
    return FileResponse(file_path, filename=dl_name, media_type="image/svg+xml")


@app.get("/api/download_decrypted/{file_id}")
def download_decrypted_file(file_id: str):
    entry = DECRYPTED_STORAGE.get(file_id)
    if not entry or not os.path.exists(entry.get("path", "")):
        raise HTTPException(status_code=404, detail="Decrypted file not found or expired.")
    return FileResponse(
        entry["path"],
        filename=entry.get("filename", "decrypted_file.bin"),
        media_type="application/octet-stream"
    )


@app.get("/api/categories")
def get_vector_categories():
    """Return available artistic vector generators and metadata."""
    return [
        {
            "id": "mosaic",
            "name": "Geometric Low-Poly Mosaic & Triangular Facets",
            "tier": "Tier 1",
            "badge_color": "#d97706",
            "icon": "📐",
            "description": "Warm terracotta & ochre polygonal triangulation, geometric facet meshes, and vertex coordinate packing.",
        },
        {
            "id": "botanical",
            "name": "Art Nouveau Botanical Wave & Filigree",
            "tier": "Tier 2",
            "badge_color": "#0d9488",
            "icon": "🌿",
            "description": "Deep teal & ivory baroque floral swirls, ornate arch frames, and flowing botanical contour nodes.",
        },
        {
            "id": "isometric",
            "name": "2.5D Isometric Urban City Complex",
            "tier": "Tier 3",
            "badge_color": "#2563eb",
            "icon": "🏢",
            "description": "Isometric residential blocks, road grids, angled building facades, and stego-embedded window arrays.",
        },
        {
            "id": "skyline",
            "name": "Dusk City Skyline & Architecture",
            "tier": "Tier 4",
            "badge_color": "#7c3aed",
            "icon": "🏙️",
            "description": "Procedural skyscraper silhouettes, dusk gradient skies, and layered building window matrices.",
        },
    ]


MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB


@app.post("/api/encode")
async def encode_file(
    file: UploadFile = File(...),
    key: str = Form(...),
    style: str = Form("auto"),
    output_format: str = Form("svg"),
):
    try:
        cleanup_expired_files()
        content = await file.read()
        if not content:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds 50 MB limit.")

        clean_key = key.strip() if key else ""
        if not clean_key:
            raise HTTPException(status_code=400, detail="Secret encryption key is required.")

        clean_style = style.strip() if style else "auto"
        use_svgz = (output_format or "svg").strip().lower() == "svgz"
        ext = ".svgz" if use_svgz else ".svg"

        file_id = str(uuid.uuid4())
        out_dir = os.path.join(tempfile.gettempdir(), "stegovector_output")
        os.makedirs(out_dir, exist_ok=True)
        out_path = os.path.join(out_dir, f"{file_id}{ext}")

        res = StegoService.encrypt_and_embed(
            content,
            clean_key,
            out_path,
            style=clean_style,
            filename=file.filename or "",
            compress_svgz=use_svgz,
        )
        ENCODED_STORAGE[file_id] = {"path": out_path, "created_at": time.time()}

        return {
            "success": True,
            "original_filename": file.filename,
            "original_size": len(content),
            "token_bytes": res["token_bytes"],
            "svg_size": res["svg_size"],
            "output_format": "svgz" if use_svgz else "svg",
            "element_count": res["element_count"],
            "file_id": file_id,
            "download_url": f"/api/download_stego_svg/{file_id}",
            "svg_content": res["svg_content"],
            "preview_svg": res["preview_svg"],
            "is_truncated_preview": res.get("is_truncated_preview", False),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/decode")
async def decode_file(
    file: UploadFile = File(...),
    key: str = Form(...),
):
    try:
        cleanup_expired_files()
        svg_bytes = await file.read()
        if not svg_bytes:
            raise HTTPException(status_code=400, detail="Uploaded SVG is empty.")

        clean_key = key.strip()
        if not clean_key:
            raise HTTPException(status_code=400, detail="Secret key is required.")

        with tempfile.NamedTemporaryFile(delete=False, suffix=".svg") as tmp:
            tmp_path = tmp.name
            tmp.write(svg_bytes)

        try:
            token = decode_from_svg(tmp_path)
            meta = decrypt_data_with_meta(token, clean_key)
            plaintext = meta["data"]
            ext, format_desc = detect_file_info(plaintext)
        finally:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)

        # Persist recovered payload in temp storage for streaming download
        file_id = str(uuid.uuid4())
        out_dir = os.path.join(tempfile.gettempdir(), "stegovector_recovered")
        os.makedirs(out_dir, exist_ok=True)
        recovered_filename = meta["filename"] or f"decrypted_file{ext}"
        recovered_path = os.path.join(out_dir, f"{file_id}{ext}")
        with open(recovered_path, "wb") as f_out:
            f_out.write(plaintext)

        DECRYPTED_STORAGE[file_id] = {
            "path": recovered_path,
            "filename": recovered_filename,
            "created_at": time.time()
        }

        return {
            "success": True,
            "plaintext_bytes": len(plaintext),
            "extension": ext,
            "format_description": format_desc,
            "crypto_version": meta["version"],
            "filename": recovered_filename,
            "file_id": file_id,
            "download_url": f"/api/download_decrypted/{file_id}",
            "data_base64": base64.b64encode(plaintext).decode("utf-8") if len(plaintext) <= 5_000_000 else None,
        }
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=f"Authentication or extraction failed: {ve}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/inspect")
async def inspect_svg(file: UploadFile = File(...)):
    try:
        data = await file.read()
        if data[:2] == b"\x1f\x8b":
            import gzip
            svg_text = gzip.decompress(data).decode("utf-8")
        else:
            svg_text = data.decode("utf-8")
        parsed = parse_svg(svg_text)

        elements = parsed.get("elements", [])
        bpc = parsed.get("bitspercoord", 8)
        declared = parsed.get("declared_count")

        entropy = 0.0
        if elements:
            vals = extract_values(elements, bpc)
            entropy = shannon_entropy(vals, bpc)

        return {
            "success": True,
            "element_count": len(elements),
            "declared_count": declared,
            "bits_per_coord": bpc,
            "capacity_bits": len(elements) * bpc,
            "capacity_bytes": (len(elements) * bpc) // 8,
            "shannon_entropy": round(entropy, 4),
            "max_entropy": float(bpc),
            "entropy_ratio": round((entropy / bpc) * 100, 2) if bpc else 0.0,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


# ─── Serve Built React Frontend or Helpful Fallback ──────────────────────────
from fastapi.staticfiles import StaticFiles

DIST_DIR = os.path.join(PROJECT_ROOT, "frontend", "dist")
if os.path.isdir(DIST_DIR):
    app.mount("/", StaticFiles(directory=DIST_DIR, html=True), name="static_react")
else:
    @app.get("/")
    def fallback_root():
        local_ip = get_local_ip()
        return HTMLResponse(
            f"<html><head><title>StegoVECTOR API</title></head>"
            f"<body style='font-family:system-ui,sans-serif;background:#030712;color:#f8fafc;padding:50px;line-height:1.6;'>"
            f"<h1 style='color:#818cf8;'>🚀 StegoVECTOR Studio v1.2 API Online</h1>"
            f"<p>The backend API is active and running at <code>http://{local_ip}:8000</code>.</p>"
            f"<p style='color:#cbd5e1;'>Frontend distribution folder <code>frontend/dist</code> was not found.</p>"
            f"<p>To compile the React UI, run: <br/><pre style='background:#1e293b;padding:12px;border-radius:6px;width:fit-content;color:#38bdf8;'>cd frontend\nnpm install\nnpm run build</pre></p>"
            f"<p>Interactive REST API documentation is available at: <a style='color:#38bdf8;font-weight:bold;' href='/docs'>/docs</a></p>"
            f"</body></html>"
        )


if __name__ == "__main__":
    import uvicorn
    local_ip = get_local_ip()
    print("\n" + "=" * 74)
    print("  🚀 StegoVECTOR Studio v1.2 - High-Security Vector Steganography")
    print("=" * 74)
    print(f"  [+] Local Machine Access:       http://localhost:8000")
    print(f"  [+] Mobile Hotspot / LAN IP:    http://{local_ip}:8000")
    print(f"  [+] Interactive API Docs:       http://{local_ip}:8000/docs")
    print("-" * 74)
    print(f"  💡 Any laptop/phone connected to your hotspot can visit:")
    print(f"     👉  http://{local_ip}:8000")
    print("=" * 74 + "\n")
    uvicorn.run("backend.api:app", host="0.0.0.0", port=8000, reload=False)
