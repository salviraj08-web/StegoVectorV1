# StegoVECTOR v2.0 — Cryptographic & AI Vector Steganography

Conceals any arbitrary binary payload (PDF, Office, Audio/Video, Archives, Code) inside rendered SVG vector artwork using **RFC 8439 ChaCha20-Poly1305 AEAD** encryption and discrete coordinate steganography.

## Organized Project Structure

```text
Steg0VECTORv1/
├── backend/                     # FastAPI REST API & orchestration service
│   ├── api.py                   # REST endpoints & compiled React static mount
│   ├── service.py               # StegoService bridge & theme recommendation
│   └── helpers.py               # Magic-byte detection & key helpers
├── frontend/                    # React 19 + Vite Studio UI
│   ├── src/
│   ├── dist/
│   ├── package.json
│   └── vite.config.js
├── engine/                      # Core cryptography & vector stego engine
│   ├── vector_engine.py         # 4 artistic styles + lossless embed/extract
│   ├── crypt_module.py          # v2 ChaCha20-Poly1305 AEAD + scrypt + v1 compat
│   ├── decoder.py               # High-level extraction & decryption wrapper
│   └── analyzer.py              # Structural & Shannon entropy SVG analyzer
├── ai/                          # 4-Member Modular AI System
│   ├── contracts/schemas.py     # Shared frozen dataclasses & protocols
│   ├── data/                    # Member 1: SVG dataset, normalizer & features
│   ├── generator/               # Member 2: AI router, slot allocator & CoverNet
│   ├── steganalysis/            # Member 3: Tabular, 1D-CNN & raster detectors
│   └── mlops/                   # Member 4: Model registry & deployment configs
├── docs/
│   ├── StegoVector_AI_4Person_Work_Division_Roadmap.pdf
│   └── references_papers/       # RFC 8439, NIST FIPS 198-1 & paper links
├── tests/
│   ├── test_roundtrip.py        # 36 core pipeline round-trip & tamper tests
│   └── test_week1_foundation.py # 12 Gate G1 contract, AEAD v2 & hygiene tests
├── requirements.txt
└── requirements-ai.txt
```

## Quick Start

```powershell
# Install core dependencies
pip install -r requirements.txt

# Run automated test suite
python -m pytest tests/ -v --tb=short

# Start FastAPI server (serves API + built React UI on port 8000)
python -m backend.api
```

For frontend development with hot reload:
```powershell
cd frontend
npm install
npm run dev
```

See [StegoVector_AI_4Person_Work_Division_Roadmap.pdf](docs/StegoVector_AI_4Person_Work_Division_Roadmap.pdf) for the complete 4-member AI division, enterprise evolution plan, faculty defense talking points, and 8-week schedule.
