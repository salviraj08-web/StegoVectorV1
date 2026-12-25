"""
ai/contracts/schemas.py
=======================

Frozen cross-team data contracts and protocols for the StegoVECTOR AI System.
Any change to this file requires review from both producer and consumer owners.
"""

from dataclasses import dataclass, field
from typing import Literal, Optional, Protocol

StyleId = Literal["mosaic", "botanical", "isometric", "skyline", "ai_neural"]
EmbedMode = Literal["single", "dual"]
PackingMode = Literal["element", "path"]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass(frozen=True)
class PayloadProfile:
    """Summary of the secret payload consumed by the AI Style/Capacity Router."""

    size_bytes: int
    shannon_entropy: float          # 0.0 - 8.0 bits/byte
    mime_hint: str                  # e.g. "application/pdf", "application/octet-stream"
    compression_ratio: float        # len(zlib(data)) / max(1, len(data))
    stealth_priority: float = 0.7   # 0.0 (max capacity) -> 1.0 (max stealth)


@dataclass(frozen=True)
class RoutingDecision:
    """Output of the AI Adaptive Style & Capacity Router."""

    style: StyleId
    bits_per_coord: int             # 1..8
    mode: EmbedMode                 # "single" | "dual"
    packing: PackingMode            # "element" | "path"
    element_budget: int
    confidence: float               # 0.0 - 1.0
    rationale: str


@dataclass(frozen=True)
class VectorPrimitive:
    """Canonical representation of a single SVG geometry element."""

    tag: Literal["rect", "circle", "polygon", "path"]
    layer: str                      # "back" | "mid" | "front" | "windows" | "stars"
    coords: list[tuple[float, float]]
    fill: str
    stroke: str = "none"
    stroke_width: float = 0.0
    opacity: float = 1.0
    extra_attrs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class SteganalysisReport:
    """Structured output returned by Member 3's steganalysis ensemble & /api/inspect."""

    stego_probability: float        # 0.0 (benign) -> 1.0 (likely stego)
    risk_level: RiskLevel
    tabular_score: float
    seq_cnn_score: float
    raster_score: Optional[float]
    chi_square_p_value: float
    shannon_entropy: float
    entropy_ratio: float
    top_anomalies: list[str]
    histogram_256: list[int]
    model_version: str


class AIGeneratorProtocol(Protocol):
    """Protocol implemented by Member 2 and consumed by Member 4's StegoService."""

    def recommend(self, profile: PayloadProfile) -> RoutingDecision: ...

    def generate_cover(
        self, decision: RoutingDecision, seed: int
    ) -> list[VectorPrimitive]: ...

    def embed_lossless(
        self,
        token: bytes,
        key: str,
        output_svg_path: str,
        decision: RoutingDecision,
    ) -> dict: ...
