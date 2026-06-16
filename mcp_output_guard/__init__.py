"""mcp-output-guard — a deterministic, offline runtime guard for the MCP tool-OUTPUT path.

Incumbent MCP scanners screen tool DESCRIPTIONS. This guards the OUTPUT path — including
injections SPLIT across streamed frames — via a bounded reassembly buffer + monotonic
BLOCK escalation. The injection detector is pluggable; a small illustrative reference
detector ships for reproducibility (the production engine is intentionally not included).
"""

from __future__ import annotations

from mcp_output_guard.detector import (
    Detector,
    Flag,
    ReferenceDetector,
    detect,
    risk_score,
)
from mcp_output_guard.guard import (
    BLOCK_THRESHOLD,
    Action,
    FrameVerdict,
    OutputGuard,
    Verdict,
    blocked_marker,
    inspect_output,
    quote,
    redact_sensitive,
    scan_frames,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    # detection seam
    "Detector", "Flag", "ReferenceDetector", "detect", "risk_score",
    # guard
    "Action", "Verdict", "FrameVerdict", "OutputGuard", "scan_frames",
    "inspect_output", "redact_sensitive", "blocked_marker", "quote", "BLOCK_THRESHOLD",
]
