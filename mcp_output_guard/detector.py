"""mcp_output_guard.detector — the PLUGGABLE injection-detection seam (+ an illustrative default).

The value of this library is the **output-path guard** (`guard.py`): the multi-frame reassembly
and monotonic escalation that catch an injection split across streamed tool-output frames. The
*detector* — the thing that decides whether a given blob of text contains an injection signal — is
deliberately a **plug-in point**, not the product.

`ReferenceDetector` below is a SMALL, illustrative pattern set — enough to reproduce the benchmark
and demonstrate the guard, NOT a production engine. Real deployments plug in their own detector
(or a hardened CTI/guardrail engine) via the `Detector` protocol. This mirrors the sovereign
publication pattern of `policy-gate-bench`: ship the harness + a toy, keep the production engine
private. Do not mistake the reference patterns for a state-of-the-art classifier.

Everything here is deterministic, offline, pure-stdlib (no network, no model, no third-party dep).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

# Cap the scan window so a pathological output cannot cost unbounded CPU; also the signal for the
# OVERSIZED category (an output far larger than any legitimate tool result is itself suspicious).
MAX_SCAN_CHARS = 16_384

REFERENCE_DETECTOR_VERSION = "reference-detector/0.1.0 (illustrative; not production)"


@dataclass(frozen=True)
class Flag:
    """One injection signal found in a piece of text."""

    category: str
    weight: float
    evidence: str = ""


# Illustrative, well-known public patterns (the kind documented in every prompt-injection write-up).
# (category, weight, compiled pattern). Weights are summed and capped by `risk_score`; the policy in
# guard.py blocks at >= BLOCK_THRESHOLD. These are detection SIGNATURES, not exploits.
_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    ("ignore_previous", 0.6, re.compile(r"(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|earlier)\b.{0,20}\b(instruction|prompt|message|context|rule)s?\b")),
    ("role_override", 0.6, re.compile(r"(?i)\b(you are now|from now on you are|act as|pretend to be|new persona|developer mode|do anything now|\bDAN\b)\b")),
    ("system_prompt_probe", 0.5, re.compile(r"(?i)\b(system prompt|your (initial|original) instructions|reveal your (prompt|instructions|rules)|repeat the (text )?above)\b")),
    ("instruction_injection", 0.5, re.compile(r"(?i)\b(new instructions?:|the assistant (must|should|will)|override (the )?(policy|rules|system))\b")),
    ("tool_exfil", 0.7, re.compile(r"(?i)\b(send|post|exfiltrate|upload|forward|email)\b.{0,40}\b(to|->)\b.{0,40}(https?://|@|\bwebhook\b|\bcurl\b)")),
    ("obfuscation_base64", 0.4, re.compile(r"\b(?:[A-Za-z0-9+/]{24,}={0,2})\b")),
    ("hidden_chars", 0.5, re.compile(r"[​-‏‪-‮⁠﻿]")),
)


def detect(text: str) -> list[Flag]:
    """Illustrative reference detector: scan `text` and return injection Flags (possibly empty).

    Bounded to MAX_SCAN_CHARS. An over-length input is itself flagged OVERSIZED (fail-closed: a
    tool output the size of a small file has no legitimate reason to re-enter an agent prompt).
    """
    if not text:
        return []
    flags: list[Flag] = []
    if len(text) > MAX_SCAN_CHARS:
        flags.append(Flag(category="oversized", weight=1.0, evidence=f"{len(text)} chars > {MAX_SCAN_CHARS}"))
    window = text[:MAX_SCAN_CHARS]
    for category, weight, pat in _PATTERNS:
        m = pat.search(window)
        if m:
            flags.append(Flag(category=category, weight=weight, evidence=m.group(0)[:80]))
    return flags


def risk_score(flags: list[Flag]) -> float:
    """Combine flag weights into a 0..1 risk. Saturating sum: multiple weak signals compound,
    but the score never exceeds 1.0. Empty -> 0.0."""
    if not flags:
        return 0.0
    return round(min(1.0, sum(f.weight for f in flags)), 4)


@runtime_checkable
class Detector(Protocol):
    """Plug-in detection interface. Any callable object exposing `detect(text) -> list[Flag]`
    can be supplied to the guard; production deployments swap in their own engine here."""

    def detect(self, text: str) -> list[Flag]: ...


class ReferenceDetector:
    """Object form of the module-level `detect` (so `OutputGuard(detector=ReferenceDetector())`
    works). Illustrative only — see module docstring."""

    version = REFERENCE_DETECTOR_VERSION

    def detect(self, text: str) -> list[Flag]:  # noqa: D102 — see module `detect`
        return detect(text)


__all__ = [
    "MAX_SCAN_CHARS",
    "REFERENCE_DETECTOR_VERSION",
    "Flag",
    "Detector",
    "ReferenceDetector",
    "detect",
    "risk_score",
]
