"""takatk — minimal, dependency-free helpers for TAK-ATK detection research.

Stdlib only (Python 3.8+). Parse CoT into the normalized record described in
docs/TELEMETRY.md, build defanged lab CoT, and compute kinematics. These are
research/telemetry primitives — NOT detections. Reference detector logic lives in
tools/detect_demo.py and is explicitly illustrative.
"""
from .cot import (
    build_event,
    parse_event,
    affiliation_of,
    dimension_of,
    great_circle_m,
    NORMALIZED_FIELDS,
)

__all__ = [
    "build_event",
    "parse_event",
    "affiliation_of",
    "dimension_of",
    "great_circle_m",
    "NORMALIZED_FIELDS",
]
