"""Temporal change detection and snapshot diffing."""

from engine.change_detection.classifier import classify_matched_finding, classify_unmatched_target
from engine.change_detection.differ import compute_snapshot_delta

__all__ = [
    "classify_matched_finding",
    "classify_unmatched_target",
    "compute_snapshot_delta",
]
