"""Streaming BGP telemetry parsers and AS-relationship topology loaders."""

from cnet_engine.telemetry.mrt_reader import (
    ASTier,
    CAIDARelationships,
    EdgeDirection,
    collapse_consecutive_prepends,
    has_non_contiguous_loop,
    stream_mrt_updates,
)

__all__ = [
    "ASTier",
    "CAIDARelationships",
    "EdgeDirection",
    "collapse_consecutive_prepends",
    "has_non_contiguous_loop",
    "stream_mrt_updates",
]
