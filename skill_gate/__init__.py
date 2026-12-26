"""Skill Gate v1 — pre-execution scanner for Python skills.

Local-only. Python standard library only, plus the drquinn_v3 and
NexusOne parent projects, imported via ``sys.path`` (never copied,
never modified). This package only *reads* the parent projects; it
does not change them.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Parent projects live next to this one in the workspace. Resolve them
# relative to this file so the gate works from any working directory.
_WORKSPACE = Path(__file__).resolve().parents[2]
for _parent in ("ChrysalisDRQuinn", "NexusOne"):
    _p = str(_WORKSPACE / _parent)
    if _p not in sys.path:
        sys.path.insert(0, _p)

__version__ = "1.2.0"
__all__ = ["__version__"]
