"""Pytest configuration ensuring wids/ is on sys.path even when run from repo root."""

from __future__ import annotations

import sys
from pathlib import Path

WIDS_ROOT = str(Path(__file__).resolve().parents[1])
if WIDS_ROOT not in sys.path:
    sys.path.insert(0, WIDS_ROOT)
