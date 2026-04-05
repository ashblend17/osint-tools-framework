from __future__ import annotations

from datetime import datetime, timezone


def clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
