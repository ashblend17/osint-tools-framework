from __future__ import annotations

from .http_client import safe_get_json
from ..types import SourceObservation
from ..utils import clamp01


def collect_emailrep(email: str, timeout: int) -> SourceObservation:
    payload = safe_get_json(f"https://emailrep.io/{email}", timeout=timeout)
    data = payload if isinstance(payload, dict) else {}

    reputation = str(data.get("reputation", "unknown")).lower()
    suspicious_flags = data.get("suspicious", False)

    score = 0.4
    if reputation in {"bad", "low"}:
        score += 0.35
    elif reputation == "high":
        score -= 0.15
    if suspicious_flags:
        score += 0.2

    confidence = 0.65 if data else 0.4

    return {
        "value": email,
        "type": "email",
        "source": "emailrep",
        "raw_data": data,
        "score": round(clamp01(score), 3),
        "confidence": round(clamp01(confidence), 3),
    }
