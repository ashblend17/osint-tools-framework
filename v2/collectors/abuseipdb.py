from __future__ import annotations

import os

from .http_client import safe_get_json
from ..types import SourceObservation
from ..utils import clamp01


def collect_abuseipdb(ip: str, timeout: int) -> SourceObservation | None:
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return None

    payload = safe_get_json(
        "https://api.abuseipdb.com/api/v2/check",
        timeout=timeout,
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
    )

    data = payload.get("data", {}) if isinstance(payload, dict) else {}
    raw_score = data.get("abuseConfidenceScore", 0)
    score = clamp01(float(raw_score) / 100.0) if raw_score is not None else 0.5

    return {
        "value": ip,
        "type": "ipv4",
        "source": "abuseipdb",
        "raw_data": data,
        "score": round(score, 3),
        "confidence": 0.9,
    }
