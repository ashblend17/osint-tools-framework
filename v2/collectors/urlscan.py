from __future__ import annotations

from urllib.parse import quote_plus

from .http_client import safe_get_json
from ..types import SourceObservation
from ..utils import clamp01


def collect_urlscan(url: str, timeout: int) -> SourceObservation:
    query = quote_plus(url)
    payload = safe_get_json(f"https://urlscan.io/api/v1/search/?q={query}", timeout=timeout)
    results = payload.get("results", []) if isinstance(payload, dict) else []

    score = 0.35
    if len(results) > 20:
        score += 0.3
    elif len(results) > 5:
        score += 0.15

    confidence = 0.6 if isinstance(payload, dict) else 0.4

    return {
        "value": url,
        "type": "url",
        "source": "urlscan",
        "raw_data": {"result_count": len(results)},
        "score": round(clamp01(score), 3),
        "confidence": round(clamp01(confidence), 3),
    }
