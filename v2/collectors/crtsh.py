from __future__ import annotations

from .http_client import safe_get_json
from ..types import SourceObservation
from ..utils import clamp01


def collect_crtsh(domain: str, timeout: int) -> SourceObservation:
    payload = safe_get_json(f"https://crt.sh/?q={domain}&output=json", timeout=timeout)
    rows = payload if isinstance(payload, list) else []

    unique_names = set()
    for row in rows[:100]:
        value = row.get("name_value")
        if isinstance(value, str):
            for item in value.split("\n"):
                if item.strip():
                    unique_names.add(item.strip())

    score = 0.4
    if not rows:
        score += 0.15
    elif len(unique_names) > 10:
        score += 0.1
    elif len(unique_names) <= 2:
        score -= 0.1

    confidence = 0.65 if rows else 0.45

    return {
        "value": domain,
        "type": "domain",
        "source": "crtsh",
        "raw_data": {
            "entry_count": len(rows),
            "unique_names": sorted(unique_names)[:30],
        },
        "score": round(clamp01(score), 3),
        "confidence": round(clamp01(confidence), 3),
    }
