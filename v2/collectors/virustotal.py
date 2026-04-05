from __future__ import annotations

import os

from .http_client import safe_get_json
from ..types import IOCType, SourceObservation
from ..utils import clamp01


def collect_virustotal(value: str, ioc_type: IOCType, timeout: int) -> SourceObservation | None:
    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return None

    if ioc_type == "ipv4":
        path = f"ip_addresses/{value}"
    elif ioc_type == "domain":
        path = f"domains/{value}"
    elif ioc_type == "hash":
        path = f"files/{value}"
    else:
        return None

    payload = safe_get_json(
        f"https://www.virustotal.com/api/v3/{path}",
        timeout=timeout,
        headers={"x-apikey": key},
    )
    attrs = payload.get("data", {}).get("attributes", {}) if isinstance(payload, dict) else {}
    stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}

    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    total = malicious + suspicious + harmless + undetected
    if total <= 0:
        score = 0.5
    else:
        score = (malicious * 1.0 + suspicious * 0.7) / total

    return {
        "value": value,
        "type": ioc_type,
        "source": "virustotal",
        "raw_data": {
            "last_analysis_stats": stats,
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date"),
        },
        "score": round(clamp01(score), 3),
        "confidence": 0.9,
    }
