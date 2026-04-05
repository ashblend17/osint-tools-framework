from __future__ import annotations

from typing import Dict

from .http_client import safe_get_json
from ..types import SourceObservation
from ..utils import clamp01


SUSPICIOUS_KEYWORDS = {"vpn", "proxy", "tor", "hosting", "vps"}


def collect_ipinfo(ip: str, timeout: int) -> SourceObservation:
    payload = safe_get_json(f"https://ipinfo.io/{ip}/json", timeout=timeout)
    payload = payload if isinstance(payload, dict) else {}

    org = str(payload.get("org", "")).lower()
    country = payload.get("country")
    bogon = bool(payload.get("bogon"))

    score = 0.25
    if any(keyword in org for keyword in SUSPICIOUS_KEYWORDS):
        score += 0.35
    if bogon:
        score += 0.3
    if not country:
        score += 0.1

    confidence = 0.55
    if payload:
        confidence += 0.2
    if country:
        confidence += 0.1

    return {
        "value": ip,
        "type": "ipv4",
        "source": "ipinfo",
        "raw_data": payload,
        "score": round(clamp01(score), 3),
        "confidence": round(clamp01(confidence), 3),
    }
