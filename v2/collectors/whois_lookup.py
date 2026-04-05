from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..types import SourceObservation
from ..utils import clamp01

try:
    import whois
except Exception:  # pragma: no cover
    whois = None


def _as_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, list) and value:
        value = value[0]
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return None


def collect_whois(domain: str) -> SourceObservation:
    payload = {}
    if whois is None:
        return {
            "value": domain,
            "type": "domain",
            "source": "whois",
            "raw_data": {"error": "python-whois unavailable"},
            "score": 0.5,
            "confidence": 0.35,
        }

    try:
        w = whois.whois(domain)
        payload = {
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "country": w.country,
        }

        creation_dt = _as_datetime(w.creation_date)
        score = 0.25
        if creation_dt is not None:
            age_days = (datetime.now(timezone.utc) - creation_dt).days
            if age_days < 30:
                score += 0.45
            elif age_days < 180:
                score += 0.25
            elif age_days > 3650:
                score -= 0.05
        else:
            score += 0.2

        if not w.registrar:
            score += 0.1
        if not w.name_servers:
            score += 0.1

        confidence = 0.7 if payload else 0.45
        return {
            "value": domain,
            "type": "domain",
            "source": "whois",
            "raw_data": payload,
            "score": round(clamp01(score), 3),
            "confidence": round(clamp01(confidence), 3),
        }
    except Exception as exc:
        return {
            "value": domain,
            "type": "domain",
            "source": "whois",
            "raw_data": {"error": str(exc)},
            "score": 0.5,
            "confidence": 0.4,
        }
