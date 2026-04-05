from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from ..types import IOCResult


def _stix_id(kind: str) -> str:
    return f"{kind}--{uuid.uuid4()}"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _indicator_pattern(ioc_value: str, ioc_type: str) -> str:
    if ioc_type == "domain":
        return f"[domain-name:value = '{ioc_value}']"
    if ioc_type == "ipv4":
        return f"[ipv4-addr:value = '{ioc_value}']"
    if ioc_type == "url":
        return f"[url:value = '{ioc_value}']"
    if ioc_type == "email":
        return f"[email-addr:value = '{ioc_value}']"
    return f"[file:hashes.'SHA-256' = '{ioc_value}']"


def build_stix_bundle(ioc_results: List[IOCResult]) -> Dict[str, Any]:
    created = _now()
    objects: List[Dict[str, Any]] = []

    for result in ioc_results:
        severity = "high" if result["final_risk"] >= 0.7 else "medium" if result["final_risk"] >= 0.4 else "low"
        indicator = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": _stix_id("indicator"),
            "created": created,
            "modified": created,
            "name": f"IOC {result['value']}",
            "description": f"Risk={result['final_risk']} source_risk={result['source_aggregated_risk']} severity={severity}",
            "pattern": _indicator_pattern(result["value"], result["type"]),
            "pattern_type": "stix",
            "valid_from": created,
            "labels": ["osint", result["type"], severity],
            "confidence": int(round(result["final_risk"] * 100)),
        }
        objects.append(indicator)

    return {
        "type": "bundle",
        "id": _stix_id("bundle"),
        "objects": objects,
    }
