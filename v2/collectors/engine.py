from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Dict, List

from ..config import Settings
from ..types import IOCType, SourceObservation
from ..utils import clamp01
from .abuseipdb import collect_abuseipdb
from .crtsh import collect_crtsh
from .emailrep import collect_emailrep
from .ipinfo import collect_ipinfo
from .urlscan import collect_urlscan
from .virustotal import collect_virustotal
from .whois_lookup import collect_whois


def _local_fallback(value: str, ioc_type: IOCType) -> SourceObservation:
    lowered = value.lower()
    suspicious_keywords = ["login", "verify", "secure", "update", "bonus", "gift", "bank"]
    hits = sum(1 for item in suspicious_keywords if item in lowered)

    score = 0.2 + 0.12 * hits
    if ioc_type == "domain" and any(lowered.endswith(tld) for tld in (".xyz", ".top", ".live", ".click")):
        score += 0.2

    return {
        "value": value,
        "type": ioc_type,
        "source": "local_heuristic",
        "raw_data": {"keyword_hits": hits},
        "score": round(clamp01(score), 3),
        "confidence": 0.45,
    }


def _build_jobs(value: str, ioc_type: IOCType, settings: Settings) -> List[Callable[[], SourceObservation | None]]:
    timeout = settings.request_timeout_seconds

    registry: Dict[str, Callable[[], SourceObservation | None]] = {}
    if ioc_type == "ipv4":
        registry = {
            "ipinfo": lambda: collect_ipinfo(value, timeout),
            "abuseipdb": lambda: collect_abuseipdb(value, timeout),
            "virustotal": lambda: collect_virustotal(value, "ipv4", timeout),
        }
    elif ioc_type == "domain":
        registry = {
            "whois": lambda: collect_whois(value),
            "crtsh": lambda: collect_crtsh(value, timeout),
            "virustotal": lambda: collect_virustotal(value, "domain", timeout),
        }
    elif ioc_type == "url":
        registry = {
            "urlscan": lambda: collect_urlscan(value, timeout),
        }
    elif ioc_type == "email":
        registry = {
            "emailrep": lambda: collect_emailrep(value, timeout),
        }
    elif ioc_type == "hash":
        registry = {
            "virustotal": lambda: collect_virustotal(value, "hash", timeout),
        }

    configured_tools = settings.ioc_tool_map.get(ioc_type, tuple())
    jobs: List[Callable[[], SourceObservation | None]] = []
    for tool_name in configured_tools:
        job = registry.get(tool_name)
        if job is not None:
            jobs.append(job)
    return jobs


def collect_ioc_observations(
    value: str,
    ioc_type: IOCType,
    settings: Settings,
    source_confidence_overrides: Dict[str, float] | None = None,
) -> List[SourceObservation]:
    if settings.offline_mode:
        return [_local_fallback(value, ioc_type)]

    jobs = _build_jobs(value, ioc_type, settings)
    observations: List[SourceObservation] = []

    if jobs:
        with ThreadPoolExecutor(max_workers=min(4, len(jobs))) as executor:
            futures = [executor.submit(job) for job in jobs]
            for future in as_completed(futures):
                try:
                    item = future.result()
                    if item is not None:
                        observations.append(item)
                except Exception:
                    continue

    if not observations:
        observations = [_local_fallback(value, ioc_type)]

    overrides = source_confidence_overrides or {}
    for obs in observations:
        source = obs["source"]
        if source in overrides:
            obs["confidence"] = round(clamp01((float(obs["confidence"]) + float(overrides[source])) / 2.0), 3)

    return observations
