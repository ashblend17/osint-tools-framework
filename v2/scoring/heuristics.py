from __future__ import annotations

import ipaddress
import re
from typing import Dict

from ..types import IOCType
from ..utils import clamp01


SUSPICIOUS_DOMAIN_WORDS = {"login", "secure", "verify", "account", "update", "wallet", "bonus"}
SUSPICIOUS_TLDS = {"xyz", "top", "click", "live", "icu", "buzz"}


def _domain_heuristics(value: str) -> Dict[str, float]:
    value_l = value.lower()
    score = 0.2

    keyword_hits = sum(1 for word in SUSPICIOUS_DOMAIN_WORDS if word in value_l)
    score += min(0.35, keyword_hits * 0.08)

    parts = value_l.split(".")
    tld = parts[-1] if len(parts) >= 2 else ""
    if tld in SUSPICIOUS_TLDS:
        score += 0.2

    if len(parts) >= 2 and any(len(part) > 25 for part in parts[:-1]):
        score += 0.1

    hyphen_count = value_l.count("-")
    if hyphen_count >= 3:
        score += 0.1

    return {
        "heuristic_score": round(clamp01(score), 3),
        "signals": {
            "keyword_hits": keyword_hits,
            "tld": tld,
            "hyphen_count": hyphen_count,
        },
    }


def _ip_heuristics(value: str) -> Dict[str, float]:
    score = 0.15
    is_private = False
    is_reserved = False
    reverse_like = False

    try:
        ip_obj = ipaddress.ip_address(value)
        is_private = ip_obj.is_private
        is_reserved = ip_obj.is_reserved
        if is_private or is_reserved:
            score += 0.05
    except ValueError:
        score += 0.25

    if re.match(r"^\d+\.\d+\.\d+\.\d+$", value):
        octets = [int(item) for item in value.split(".")]
        if octets[0] in {1, 2, 5, 45, 91, 103, 185, 194}:
            reverse_like = True
            score += 0.05

    return {
        "heuristic_score": round(clamp01(score), 3),
        "signals": {
            "is_private": is_private,
            "is_reserved": is_reserved,
            "reverse_like": reverse_like,
        },
    }


def _email_heuristics(value: str) -> Dict[str, float]:
    score = 0.25
    local, _, domain = value.partition("@")
    digit_ratio = sum(1 for char in local if char.isdigit()) / max(1, len(local))
    if digit_ratio > 0.4:
        score += 0.15
    if len(local) > 20:
        score += 0.1
    if domain.endswith(tuple(SUSPICIOUS_TLDS)):
        score += 0.15

    return {
        "heuristic_score": round(clamp01(score), 3),
        "signals": {
            "digit_ratio": round(digit_ratio, 3),
            "domain": domain,
        },
    }


def _url_heuristics(value: str) -> Dict[str, float]:
    score = 0.25
    lowered = value.lower()
    if "@" in lowered:
        score += 0.15
    if any(token in lowered for token in ["login", "verify", "reset", "token", "confirm"]):
        score += 0.2
    if lowered.count("/") > 5:
        score += 0.1

    return {
        "heuristic_score": round(clamp01(score), 3),
        "signals": {
            "path_depth": lowered.count("/"),
            "contains_at": "@" in lowered,
        },
    }


def _hash_heuristics(value: str) -> Dict[str, float]:
    return {
        "heuristic_score": 0.5,
        "signals": {"length": len(value)},
    }


def compute_heuristic_score(value: str, ioc_type: IOCType) -> Dict[str, float | dict]:
    if ioc_type == "domain":
        return _domain_heuristics(value)
    if ioc_type == "ipv4":
        return _ip_heuristics(value)
    if ioc_type == "email":
        return _email_heuristics(value)
    if ioc_type == "url":
        return _url_heuristics(value)
    return _hash_heuristics(value)
