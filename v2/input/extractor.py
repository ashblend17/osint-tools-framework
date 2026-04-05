from __future__ import annotations

import re
from typing import Dict, List, Tuple

_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b")
_RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_RE_URL = re.compile(r"\bhttps?://[^\s]+\b")
_RE_DOMAIN = re.compile(r"\b(?<!@)(?:[a-zA-Z0-9\-]{1,63}\.)+[a-zA-Z]{2,63}\b")
_RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")


def _uniq(values: List[str]) -> List[str]:
    seen = set()
    output: List[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            output.append(value)
    return output


def extract_iocs(text: str) -> Dict[str, List[str] | Dict[str, List[str]]]:
    if not isinstance(text, str) or not text.strip():
        return {
            "ipv4": [],
            "domains": [],
            "urls": [],
            "emails": [],
            "hashes": {"md5": [], "sha1": [], "sha256": []},
        }

    ipv4 = _uniq(_RE_IPV4.findall(text))
    emails = _uniq(_RE_EMAIL.findall(text))
    urls = _uniq([m.rstrip('.,;:)') for m in _RE_URL.findall(text)])
    domains = _uniq(_RE_DOMAIN.findall(text))

    url_hosts = set()
    for url in urls:
        host = re.sub(r"^https?://", "", url).split("/")[0].lower()
        if host.startswith("www."):
            host = host[4:]
        url_hosts.add(host)

    domains = [domain for domain in domains if domain.lower() not in url_hosts]

    return {
        "ipv4": ipv4,
        "domains": domains,
        "urls": urls,
        "emails": emails,
        "hashes": {
            "md5": _uniq(_RE_MD5.findall(text)),
            "sha1": _uniq(_RE_SHA1.findall(text)),
            "sha256": _uniq(_RE_SHA256.findall(text)),
        },
    }


def flatten_iocs(extracted: Dict[str, List[str] | Dict[str, List[str]]]) -> List[Tuple[str, str]]:
    items: List[Tuple[str, str]] = []

    for value in extracted.get("ipv4", []):
        items.append((value, "ipv4"))
    for value in extracted.get("domains", []):
        items.append((value, "domain"))
    for value in extracted.get("urls", []):
        items.append((value, "url"))
    for value in extracted.get("emails", []):
        items.append((value, "email"))

    hashes = extracted.get("hashes", {})
    if isinstance(hashes, dict):
        for hash_values in hashes.values():
            if isinstance(hash_values, list):
                for value in hash_values:
                    items.append((value, "hash"))

    return items
