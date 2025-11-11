# modules/input_layer.py
"""
Input Layer - IOC extraction
This module exports `extract_iocs(text: str) -> dict` which returns a structured
dictionary of extracted Indicators of Compromise (IoCs) from free text.

Behavior:
- Attempts to use an external ioc-extract / ioc_finder if installed.
- If not available, uses regex heuristics for common IoC types.
- Deduplicates results and returns lists for each IoC type.

Output schema (example):
{
  "ipv4": [...],
  "ipv6": [...],
  "domains": [...],
  "urls": [...],
  "emails": [...],
  "hashes": {
      "md5": [...],
      "sha1": [...],
      "sha256": [...]
  },
  "raw": "original input text"
}
"""

import re
from typing import Dict, List

# Try optional fast/external library (ioc-finder / ioc_extract variants).
try:
    # try common package names
    import ioc_finder as _ioc_finder  # pip: ioc-finder
    _HAS_IOC_FINDER = True
except Exception:
    try:
        import ioc_extract as _ioc_finder  # alternative name
        _HAS_IOC_FINDER = True
    except Exception:
        _HAS_IOC_FINDER = False


# --- regex patterns (reasonable defaults) ---
# IPv4
_RE_IPV4 = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|1?\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1?\d{1,2})\b'
)

# IPv6 (loose)
_RE_IPV6 = re.compile(
    r'\b([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b'
)

# Email
_RE_EMAIL = re.compile(
    r'\b[a-zA-Z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'
)

# URL (simple)
_RE_URL = re.compile(
    r'\b(?:https?://)?(?:www\.)?[A-Za-z0-9\-\._~:/\?#\[\]@!$&\'()*+,;=%]+(?:\.[A-Za-z]{2,})+(?:/[^\s]*)?\b'
)

# Domain (loose - avoid catching emails)
_RE_DOMAIN = re.compile(
    r'\b(?<!@)([a-zA-Z0-9\-]{1,63}\.)+[a-zA-Z]{2,63}\b'
)

# Hashes
_RE_MD5 = re.compile(r'\b[a-fA-F0-9]{32}\b')
_RE_SHA1 = re.compile(r'\b[a-fA-F0-9]{40}\b')
_RE_SHA256 = re.compile(r'\b[a-fA-F0-9]{64}\b')


def _unique_list(seq: List[str]) -> List[str]:
    seen = set()
    out = []
    for s in seq:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def extract_iocs(text: str) -> Dict:
    """
    Extract IOCs from free text.

    Args:
        text: input string (user-provided free text)

    Returns:
        dict with keys: ipv4, ipv6, domains, urls, emails, hashes
    """
    if not text or not isinstance(text, str):
        return {
            "ipv4": [],
            "ipv6": [],
            "domains": [],
            "urls": [],
            "emails": [],
            "hashes": {"md5": [], "sha1": [], "sha256": []},
            "raw": text or ""
        }

    # If external library is available, use it and fall back to regex for any missing pieces.
    if _HAS_IOC_FINDER:
        try:
            found = _ioc_finder.find_iocs(text)  # adapt depending on lib API
            # `found` expected to be a dict-like with various keys; normalize keys defensively
            ipv4 = list(found.get("ipv4s", [])) if isinstance(found, dict) else []
            ipv6 = list(found.get("ipv6s", [])) if isinstance(found, dict) else []
            domains = list(found.get("domains", [])) if isinstance(found, dict) else []
            urls = list(found.get("urls", [])) if isinstance(found, dict) else []
            emails = list(found.get("emails", [])) if isinstance(found, dict) else []
            md5s = list(found.get("md5s", [])) if isinstance(found, dict) else []
            sha1s = list(found.get("sha1s", [])) if isinstance(found, dict) else []
            sha256s = list(found.get("sha256s", [])) if isinstance(found, dict) else []
        except Exception:
            # fallback to regex if the library call fails for any reason
            ipv4 = _RE_IPV4.findall(text)
            ipv6 = _RE_IPV6.findall(text)
            emails = _RE_EMAIL.findall(text)
            urls = _RE_URL.findall(text)
            domains = [d for d in _RE_DOMAIN.findall(text) if not re.match(r'^\d+\.', d)]
            md5s = _RE_MD5.findall(text)
            sha1s = _RE_SHA1.findall(text)
            sha256s = _RE_SHA256.findall(text)
    else:
        ipv4 = _RE_IPV4.findall(text)
        ipv6 = _RE_IPV6.findall(text)
        emails = _RE_EMAIL.findall(text)
        urls = _RE_URL.findall(text)
        # domains regex may overlap with urls/emails; filter domains found in URLs or emails
        raw_domains = _RE_DOMAIN.findall(text)
        # Filter out IP-like domains and single-label matches
        domains = raw_domains
        md5s = _RE_MD5.findall(text)
        sha1s = _RE_SHA1.findall(text)
        sha256s = _RE_SHA256.findall(text)

    # Post-process: dedupe and cleanup (strip trailing punctuation)
    def clean_list(items):
        out = []
        for it in items:
            if not isinstance(it, str):
                it = str(it)
            it = it.strip().strip('.,;:()[]{}<>\"\'')
            if it:
                out.append(it)
        return _unique_list(out)

    ipv4 = clean_list(ipv4)
    ipv6 = clean_list(ipv6)
    emails = clean_list(emails)
    urls = clean_list(urls)
    domains = clean_list(domains)
    md5s = clean_list(md5s)
    sha1s = clean_list(sha1s)
    sha256s = clean_list(sha256s)

    # Remove domains that are part of URLs (avoid duplication)
    url_domains = set()
    for u in urls:
        # extract host from url rough
        m = re.search(r'^(?:https?://)?(?:www\.)?([^/:?#]+)', u)
        if m:
            url_domains.add(m.group(1))

    domains = [d for d in domains if d not in url_domains and not re.match(_RE_IPV4, d)]

    return {
        "ipv4": ipv4,
        "ipv6": ipv6,
        "domains": domains,
        "urls": urls,
        "emails": emails,
        "hashes": {"md5": md5s, "sha1": sha1s, "sha256": sha256s},
        "raw": text
    }


# quick test run when module executed directly
if __name__ == "__main__":
    sample = """
    Check these: 8.8.8.8, 2001:0db8:85a3:0000:0000:8a2e:0370:7334,
    http://malicious.example.com/path?q=1, user@bad.com, d41d8cd98f00b204e9800998ecf8427e
    """
    import json
    print(json.dumps(extract_iocs(sample), indent=2))
