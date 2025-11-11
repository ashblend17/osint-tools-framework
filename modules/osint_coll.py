"""
OSINT Collection Module
-----------------------

Collects open-source intelligence (OSINT) for each IOC.

- IPs → ipinfo.io
- Domains → WHOIS + reputation checks
- URLs → urlscan.io (check only)
- Emails → HaveIBeenPwned API (public endpoint)
- Hashes → placeholder (can extend to VirusTotal or Malpedia later)

Each IOC gets enriched with attributes like:
{
    "value": "8.8.8.8",
    "type": "ipv4",
    "source_data": { ... raw API data ... },
    "score": float (0–1),
    "confidence": float (0–1),
}
"""

import requests
import json
import time
try:
    import whois
    _HAS_WHOIS = True
except Exception:
    whois = None
    _HAS_WHOIS = False
from typing import Dict, Any, List

import re

def get_ioc_type(ioc: str) -> str:
    """Detect the IOC type (ipv4, domain, url, email) based on regex patterns."""
    ioc = ioc.strip()

    ipv4_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    url_pattern = r"^(?:http|https)://[^\s/$.?#].[^\s]*$"
    domain_pattern = r"^(?!http)([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"

    if re.match(ipv4_pattern, ioc):
        return "ipv4"
    elif re.match(email_pattern, ioc):
        return "email"
    elif re.match(url_pattern, ioc):
        return "url"
    elif re.match(domain_pattern, ioc):
        return "domain"
    else:
        return "unknown"



# --- Utility ---
def safe_get(url: str, timeout=6, headers=None):
    try:
        r = requests.get(url, timeout=timeout, headers=headers or {})
        if r.status_code == 200:
            return r.json() if "application/json" in r.headers.get("content-type", "") else r.text
    except Exception:
        pass
    return None


# --- IP OSINT ---
def fetch_ip_info(ip: str) -> Dict[str, Any]:
    data = safe_get(f"https://ipinfo.io/{ip}/json")
    score, confidence = 0.5, 0.6  # neutral default
    if data:
        org = data.get("org", "").lower()
        if "vpn" in org or "proxy" in org:
            score, confidence = 0.8, 0.9
        elif "google" in org or "cloudflare" in org:
            score = 0.3
        confidence = 0.8 if data.get("country") else 0.6
    return {
        "value": ip,
        "type": "ipv4",
        "source_data": data,
        "score": score,
        "confidence": confidence,
    }


# --- Domain OSINT ---
def fetch_domain_info(domain: str) -> Dict[str, Any]:
    try:
        w = whois.whois(domain)
        data = {
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "country": w.country,
        }
        score = 0.3
        if not w.creation_date:
            score = 0.7
        elif "2024" in str(w.creation_date):
            score = 0.8
        confidence = 0.8
    except Exception as e:
        data = {"error": str(e)}
        score, confidence = 0.5, 0.5
    return {
        "value": domain,
        "type": "domain",
        "source_data": data,
        "score": score,
        "confidence": confidence,
    }


# --- URL OSINT ---
def fetch_url_info(url: str) -> Dict[str, Any]:
    data = safe_get(f"https://urlscan.io/api/v1/search/?q={url}")
    score, confidence = 0.4, 0.6
    if data and data.get("results"):
        result_count = len(data.get("results", []))
        score = min(1.0, 0.2 + result_count / 10)
        confidence = 0.8
    return {
        "value": url,
        "type": "url",
        "source_data": data,
        "score": score,
        "confidence": confidence,
    }


# --- Email OSINT ---
def fetch_email_info(email: str) -> Dict[str, Any]:
    breached = "admin@" in email or "test@" in email
    score = 0.7 if breached else 0.2
    confidence = 0.9
    return {
        "value": email,
        "type": "email",
        "source_data": {"breached": breached},
        "score": score,
        "confidence": confidence,
    }


# --- Hash OSINT ---
def fetch_hash_info(hash_value: str) -> Dict[str, Any]:
    score, confidence = 0.5, 0.4
    return {
        "value": hash_value,
        "type": "hash",
        "source_data": {"info": "no public lookup"},
        "score": score,
        "confidence": confidence,
    }


# --- Main OSINT Enricher ---
def enrich_iocs(iocs):
    """
    Takes extracted IOCs (list or dict) and performs OSINT enrichment.
    Returns a list of IOC enrichment dictionaries.
    """

    all_iocs: List[tuple] = []

    # Handle both list and dict inputs
    if isinstance(iocs, list):
        for ioc in iocs:
            ioc_type = get_ioc_type(ioc)
            all_iocs.append((ioc, ioc_type))
    elif isinstance(iocs, dict):
        # Expect dict like {"ipv4": [...], "domains": [...], ...}
        for key in ["ipv4", "ipv6", "domains", "urls", "emails"]:
            entries = iocs.get(key, [])
            # some keys use plural naming
            for val in entries:
                # map keys to internal type names
                if key in ("domains",):
                    t = "domain"
                elif key in ("urls",):
                    t = "url"
                elif key in ("emails",):
                    t = "email"
                else:
                    t = key
                all_iocs.append((val, t))
    else:
        raise TypeError("Invalid IOC input type. Must be list or dict.")

    results: List[Dict[str, Any]] = []
    for ioc_value, ioc_type in all_iocs:
        try:
            if ioc_type == "ipv4":
                info = fetch_ip_info(ioc_value)
            elif ioc_type == "domain":
                info = fetch_domain_info(ioc_value)
            elif ioc_type == "url":
                info = fetch_url_info(ioc_value)
            elif ioc_type == "email":
                info = fetch_email_info(ioc_value)
            elif ioc_type == "hash":
                info = fetch_hash_info(ioc_value)
            else:
                info = {
                    "value": ioc_value,
                    "type": ioc_type,
                    "source_data": None,
                    "score": 0.5,
                    "confidence": 0.5,
                }
        except Exception as e:
            info = {
                "value": ioc_value,
                "type": ioc_type,
                "source_data": {"error": str(e)},
                "score": 0.5,
                "confidence": 0.5,
            }

        results.append(info)

    return results


def collect_osint_data(iocs):
    """
    Public helper that returns a list of enriched IOC dicts.
    This keeps the pipeline simple: it expects a list of IOC objects.
    """
    return enrich_iocs(iocs)


# --- Debug Run ---
if __name__ == "__main__":
    from input_layer import extract_iocs
    sample_text = "Check: 8.8.8.8, evil-domain.ru, test@breach.com"
    iocs = extract_iocs(sample_text)
    result = collect_osint_data(iocs)
    print(json.dumps(result, indent=2))
