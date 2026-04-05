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
import os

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


def fetch_abuseipdb(ip: str) -> Dict[str, Any] | None:
    """Query AbuseIPDB if API key is configured. Returns a source dict or None."""
    key = os.getenv("ABUSEIPDB_API_KEY")
    if not key:
        return None
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Key": key, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        r = requests.get(url, headers=headers, params=params, timeout=6)
        if r.status_code == 200:
            payload = r.json().get("data", {})
            ab_score = payload.get("abuseConfidenceScore")
            score = round(min(100, float(ab_score)) / 100.0, 3) if ab_score is not None else 0.5
            confidence = 0.9
            return {"source": "abuseipdb", "data": payload, "score": score, "confidence": confidence}
    except Exception:
        pass
    return None


def fetch_virustotal(ioc: str, ioc_type: str) -> dict | None:
    """Query VirusTotal v3 for domains or IPs when VIRUSTOTAL_API_KEY is set.

    Returns a simplified source dict: {source, data, score, confidence}
    or None if not configured or on error.
    """
    import os, requests

    key = os.getenv("VIRUSTOTAL_API_KEY")
    if not key:
        return None

    try:
        headers = {"x-apikey": key}
        if ioc_type in ("ipv4", "ip"):
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
        elif ioc_type == "domain":
            url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
        else:
            print("VT lookup unsupported IOC type")
            return None

        r = requests.get(url, headers=headers, timeout=8)
        if r.status_code != 200:
            print("VT lookup failed")
            return None

        data = r.json().get("data", {})
        attrs = data.get("attributes", {}) if isinstance(data, dict) else {}
        last_stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}

        # Compute a simple score from VT analysis stats
        malicious = int(last_stats.get("malicious", 0) or 0)
        suspicious = int(last_stats.get("suspicious", 0) or 0)
        harmless = int(last_stats.get("harmless", 0) or 0)
        total = sum(v for v in [malicious, suspicious, harmless] if isinstance(v, int)) or 1

        raw_score = (malicious*2 + 0.9 * suspicious) / total
        score = round(min(1.0, max(0.0, raw_score)), 3)
        confidence = 0.9

        # Keep only essential data, remove engine-level results
        simplified_data = {
            "last_analysis_stats": last_stats,
            "reputation": attrs.get("reputation"),
            "last_analysis_date": attrs.get("last_analysis_date")
        }

        return {
            "source": "virustotal",
            "data": simplified_data,
            "score": score,
            "confidence": confidence
        }

    except Exception as e:
        print(f"VT lookup error: {e}")
        return None


# --- IP OSINT ---
def fetch_ip_info(ip: str) -> Dict[str, Any]:
    """Gather IP info from multiple sources (ipinfo + AbuseIPDB when available).

    Returns a dict with top-level score/confidence and a `sources` list containing
    per-source data, score and confidence.
    """
    sources = []
    source_data = {}

    # ipinfo (public)
    ipinfo = safe_get(f"https://ipinfo.io/{ip}/json")
    ipinfo_score, ipinfo_conf = 0.5, 0.6
    if ipinfo and isinstance(ipinfo, dict):
        org = str(ipinfo.get("org", "")).lower()
        if "vpn" in org or "proxy" in org:
            ipinfo_score, ipinfo_conf = 0.8, 0.9
        elif "google" in org or "cloudflare" in org:
            ipinfo_score = 0.3
        ipinfo_conf = 0.8 if ipinfo.get("country") else ipinfo_conf
    sources.append({"source": "ipinfo", "data": ipinfo, "score": ipinfo_score, "confidence": ipinfo_conf})
    source_data["ipinfo"] = ipinfo

    # VirusTotal (optional - requires VIRUSTOTAL_API_KEY in env)
    try:
        vt = fetch_virustotal(ip, "ipv4")
        if vt:
            sources.append(vt)
            source_data["virustotal"] = vt.get("data")
    except Exception:
        print("VT IP lookup failed")
        pass

    # AbuseIPDB (optional - requires ABUSEIPDB_API_KEY in env)
    try:
        abuse = fetch_abuseipdb(ip)
        if abuse:
            sources.append(abuse)
            source_data["abuseipdb"] = abuse.get("data")
    except Exception:
        # ignore failures to keep module resilient
        print("AbuseIPDB lookup failed")
        pass

    # Aggregate
    total_weighted = 0.0
    total_conf = 0.0
    for s in sources:
        sc = float(s.get("score", 0.5))
        cf = float(s.get("confidence", 0.5))
        total_weighted += sc * cf
        total_conf += cf

    agg_score = round(total_weighted / total_conf, 3) if total_conf > 0 else 0.5
    agg_conf = round(min(1.0, total_conf / (len(sources) * 1.0)), 3) if sources else 0.5

    return {
        "value": ip,
        "type": "ipv4",
        "source_data": source_data,
        "score": agg_score,
        "confidence": agg_conf,
        "sources": sources,
    }


# --- Domain OSINT ---
def fetch_domain_info(domain: str) -> Dict[str, Any]:
    # Build up multiple sources: whois (optional), crt.sh, DNS lookup
    sources = []
    source_data = {}

    # whois
    if _HAS_WHOIS:
        try:
            w = whois.whois(domain)
            payload = {
                "registrar": w.registrar,
                "creation_date": str(w.creation_date),
                "expiration_date": str(w.expiration_date),
                "country": w.country,
            }
            sources.append({"source": "whois", "data": payload, "score": 0.18, "confidence": 0.6})
            source_data["whois"] = payload
        except Exception as e:
            source_data["whois"] = {"error": str(e)}
            sources.append({"source": "whois", "data": source_data["whois"], "score": 0.2, "confidence": 0.5})
    else:
        source_data["whois"] = None
        sources.append({"source": "whois", "data": None, "score": 0.2, "confidence": 0.4})

    # crt.sh - certificate transparency (public)
    try:
        crt = safe_get(f"https://crt.sh/?q={domain}&output=json", timeout=8)
        entries = crt if isinstance(crt, list) else []

        # Deduplicate entries by (serial_number, entry_timestamp, name_value)
        unique = []
        seen = set()
        for e in entries:
            sn = e.get("serial_number")
            ts = e.get("entry_timestamp")
            nv = e.get("name_value")
            key = (sn, ts, nv)
            if key in seen:
                continue
            seen.add(key)
            unique.append(e)

        # Collapse duplicates by serial_number (keep first occurrence)
        collapsed = []
        seen_sn = set()
        for e in unique:
            sn = e.get("serial_number")
            if sn and sn in seen_sn:
                continue
            if sn:
                seen_sn.add(sn)
            collapsed.append(e)

        # Keep at most N entries; we'll summarize rather than return full list
        max_entries = 20
        collapsed = collapsed[:max_entries]

        # Build a compact summary: unique name values, count, first_seen, last_seen and a small sample
        names = set()
        timestamps = []
        for e in collapsed:
            nv = e.get("name_value") or ""
            for n in str(nv).split("\n"):
                n = n.strip()
                if n:
                    names.add(n)
            ts = e.get("entry_timestamp")
            if ts:
                timestamps.append(ts)

        first_seen = None
        last_seen = None
        try:
            from datetime import datetime
            parsed = []
            for t in timestamps:
                try:
                    parsed.append(datetime.fromisoformat(t))
                except Exception:
                    try:
                        parsed.append(datetime.fromisoformat(t.split(".")[0]))
                    except Exception:
                        pass
            if parsed:
                first_seen = min(parsed).isoformat()
                last_seen = max(parsed).isoformat()
        except Exception:
            if timestamps:
                timestamps.sort()
                first_seen = timestamps[0]
                last_seen = timestamps[-1]

        # Optionally include a small sample of full CRT entries; disabled by
        # default to keep the output compact. Set CRTSH_INCLUDE_SAMPLES=1
        # in the environment to include up to CRTSH_SAMPLE_SIZE entries.
        include_samples = os.getenv("CRTSH_INCLUDE_SAMPLES", "0") in ("1", "true", "True")
        sample_entries = collapsed[:3] if include_samples else []
        summary = {
            "count": len(entries),
            "unique_names": sorted(list(names)),
            "first_seen": first_seen,
            "last_seen": last_seen,
        }
        if include_samples:
            summary["sample_entries"] = sample_entries

        ct_count = len(collapsed)
        ct_score = min(0.5, 0.1 + ct_count / 50) if ct_count > 0 else 0.1
        sources.append({"source": "crtsh", "data": summary, "score": round(ct_score, 3), "confidence": 0.7})
        source_data["crtsh"] = summary
    except Exception:
        source_data["crtsh"] = None
        sources.append({"source": "crtsh", "data": None, "score": 0.1, "confidence": 0.5})

    # VirusTotal (optional - requires VIRUSTOTAL_API_KEY in env)
    try:
        vt = fetch_virustotal(domain, "domain")
        if vt:
            sources.append(vt)
            source_data["virustotal"] = vt.get("data")
    except Exception:
        print("VT domain lookup failed")
        pass

    # DNS A lookup via Google DNS-over-HTTPS
    try:
        dns = safe_get(f"https://dns.google/resolve?name={domain}&type=A", timeout=6)
        answers = dns.get("Answer") if isinstance(dns, dict) else None
        dns_score = 0.2 if not answers else 0.2
        sources.append({"source": "dns", "data": dns, "score": dns_score, "confidence": 0.6})
        source_data["dns"] = dns
    except Exception:
        source_data["dns"] = None
        sources.append({"source": "dns", "data": None, "score": 0.2, "confidence": 0.4})

    # Aggregate source scores
    total_weighted = 0.0
    total_conf = 0.0
    for s in sources:
        sc = float(s.get("score", 0.2))
        cf = float(s.get("confidence", 0.2))
        total_weighted += sc * cf
        total_conf += cf

    agg_score = round(total_weighted / total_conf, 3) if total_conf > 0 else 0.5
    agg_conf = round(min(1.0, total_conf / (len(sources) * 1.0)), 3) if sources else 0.5

    return {
        "value": domain,
        "type": "domain",
        "source_data": source_data,
        "score": agg_score,
        "confidence": agg_conf,
        "sources": sources,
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
import requests

def fetch_email_info(email: str):
    url = f"https://emailrep.io/{email}"
    try:
        r = requests.get(url, timeout=6)
        if r.status_code == 200:
            data = r.json()
            score = 0.1 if data["reputation"] == "high" else 0.8
            return {
                "value": email,
                "type": "email",
                "source_data": data,
                "score": score,
                "confidence": 0.9,
            }
        else:
            return {"value": email, "error": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"value": email, "error": str(e)}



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
    # from input_layer import extract_iocs
    # sample_text = "Check: 8.8.8.8, evil-domain.ru, test@breach.com"
    # iocs = extract_iocs(sample_text)
    # result = collect_osint_data(iocs)
    # print(json.dumps(result, indent=2))
    print(fetch_virustotal("fine.pcnqs.live", "domain"))
