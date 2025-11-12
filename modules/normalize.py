# normalization_module.py

import numpy as np

# Define source reliability baselines
SOURCE_BASE_CONFIDENCE = {
    "whois": 0.8,
    "abuseipdb": 0.9,
    "emailrep": 0.85,
    "virustotal": 0.95,
    "default": 0.7
}


# Utility: Normalize a score to 0–1
def normalize_score(value, old_min, old_max):
    try:
        if value is None:
            return 0.5
        # guard against invalid range
        if old_max == old_min:
            return 0.5
        norm = (float(value) - old_min) / (old_max - old_min)
        return round(max(0, min(1, norm)), 3)
    except Exception:
        return 0.5


# Utility: Dynamic recalibration of confidence based on source reliability and anomaly detection
def recalc_confidence(base_confidence, consistency_factor=1.0, anomaly_factor=0.0):
    """
    Adjust confidence dynamically:
      - Higher consistency across multiple sources → higher confidence
      - Detected anomalies or missing data → lower confidence
    """
    new_conf = base_confidence * consistency_factor * (1 - anomaly_factor)
    return round(max(0, min(1, new_conf)), 3)


# --- Core normalization logic ---
def normalize_osint_results(osint_data: dict) -> dict:
    """
    Takes raw OSINT data for an IoC and produces a normalized, weighted version.
    """
    normalized = {}
    total_weighted_score = 0
    total_weight = 0

    # Detect anomalies based on score deviation.
    # Normalize per-source scores to 0-1 first so stddev is meaningful when
    # sources use different scales (e.g. 0-1 floats vs 0-100 ints).
    normalized_vals = []
    for src in osint_data.values():
        raw = src.get("score", 0.5) if isinstance(src, dict) else src
        try:
            raw = 0.5 if raw is None else raw
            val = normalize_score(raw, 0, 100) if float(raw) > 1 else float(raw)
        except Exception:
            val = 0.5
        normalized_vals.append(val)

    anomaly_factor = np.std(normalized_vals) if len(normalized_vals) > 1 else 0.0
    anomaly_factor = min(anomaly_factor, 0.4)

    for source, data in osint_data.items():
        # data expected to be a dict with keys 'score' and optional 'confidence'
        raw_score = data.get("score", 0.5)
        provided_conf = data.get("confidence", 1.0)

        # normalize raw score to 0-1 when necessary
        try:
            norm_score = normalize_score(raw_score, 0, 100) if float(raw_score) > 1 else float(raw_score)
        except Exception:
            norm_score = 0.5

        # combine base reliability with provided per-source confidence
        base_conf = SOURCE_BASE_CONFIDENCE.get(source, SOURCE_BASE_CONFIDENCE["default"])
        combined_base = base_conf * float(provided_conf)

        # Adjust confidence dynamically (use anomaly to reduce confidence)
        adjusted_conf = recalc_confidence(combined_base, consistency_factor=1 - anomaly_factor, anomaly_factor=anomaly_factor)

        weight = norm_score * adjusted_conf
        normalized[source] = {
            "normalized_score": round(norm_score, 3),
            "confidence": adjusted_conf,
            "weight": round(weight, 3)
        }

        total_weighted_score += weight
        total_weight += adjusted_conf

    aggregated_risk = round(total_weighted_score / total_weight, 3) if total_weight > 0 else 0.5

    return {
        "normalized": normalized,
        "aggregated_risk": aggregated_risk
    }


# --- Wrapper for pipeline integration ---
def normalize_osint_data(pipeline_json: dict) -> dict:
    """
    Integrates normalization results into the main pipeline JSON.
    Expects:
        pipeline_json["osint_results"] = [{ "value": ..., "score": ..., "confidence": ... }]
    Adds:
        pipeline_json["normalized_results"] = [{...}], aggregated_risk
    """
    if "osint_results" not in pipeline_json:
        raise ValueError("Missing 'osint_results' key in pipeline JSON")

    normalized_results = []
    total_risk = 0
    count = 0

    for ioc in pipeline_json["osint_results"]:
        # Support multi-source IOC objects produced by the OSINT collector.
        # If `sources` is present, convert it into the mapping expected by
        # `normalize_osint_results` (source_name -> {score, confidence}).
        if "sources" in ioc and isinstance(ioc["sources"], list):
            data = {}
            for idx, s in enumerate(ioc["sources"]):
                name = s.get("source") or f"src{idx}"
                score = s.get("score", ioc.get("score", 0.5))
                conf = s.get("confidence", ioc.get("confidence", 0.7))
                try:
                    score = float(score)
                except Exception:
                    score = 0.5
                try:
                    conf = float(conf)
                except Exception:
                    conf = 0.7
                data[name] = {"score": score, "confidence": conf}
        elif "source_data" in ioc and isinstance(ioc["source_data"], dict):
            # Fallback: we have source_data keys but no per-source scores; use top-level score/conf
            data = {}
            for k in ioc["source_data"].keys():
                data[k] = {"score": ioc.get("score", 0.5), "confidence": ioc.get("confidence", 0.7)}
        else:
            # Single-source / legacy format
            source_key = ioc.get("type", "default")
            data = {source_key: {"score": ioc.get("score", 0.5), "confidence": ioc.get("confidence", 0.7)}}

        norm = normalize_osint_results(data)
        normalized_results.append({
            "value": ioc.get("value"),
            "type": ioc.get("type"),
            "normalized": norm["normalized"],
            "aggregated_risk": norm["aggregated_risk"]
        })
        total_risk += norm["aggregated_risk"]
        count += 1

    avg_risk = round(total_risk / count, 3) if count else 0.5
    pipeline_json["normalized_results"] = normalized_results
    pipeline_json["overall_risk_score"] = avg_risk

    return pipeline_json


# --- Debug run ---
if __name__ == "__main__":
    sample_json = {
        "osint_results": [
            {"value": "8.8.8.8", "type": "ipv4", "score": 0.7, "confidence": 0.8},
            {"value": "evil-domain.xyz", "type": "domain", "score": 85, "confidence": 0.9},
            {"value": "user@breach.com", "type": "email", "score": 0.4, "confidence": 0.6},
        ]
    }

    from pprint import pprint
    pprint(normalize_osint_data(sample_json))
