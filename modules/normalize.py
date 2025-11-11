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

    # Detect anomalies based on score deviation
    raw_scores = [src.get("score", 0.5) for src in osint_data.values()]
    anomaly_factor = np.std(raw_scores) if len(raw_scores) > 1 else 0.0
    anomaly_factor = min(anomaly_factor, 0.4)

    for source, data in osint_data.items():
        raw_score = data.get("score", 0.5)
        confidence = data.get("confidence", SOURCE_BASE_CONFIDENCE.get(source, 0.7))
        norm_score = normalize_score(raw_score, 0, 100) if raw_score > 1 else raw_score
        base_conf = SOURCE_BASE_CONFIDENCE.get(source, SOURCE_BASE_CONFIDENCE["default"])

        # Adjust confidence dynamically
        adjusted_conf = recalc_confidence(base_conf, consistency_factor=1 - anomaly_factor)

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
        # Treat each IOC as coming from a single “source block”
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
