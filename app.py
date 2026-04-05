from __future__ import annotations

import re
from dataclasses import replace
from typing import Dict, List

from flask import Flask, jsonify, render_template, request

from v2.config import DEFAULT_SETTINGS, Settings
from v2.input import extract_iocs
from v2.pipeline import run_pipeline
from v2.storage import Storage

app = Flask(__name__)

import dotenv
dotenv.load_dotenv()

_RE_DOMAIN = re.compile(r"^(?:[a-zA-Z0-9\-]{1,63}\.)+[a-zA-Z]{2,63}$")
_RE_EMAIL = re.compile(r"^[a-zA-Z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_RE_URL = re.compile(r"^https?://[^\s]+$")
_RE_HASH = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")


def _make_settings(offline: bool | None = None) -> Settings:
    if offline is None:
        return DEFAULT_SETTINGS
    return replace(DEFAULT_SETTINGS, offline_mode=bool(offline))


def _coerce_limit(value: str | None, default: int = 20, maximum: int = 200) -> int:
    if value is None:
        return default
    try:
        parsed = int(value)
    except ValueError:
        return default
    return max(1, min(parsed, maximum))


def _validate_value(ioc_type: str, value: str) -> bool:
    if ioc_type == "domain":
        return bool(_RE_DOMAIN.match(value))
    if ioc_type == "email":
        return bool(_RE_EMAIL.match(value))
    if ioc_type == "url":
        return bool(_RE_URL.match(value))
    if ioc_type == "hash":
        return bool(_RE_HASH.match(value))
    return False


def _lookup_single(ioc_type: str, value: str, offline: bool | None = None) -> Dict:
    settings = _make_settings(offline)
    report = run_pipeline(value, settings=settings)

    matched: Dict | None = None
    for item in report.get("ioc_results", []):
        if item.get("type") == ioc_type and str(item.get("value", "")).lower() == value.lower():
            matched = item
            break

    if matched is None:
        for item in report.get("ioc_results", []):
            if item.get("type") == ioc_type:
                matched = item
                break

    if matched is None:
        return {
            "ioc_type": ioc_type,
            "value": value,
            "malicious": False,
            "risk": 0.0,
            "severity": "unknown",
            "explanation": {"reason": "ioc_not_extracted"},
            "run_id": report.get("run_id"),
        }

    risk = float(matched.get("final_risk", 0.0))
    if risk >= 0.7:
        severity = "high"
    elif risk >= 0.4:
        severity = "medium"
    else:
        severity = "low"

    return {
        "ioc_type": ioc_type,
        "value": matched.get("value", value),
        "malicious": risk >= 0.6,
        "risk": round(risk, 3),
        "severity": severity,
        "explanation": matched.get("explanation", {}),
        "run_id": report.get("run_id"),
        "overall_risk": report.get("overall_risk"),
        "stix_bundle": report.get("stix_bundle"),
    }


def _handle_lookup(ioc_type: str):
    payload = request.get_json(silent=True) or {}
    value = str(payload.get("value", "")).strip()
    offline = payload.get("offline")

    if not value:
        return jsonify({"error": "Missing 'value'"}), 400

    if not _validate_value(ioc_type, value):
        return jsonify({"error": f"Invalid {ioc_type} value format"}), 400

    result = _lookup_single(ioc_type, value, offline=offline)
    return jsonify(result), 200


@app.route("/health", methods=["GET"])
@app.route("/api/v2/health", methods=["GET"])
def health_check():
    return (
        jsonify(
            {
                "status": "ok",
                "service": "osint-threat-intel-api",
                "version": "2.0",
            }
        ),
        200,
    )


@app.route("/extract", methods=["POST"])
@app.route("/api/v2/extract", methods=["POST"])
def extract():
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text", ""))
    iocs = extract_iocs(text)
    return jsonify({"iocs": iocs}), 200


@app.route("/analyze", methods=["POST"])
@app.route("/api/v2/analyze", methods=["POST"])
def analyze():
    payload = request.get_json(silent=True) or {}
    text = str(payload.get("text", ""))
    offline = payload.get("offline")
    if not text.strip():
        return jsonify({"error": "Missing 'text'"}), 400

    settings = _make_settings(offline)
    result = run_pipeline(text, settings=settings)
    return jsonify(result), 200


@app.route("/api/v2/lookup/domain", methods=["POST"])
def lookup_domain():
    return _handle_lookup("domain")


@app.route("/api/v2/lookup/email", methods=["POST"])
def lookup_email():
    return _handle_lookup("email")


@app.route("/api/v2/lookup/url", methods=["POST"])
def lookup_url():
    return _handle_lookup("url")


@app.route("/api/v2/lookup/hash", methods=["POST"])
def lookup_hash():
    return _handle_lookup("hash")


@app.route("/api/v2/lookup/file-hash", methods=["POST"])
@app.route("/api/v2/lookup/file_hash", methods=["POST"])
def lookup_file_hash():
    return _handle_lookup("hash")


@app.route("/api/v2/lookup", methods=["POST"])
def lookup_generic():
    payload = request.get_json(silent=True) or {}
    ioc_type = str(payload.get("type", "")).strip().lower()
    accepted_types = {"domain", "email", "url", "hash"}
    if ioc_type not in accepted_types:
        return jsonify({"error": "Invalid or missing 'type'", "accepted_types": sorted(accepted_types)}), 400
    return _handle_lookup(ioc_type)


@app.route("/api/v2/lookup/batch", methods=["POST"])
def lookup_batch():
    payload = request.get_json(silent=True) or {}
    items: List[Dict] = payload.get("items", [])
    offline = payload.get("offline")

    if not isinstance(items, list) or not items:
        return jsonify({"error": "'items' must be a non-empty list"}), 400

    accepted_types = {"domain", "email", "url", "hash"}
    results: List[Dict] = []
    errors: List[Dict] = []

    for index, item in enumerate(items):
        ioc_type = str(item.get("type", "")).strip().lower()
        value = str(item.get("value", "")).strip()

        if ioc_type not in accepted_types:
            errors.append({"index": index, "error": "invalid_type", "type": ioc_type})
            continue
        if not value:
            errors.append({"index": index, "error": "missing_value"})
            continue
        if not _validate_value(ioc_type, value):
            errors.append({"index": index, "error": "invalid_format", "type": ioc_type, "value": value})
            continue

        results.append(_lookup_single(ioc_type, value, offline=offline))

    summary = {
        "requested": len(items),
        "processed": len(results),
        "errors": len(errors),
        "malicious": sum(1 for item in results if item.get("malicious") is True),
    }

    return jsonify({"summary": summary, "results": results, "errors": errors}), 200


@app.route("/api/v2/metrics/overview", methods=["GET"])
def metrics_overview():
    storage = Storage(DEFAULT_SETTINGS.db_path)
    metrics = storage.get_overview_metrics()
    return jsonify({"metrics": metrics}), 200


@app.route("/api/v2/metrics/sources", methods=["GET"])
def metrics_sources():
    storage = Storage(DEFAULT_SETTINGS.db_path)
    data = storage.list_source_confidence()
    return jsonify({"sources": data, "count": len(data)}), 200


@app.route("/api/v2/runs/recent", methods=["GET"])
def recent_runs():
    limit = _coerce_limit(request.args.get("limit"), default=20, maximum=200)
    storage = Storage(DEFAULT_SETTINGS.db_path)
    runs = storage.list_recent_runs(limit=limit)
    return jsonify({"runs": runs, "count": len(runs)}), 200


@app.route("/api/v2/runs/<int:run_id>", methods=["GET"])
def run_detail(run_id: int):
    storage = Storage(DEFAULT_SETTINGS.db_path)
    data = storage.get_run_detail(run_id)
    if data is None:
        return jsonify({"error": "run_not_found", "run_id": run_id}), 404
    return jsonify(data), 200


@app.route("/api/v2/platform/info", methods=["GET"])
def platform_info():
    return (
        jsonify(
            {
                "name": "OSINT Threat Intelligence Platform",
                "api_version": "v2",
                "lookup_types": ["domain", "email", "url", "hash"],
                "endpoints": {
                    "analyze": "/api/v2/analyze",
                    "batch_lookup": "/api/v2/lookup/batch",
                    "metrics_overview": "/api/v2/metrics/overview",
                    "metrics_sources": "/api/v2/metrics/sources",
                    "recent_runs": "/api/v2/runs/recent",
                },
            }
        ),
        200,
    )


@app.route("/dashboard", methods=["GET"])
@app.route("/api/v2/dashboard", methods=["GET"])
def dashboard():
    return render_template("dashboard.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
