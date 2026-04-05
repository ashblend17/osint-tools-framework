from __future__ import annotations

from statistics import mean
from typing import Any, Dict, List

from .collectors import collect_ioc_observations
from .confidence import update_source_confidence
from .config import DEFAULT_SETTINGS, Settings
from .input import extract_iocs, flatten_iocs
from .normalize import aggregate_risk, normalize_observations
from .output import build_json_report, build_stix_bundle
from .scoring import score_ioc
from .storage import Storage
from .types import IOCResult


def run_pipeline(input_text: str, settings: Settings = DEFAULT_SETTINGS) -> Dict[str, Any]:
    storage = Storage(settings.db_path)

    extracted_iocs = extract_iocs(input_text)
    flattened_iocs = flatten_iocs(extracted_iocs)
    source_conf_map = storage.get_source_confidence_map()

    ioc_results: List[IOCResult] = []

    for value, ioc_type in flattened_iocs:
        observations = collect_ioc_observations(
            value,
            ioc_type,
            settings,
            source_confidence_overrides=source_conf_map,
        )
        normalized = normalize_observations(observations)
        source_risk = aggregate_risk(normalized)
        scoring = score_ioc(value, ioc_type, normalized, source_risk)

        ioc_results.append(
            {
                "value": value,
                "type": ioc_type,
                "normalized_observations": normalized,
                "source_aggregated_risk": round(source_risk, 3),
                "heuristic_risk": float(scoring["heuristic_risk"]),
                "final_risk": float(scoring["final_risk"]),
                "explanation": scoring["explanation"],
            }
        )

    overall_risk = round(mean([item["final_risk"] for item in ioc_results]), 3) if ioc_results else 0.0

    confidence_updates = update_source_confidence(
        ioc_results,
        source_conf_map,
        alpha=settings.alpha,
        beta=settings.beta,
        threshold=settings.malicious_threshold,
    )

    run_id = storage.save_run(
        input_text=input_text,
        overall_risk=overall_risk,
        ioc_results=ioc_results,
    )
    storage.save_confidence_updates(confidence_updates)

    report = build_json_report(
        run_id=run_id,
        extracted_iocs=extracted_iocs,
        ioc_results=ioc_results,
        overall_risk=overall_risk,
        confidence_updates=confidence_updates,
    )
    report["stix_bundle"] = build_stix_bundle(ioc_results)

    return report
