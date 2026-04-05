from __future__ import annotations

from typing import Any, Dict, List

from ..types import IOCResult


def build_json_report(
    *,
    run_id: int,
    extracted_iocs: Dict[str, Any],
    ioc_results: List[IOCResult],
    overall_risk: float,
    confidence_updates: Dict[str, Dict[str, float]],
) -> Dict[str, Any]:
    return {
        "run_id": run_id,
        "pipeline_version": "2.0",
        "extracted_iocs": extracted_iocs,
        "ioc_results": ioc_results,
        "overall_risk": round(overall_risk, 3),
        "confidence_updates": confidence_updates,
    }
