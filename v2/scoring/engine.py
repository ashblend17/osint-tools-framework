from __future__ import annotations

from typing import Dict, List

from ..types import IOCType, NormalizedObservation
from ..utils import clamp01
from .heuristics import compute_heuristic_score


def score_ioc(
    value: str,
    ioc_type: IOCType,
    normalized_observations: List[NormalizedObservation],
    source_aggregated_risk: float,
) -> Dict[str, float | Dict[str, object]]:
    heuristic_data = compute_heuristic_score(value, ioc_type)
    heuristic_risk = float(heuristic_data["heuristic_score"])

    final_risk = clamp01((0.75 * source_aggregated_risk) + (0.25 * heuristic_risk))

    explanation = {
        "source_risk_component": round(source_aggregated_risk, 3),
        "heuristic_risk_component": round(heuristic_risk, 3),
        "source_weight": 0.75,
        "heuristic_weight": 0.25,
        "heuristic_signals": heuristic_data.get("signals", {}),
        "source_breakdown": [
            {
                "source": item["source"],
                "normalized_score": item["normalized_score"],
                "confidence": item["confidence"],
                "weight": item["weight"],
            }
            for item in normalized_observations
        ],
    }

    return {
        "heuristic_risk": round(heuristic_risk, 3),
        "final_risk": round(final_risk, 3),
        "explanation": explanation,
    }
