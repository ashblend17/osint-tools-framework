from __future__ import annotations

from typing import List

from ..types import NormalizedObservation, SourceObservation
from ..utils import clamp01


def normalize_observations(observations: List[SourceObservation]) -> List[NormalizedObservation]:
    normalized: List[NormalizedObservation] = []
    for observation in observations:
        normalized_score = clamp01(float(observation.get("score", 0.5)))
        confidence = clamp01(float(observation.get("confidence", 0.5)))
        weight = round(normalized_score * confidence, 3)
        normalized.append(
            {
                **observation,
                "normalized_score": round(normalized_score, 3),
                "confidence": round(confidence, 3),
                "weight": weight,
            }
        )
    return normalized


def aggregate_risk(normalized_observations: List[NormalizedObservation]) -> float:
    numerator = 0.0
    denominator = 0.0
    for observation in normalized_observations:
        score = float(observation["normalized_score"])
        confidence = float(observation["confidence"])
        numerator += score * confidence
        denominator += confidence

    if denominator <= 0:
        return 0.5
    return round(clamp01(numerator / denominator), 3)
