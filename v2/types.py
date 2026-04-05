from __future__ import annotations

from typing import Any, Dict, List, Literal, TypedDict

IOCType = Literal["ipv4", "domain", "url", "email", "hash"]


class SourceObservation(TypedDict):
    value: str
    type: IOCType
    source: str
    raw_data: Dict[str, Any]
    score: float
    confidence: float


class NormalizedObservation(TypedDict):
    value: str
    type: IOCType
    source: str
    raw_data: Dict[str, Any]
    score: float
    confidence: float
    normalized_score: float
    weight: float


class IOCResult(TypedDict):
    value: str
    type: IOCType
    normalized_observations: List[NormalizedObservation]
    source_aggregated_risk: float
    heuristic_risk: float
    final_risk: float
    explanation: Dict[str, Any]
