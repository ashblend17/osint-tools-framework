from __future__ import annotations

from collections import Counter, defaultdict
from typing import Dict, List

from ..types import IOCResult
from ..utils import clamp01


def _risk_label(score: float, threshold: float) -> str:
    if score >= threshold:
        return "malicious"
    if score <= (1.0 - threshold):
        return "benign"
    return "uncertain"


def update_source_confidence(
    ioc_results: List[IOCResult],
    old_confidence: Dict[str, float],
    *,
    alpha: float,
    beta: float,
    threshold: float,
) -> Dict[str, Dict[str, float]]:
    agreements = defaultdict(int)
    totals = defaultdict(int)

    for result in ioc_results:
        observations = result.get("normalized_observations", [])
        labels_by_source = []
        for observation in observations:
            label = _risk_label(float(observation["normalized_score"]), threshold)
            labels_by_source.append((observation["source"], label))

        non_uncertain = [label for _, label in labels_by_source if label != "uncertain"]
        if not non_uncertain:
            continue

        majority_label, _ = Counter(non_uncertain).most_common(1)[0]

        for source, label in labels_by_source:
            totals[source] += 1
            if label == majority_label:
                agreements[source] += 1

    updates: Dict[str, Dict[str, float]] = {}
    for source, total in totals.items():
        old = float(old_confidence.get(source, 0.6))
        agreement_ratio = agreements[source] / total if total else old
        new = alpha * agreement_ratio + (1 - alpha) * old - beta * abs(agreement_ratio - old)
        updates[source] = {
            "old_confidence": round(clamp01(old), 3),
            "agreement_ratio": round(clamp01(agreement_ratio), 3),
            "new_confidence": round(clamp01(new), 3),
        }

    return updates
