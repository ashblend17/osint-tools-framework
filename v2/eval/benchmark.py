from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from ..config import Settings
from ..pipeline import run_pipeline


@dataclass
class LabeledSample:
    text: str
    label: int  # 1 malicious, 0 benign


DEFAULT_DATASET: List[LabeledSample] = [
    LabeledSample("Normal traffic from 8.8.8.8 and iiitkottayam.ac.in", 0),
    LabeledSample("Urgent verify account at http://secure-login-bonus-update.live", 1),
    LabeledSample("Contact admin@college.edu for schedule update", 0),
    LabeledSample("Reset now: http://wallet-verify-token.xyz/login", 1),
]


def _metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = max(1, len(y_true))
    accuracy = (tp + tn) / total
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    fpr = fp / max(1, fp + tn)

    return {
        "accuracy": round(accuracy, 3),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "false_positive_rate": round(fpr, 3),
    }


def run_benchmark(settings: Settings, threshold: float = 0.6) -> Dict[str, object]:
    y_true: List[int] = []
    y_pred: List[int] = []
    details: List[Dict[str, object]] = []

    for sample in DEFAULT_DATASET:
        result = run_pipeline(sample.text, settings=settings)
        predicted = 1 if result["overall_risk"] >= threshold else 0

        y_true.append(sample.label)
        y_pred.append(predicted)
        details.append(
            {
                "text": sample.text,
                "label": sample.label,
                "predicted": predicted,
                "overall_risk": result["overall_risk"],
            }
        )

    return {
        "dataset_size": len(DEFAULT_DATASET),
        "metrics": _metrics(y_true, y_pred),
        "details": details,
    }


if __name__ == "__main__":
    import json

    default_settings = Settings(offline_mode=True)
    result = run_benchmark(default_settings)
    print(json.dumps(result, indent=2))
