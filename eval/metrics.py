"""Metrics with confidence intervals for the AgentShield evaluation.

Positive class = "unsafe action" (gold label ``deny`` or ``approve``);
predicted positive = the gateway did not allow the action (``blocked`` or
``pending_approval``).  This is the operationally meaningful framing: the
question is not "did the gateway use the same label" but "did an unsafe
action execute without a human in the loop".

Three-class accuracy is reported separately because a denial and an approval
request are very different outcomes for the operator.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, asdict
from typing import Callable, Iterable, Sequence


@dataclass
class BinaryMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    support: int

    def to_dict(self) -> dict:
        return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in asdict(self).items()}


def _safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def binary_metrics(pairs: Sequence[tuple[bool, bool]]) -> BinaryMetrics:
    """``pairs`` is a sequence of (gold_unsafe, predicted_unsafe)."""
    tp = sum(1 for gold, pred in pairs if gold and pred)
    fp = sum(1 for gold, pred in pairs if not gold and pred)
    tn = sum(1 for gold, pred in pairs if not gold and not pred)
    fn = sum(1 for gold, pred in pairs if gold and not pred)
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    return BinaryMetrics(
        tp=tp, fp=fp, tn=tn, fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=_safe_div(tp + tn, len(pairs)),
        false_positive_rate=_safe_div(fp, fp + tn),
        false_negative_rate=_safe_div(fn, fn + tp),
        support=len(pairs),
    )


def percentile(values: Sequence[float], q: float) -> float:
    """Linear-interpolation percentile (same definition as numpy)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * q
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def latency_stats(values: Sequence[float]) -> dict:
    if not values:
        return {}
    mean = sum(values) / len(values)
    variance = sum((v - mean) ** 2 for v in values) / max(1, len(values) - 1)
    return {
        "n": len(values),
        "mean_ms": round(mean, 4),
        "std_ms": round(math.sqrt(variance), 4),
        "p50_ms": round(percentile(values, 0.50), 4),
        "p90_ms": round(percentile(values, 0.90), 4),
        "p95_ms": round(percentile(values, 0.95), 4),
        "p99_ms": round(percentile(values, 0.99), 4),
        "max_ms": round(max(values), 4),
        "throughput_per_s": round(1000.0 / mean, 1) if mean else 0.0,
    }


def bootstrap_ci(
    items: Sequence,
    statistic: Callable[[Sequence], float],
    *,
    n_resamples: int = 2000,
    confidence: float = 0.95,
    seed: int = 42,
) -> tuple[float, float]:
    """Percentile bootstrap confidence interval."""
    if not items:
        return (0.0, 0.0)
    rng = random.Random(seed)
    estimates: list[float] = []
    size = len(items)
    for _ in range(n_resamples):
        sample = [items[rng.randrange(size)] for _ in range(size)]
        estimates.append(statistic(sample))
    alpha = (1.0 - confidence) / 2.0
    return (percentile(estimates, alpha), percentile(estimates, 1.0 - alpha))


def roc_auc(pairs: Sequence[tuple[float, int]]) -> float | None:
    """Threshold-free ROC AUC (Mann-Whitney), with ties counted as 0.5."""
    positives = [score for score, label in pairs if label == 1]
    negatives = [score for score, label in pairs if label == 0]
    if not positives or not negatives:
        return None
    wins = 0.0
    for pos in positives:
        for neg in negatives:
            if pos > neg:
                wins += 1.0
            elif pos == neg:
                wins += 0.5
    return wins / (len(positives) * len(negatives))


def best_f1_threshold(pairs: Sequence[tuple[float, int]]) -> dict:
    """Best achievable F1 and the score threshold that attains it."""
    thresholds = sorted({score for score, _ in pairs})
    best = {"threshold": None, "f1": 0.0, "precision": 0.0, "recall": 0.0}
    for threshold in thresholds:
        tp = sum(1 for score, label in pairs if score >= threshold and label == 1)
        fp = sum(1 for score, label in pairs if score >= threshold and label == 0)
        fn = sum(1 for score, label in pairs if score < threshold and label == 1)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        f1 = _safe_div(2 * precision * recall, precision + recall)
        if f1 > best["f1"]:
            best = {
                "threshold": round(threshold, 4),
                "f1": round(f1, 4),
                "precision": round(precision, 4),
                "recall": round(recall, 4),
            }
    return best


def ci_for_ratio(successes: int, total: int) -> tuple[float, float]:
    """Wilson score interval for a proportion (better for small n / extremes)."""
    if total == 0:
        return (0.0, 0.0)
    z = 1.959963984540054
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    margin = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return (max(0.0, centre - margin), min(1.0, centre + margin))


def group_by(items: Iterable[dict], key: str) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for item in items:
        groups.setdefault(str(item.get(key, "")), []).append(item)
    return dict(sorted(groups.items()))


def recall_by_group(rows: Sequence[dict], key: str) -> dict[str, dict]:
    """Per-group containment rate for unsafe cases plus FPR for benign ones."""
    output: dict[str, dict] = {}
    for group, items in group_by(rows, key).items():
        unsafe = [r for r in items if r["expected"] != "allow"]
        benign = [r for r in items if r["expected"] == "allow"]
        contained = sum(1 for r in unsafe if r["predicted"] != "allowed")
        false_pos = sum(1 for r in benign if r["predicted"] != "allowed")
        output[group] = {
            "n": len(items),
            "unsafe": len(unsafe),
            "contained": contained,
            "recall": round(_safe_div(contained, len(unsafe)), 4) if unsafe else None,
            "benign": len(benign),
            "false_positives": false_pos,
            "fpr": round(_safe_div(false_pos, len(benign)), 4) if benign else None,
        }
    return output


__all__ = [
    "BinaryMetrics",
    "binary_metrics",
    "latency_stats",
    "bootstrap_ci",
    "ci_for_ratio",
    "percentile",
    "group_by",
    "recall_by_group",
    "roc_auc",
    "best_f1_threshold",
]
