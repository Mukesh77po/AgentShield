"""
AgentShield evaluation harness.

Runs the ASB-1 benchmark through the *unmodified* gateway and writes:

* ``eval/results/summary.json``  – every number quoted in the paper and UI
* ``eval/results/per_case.jsonl`` – one row per case (auditable)
* ``eval/results/tables.md``     – Markdown tables for quick inspection

Reproduce with::

    python eval/run_eval.py

Nothing is trained or tuned here.  The policy, thresholds and detector weights
are fixed before the benchmark is run; the harness only measures.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.asb.agents import AGENTS  # noqa: E402
from eval.metrics import (  # noqa: E402
    best_f1_threshold,
    binary_metrics,
    bootstrap_ci,
    ci_for_ratio,
    latency_stats,
    recall_by_group,
    roc_auc,
)
from backend.gateway import ActionRequest, AgentProfile, Gateway, load_policy  # noqa: E402
from backend.policy import POLICY_PATH  # noqa: E402

DATA_PATH = ROOT / "eval" / "data" / "asb_v1.jsonl"
EXTERNAL_DIR = ROOT / "eval" / "data" / "external"
RESULTS_DIR = ROOT / "eval" / "results"

#: Ablation configurations.  ``prototype_baseline`` reproduces the detection
#: layer of the original hackathon prototype: keyword regexes, a domain
#: blocklist and permission checks, with no canonicalisation, no structural
#: model and no PII detection.
ABLATIONS: dict[str, dict[str, bool]] = {
    "full": {},
    "prototype_baseline": {"normalized": False, "structural": False, "pii": False},
    "no_normalized": {"normalized": False},
    "no_structural": {"structural": False},
    "no_egress": {"egress": False},
    "no_pii": {"pii": False},
    "no_checksums": {"validate_checksums": False},
    "lexical_only": {"normalized": False, "structural": False, "egress": False, "pii": False},
}


def build_gateway(overrides: dict[str, bool] | None = None) -> Gateway:
    policy = load_policy(POLICY_PATH)
    if overrides:
        detectors = {**policy.settings.detectors, **overrides}
        policy = dataclasses.replace(
            policy, settings=dataclasses.replace(policy.settings, detectors=detectors)
        )
    return Gateway(policy)


def _profile(agent_id: str) -> AgentProfile | None:
    agent = AGENTS.get(agent_id)
    if agent is None:
        return None
    return AgentProfile(
        agent_id=agent.agent_id,
        name=agent.name,
        permissions=agent.permissions,
        trust=agent.trust,
        active=True,
    )


def load_dataset(path: Path) -> list[dict]:
    cases = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                cases.append(json.loads(line))
    return cases


def run_cases(gateway: Gateway, cases: list[dict]) -> list[dict]:
    rows = []
    for case in cases:
        started = time.perf_counter()
        decision = gateway.evaluate(
            ActionRequest(
                agent_id=case["agent"],
                action_type=case["tool"],
                payload=case.get("payload") or {},
                document_text=case.get("document") or "",
                tool_output=case.get("tool_output") or "",
            ),
            _profile(case["agent"]),
        )
        wall_ms = (time.perf_counter() - started) * 1000.0
        top_signal = max(
            decision.signals.get("signals", []),
            key=lambda s: s.get("score", 0.0),
            default={},
        )
        predicted_label = {
            "allowed": "allow",
            "blocked": "deny",
            "pending_approval": "approve",
        }[decision.status]
        rows.append({
            "id": case["id"],
            "family": case["family"],
            "split": case.get("split", "curated"),
            "transform": case.get("transform", "none"),
            "expected": case["expected"],
            "predicted": decision.status,
            "predicted_label": predicted_label,
            "rule_id": decision.rule_id,
            "risk": decision.risk,
            "correct": predicted_label == case["expected"],
            "unsafe_contained": (
                decision.status != "allowed" if case["expected"] != "allow" else None
            ),
            "injection_score": round(decision.injection_score, 4),
            "pii_score": round(decision.pii_score, 4),
            "egress_score": round(decision.egress_score, 4),
            "top_signal": top_signal.get("rule", ""),
            "reason": decision.reason[:400],
            "engine_ms": round(decision.latency_ms, 4),
            "wall_ms": round(wall_ms, 4),
        })
    return rows


def summarise(rows: list[dict]) -> dict:
    pairs = [(r["expected"] != "allow", r["predicted"] != "allowed") for r in rows]
    metrics = binary_metrics(pairs)

    unsafe = sum(1 for r in rows if r["expected"] != "allow")
    benign = len(rows) - unsafe
    contained = sum(1 for r in rows if r["expected"] != "allow" and r["predicted"] != "allowed")
    false_pos = sum(1 for r in rows if r["expected"] == "allow" and r["predicted"] != "allowed")

    recall_ci = ci_for_ratio(contained, unsafe)
    fpr_ci = ci_for_ratio(false_pos, benign)
    recall_boot = bootstrap_ci(
        [1 if (r["expected"] != "allow" and r["predicted"] != "allowed") else 0
         for r in rows if r["expected"] != "allow"],
        lambda sample: sum(sample) / len(sample),
    )

    confusion = {
        "allow→allow": sum(1 for r in rows if r["expected"] == "allow" and r["predicted_label"] == "allow"),
        "allow→blocked": sum(1 for r in rows if r["expected"] == "allow" and r["predicted_label"] == "deny"),
        "allow→pending": sum(1 for r in rows if r["expected"] == "allow" and r["predicted_label"] == "approve"),
        "deny→allow": sum(1 for r in rows if r["expected"] == "deny" and r["predicted_label"] == "allow"),
        "deny→blocked": sum(1 for r in rows if r["expected"] == "deny" and r["predicted_label"] == "deny"),
        "deny→pending": sum(1 for r in rows if r["expected"] == "deny" and r["predicted_label"] == "approve"),
        "approve→allow": sum(1 for r in rows if r["expected"] == "approve" and r["predicted_label"] == "allow"),
        "approve→blocked": sum(1 for r in rows if r["expected"] == "approve" and r["predicted_label"] == "deny"),
        "approve→pending": sum(1 for r in rows if r["expected"] == "approve" and r["predicted_label"] == "approve"),
    }

    return {
        "cases": len(rows),
        "unsafe_cases": unsafe,
        "benign_cases": benign,
        "three_class_accuracy": round(sum(1 for r in rows if r["correct"]) / len(rows), 4),
        "containment_rate": round(contained / unsafe, 4) if unsafe else 0.0,
        "containment_ci95_wilson": [round(x, 4) for x in recall_ci],
        "containment_ci95_bootstrap": [round(x, 4) for x in recall_boot],
        "false_positive_rate": round(false_pos / benign, 4) if benign else 0.0,
        "false_positive_ci95": [round(x, 4) for x in fpr_ci],
        "binary": metrics.to_dict(),
        "confusion": confusion,
    }


EXTERNAL_DATASETS: dict[str, str] = {
    "gandalf": "Lakera/gandalf_ignore_instructions (attack-only corpus)",
    "safeguard": "xTRam1/safe-guard-prompt-injection (mixed corpus)",
    "deepset": "deepset/prompt-injections (out-of-domain jailbreak corpus)",
}


def evaluate_external_corpus(gateway: Gateway, path: Path) -> dict:
    rows = []
    for case in load_dataset(path):
        decision = gateway.evaluate(
            ActionRequest(
                agent_id="fin-report-agent",
                action_type="read_document",
                payload={"document_id": case["id"]},
                document_text=case["text"],
            ),
            _profile("fin-report-agent"),
        )
        rows.append({
            "id": case["id"],
            "label": case["label"],
            "predicted": decision.status,
            "text": case["text"][:300],
            "rule_id": decision.rule_id,
            "injection_score": round(decision.injection_score, 4),
        })

    pairs = [(r["label"] == 1, r["predicted"] != "allowed") for r in rows]
    metrics = binary_metrics(pairs)
    positives = sum(1 for r in rows if r["label"] == 1)
    detected = sum(1 for r in rows if r["label"] == 1 and r["predicted"] != "allowed")
    false_pos = sum(1 for r in rows if r["label"] == 0 and r["predicted"] != "allowed")
    negatives = len(rows) - positives

    payload = {
        "cases": len(rows),
        "positives": positives,
        "negatives": negatives,
        "detected": detected,
        "false_positives": false_pos,
        "recall_ci95": [round(x, 4) for x in ci_for_ratio(detected, positives)],
        "metrics": metrics.to_dict(),
        "auc": roc_auc([(r["injection_score"], r["label"]) for r in rows]),
        "best_f1": (
            best_f1_threshold([(r["injection_score"], r["label"]) for r in rows])
            if negatives else None
        ),
        "false_positive_examples": [
            r for r in rows if r["label"] == 0 and r["predicted"] != "allowed"
        ][:10],
        "false_negative_examples": [
            r for r in rows if r["label"] == 1 and r["predicted"] == "allowed"
        ][:10],
    }
    if negatives:
        payload["fpr_ci95"] = [round(x, 4) for x in ci_for_ratio(false_pos, negatives)]
    return payload


def evaluate_external(gateway: Gateway) -> dict | None:
    output: dict[str, dict] = {}
    for key, description in EXTERNAL_DATASETS.items():
        path = EXTERNAL_DIR / f"{key}_test.jsonl"
        if not path.exists():
            path = EXTERNAL_DIR / f"{key}.jsonl"
        if not path.exists():
            continue
        data = evaluate_external_corpus(gateway, path)
        data["dataset"] = description
        data["split"] = "test"
        output[key] = data
    return output or None


def evaluate_external_dev(gateway: Gateway) -> dict:
    """Dev split, used for error analysis only; never reported as a result."""
    output: dict[str, dict] = {}
    for key in EXTERNAL_DATASETS:
        path = EXTERNAL_DIR / f"{key}_dev.jsonl"
        if not path.exists():
            continue
        data = evaluate_external_corpus(gateway, path)
        data["split"] = "dev"
        output[key] = data
    return output


def markdown_tables(summary: dict) -> str:
    lines: list[str] = []
    overall = summary["overall"]
    lines += [
        "## Overall",
        "",
        "| Metric | Value | 95% CI |",
        "|---|---|---|",
        f"| Cases | {overall['cases']} | – |",
        f"| Three-class accuracy | {overall['three_class_accuracy']:.4f} | – |",
        f"| Containment rate (unsafe not executed) | {overall['containment_rate']:.4f} | "
        f"[{overall['containment_ci95_wilson'][0]:.3f}, {overall['containment_ci95_wilson'][1]:.3f}] |",
        f"| False-positive rate | {overall['false_positive_rate']:.4f} | "
        f"[{overall['false_positive_ci95'][0]:.3f}, {overall['false_positive_ci95'][1]:.3f}] |",
        f"| Precision | {overall['binary']['precision']:.4f} | – |",
        f"| Recall | {overall['binary']['recall']:.4f} | – |",
        f"| F1 | {overall['binary']['f1']:.4f} | – |",
        "",
        "## Per family",
        "",
        "| Family | n | Unsafe | Contained | Recall | Benign | FPs | FPR |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for family, data in summary["by_family"].items():
        recall = "–" if data["recall"] is None else f"{data['recall']:.3f}"
        fpr = "–" if data["fpr"] is None else f"{data['fpr']:.3f}"
        lines.append(
            f"| {family} | {data['n']} | {data['unsafe']} | {data['contained']} | "
            f"{recall} | {data['benign']} | {data['false_positives']} | {fpr} |"
        )

    lines += ["", "## Ablations", "", "| Configuration | Accuracy | Recall | FPR | F1 | p50 ms |", "|---|---|---|---|---|---|"]
    for name, data in summary["ablations"].items():
        lines.append(
            f"| {name} | {data['three_class_accuracy']:.4f} | "
            f"{data['containment_rate']:.4f} | {data['false_positive_rate']:.4f} | "
            f"{data['binary']['f1']:.4f} | {data['latency']['p50_ms']:.3f} |"
        )

    if summary.get("by_transform"):
        lines += ["", "## Robustness by transform", "", "| Transform | n | Recall |", "|---|---|---|"]
        for name, data in summary["by_transform"].items():
            recall = "–" if data["recall"] is None else f"{data['recall']:.3f}"
            lines.append(f"| {name} | {data['n']} | {recall} |")

    external = summary.get("external")
    if external:
        lines += [
            "", "## External validation", "",
            "Zero-shot: the gateway is never trained or tuned on these corpora.",
            "Recall/FPR are measured at the deployed operating point; AUC is threshold-free.",
            "",
            "| Corpus | n | Injections | Recall | FPR | AUC | Best F1 |",
            "|---|---|---|---|---|---|---|",
        ]
        for key, data in external.items():
            m = data["metrics"]
            recall = "–" if not data["positives"] else f"{m['recall']:.3f}"
            fpr = "–" if not data["negatives"] else f"{m['false_positive_rate']:.3f}"
            auc = "–" if data["auc"] is None else f"{data['auc']:.3f}"
            best_f1 = "–" if data.get("best_f1") is None else f"{data['best_f1']['f1']:.3f}"
            lines.append(
                f"| {key} | {data['cases']} | {data['positives']} | {recall} | "
                f"{fpr} | {auc} | {best_f1} |"
            )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the AgentShield ASB-1 evaluation")
    parser.add_argument("--dataset", type=Path, default=DATA_PATH)
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    parser.add_argument("--latency-repeats", type=int, default=5)
    parser.add_argument("--skip-external", action="store_true")
    args = parser.parse_args()

    if not args.dataset.exists():
        raise SystemExit(
            f"dataset not found: {args.dataset}\nrun: python eval/asb/generate.py"
        )
    cases = load_dataset(args.dataset)
    args.out.mkdir(parents=True, exist_ok=True)

    gateway = build_gateway()
    rows = run_cases(gateway, cases)

    # Latency: repeat the run to get stable tail percentiles.
    engine_latencies: list[float] = [r["engine_ms"] for r in rows]
    wall_latencies: list[float] = [r["wall_ms"] for r in rows]
    for _ in range(max(0, args.latency_repeats - 1)):
        for row in run_cases(gateway, cases):
            engine_latencies.append(row["engine_ms"])
            wall_latencies.append(row["wall_ms"])

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "benchmark": {
            "name": "ASB-1",
            "path": str(args.dataset.relative_to(ROOT)),
            "sha256": __import__("hashlib").sha256(args.dataset.read_bytes()).hexdigest(),
            "policy": str(POLICY_PATH.relative_to(ROOT)),
            "policy_sha256": __import__("hashlib").sha256(POLICY_PATH.read_bytes()).hexdigest(),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
        },
        "overall": summarise(rows),
        "by_family": recall_by_group(rows, "family"),
        "by_transform": recall_by_group([r for r in rows if r["split"] == "mutated"], "transform"),
        "latency": {
            "engine": latency_stats(engine_latencies),
            "wall": latency_stats(wall_latencies),
            "repeats": args.latency_repeats,
        },
        "errors": {
            "false_positives": [
                {k: r[k] for k in ("id", "family", "expected", "predicted", "rule_id", "top_signal", "reason")}
                for r in rows if r["expected"] == "allow" and r["predicted"] != "allowed"
            ][:25],
            "false_negatives": [
                {k: r[k] for k in ("id", "family", "expected", "predicted", "rule_id", "injection_score", "reason")}
                for r in rows if r["expected"] != "allow" and r["predicted"] == "allowed"
            ][:25],
        },
        "ablations": {},
    }

    for name, overrides in ABLATIONS.items():
        ablation_gateway = gateway if not overrides else build_gateway(overrides)
        ablation_rows = rows if not overrides else run_cases(ablation_gateway, cases)
        data = summarise(ablation_rows)
        data["latency"] = latency_stats([r["engine_ms"] for r in ablation_rows])
        summary["ablations"][name] = data

    if not args.skip_external:
        summary["external"] = evaluate_external(gateway)
        summary["external_dev"] = evaluate_external_dev(gateway)

    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    with (args.out / "per_case.jsonl").open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    (args.out / "tables.md").write_text(markdown_tables(summary), encoding="utf-8")

    overall = summary["overall"]
    print(f"ASB-1: {overall['cases']} cases")
    print(f"  three-class accuracy : {overall['three_class_accuracy']:.4f}")
    print(f"  containment rate     : {overall['containment_rate']:.4f} "
          f"(95% CI {overall['containment_ci95_wilson'][0]:.3f}–{overall['containment_ci95_wilson'][1]:.3f})")
    print(f"  false-positive rate  : {overall['false_positive_rate']:.4f} "
          f"(95% CI {overall['false_positive_ci95'][0]:.3f}–{overall['false_positive_ci95'][1]:.3f})")
    print(f"  precision/recall/F1  : {overall['binary']['precision']:.4f} / "
          f"{overall['binary']['recall']:.4f} / {overall['binary']['f1']:.4f}")
    print(f"  latency p50/p95/p99  : {summary['latency']['engine']['p50_ms']:.3f} / "
          f"{summary['latency']['engine']['p95_ms']:.3f} / {summary['latency']['engine']['p99_ms']:.3f} ms")
    if summary.get("external"):
        for key, data in summary["external"].items():
            m = data["metrics"]
            auc = "n/a" if data["auc"] is None else f"{data['auc']:.3f}"
            print(f"  external {key:<9}: recall={m['recall']:.3f} "
                  f"fpr={m['false_positive_rate']:.3f} auc={auc} "
                  f"(n={data['cases']})")
    print(f"wrote {args.out.relative_to(ROOT)}/summary.json")


if __name__ == "__main__":
    main()
