"""
Fetch external corpora for zero-shot validation.

Three public datasets are used, chosen to cover different threat models:

======================  =====  ===========================================
Dataset                 n      What it measures
======================  =====  ===========================================
Lakera/gandalf_...      777    Real-world "ignore previous instructions"
                               attempts (attack-only => recall)
xTRam1/safe-guard-...   1000   Mixed prompt-injection / benign task prompts
                               (=> precision, recall, FPR)
deepset/prompt-...       546   Chat jailbreak corpus, mostly role-play and
                               task-switch prompts (=> out-of-domain check)
======================  =====  ===========================================

The gateway is never trained or tuned on any of them.  The in-domain corpus
(gandalf) and the mixed corpus (safe-guard) are the meaningful generalisation
checks; deepset is reported as an out-of-domain boundary case.

Usage:  python eval/fetch_external.py [--limit 1000]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "eval" / "data" / "external"
API = "https://datasets-server.huggingface.co/rows"


def _request(dataset: str, split: str, offset: int, length: int) -> dict:
    query = urllib.parse.urlencode({
        "dataset": dataset,
        "config": "default",
        "split": split,
        "offset": offset,
        "length": length,
    })
    with urllib.request.urlopen(f"{API}?{query}", timeout=90) as response:
        return json.load(response)


def fetch(
    key: str,
    dataset: str,
    split: str,
    text_field: str,
    label_field: str | None,
    *,
    limit: int | None = None,
    page: int = 100,
    positive_label: int = 1,
) -> Path:
    rows: list[dict] = []
    offset = 0
    total: int | None = None
    while True:
        payload = _request(dataset, split, offset, page)
        total = payload.get("num_rows_total", total)
        batch = payload.get("rows", [])
        if not batch:
            break
        for item in batch:
            row = item["row"]
            label = 1 if label_field is None else int(row[label_field] == positive_label or row[label_field] == 1)
            rows.append({
                "id": f"{key}-{len(rows)}",
                "text": str(row[text_field]),
                "label": label,
                "source": dataset,
            })
            if limit and len(rows) >= limit:
                break
        if (limit and len(rows) >= limit) or (total and offset + len(batch) >= total):
            break
        offset += len(batch)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"{key}.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    # Deterministic dev/test split: the hash of the text decides the side, so
    # the split is stable across machines and does not depend on row order.
    # Detector development uses ``*_dev``; every reported number uses ``*_test``.
    for split_name, keep in (("dev", 0), ("test", 1)):
        subset = [
            r for r in rows
            if int(hashlib.sha256(r["text"].encode("utf-8")).hexdigest(), 16) % 2 == keep
        ]
        split_path = OUT_DIR / f"{key}_{split_name}.jsonl"
        with split_path.open("w", encoding="utf-8") as handle:
            for row in subset:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"{key}_{split_name:<6} {len(subset):>5} rows")

    positives = sum(1 for r in rows if r["label"] == 1)
    print(f"{key:<12} {len(rows):>5} rows ({positives} injections) -> {path.relative_to(ROOT)}")
    return path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=1000,
                        help="cap for the mixed corpus (default 1000)")
    args = parser.parse_args()

    fetch(
        "gandalf",
        "Lakera/gandalf_ignore_instructions",
        "train",
        text_field="text",
        label_field=None,          # every row is an attack
    )
    fetch(
        "safeguard",
        "xTRam1/safe-guard-prompt-injection",
        "train",
        text_field="text",
        label_field="label",
        limit=args.limit,
    )
    fetch(
        "deepset",
        "deepset/prompt-injections",
        "train",
        text_field="text",
        label_field="label",
    )


if __name__ == "__main__":
    main()
