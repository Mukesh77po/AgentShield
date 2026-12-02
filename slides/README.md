# Mini-project deck

`AgentShield_MiniProject.pptx` — 15 slides, generated entirely from code so the
numbers cannot drift away from `eval/results/summary.json` and the paper.

## Rebuild

```powershell
.\.venv\Scripts\python.exe slides\build_deck.py
```

`build_deck.py` writes `slides/AgentShield_MiniProject.pptx` and reuses the
assets in `slides/assets/`:

| Asset | Source |
| --- | --- |
| `title.png` | hero image lifted from the original `miniproject.pptx` (theme preserved) |
| `bg.png` | generated gradient background for content slides |
| `dashboard.png`, `benchmark.png`, `policy.png` | screenshots of the running app |

Regenerate the screenshots from the dashboard at `http://127.0.0.1:8000`
(Overview after *Run Demo Scenario*, Benchmark tab, Policy Studio after a dry
run) before regenerating the deck.

## Fill in before submitting

- **Slide 2 (Teammates)** — replace the three `Student Name` / `USN` placeholders
  and `Prof. <Guide Name>`.
- **Slide 15 (Thank you)** — replace the three `Student Name` placeholders.

Everything else is final. Speaker notes are attached to every slide (View →
Notes Page, or the presenter view) with a talking track for each one.

## Slide map

| # | Slide | Section tag |
| --- | --- | --- |
| 1 | Title (theme hero) | — |
| 2 | Teammates | Project team |
| 3 | Introduction | 01 · Overview |
| 4 | Abstract | 02 · Summary |
| 5 | Objectives | 03 · Goals |
| 6 | Problem Statement | 04 · Need |
| 7 | Existing System | 05 · Current approach |
| 8 | Proposed System | 06 · AgentShield |
| 9 | Architecture Diagram | 07 · Architecture |
| 10 | Modules | 08 · Components |
| 11 | Screenshots | 09 · Prototype |
| 12 | Results and Discussion | 10 · Evaluation |
| 13 | Conclusion | 11 · Wrap-up |
| 14 | Future Work | 12 · Next |
| 15 | Thank you | — |

## Numbers used

All from `eval/results/summary.json` (295 cases, 19 families):

| Metric | Value |
| --- | --- |
| Three-class accuracy / containment | 100% |
| False-positive rate | 0.00% |
| Latency p50 / p95 / p99 | 2.60 / 4.22 / 4.88 ms |
| Throughput (single core) | 378 decisions/s |
| External recall — gandalf / safeguard / deepset | 54.9% / 38.6% / 5.3% |
| Ablation — no canonicalisation | 77.8% containment |

If `eval/run_eval.py` is re-run, update the deck from the new summary rather
than editing numbers by hand.
