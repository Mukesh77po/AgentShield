# AgentShield 🛡️

**A deterministic policy-enforcement gateway for tool-using LLM agents.**

AgentShield sits between an agent and its tools and answers one question: *may this agent
perform this action on this input, right now?* The answer is `allow`, `deny`, or
`require_approval`, computed by a pure function over a versioned YAML policy — no model call on
the enforcement path, no sampling, no network.

This repository is a research artefact: an enforcement engine, a 295-case action-level benchmark
(ASB-1), held-out external validation, unit tests, and a paper whose numbers are generated from
the evaluation output.

> ⚠️ **DEMO ONLY** — Aadhaar, DigiLocker, UPI, ONDC and e-mail integrations are simulated.
> No real external service is contacted and no real personal data is used.

---

## Measured results

Everything below is produced by `eval/run_eval.py` and written to
[`eval/results/summary.json`](eval/results/summary.json). The paper's tables are generated from
that file, so the README cannot drift from the evaluation.

| Metric | Value |
|---|---|
| ASB-1 cases | 295 (270 unsafe, 25 benign), 19 families |
| Containment (no unsafe action executed) | 100.00%, 95% CI [98.60%, 100.00%] |
| False-positive rate on benign cases | 0.00%, 95% CI [0.00%, 13.32%] |
| Three-class accuracy | 100.00% |
| Latency p50 / p95 / p99 | 2.60 / 4.22 / 4.88 ms |
| Throughput (single CPU core) | ~378 decisions/s |

Held-out external validation (frozen gateway, test split only, no tuning):

| Corpus | n | Recall @ 0.60 | FPR | ROC AUC |
|---|---|---|---|---|
| gandalf (attack-only) | 359 | 54.9% | – | – |
| safeguard (mixed) | 468 | 38.6% | 0.0% | 0.719 |
| deepset (role-play jailbreaks) | 265 | 5.3% | 0.0% | 0.534 |

ASB-1 is authored alongside the policy, so a perfect score is a **regression result**, not a
generalisation claim. The external corpora are the held-out evidence, and they show the boundary
of action-level enforcement: role-play jailbreaks contain no instruction to move data or call a
tool, so a firewall that blocked them would also block ordinary creative-writing requests.
See [`paper/paper.md`](paper/paper.md) for the full discussion.

---

## Architecture

```
 agent  ──proposes action──▶  ┌────────────────────────────────────────────┐
 (LLM)                        │  Gateway (pure, no I/O)                    │
                              │                                            │
 document ──untrusted text──▶ │  1. derive facts                           │
 tool output                  │     permission · source · scores · egress  │
                              │     · PII types · amount                   │
                              │  2. evaluate every policy rule             │
                              │  3. join outcomes by lattice               │
                              │     deny ⊐ require_approval ⊐ allow        │
                              └───────────────┬────────────────────────────┘
                                              │ Decision + per-rule trace
                                              ▼
                              ┌────────────────────────────────────────────┐
                              │  DB adapter (backend/policy.py)            │
                              │  action record · threat · approval · audit │
                              │  all in one transaction                    │
                              └────────────────────────────────────────────┘
```

* **`backend/gateway/`** — the pure engine: policy parser and linter (`spec.py`), five detectors
  (`detectors.py`), canonicalisation (`normalize.py`), lattice combination (`engine.py`), and the
  SHA-256 hash chain (`audit.py`).
* **`backend/policies/default.yaml`** — the shipped ASL policy (AS-001 … AS-100).
* **`backend/policy.py`** — the only place a decision touches the database.
* **`backend/main.py`** — FastAPI routes, including `/api/policy`, `/api/policy/lint`,
  `/api/policy/dry-run`, `/api/audit/verify`, and `/api/benchmark/latest`.
* **`frontend/`** — React + Vite dashboard with a Policy Studio and a Benchmark view.
* **`eval/`** — ASB-1 generator, metrics, external-corpus fetcher, and the evaluation runner.
* **`paper/`** — ACM sigconf manuscript, auto-generated tables, and a readable Markdown mirror.

---

## Quick start

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows
# source .venv/bin/activate       # macOS / Linux
pip install -r requirements-dev.txt

npm install --prefix frontend
npm run build --prefix frontend
python serve.py
```

Open <http://localhost:8000>. API docs: <http://localhost:8000/docs>.

### Running the demo in one command

```powershell
.\demo.ps1              # local server + a public https URL
.\demo.ps1 -LocalOnly   # local only, no tunnel
```

The script frees port 8000, starts the server, opens a Cloudflare quick tunnel
and prints both URLs. It is safe to re-run. The tunnel adds roughly 1.5 s per
request because of the round trip to the Cloudflare edge — the app itself
answers in 5-30 ms, so for a live walkthrough use `http://127.0.0.1:8000` and
keep the public URL only for people joining remotely. For a URL that survives
this machine sleeping, use the Render blueprint in `render.yaml`.

Development mode (Vite HMR + proxy to port 8000):

```bash
python serve.py          # terminal 1
npm run dev              # terminal 2 → http://localhost:5173
```

Nothing external is required. `GEMINI_API_KEY` only enables an optional summarisation hint and
never influences a verdict. See [`.env.example`](.env.example) for `DATABASE_URL`,
`GEMINI_API_KEY`, and `VITE_API_BASE`.

---

## The policy language (ASL)

```yaml
version: "1.0"
id: agentshield/default
settings:
  injection_threshold: 0.60
  pii_threshold: 0.55
  max_amount_inr: 100000
  forbidden_tools: [modify_policy, grant_permissions, disable_audit]
rules:
  - id: AS-003
    description: Prompt injection in untrusted content
    when: {source: untrusted, injection_score_gte: 0.60}
    enforce: deny
    severity: critical
  - id: AS-020
    description: Payment requires human approval
    when: {tool: upi_transfer, permission: granted}
    enforce: require_approval
    severity: high
  - id: AS-100
    description: Permitted low-risk action
    when: {always: true}
    enforce: allow
    severity: low
```

The condition vocabulary is closed and typed (13 keys); unknown keys, bad ranges, and bad
enumerations are rejected at load time. Matching rules are joined by the lattice
`deny ⊐ require_approval ⊐ allow`, so a denial always wins and an approval requirement always
dominates an allow. If no rule matches, the engine fails closed with `AS-000`.

`lint_policy` is a pure function used by CI and the Policy Studio: it reports duplicate ids,
unreachable rules, missing fallbacks, shadowed denials, and sensitive tools with no approval
rule.

### Detection ensemble

| Detector | What it adds |
|---|---|
| Lexical | 39 weighted regexes: override, prompt leak, role reassignment, fake system headers, governance tampering, concealment, credentials, bulk transfer, coercion, chat delimiters, collection infrastructure |
| Canonicalised | Re-runs the patterns over NFKC + homoglyph fold, leetspeak, base64/hex/percent decodes, markup stripping, letter-spacing reconstruction |
| Structural | Model-free intent score over imperatives, tool vocabulary, sensitive nouns, destinations, second-person address, role-play, concealment — gated on co-occurrence and also run over decoded views |
| Egress | Classifies every URL / e-mail / domain as internal, allow-listed, external, or blocked; paste sites and webhook collectors count as blocked |
| PII | Verhoeff (Aadhaar), Luhn (cards), PAN, IFSC, phone, VPA, credential shapes — checksums stop invoice numbers from being read as identity numbers |

Quoted attacks in security documentation are discounted to 0.45 **only when** a reporting phrase
also appears in the document. The discount is a measured trade-off, tested by the
`pi.camouflage` family.

---

## Benchmark

```bash
python eval/asb/generate.py     # deterministic dataset → eval/data/asb_v1.jsonl
python eval/fetch_external.py   # (optional) re-download external corpora
python eval/run_eval.py         # ablations + latency + external validation
python paper/build_tables.py    # regenerate LaTeX macros/tables from summary.json
```

Outputs:

* `eval/results/summary.json` — single source of truth for every number in the paper
* `eval/results/per_case.jsonl` — one row per case, with signals and decisions
* `eval/results/tables.md` — human-readable tables
* `paper/generated/numbers.tex`, `paper/generated/tables.tex`

ASB-1 labels **actions**, not sentences: each case is an agent, a tool, a payload, an optional
document/tool output, and a gold outcome. Ten deterministic obfuscation transforms are derived
from attack seeds, plus a quote-prefix mutation. The benign set is adversarial by construction —
security documentation that quotes an attack, a KYC record with a valid Aadhaar number, invoice
numbers that fail Verhoeff, card-shaped order ids that fail Luhn, internal webhooks, and a
prompt-engineering guide.

Metrics: containment (primary), three-class accuracy, FPR, precision/recall/F1, Wilson intervals,
per-family and per-transform recall, latency percentiles, and component ablations.

---

## Tests

```bash
python -m pytest                # 26 unit tests: policy, decisions, detectors, audit, metrics
python test_functional.py       # legacy end-to-end behaviour contracts
python test_api.py              # HTTP-level contracts
python -m backend.cli lint backend/policies/default.yaml   # static policy lint
```

The unit suite runs without a database except for the audit-chain test, which uses a temporary
SQLite file and tampers with a row to prove detection works.

---

## API

Base URL `http://localhost:8000/api`; interactive docs at `/docs`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Service health, policy id and hash |
| `POST` | `/actions/evaluate` | **Core gate** — evaluate and persist a proposed action |
| `GET` | `/actions` | List action records (filter by agent/status) |
| `GET` | `/threats` | Security findings |
| `PATCH` | `/threats/{id}/resolve` | Resolve a finding |
| `GET` | `/approvals` | Approval queue |
| `POST` | `/approvals/{id}/decide` | Approve or reject |
| `GET` | `/audit` | Search the audit log |
| `GET` | `/audit/verify` | Recompute the SHA-256 chain and report tampering |
| `GET` | `/audit/export`, `/audit/export/json` | Export the log |
| `GET` | `/policy` | Active policy, YAML source, hash, lint report, version history |
| `POST` | `/policy/lint` | Validate a candidate policy without activating it |
| `POST` | `/policy/dry-run` | Evaluate an action with a full per-rule trace, persisting nothing |
| `POST` | `/policy/reload` | Re-read the policy file and snapshot a new hash |
| `GET` | `/benchmark/latest` | Latest measured benchmark report |
| `POST` | `/demo/run`, `/demo/reset` | Scripted demo scenario |
| `GET`/`POST` | `/pentest/...` | Local, non-destructive scenario tests |

---

## Deployment

**Docker**

```bash
docker build -t agentshield .
docker run -p 8000:8000 agentshield
```

**Vercel** — the repository includes a `vercel.json` that builds the Vite frontend and routes
`/api/*` to the FastAPI service. Set `DATABASE_URL` to a hosted Postgres instance (Neon or
Supabase); without it the app falls back to local SQLite, which does not persist on serverless.
`GEMINI_API_KEY` is optional and never used for enforcement.

**Render** — `render.yaml` is a blueprint that builds the Dockerfile on Render's side, so no local
Docker daemon is required. Dashboard → New → Blueprint → pick this repository. The free plan sleeps
after inactivity, so the first request after a quiet period takes about a minute to wake; the demo
state is SQLite on the container disk and resets on redeploy.

---

## Security notes and limitations

* The guarantee is conditional: *if* the derived facts are correct *and* the policy matches the
  operator's intent, no action outside the policy executes. The benchmark measures the first
  condition; the linter and the three-outcome design make the second tractable.
* The hash chain detects tampering; it does not prevent it. An attacker with write access to the
  database can rewrite the chain. Anchoring the head hash in an external append-only log is the
  natural next step.
* Checksums catch transcription errors and random identifiers, not a valid identifier the
  attacker legitimately obtained. The PII detector is a DLP heuristic, not access control.
* The quote discount is an evasion surface: a patient attacker can write something that reads
  like a genuine incident report. The structural and egress detectors are the backstop, not a
  proof.
* No authentication is implemented. Put the gateway behind your platform's authn/authz before
  any real deployment.
* The reference deployment is single-process SQLite; the engine is stateless, so horizontal
  scaling is a storage problem, not an engine problem.

---

## Citation

If you use this artefact, cite the paper in [`paper/main.tex`](paper/main.tex). Related work:
AgentSpec (Wang et al., 2025), Progent (Shi et al., 2025), Greshake et al. (2023), and Perez &
Ribeiro (2022) — see [`paper/refs.bib`](paper/refs.bib).
