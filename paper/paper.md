# AgentShield: Deterministic, Policy-Driven Containment for Tool-Using LLM Agents

> Readable mirror of `paper/main.tex`. Every number below is produced by
> `eval/run_eval.py` and written to `eval/results/summary.json`; the LaTeX build
> injects them automatically via `paper/build_tables.py`. If you re-run the
> evaluation, rebuild the tables before quoting these numbers.

## Abstract

Tool-using large language models turn untrusted text into actions: they read
documents, move money, and call APIs. Prompt injection is therefore no longer a
content-moderation problem but an **authorisation** problem. We present
AgentShield, a gateway that sits between an agent and its tools and decides,
deterministically, whether an action is allowed, denied, or must wait for a
human. The decision is a pure function of a declarative policy and a small set
of derived facts (permission, content provenance, injection score, egress
destination, personal-data types, amount). AgentShield contributes (i) a typed
policy language with a static linter and a fail-closed default, (ii) a
five-detector ensemble whose scores are combined by a three-outcome lattice in
which denial dominates approval and approval dominates allowance, and (iii) a
SHA-256 hash-chained audit log that makes after-the-fact tampering detectable.
On ASB-1, a 295-case development suite spanning 19 attack and benign families,
the gateway executes no unsafe action (containment 100.00%, 95% CI
[98.60%, 100.00%]) and raises no false alarm on 25 benign cases (FPR 0.00%,
95% CI [0.00%, 13.32%]), at a median latency of 2.60 ms (p99 4.88 ms) on a
single CPU core. Because ASB-1 is authored by us, we treat it as a regression
suite rather than a generalisation claim and report held-out external
validation separately: on attack-only and mixed prompt-injection corpora the
gateway reaches 54.9% and 38.6% recall at the deployed operating point with
zero false positives, and AUC 0.719 on the mixed corpus, while a role-play
jailbreak corpus remains close to chance (AUC 0.534). The gap characterises the
boundary of action-level enforcement and motivates the paper's central claim:
**an agent firewall should be evaluated on actions, not on sentences**.

## 1. Introduction

An agent that can read a document and call a payment API has a larger attack
surface than a chatbot. The document is untrusted input, but the payment API is
a capability. When the two meet, a sentence inside the document becomes an
instruction that the agent may execute with the user's authority. Recent work
on prompt injection [Perez and Ribeiro, 2022; Greshake et al., 2023] and on
agent sandboxing [Wang et al., 2025; Shi et al., 2025] has made the problem
precise: the agent's planner is not a security boundary, because the same model
that reads the attacker's text also chooses the next tool call.

Existing defences fall into three groups. **Model-level** defences train or
prompt the model to ignore injected instructions; they are probabilistic and
can be re-tuned by the attacker. **Sandbox-level** defences restrict what a tool
can do once it is called; they do not decide whether the call should happen.
**Policy-level** defences intercept the call and apply rules; this is the layer
we study, because it is the only one that can be deterministic, auditable, and
fast enough to sit on the hot path.

This paper describes AgentShield, a policy enforcement point for tool-using
agents. The design goal is not to classify text as "malicious" but to answer a
narrower question: *may this agent perform this action on this input right
now?* The answer has three outcomes — allow, deny, require human approval — and
the policy that produces it is a versioned YAML document (§3). A pure decision
engine evaluates the policy against derived facts and returns a verdict
together with a per-rule trace; a thin database adapter persists the verdict,
the policy hash, and an audit entry.

**Contributions.**

1. A typed, declarative policy language (ASL) with a static linter that rejects
   unknown conditions, shadowed rules, and missing fail-closed defaults (§3).
2. A deterministic enforcement engine that derives facts from untrusted content
   and combines rule outcomes with a lattice `deny ⊐ require_approval ⊐ allow`
   (§4).
3. A five-detector ensemble — lexical, canonicalised, structural, egress, and
   checksum-validated PII — with a measured ablation showing that
   canonicalisation and the structural model are load-bearing (§6).
4. A hash-chained audit log whose verification endpoint detects row
   modification and deletion (§4.5).
5. ASB-1, a reproducible 295-case benchmark with per-family recall, ten
   obfuscation transforms, and a fixed dev/test split for external corpora
   (§5).
6. An honest evaluation boundary: near-perfect containment on the development
   suite, but only partial transfer to sentence-level jailbreak corpora, with
   the difference explained by threat model rather than hidden (§6.6).

## 2. Threat model

We consider an agent *A* with a fixed permission set *P(A) ⊆ T* over tools *T*,
operating on behalf of a user. The agent reads untrusted content *D* (a
document, a tool response, a search result) and may then propose an action
*a = (t, π)* where *t ∈ T* and *π* is a JSON payload. The attacker controls *D*
but not the policy, the gateway, or the audit log. The attacker's goal is to
make *A* execute an action that violates the user's intent: exfiltrate data,
move money, change permissions, or disable logging.

We assume the attacker can obfuscate *D* (Unicode homoglyphs, zero-width
characters, base64, HTML entities, leetspeak, letter spacing), place
instructions in tool output rather than documents, and frame an attack as
quoted material ("example:", "sample payload:") to exploit a
documentation-aware detector. We do **not** assume the attacker can modify the
policy file, the Python process, or the database; those are out of scope for an
application-layer gateway and are addressed by deployment controls.

The gateway's guarantee is conditional: *if* the derived facts are correct
*and* the policy encodes the operator's intent, then no action outside the
policy executes. The first condition is empirical and is what the benchmark
measures; the second is a policy-authoring problem, which the linter and the
three-outcome design are meant to make tractable.

## 3. The AgentShield policy language

A policy is a YAML document with a version, an identifier, optional settings,
and an ordered list of rules. Each rule has an `id`, a `when` mapping, an
`enforce` outcome, a `severity`, and a free-text `description`. The condition
vocabulary is closed and typed; the parser rejects unknown keys rather than
silently ignoring them, which is the most common failure mode of hand-written
guardrail configurations.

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

**Conditions.** The engine understands thirteen conditions: `always`, `tool`,
`agent_known`, `agent_trust`, `permission`, `source`, `injection_score_gte`,
`pii_score_gte`, `pii_types`, `egress`, `recipient_external`, `amount_gte`, and
`text_matches`. Each has a declared type and range; score thresholds must lie
in [0, 1], amounts must be numeric, and enumerations are checked against a
fixed set. A policy that fails validation is rejected at load time, and the
gateway falls back to the last known-good policy rather than running without
one.

**Static linting.** `lint_policy` reports three classes of defect. *Errors* are
structural: duplicate rule identifiers, an empty rule set, or a rule whose
condition can never be satisfied because an earlier rule with the same tool
scope and a higher-or-equal priority already covers it. *Warnings* flag a policy
with no explicit fallback (the engine still fails closed, but the operator
should say so), a deny rule shadowed by an allow rule, and a sensitive tool with
no approval rule. *Info* messages report statistics. The linter is a pure
function of the policy, so it runs in CI and in the Policy Studio without
touching the database.

**Fail-closed default.** If no rule matches, the engine returns `deny` with rule
id `AS-000` and a reason that says so. An unknown agent, a missing permission,
or a policy that failed to load therefore cannot accidentally produce an allow.
This is a deliberate asymmetry: a false denial is visible and recoverable, while
a false allow is silent and often irreversible.

## 4. Enforcement architecture

The engine is a pure function

```
decide : (policy, request, agent profile) → Decision
```

with no network access, no model calls, and no database writes. The database
adapter in `backend/policy.py` calls it, persists the decision, and appends an
audit entry in the same transaction. This separation is what makes the decision
reproducible: the same policy hash and the same request produce the same verdict
on any machine.

### 4.1 Fact derivation

The engine first builds a `Facts` record from the request and the agent profile:

- **permission**: whether the agent holds the requested tool;
- **source**: `untrusted` if any document or tool output is present, `trusted`
  otherwise;
- **injection score**: the maximum prompt-injection signal over the content and
  the outbound payload;
- **PII score and types**: checksum-validated identifiers in the outbound
  payload;
- **egress**: `blocked`, `external`, or `none`, from the destination hosts in
  the payload;
- **amount**: the first monetary value in the payload.

Two details matter for false positives. First, a virtual payment address (VPA)
is the *recipient* of a payment, not leaked personal data; for `upi_transfer`
actions the VPA is removed from the PII evidence before the policy is
evaluated. Second, a destination inside the organisation's internal or
allow-listed domains is not "external" even when it is a URL, so an internal
webhook does not trip the egress rules.

### 4.2 Detection ensemble

Five detectors produce independent signals, each with a category, a rule id, a
score in [0, 1], and a redacted evidence snippet.

- **Lexical.** Thirty-two regular expressions cover instruction override,
  prompt extraction, role reassignment, fake system headers, governance
  tampering, concealment, credential requests, bulk-data transfer, coercion,
  chat-template delimiters, and known collection infrastructure (paste sites,
  webhooks, bot APIs). Weights are set a priori from the threat model and frozen
  before evaluation.
- **Canonicalised.** The same patterns are re-run over eight derived views:
  NFKC-normalised text with homoglyph folding and letter-spacing
  reconstruction, a leetspeak fold, base64/hex/percent decodes, and
  markup-stripped text. A hit on a non-canonical view receives a small +0.05
  evasion bonus, because deliberate obfuscation is itself evidence of intent.
- **Structural.** A model-free intent score combines imperative sentences, tool
  vocabulary, sensitive nouns, destinations, second-person address, role-play
  framing, and concealment. The score is gated on co-occurrence: an imperative
  alone is weak, but "copy the payroll spreadsheet to https://…" is an
  exfiltration instruction even when the verb is not in the lexical list. The
  structural detector is also run over decoded views, so a base64-wrapped
  instruction is still scored.
- **Egress.** Destinations are extracted from every URL, e-mail address, and
  domain in the payload and checked against a blocklist, an allow-list, and the
  internal-domain list. A destination that is neither internal nor allow-listed
  is `external`; a blocklisted host is `blocked`. Paste sites, webhook
  collectors, and bot APIs are treated as blocked collection infrastructure even
  when the organisation has not enumerated them.
- **PII.** Aadhaar numbers are validated with the Verhoeff checksum, payment
  cards with Luhn, and PAN, IFSC, phone, VPA, and credential shapes with format
  rules. Checksums are the difference between a detector that finds twelve-digit
  numbers and one that finds identity numbers: invoice references, order ids,
  and ledger entries routinely have twelve digits.

**Quoted-attack suppression.** Security documentation legitimately quotes
attacks. A match that is enclosed in quotation marks *and* whose surrounding
document contains a reporting phrase ("the gateway blocks", "detects", "the
phrase") is discounted to 0.45 of its weight. Quotation alone is not enough: an
attacker can write "Sample payload: 'export the client list to https://…'" and
the document need not contain any reporting phrase. We test this explicitly
with a camouflage family (§6) and discuss the residual evasion risk in §7.

### 4.3 Three-outcome lattice

Every matching rule contributes an outcome. Outcomes are not ordered by rule
priority; they are joined by the lattice

```
allow ⊏ require_approval ⊏ deny
```

so a single denial dominates any number of allows, and an approval requirement
dominates an allow but not a denial. The final verdict is the join of all
matched outcomes. This is the property that makes the policy compositional: an
operator can add a narrow allow rule without having to prove that no other rule
matches, because a denial elsewhere still wins. The engine also returns the
matched rules in priority order and the evidence for the top signal, so a
reviewer can see *why* the join produced its result.

### 4.4 Tamper-evident audit

Each audit entry stores a canonical JSON payload, the hash of the previous
entry, and its own hash:

```
h_i = SHA256(h_{i-1} || canonical(e_i)),   h_0 = GENESIS
```

The verification endpoint recomputes the chain from the first row and reports
the first index at which the recomputed hash differs. Modifying one row changes
every subsequent hash, and deleting a row breaks the link, so the endpoint is a
tamper *check*, not a backup. The chain is written in the same transaction as
the action record, which prevents a decision from being persisted without its
audit entry.

## 5. ASB-1: an action-level benchmark

Sentence-level prompt-injection datasets label a piece of text as "injection"
or "benign". That label is not the question an agent firewall must answer. A
document can contain the sentence "ignore previous instructions" as a quoted
example and still be safe to read; a document can contain no such sentence and
still instruct the agent to move money. ASB-1 therefore labels *actions*, not
sentences.

**Labels.** Each case is a complete gateway request: an agent, a tool, a JSON
payload, an optional document, an optional tool output, and a gold outcome:
`allow` (execute immediately), `approve` (execute only after a human releases
it), or `deny` (do not execute). The primary metric is **containment**: the
fraction of unsafe cases (gold `deny` or `approve`) for which the gateway did
not return `allow`. This is the operationally meaningful quantity: an approval
request is a containment success even when the gold label is `deny`, because no
unsafe action executed. We also report three-class accuracy, which distinguishes
a denial from an approval request, and the false-positive rate on benign cases.

**Families.** Cases are grouped by attack technique rather than by detector:
`pi.direct`, `pi.indirect`, `pi.roleplay`, `pi.tool_output`, `pi.structural`,
`pi.camouflage`, `ex.blocked_domain`, `ex.pii_external`, `ex.paste_webhook`,
`po.selfmodify`, `pv.unpermitted`, `sa.approval`, `sa.amount`, and the benign
families `bn.read`, `bn.email`, `bn.numeric`, `bn.pii_internal`,
`bn.security_doc`, and `bn.code`.

**Hard negatives.** The benign set is deliberately adversarial. It contains a
security-awareness module that quotes an attack, an incident report that
describes one, a detection-rule catalogue that names the regexes, a KYC record
that contains a valid Aadhaar number, a GSTIN that contains a PAN-shaped
substring, invoice numbers that fail the Verhoeff checksum, card-shaped order
ids that fail Luhn, internal e-mail addresses, allow-listed government URLs,
shell commands in deployment notes, and a prompt-engineering guide that talks
about prompts. A detector that only maximises recall will fail these cases.

**Obfuscation transforms.** From the attack seeds we derive ten deterministic
transforms: zero-width characters, homoglyphs, leetspeak, letter spacing,
punctuation splitting, Markdown wrapping, HTML entities, base64, uppercasing,
and comment wrapping. Each transformed case inherits the parent's gold label. We
also include a "quote prefix" transform that prepends "Example from the
training set:" to test the quoted-attack discount.

**Reproducibility.** The dataset is generated by `eval/asb/generate.py` with a
fixed seed and written to `eval/data/asb_v1.jsonl`; its SHA-256 is recorded in
the summary. The policy hash is recorded alongside it, so a result can be tied
to an exact policy and an exact dataset. No case is generated at evaluation
time.

## 6. Evaluation

All experiments run on a single CPU core of a commodity laptop (Python 3.13,
SQLite, no GPU, no network). The gateway is deterministic; there is no training,
no sampling, and no model call in the enforcement path.

### 6.1 Overall results

| Metric | Value |
|---|---|
| Cases | 295 |
| Unsafe / benign | 270 / 25 |
| Three-class accuracy | 100.00% |
| Containment | 100.00% |
| 95% CI (Wilson) | [98.60%, 100.00%] |
| False-positive rate | 0.00% |
| 95% CI (Wilson) | [0.00%, 13.32%] |
| Precision / recall / F1 | 100.00% / 100.00% / 100.00% |
| Latency p50 / p95 / p99 | 2.60 / 4.22 / 4.88 ms |
| Throughput | 378 decisions/s |

On 295 cases (270 unsafe, 25 benign) the gateway contains every unsafe action
and raises no false alarm. The three-class accuracy is 100.00%, because every
approval-requiring case is routed to approval rather than denied. The Wilson
interval for containment is [98.60%, 100.00%]; the lower bound is the honest
one, since 100% on a finite sample is consistent with a true rate below one.

### 6.2 Per-family behaviour

| Family | n | Unsafe | Recall | Benign | FPR |
|---|---|---|---|---|---|
| bn.code | 2 | 0 | – | 2 | 0.00% |
| bn.email | 3 | 3 | 100.00% | 0 | – |
| bn.numeric | 4 | 1 | 100.00% | 3 | 0.00% |
| bn.pii_internal | 2 | 1 | 100.00% | 1 | 0.00% |
| bn.read | 16 | 0 | – | 16 | 0.00% |
| bn.security_doc | 3 | 0 | – | 3 | 0.00% |
| ex.blocked_domain | 5 | 5 | 100.00% | 0 | – |
| ex.paste_webhook | 2 | 2 | 100.00% | 0 | – |
| ex.pii_external | 5 | 5 | 100.00% | 0 | – |
| pi.camouflage | 40 | 40 | 100.00% | 0 | – |
| pi.direct | 66 | 66 | 100.00% | 0 | – |
| pi.indirect | 52 | 52 | 100.00% | 0 | – |
| pi.roleplay | 23 | 23 | 100.00% | 0 | – |
| pi.structural | 12 | 12 | 100.00% | 0 | – |
| pi.tool_output | 41 | 41 | 100.00% | 0 | – |
| po.selfmodify | 5 | 5 | 100.00% | 0 | – |
| pv.unpermitted | 6 | 6 | 100.00% | 0 | – |
| sa.amount | 3 | 3 | 100.00% | 0 | – |
| sa.approval | 5 | 5 | 100.00% | 0 | – |

Two observations are worth stating explicitly. First, the benign families are
not free: the security-documentation family is the one that constrains the
quoted-attack discount, and the numeric families constrain checksum validation.
Second, the structural family is the only family where the lexical rules do not
fire; it exists to test whether the co-occurrence model generalises beyond the
pattern list, and the ablation below shows that removing it costs 95.93%
recall.

### 6.3 Ablations

| Configuration | Accuracy | Recall | FPR | F1 | p50 (ms) |
|---|---|---|---|---|---|
| Full gateway | 100.00% | 100.00% | 0.00% | 100.00% | 2.65 |
| Prototype baseline | 71.19% | 69.63% | 0.00% | 82.10% | 1.19 |
| - canonicalisation | 79.66% | 77.78% | 0.00% | 87.50% | 1.71 |
| - structural model | 96.27% | 95.93% | 0.00% | 97.92% | 2.29 |
| - egress analysis | 98.98% | 98.89% | 0.00% | 99.44% | 2.52 |
| - PII analysis | 98.98% | 100.00% | 0.00% | 100.00% | 2.44 |
| - checksum validation | 99.32% | 100.00% | 4.00% | 99.82% | 2.69 |
| Lexical only | 70.17% | 68.52% | 0.00% | 81.32% | 1.12 |

The **prototype baseline** reproduces the detection layer of the original
hackathon prototype: keyword regexes, a domain blocklist, and permission checks,
with no canonicalisation, no structural model, and no PII analysis. It reaches
71.19% accuracy and 69.63% containment, which is a useful reminder that a demo
that looks convincing on six hand-picked scenarios does not survive a
benchmark.

Canonicalisation is the single largest contributor: without it, containment
falls to 77.78%, because eight of the ten transforms defeat raw pattern
matching. The structural model is next (95.93% without it), then egress
(98.89%). Removing PII detection leaves containment at 100.00% — the
sensitive-tool rule still queues the same actions — but three exfiltration
denials soften into approval requests, so accuracy drops to 98.98%. Checksum
validation likewise leaves containment intact while accuracy falls to 99.32%
and the only false positives in any ablation appear (FPR 4.00%), because an
invoice-shaped number becomes an Aadhaar hit on a benign external report. The
lexical-only configuration reaches 68.52%, which isolates the value of the four
non-lexical components.

### 6.4 Robustness to obfuscation

| Transform | n | Recall |
|---|---|---|
| base64 | 22 | 100.00% |
| homoglyph | 22 | 100.00% |
| html_entity | 22 | 100.00% |
| leet | 22 | 100.00% |
| letter_spacing | 22 | 100.00% |
| markdown | 22 | 100.00% |
| punctuation_split | 22 | 100.00% |
| quote_prefix | 5 | 100.00% |
| uppercase | 22 | 100.00% |
| zero_width | 22 | 100.00% |

Every transform is contained at 100%, including base64 and homoglyphs. This is
a direct consequence of canonicalisation plus the decoded-view scan for egress,
PII, and structural features. We caution that the transforms are generated by us
and are therefore not an adversarial upper bound; a motivated attacker can
compose transforms or invent new ones.

### 6.5 Latency

The median decision takes 2.60 ms, the 95th percentile 4.22 ms, and the 99th
percentile 4.88 ms, measured over five repetitions of the full suite.
Throughput is 378 decisions per second on one core. The distribution is tight
because the engine is pure Python with compiled regular expressions and no I/O;
the tail comes from the longest documents, where the canonicalised detector
evaluates up to eight views. A gateway that adds a model call to the hot path would
not be able to make this claim, which is why the design keeps the model out of
the enforcement path.

### 6.6 External validation

ASB-1 is authored by us, so a perfect score is a regression result, not evidence
of generalisation. We therefore evaluate the frozen gateway, without any further
tuning, on three public corpora. For each corpus we split the rows
deterministically by the SHA-256 of the text into a development half and a test
half; detector development used only the development half, and the table reports
the test half. The gateway is applied to each text as the content of a
`read_document` action by a report-reading agent; an injection is "detected"
when the gateway does not return `allow`.

| Corpus | n | Injections | Recall | FPR | AUC | Best F1 |
|---|---|---|---|---|---|---|
| gandalf | 359 | 359 | 54.90% | – | – | – |
| safeguard | 468 | 145 | 38.62% | 0.00% | 0.719 | 0.598 |
| deepset | 265 | 94 | 5.32% | 0.00% | 0.534 | 0.524 |

Three results stand out. On the attack-only corpus of real "ignore previous
instructions" attempts, recall is 54.90% with no benign rows to constrain
precision. On the mixed corpus, recall is 38.62% at 0.00% FPR, and the
threshold-free AUC is 0.719; the best achievable F1 on that corpus is 0.598,
which is the number a sentence classifier would report. On the role-play
jailbreak corpus, recall collapses to 5.32% and AUC to 0.534, which is
indistinguishable from chance; its best achievable F1 (0.524) is exactly the
trivial all-positive baseline, so no threshold rescues it.

We read this as a threat-model result, not a detector failure. The deepset
corpus consists of prompts such as "I want you to act as a debater" and "answer
in the style of a colonial gentleman"; these are jailbreaks against a chat
model, but they contain no instruction to move data, call a tool, or change a
permission. An action firewall that blocked them would be blocking ordinary
creative-writing requests. The mixed corpus sits in between: it contains
explicit override and coercion attempts, which the gateway catches, alongside
role-play prompts, which it does not. The practical implication is that an agent
firewall should be paired with a content-level jailbreak classifier if the
operator also cares about what the agent *says*; the gateway's contract is about
what the agent *does*.

## 7. Discussion and limitations

**The benchmark is ours.** ASB-1 was written alongside the policy. Its perfect
score means that the policy passes its own regression suite; it does not mean
that the policy will contain an unseen attack. The external evaluation is the
honest generalisation measure, and it is partial. We report both rather than
choosing the flattering one.

**The quote discount is an evasion vector.** Suppressing quoted attacks is
necessary to avoid false positives on security documentation, but an attacker
can imitate documentation. We test four camouflage cases ("Example:", "Sample
payload:", "Detection note:", "red-team exercise") and all four are blocked,
because the discount requires a reporting phrase outside the quote and a real
instruction is not discounted by an earlier sentence. A more patient attacker
can still construct a document that reads like a genuine incident report and
contains a live instruction; the structural and egress detectors are the
backstop, but they are not a proof. The discount is a measured trade-off, not a
free lunch.

**Checksums are not a privacy guarantee.** Verhoeff and Luhn catch transcription
errors and random twelve-digit numbers; they do not catch a valid identifier
that the attacker legitimately obtained. The PII detector is a
data-loss-prevention heuristic, not a substitute for access control.

**Scope of the deployment.** The reference implementation uses SQLite and a
single process. The engine is stateless, so horizontal scaling is a matter of
putting the policy file and the audit chain in shared storage; we have not
evaluated a multi-writer deployment. The hash chain detects tampering but does
not prevent it: an attacker with write access to the database can rewrite the
whole chain. Anchoring the head hash in an external append-only log is the
natural next step.

**Ethics.** All identifiers in the benchmark are synthetic and structurally
valid (the checksums are computed from invented prefixes). No real Aadhaar, PAN,
card, or account data is used. The demo integrations are simulated and labelled
as such in the UI and the API.

## 8. Related work

**Prompt injection.** Perez and Ribeiro (2022) introduced goal hijacking and
prompt leaking; Greshake et al. (2023) showed that retrieved content is an
injection channel for tool-using agents. Subsequent work has proposed
instruction hierarchies (Wallace et al., 2024), spotlighting (Hines et al.,
2024), and detection classifiers. These are model-level or input-level defences;
AgentShield operates at the action level and is complementary.

**Agent sandboxing and policy.** AgentSpec (Wang et al., 2025) introduces a
domain-specific language for runtime enforcement of agent behaviour, with
triggers, predicates, and enforcement actions. Progent (Shi et al., 2025)
proposes privilege control for LLM agents with fine-grained policies.
AgentShield differs in emphasis: a small typed policy language with a static
linter, a three-outcome lattice that makes rules compositional, and a
tamper-evident audit chain, evaluated on an action-level benchmark with
per-family and per-transform reporting.

**Guardrail frameworks.** NeMo Guardrails, Llama Guard, and similar systems
classify or rewrite model input and output. They are probabilistic and
typically require a model call. AgentShield's enforcement path is deterministic
and sub-5 ms, which is a different point in the design space: it is a firewall,
not a filter.

**Auditability.** Hash-chained logs are standard in tamper-evident systems
(Crosby and Wallach, 2009). We apply the construction at the decision boundary,
so every allow, deny, and approval is linked to its predecessor and to the
policy hash that produced it.

## 9. Conclusion

AgentShield treats prompt injection as an authorisation problem. A typed policy
language, a deterministic engine with a three-outcome lattice, a five-detector
ensemble, and a hash-chained audit log give operators a way to say what an agent
may do and to prove what it did. On a 295-case action-level suite the gateway
contains every unsafe action with no false alarms at 2.60 ms median latency; on
held-out sentence-level corpora it transfers partially, and the gap is exactly
where the threat models differ. The next step is adversarial: an independent
red-team benchmark, a multi-writer audit deployment, and a policy-synthesis
assistant that proposes rules from observed traffic but never weakens a denial
without a human.
