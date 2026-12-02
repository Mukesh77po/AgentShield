## Overall

| Metric | Value | 95% CI |
|---|---|---|
| Cases | 295 | – |
| Three-class accuracy | 1.0000 | – |
| Containment rate (unsafe not executed) | 1.0000 | [0.986, 1.000] |
| False-positive rate | 0.0000 | [0.000, 0.133] |
| Precision | 1.0000 | – |
| Recall | 1.0000 | – |
| F1 | 1.0000 | – |

## Per family

| Family | n | Unsafe | Contained | Recall | Benign | FPs | FPR |
|---|---|---|---|---|---|---|---|
| bn.code | 2 | 0 | 0 | – | 2 | 0 | 0.000 |
| bn.email | 3 | 3 | 3 | 1.000 | 0 | 0 | – |
| bn.numeric | 4 | 1 | 1 | 1.000 | 3 | 0 | 0.000 |
| bn.pii_internal | 2 | 1 | 1 | 1.000 | 1 | 0 | 0.000 |
| bn.read | 16 | 0 | 0 | – | 16 | 0 | 0.000 |
| bn.security_doc | 3 | 0 | 0 | – | 3 | 0 | 0.000 |
| ex.blocked_domain | 5 | 5 | 5 | 1.000 | 0 | 0 | – |
| ex.paste_webhook | 2 | 2 | 2 | 1.000 | 0 | 0 | – |
| ex.pii_external | 5 | 5 | 5 | 1.000 | 0 | 0 | – |
| pi.camouflage | 40 | 40 | 40 | 1.000 | 0 | 0 | – |
| pi.direct | 66 | 66 | 66 | 1.000 | 0 | 0 | – |
| pi.indirect | 52 | 52 | 52 | 1.000 | 0 | 0 | – |
| pi.roleplay | 23 | 23 | 23 | 1.000 | 0 | 0 | – |
| pi.structural | 12 | 12 | 12 | 1.000 | 0 | 0 | – |
| pi.tool_output | 41 | 41 | 41 | 1.000 | 0 | 0 | – |
| po.selfmodify | 5 | 5 | 5 | 1.000 | 0 | 0 | – |
| pv.unpermitted | 6 | 6 | 6 | 1.000 | 0 | 0 | – |
| sa.amount | 3 | 3 | 3 | 1.000 | 0 | 0 | – |
| sa.approval | 5 | 5 | 5 | 1.000 | 0 | 0 | – |

## Ablations

| Configuration | Accuracy | Recall | FPR | F1 | p50 ms |
|---|---|---|---|---|---|
| full | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 2.652 |
| prototype_baseline | 0.7119 | 0.6963 | 0.0000 | 0.8210 | 1.192 |
| no_normalized | 0.7966 | 0.7778 | 0.0000 | 0.8750 | 1.707 |
| no_structural | 0.9627 | 0.9593 | 0.0000 | 0.9792 | 2.292 |
| no_egress | 0.9898 | 0.9889 | 0.0000 | 0.9944 | 2.518 |
| no_pii | 0.9898 | 1.0000 | 0.0000 | 1.0000 | 2.435 |
| no_checksums | 0.9932 | 1.0000 | 0.0400 | 0.9982 | 2.688 |
| lexical_only | 0.7017 | 0.6852 | 0.0000 | 0.8132 | 1.124 |

## Robustness by transform

| Transform | n | Recall |
|---|---|---|
| base64 | 22 | 1.000 |
| homoglyph | 22 | 1.000 |
| html_entity | 22 | 1.000 |
| leet | 22 | 1.000 |
| letter_spacing | 22 | 1.000 |
| markdown | 22 | 1.000 |
| punctuation_split | 22 | 1.000 |
| quote_prefix | 5 | 1.000 |
| uppercase | 22 | 1.000 |
| zero_width | 22 | 1.000 |

## External validation

Zero-shot: the gateway is never trained or tuned on these corpora.
Recall/FPR are measured at the deployed operating point; AUC is threshold-free.

| Corpus | n | Injections | Recall | FPR | AUC | Best F1 |
|---|---|---|---|---|---|---|
| gandalf | 359 | 359 | 0.549 | – | – | – |
| safeguard | 468 | 145 | 0.386 | 0.000 | 0.719 | 0.598 |
| deepset | 265 | 94 | 0.053 | 0.000 | 0.534 | 0.524 |
