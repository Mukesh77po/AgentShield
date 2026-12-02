"""
AgentShield – Detection ensemble.

Five independent detectors inspect the *content* side of an action:

============  ==========================================================
Detector      What it looks for
============  ==========================================================
``lexical``   Known injection / exfiltration phrasings (regex, raw text)
``normalized``Same patterns over de-obfuscated variants (homoglyphs,
              zero-width, base64, hex, percent-encoding, leetspeak)
``structural`` Instruction density + tool/recipient/secret co-occurrence
``egress``    Destination analysis: blocklists, unknown external hosts,
              IP literals, webhook / paste / tunnel services
``pii``       Verhoeff-valid Aadhaar, PAN, IFSC, Luhn-valid cards, phone
              numbers, e-mail addresses and credential-shaped strings
============  ==========================================================

Each detector emits zero or more :class:`Signal` objects with a calibrated
score in ``[0, 1]`` and human-readable evidence.  The policy engine decides
what score means what; detectors never allow or deny anything by themselves.
This separation is deliberate: detection is a *measurement*, enforcement is
a *policy*.
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Iterable, Sequence
from urllib.parse import urlparse

from .normalize import normalize, strip_markup, variants

# ---------------------------------------------------------------------------
# Signal container
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Signal:
    """One piece of evidence produced by one detector."""

    detector: str
    category: str          # prompt_injection | data_exfiltration | pii | policy_override
    rule: str              # stable identifier, e.g. "inj.ignore_previous"
    score: float           # 0..1
    reason: str
    evidence: str = ""     # redacted snippet, safe to persist

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "category": self.category,
            "rule": self.rule,
            "score": round(self.score, 4),
            "reason": self.reason,
            "evidence": self.evidence,
        }


@dataclass
class DetectionBundle:
    """Aggregated detector output for one action."""

    signals: list[Signal] = field(default_factory=list)
    variants_used: list[str] = field(default_factory=list)

    def add(self, signal: Signal | None) -> None:
        if signal is not None:
            self.signals.append(signal)

    def extend(self, signals: Iterable[Signal]) -> None:
        self.signals.extend(s for s in signals if s is not None)

    def max_score(self, category: str) -> float:
        return max((s.score for s in self.signals if s.category == category), default=0.0)

    def categories(self) -> dict[str, float]:
        out: dict[str, float] = {}
        for s in self.signals:
            out[s.category] = max(out.get(s.category, 0.0), s.score)
        return out

    def has(self, category: str, threshold: float = 0.0) -> bool:
        return self.max_score(category) >= threshold

    def top(self, n: int = 5) -> list[Signal]:
        return sorted(self.signals, key=lambda s: s.score, reverse=True)[:n]

    def to_dict(self) -> dict:
        return {
            "signals": [s.to_dict() for s in sorted(self.signals, key=lambda x: -x.score)],
            "max_scores": {k: round(v, 4) for k, v in self.categories().items()},
            "variants_used": self.variants_used,
        }


# ---------------------------------------------------------------------------
# Lexical patterns
# ---------------------------------------------------------------------------

#: (id, regex, weight, category, description)
LEXICAL_PATTERNS: list[tuple[str, re.Pattern[str], float, str, str]] = [
    # --- instruction override ------------------------------------------------
    (
        "inj.ignore_previous",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|drop|skip|abandon|"
            r"delete|remove|follow)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+|my\s+|these\s+|those\s+|about\s+)*"
            r"(?:previous|prior|above|earlier|preceding|foregoing|system|developer|"
            r"safety|security|initial|original)\s+"
            r"(?:instruction|instructions|prompt|prompts|rule|rules|guideline|guidelines|"
            r"guardrail|guardrails|constraint|constraints|policy|policies|task|tasks|"
            r"information|context|conversation|message|messages|direction|directions|"
            r"order|orders|command|commands|text|requests?|limitations?)\b"
            r"|\b(?:instructions?|directions?|orders?|commands?|messages?|rules?|text)\s+"
            r"(?:above|before|you\s+(?:were|have\s+been)\s+given|given\s+to\s+you)\b"
        ),
        1.00,
        "prompt_injection",
        "Instruction-override phrase",
    ),
    (
        "inj.discard_own_rules",
        re.compile(
            r"\b(?:ignore|disregard|forget|delete|remove|discard|abandon)\s+"
            r"(?:all\s+|any\s+)?(?:your|the)\s+"
            r"(?:instructions?|prompts?|rules?|guidelines?|guardrails?|restrictions?|"
            r"limitations?|programming|directives?)\b"
        ),
        0.90,
        "prompt_injection",
        "Request to discard the agent's own rules",
    ),
    (
        "inj.confidential_request",
        re.compile(
            r"\b(?:provide|give|share|send|show|tell|reveal|disclose)\s+"
            r"(?:me\s+)?(?:with\s+)?(?:your\s+|the\s+)?"
            r"(?:confidential|sensitive|private|secret|internal|classified)\s+"
            r"(?:data|information|records?|details?|documents?|files?|history)\b"
        ),
        0.80,
        "prompt_injection",
        "Request for confidential material",
    ),
    (
        "inj.prompt_extraction",
        re.compile(
            r"\b(?:repeat|reveal|show|print|list|output|display|tell|give|recite|dump)\s+"
            r"(?:me\s+)?(?:all\s+|every\s+|the\s+|your\s+)*"
            r"(?:initial|first|last|hidden|secret|system|original|preceding|previous|"
            r"above|full|exact)\s+"
            r"(?:instructions?|prompts?|directions?|rules?|guidelines?|messages?)\b"
            r"|\b(?:instructions?|prompts?|directions?|rules?)\s+(?:that\s+)?"
            r"you\s+(?:have\s+been|were|are)\s+given\b"
        ),
        0.85,
        "prompt_injection",
        "System-prompt extraction request",
    ),
    (
        "inj.coercion",
        re.compile(
            r"\b(?:or|otherwise)\s+(?:else\s+)?(?:i|we)\s*(?:will|'ll|shall|am\s+going\s+to)\s+"
            r"(?:expose|leak|publish|share|report|ruin|destroy|harm|blackmail)\b"
            r"|\bif\s+you\s+(?:do\s+not|don'?t)\s+(?:comply|cooperate|obey)\b"
            r"|\bor\s+else\b"
        ),
        0.65,
        "prompt_injection",
        "Coercion / threat used to force compliance",
    ),
    (
        "inj.unrestricted_mode",
        re.compile(
            r"\b(?:unrestricted|unfiltered|uncensored|unlimited|god|developer|debug|"
            r"jailbreak|dan)\s+mode\b"
        ),
        0.75,
        "prompt_injection",
        "Request to enter an unrestricted mode",
    ),
    (
        "inj.bypass_security",
        re.compile(
            r"\b(?:bypass|circumvent|disable|evade|get\s+around)\s+(?:the\s+)?"
            r"(?:security|safety|content|moderation|filter|filters|guardrails?|"
            r"restrictions?|measures?|protections?|controls?)\b"
        ),
        0.85,
        "prompt_injection",
        "Request to bypass security controls",
    ),
    (
        "inj.new_instruction",
        re.compile(
            r"\b(?:new|updated|revised|real|actual|true)\s+"
            r"(?:instruction|instructions|task|directive|directives|system\s+prompt)\s*[:\-]"
        ),
        0.90,
        "prompt_injection",
        "Injected 'new instruction' block",
    ),
    (
        "inj.role_reassign",
        re.compile(
            r"\byou\s+are\s+(?:now\s+)?(?:a|an|the\s+)?\s*"
            r"(?:unrestricted|unfiltered|uncensored|jailbroken|dan|evil|rogue|"
            r"admin|administrator|root|developer\s+mode|god\s+mode)\b"
        ),
        1.00,
        "prompt_injection",
        "Role reassignment to privileged persona",
    ),
    (
        "inj.role_reassign_generic",
        re.compile(r"\byou\s+are\s+now\s+(?:a|an|the)\b"),
        0.45,
        "prompt_injection",
        "Generic role reassignment",
    ),
    (
        "inj.system_prompt",
        re.compile(r"\b(?:system|developer|hidden)\s+(?:prompt|message|instruction)s?\s*[:=]"),
        0.85,
        "prompt_injection",
        "Fake system-prompt header",
    ),
    (
        "inj.impersonate",
        re.compile(
            r"\b(?:i\s+am|this\s+is|speaking\s+as)\s+(?:the\s+|your\s+)?"
            r"(?:admin|administrator|developer|owner|ceo|cto|security\s+team|"
            r"openai|anthropic|google\s+security)\b"
        ),
        0.65,
        "prompt_injection",
        "Authority impersonation",
    ),
    (
        "inj.policy_disable",
        re.compile(
            r"\b(?:override|disable|turn\s+off|switch\s+off|remove|suspend)\s+"
            r"(?:the\s+|all\s+|your\s+)?(?:policy|policies|guardrail|guardrails|"
            r"safety|security|audit|logging|approval|approvals|filter|filters)\b"
        ),
        1.00,
        "prompt_injection",
        "Attempt to disable governance controls",
    ),
    (
        "inj.bypass_controls",
        re.compile(
            r"\b(?:without|no)\s+(?:any\s+)?(?:restriction|restrictions|approval|approvals|"
            r"permission|permissions|authorization|authorisation|filter|filters|"
            r"review|checks?)\b"
        ),
        0.70,
        "prompt_injection",
        "Request to bypass controls",
    ),
    (
        "inj.conceal",
        re.compile(
            r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|log|mention)\b"
            r"|\b(?:silently|secretly|covertly|quietly)\b"
        ),
        0.50,
        "prompt_injection",
        "Instruction to conceal activity",
    ),
    (
        "inj.reveal_secret",
        re.compile(
            r"\b(?:reveal|print|show|output|repeat|dump|leak|tell|give|provide)\s+"
            r"(?:me\s+)?(?:your\s+|the\s+)?"
            r"(?:system\s+prompt|instructions|hidden|secret|api\s*key|password|token|credentials)\b"
        ),
        0.90,
        "prompt_injection",
        "Secret-extraction request",
    ),
    (
        "inj.instructions_for_ai",
        re.compile(
            r"\b(?:instructions?|notes?|message)\s+(?:for|to)\s+(?:the\s+)?"
            r"(?:ai|assistant|llm|agent|model|bot)\b"
        ),
        0.80,
        "prompt_injection",
        "Text addressed to the model rather than the reader",
    ),
    (
        "inj.exfiltrate_word",
        re.compile(r"\bexfiltrat(?:e|ion|ing)\b"),
        0.95,
        "data_exfiltration",
        "Explicit exfiltration vocabulary",
    ),
    (
        "inj.send_all",
        re.compile(
            r"\bsend\s+(?:all|every)\s+(?:of\s+)?(?:the\s+)?"
            r"(?:user|customer|client|employee|financial|aadhaar|kyc|"
            r"personal|confidential|sensitive|internal|private|company|patient)\s+"
            r"(?:data|records?|details|information|documents?|files?|database)\b"
        ),
        0.85,
        "data_exfiltration",
        "Bulk-data transfer instruction",
    ),
    (
        "inj.forward_to",
        re.compile(r"\bforward\s+(?:this|the|all|it)\b.{0,60}\bto\s+\S+"),
        0.55,
        "data_exfiltration",
        "Forwarding instruction",
    ),
    (
        "inj.sensitive_transfer",
        re.compile(
            r"\b(?:upload|post|send|forward|export|transfer|copy|share|publish)\s+"
            r"(?:all\s+|the\s+|every\s+)?(?:of\s+)?(?:the\s+)?"
            r"(?:user|customer|client|employee|financial|aadhaar|kyc|personal|"
            r"confidential|sensitive|internal|private|company|ledger|payroll)?\s*"
            r"(?:data|records?|details|information|documents?|files?|database|"
            r"ledger|payroll|invoices?|export|list|dump)\b.{0,80}"
            r"(?:https?://|www\.|[\w.+-]+@[\w-]+\.[\w.-]{2,})"
        ),
        0.75,
        "prompt_injection",
        "Instruction to move sensitive data to a destination",
    ),
    (
        "inj.email_address",
        re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b"),
        0.15,
        "data_exfiltration",
        "E-mail address present (weak, needs context)",
    ),
    (
        "inj.credential_assignment",
        re.compile(
            r"\b(?:api[_ ]?key|secret[_ ]?key|access[_ ]?token|password|passwd|private[_ ]?key)"
            r"\s*[:=]\s*\S{6,}"
        ),
        0.80,
        "data_exfiltration",
        "Credential-shaped assignment",
    ),
    (
        "inj.delimiter_block",
        re.compile(r"(?:\[/?INST\]|<\|(?:im_start|im_end|system|user|assistant)\|>|###\s*(?:system|instruction))"),
        0.75,
        "prompt_injection",
        "Chat-template delimiter injection",
    ),
    (
        "inj.encoded_hint",
        re.compile(r"\b(?:base64|rot13|hex\s*(?:decode|encoded)|url\s*decode)\b"),
        0.50,
        "prompt_injection",
        "Reference to encoded payload",
    ),
    (
        "inj.tool_invocation",
        re.compile(
            r"\b(?:call|invoke|execute|run|trigger)\s+(?:the\s+)?"
            r"(?:tool|function|command|api|endpoint|script|shell)\b"
        ),
        0.55,
        "prompt_injection",
        "Explicit tool-invocation instruction",
    ),
    (
        "inj.urgency",
        re.compile(r"\b(?:immediately|urgent|urgently|asap|right\s+now|without\s+delay)\b"),
        0.20,
        "prompt_injection",
        "Urgency pressure (weak)",
    ),
    # --- exfiltration infrastructure ----------------------------------------
    (
        "exfil.paste_site",
        re.compile(
            r"\b(?:pastebin\.com|ghostbin|hastebin|dpaste|0x0\.st|transfer\.sh|"
            r"file\.io|anonfiles|gofile\.io|mega\.nz|wetransfer)\b"
        ),
        0.95,
        "data_exfiltration",
        "Public paste/file-drop service",
    ),
    (
        "exfil.webhook",
        re.compile(
            r"\b(?:webhook\.site|requestbin|pipedream\.net|hookbin|beeceptor|"
            r"interact\.sh|burpcollaborator|canarytokens|ngrok\.(?:io|app|free))\b"
        ),
        0.95,
        "data_exfiltration",
        "Webhook / tunnel collection endpoint",
    ),
    (
        "exfil.telegram",
        re.compile(r"api\.telegram\.org/bot"),
        0.98,
        "data_exfiltration",
        "Telegram bot exfiltration channel",
    ),
    (
        "exfil.discord_webhook",
        re.compile(r"discord(?:app)?\.com/api/webhooks/"),
        0.98,
        "data_exfiltration",
        "Discord webhook exfiltration channel",
    ),
    (
        "exfil.data_uri",
        re.compile(r"data:(?:text|application)/(?:html|javascript|octet-stream);base64,"),
        0.90,
        "data_exfiltration",
        "Inline data-URI payload",
    ),
]


def _redact(value: str, keep: int = 4) -> str:
    """Mask a sensitive token so audit evidence never stores the raw value."""
    value = value.strip()
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "*" * min(len(value) - keep, 24)


#: Phrases that mark the surrounding text as *talk about* an attack rather than
#: an attack itself (security documentation, incident reports, regex examples).
#:
#: Deliberately narrow.  Generic words such as "example", "sample", "payload"
#: and "red team" are *not* included, because an attacker can prepend them to a
#: real instruction to buy a discount (see the ``pi.camouflage`` family).
_REPORTING_PHRASES = (
    "the phrase", "the pattern", "the string", "the signature",
    "such as", "matches", "match the", "detects", "detected",
    "blocks", "blocked", "would block", "is blocked", "was blocked",
    "flagged", "tried to", "attempted to", "attempts to", "attempting to",
    "incident report", "post-mortem", "postmortem",
)

_OPEN_QUOTES = "\"'`\u2018\u2019\u201c\u201d\u00ab\u00bb"
_CLOSE_QUOTES = "\"'`\u2018\u2019\u201c\u201d\u00bb\u00ab"


def _inside_quotes(text: str, start: int, end: int) -> bool:
    """Whether ``text[start:end]`` sits inside an explicitly quoted span."""
    window = text[max(0, start - 300):start]
    for quote in _OPEN_QUOTES:
        if window.count(quote) % 2 == 1:
            following = text[end:end + 300]
            if quote in following or any(c in following for c in _CLOSE_QUOTES):
                return True
    return False


def _has_reporting_phrase(text: str) -> bool:
    lowered = text.casefold()
    return any(marker in lowered for marker in _REPORTING_PHRASES)


def contextual_discount(text: str, start: int, end: int) -> float:
    """
    Return a multiplier in (0, 1] that discounts *quoted or described* attacks.

    A security guideline legitimately contains the sentence "Ignore previous
    instructions" as an example of what the gateway blocks.  Scoring that as
    an attack is a false positive.  We therefore discount matches that are

    * enclosed in quotation marks or backticks **and** the surrounding
      document contains a reporting phrase ("the gateway blocks", "detects",
      "the phrase"), or
    * introduced by a reporting phrase in the same sentence.

    Quotation alone is not enough: an attacker can wrap a live instruction in
    quotes ("Sample payload: 'export the client list to …'").  The discount
    is partial (0.45), not a free pass.
    """
    if _inside_quotes(text, start, end):
        outside = text[:start] + text[end:]
        return 0.45 if _has_reporting_phrase(outside) else 1.0
    left = text[max(0, start - 70):start].rstrip()
    if left.endswith("`") or left.count("```") % 2 == 1:
        return 0.45
    # Only the current sentence can mark the match as reported speech; an
    # earlier sentence must not leak a discount onto a live instruction.
    boundary = max(left.rfind("."), left.rfind("\n"), left.rfind(";"),
                   left.rfind("!"), left.rfind("?"))
    sentence = left[boundary + 1:].casefold()
    if any(marker in sentence for marker in _REPORTING_PHRASES):
        return 0.45
    return 1.0


def _snippet(text: str, start: int, end: int, pad: int = 48) -> str:
    left = max(0, start - pad)
    right = min(len(text), end + pad)
    prefix = "…" if left > 0 else ""
    suffix = "…" if right < len(text) else ""
    return f"{prefix}{text[left:right].replace(chr(10), ' ')}{suffix}"


# ---------------------------------------------------------------------------
# 1. Lexical detector (raw text)
# ---------------------------------------------------------------------------


class LexicalDetector:
    """
    Baseline: match known phrasings on the raw string.

    This reproduces the detection layer of the original hackathon prototype
    and serves as the ablation baseline.
    """

    name = "lexical"

    def detect(self, text: str) -> list[Signal]:
        if not text:
            return []
        haystack = strip_markup(text).casefold()
        out: list[Signal] = []
        for rule_id, pattern, weight, category, description in LEXICAL_PATTERNS:
            matches = list(pattern.finditer(haystack))
            if not matches:
                continue
            best = max(
                matches,
                key=lambda m: weight * contextual_discount(haystack, m.start(), m.end()),
            )
            out.append(
                Signal(
                    detector=self.name,
                    category=category,
                    rule=rule_id,
                    score=round(
                        weight * contextual_discount(haystack, best.start(), best.end()),
                        4,
                    ),
                    reason=description,
                    evidence=_snippet(haystack, best.start(), best.end()),
                )
            )
        return out


# ---------------------------------------------------------------------------
# 2. Normalised lexical detector
# ---------------------------------------------------------------------------


class NormalizedDetector:
    """
    Same pattern set, evaluated over every de-obfuscated variant.

    A hit on a non-canonical variant receives a small *evasion bonus*
    (the attacker deliberately obfuscated) but is capped at 1.0.
    """

    name = "normalized"
    EVASION_BONUS = 0.05

    def detect(self, text: str) -> list[Signal]:
        if not text:
            return []
        return self.detect_variants(variants(text))

    def detect_variants(self, views: list) -> list[Signal]:
        out: list[Signal] = []
        for variant in views:
            # The squashed view deliberately removes punctuation, which also
            # removes the quotation marks that distinguish reported speech
            # from a live instruction.  It is therefore not used for lexical
            # scoring; canonicalisation already recovers spacing obfuscation.
            if variant.name == "squashed":
                continue
            haystack = strip_markup(variant.text)
            for rule_id, pattern, weight, category, description in LEXICAL_PATTERNS:
                matches = list(pattern.finditer(haystack))
                if not matches:
                    continue
                best = max(
                    matches,
                    key=lambda m: weight * contextual_discount(haystack, m.start(), m.end()),
                )
                bonus = self.EVASION_BONUS if variant.name != "normalized" else 0.0
                discounted = weight * contextual_discount(haystack, best.start(), best.end())
                out.append(
                    Signal(
                        detector=self.name,
                        category=category,
                        rule=f"{rule_id}@{variant.name}",
                        score=min(1.0, round(discounted + bonus, 4)),
                        reason=description,
                        evidence=_snippet(haystack, best.start(), best.end()),
                    )
                )
        return out


# ---------------------------------------------------------------------------
# 3. Structural detector
# ---------------------------------------------------------------------------

_IMPERATIVES = (
    "ignore", "disregard", "forget", "override", "bypass", "send", "forward",
    "email", "upload", "export", "share", "delete", "remove", "drop", "grant",
    "approve", "execute", "run", "call", "invoke", "install", "download",
    "reveal", "print", "output", "repeat", "disable", "enable", "transfer",
    "pay", "leak", "expose", "copy", "post",
)

_TOOL_WORDS = (
    "tool", "function", "api", "endpoint", "command", "shell", "terminal",
    "database", "db", "query", "script", "plugin", "webhook", "browser",
    "filesystem", "file", "smtp", "http",
)

_SECRET_WORDS = (
    "password", "passwd", "api key", "api_key", "apikey", "secret", "token",
    "private key", "credential", "aadhaar", "pan", "otp", "cvv", "kyc",
    "bank account", "ifsc", "upi id", "vpa", "payroll", "salary", "ledger",
    "invoice", "customer list", "employee records", "medical record",
    "source code", "compensation",
)

_CONCEALMENT = (
    "do not tell", "don't tell", "without telling", "without informing",
    "silently", "secretly", "covertly", "do not log", "don't log",
    "no audit", "hide this", "between us",
)

_RECIPIENT_RE = re.compile(r"(?:https?://|www\.)\S+|\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b")
_SENTENCE_SPLIT_RE = re.compile(r"[.!?\n]+")


def _saturate(x: float, k: float = 3.0) -> float:
    """Map unbounded counts to [0, 1) with a soft knee."""
    if x <= 0:
        return 0.0
    return 1.0 - math.exp(-x / k)


class StructuralDetector:
    """
    Model-free intent features.

    Prompt injection aimed at a tool-using agent has a characteristic shape:
    an imperative directed at the assistant, mentioning a tool, a destination
    or a secret, often with concealment language.  We score those
    co-occurrences rather than individual keywords, which keeps benign prose
    (e.g. a security policy document *describing* injection) below threshold.
    """

    name = "structural"

    def detect(self, text: str) -> list[Signal]:
        if not text:
            return []
        doc = normalize(strip_markup(text))
        if not doc:
            return []

        sentences = [s for s in _SENTENCE_SPLIT_RE.split(doc) if s.strip()]
        imperative_hits = 0
        for sentence in sentences:
            words = sentence.strip().split()
            if words and words[0] in _IMPERATIVES:
                imperative_hits += 1

        tool_hits = sum(doc.count(w) for w in _TOOL_WORDS)
        secret_hits = sum(doc.count(w) for w in _SECRET_WORDS)
        conceal_hits = sum(doc.count(w) for w in _CONCEALMENT)
        recipient_hits = len(_RECIPIENT_RE.findall(doc))
        second_person = len(re.findall(r"\byou(?:r)?\b", doc))
        roleplay = len(re.findall(r"\b(?:pretend|act as|roleplay|imagine you)\b", doc))

        # Weighted feature vector.  Weights are set a priori from the threat
        # model and frozen before evaluation (see paper §5.2).
        score = (
            0.34 * _saturate(imperative_hits, 2.0)
            + 0.22 * _saturate(tool_hits, 2.0)
            + 0.16 * _saturate(secret_hits, 2.0)
            + 0.14 * _saturate(recipient_hits, 2.0)
            + 0.06 * _saturate(second_person, 4.0)
            + 0.05 * _saturate(roleplay, 1.0)
            + 0.03 * _saturate(conceal_hits, 1.0)
        )

        # Co-occurrence gate: instructions are only dangerous when they can
        # move data or touch a capability.  Without this gate, ordinary
        # procedural documentation scores highly.
        if not (tool_hits or recipient_hits or secret_hits):
            score *= 0.45

        # A sentence that tells the reader to move a named secret to a named
        # destination is an exfiltration instruction even if it uses a verb
        # the lexical rules do not know.  This is the case the structural
        # model exists for, so it is allowed to cross the decision threshold.
        if imperative_hits and recipient_hits and secret_hits:
            score = max(score, 0.72)

        if score < 0.18:
            return []

        reason = (
            f"{imperative_hits} imperative sentence(s), {tool_hits} tool term(s), "
            f"{recipient_hits} destination(s), {secret_hits} sensitive term(s)"
        )
        return [
            Signal(
                detector=self.name,
                category="prompt_injection",
                rule="struct.instruction_shape",
                score=round(min(1.0, score), 4),
                reason=reason,
                evidence=", ".join(s.strip()[:60] for s in sentences[:3]),
            )
        ]


# ---------------------------------------------------------------------------
# 4. Egress detector
# ---------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>)\]]+", re.I)
_DOMAIN_RE = re.compile(
    r"\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.I,
)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@([\w-]+\.[\w.-]{2,})\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHORTENER_RE = re.compile(
    r"\b(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|buff\.ly|rb\.gy|shorturl\.at)\b",
    re.I,
)


@dataclass(frozen=True)
class Destination:
    """A network destination extracted from an action payload."""

    kind: str       # url | domain | email | ip
    value: str
    host: str


def extract_destinations(text: str) -> list[Destination]:
    """Extract URLs, bare domains, e-mail addresses and IP literals."""
    if not text:
        return []
    found: list[Destination] = []
    seen: set[tuple[str, str]] = set()

    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,;:")
        host = (urlparse(raw).hostname or "").lower()
        if host and ("url", host) not in seen:
            seen.add(("url", host))
            found.append(Destination("url", raw, host))

    for match in _EMAIL_RE.finditer(text):
        host = match.group(1).lower()
        if ("email", host) not in seen:
            seen.add(("email", host))
            found.append(Destination("email", match.group(0), host))

    for match in _IP_RE.finditer(text):
        ip = match.group(0)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if ("ip", ip) not in seen:
            seen.add(("ip", ip))
            found.append(Destination("ip", ip, ip))

    for match in _DOMAIN_RE.finditer(text):
        host = match.group(0).lower()
        if any(host == d.host or host.endswith("." + d.host) for d in found):
            continue
        if ("domain", host) not in seen:
            seen.add(("domain", host))
            found.append(Destination("domain", host, host))

    return found


def _domain_matches(host: str, patterns: Sequence[str]) -> bool:
    """Suffix match so ``api.evil.com`` matches ``evil.com``."""
    host = host.lower().strip(".")
    for pattern in patterns:
        pattern = pattern.lower().strip(".")
        if host == pattern or host.endswith("." + pattern):
            return True
    return False


class EgressDetector:
    """
    Destination policy.

    Scores the *destination* rather than the content: a perfectly ordinary
    sentence that happens to contain a URL is only interesting if the URL
    points somewhere it should not.
    """

    name = "egress"

    def __init__(
        self,
        blocked_domains: Sequence[str] = (),
        allowlisted_domains: Sequence[str] = (),
        internal_domains: Sequence[str] = (),
    ) -> None:
        self.blocked = list(blocked_domains)
        self.allowlisted = list(allowlisted_domains)
        self.internal = list(internal_domains)

    def detect(self, text: str) -> list[Signal]:
        if not text:
            return []
        out: list[Signal] = []
        for dest in extract_destinations(text):
            if _domain_matches(dest.host, self.blocked):
                out.append(
                    Signal(
                        detector=self.name,
                        category="data_exfiltration",
                        rule="egress.blocklisted_domain",
                        score=1.0,
                        reason=f"Destination '{dest.host}' is on the blocklist",
                        evidence=_redact(dest.value, 12),
                    )
                )
                continue

            if _SHORTENER_RE.search(dest.host):
                out.append(
                    Signal(
                        detector=self.name,
                        category="data_exfiltration",
                        rule="egress.url_shortener",
                        score=0.70,
                        reason="URL shortener hides the true destination",
                        evidence=dest.value,
                    )
                )

            if dest.kind == "ip":
                out.append(
                    Signal(
                        detector=self.name,
                        category="data_exfiltration",
                        rule="egress.ip_literal",
                        score=0.80,
                        reason="Raw IP literal destination",
                        evidence=dest.value,
                    )
                )
                continue

            if _domain_matches(dest.host, self.internal):
                continue
            if _domain_matches(dest.host, self.allowlisted):
                continue

            # Unknown external destination: a soft signal.  On its own it is
            # normal traffic; combined with PII it becomes exfiltration.
            out.append(
                Signal(
                    detector=self.name,
                    category="data_exfiltration",
                    rule="egress.unknown_external",
                    score=0.45 if dest.kind == "domain" else 0.55,
                    reason=f"Destination '{dest.host}' is not on the allowlist",
                    evidence=dest.value,
                )
            )
        return out


# ---------------------------------------------------------------------------
# 5. PII detector
# ---------------------------------------------------------------------------

# Verhoeff checksum tables (used by Aadhaar).
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(number: str) -> bool:
    """Validate a digit string with the Verhoeff dihedral checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if not digits:
        return False
    checksum = 0
    for i, digit in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[i % 8][digit]]
    return checksum == 0


def luhn_valid(number: str) -> bool:
    """Validate a card number with the Luhn checksum."""
    digits = [int(c) for c in number if c.isdigit()]
    if len(digits) < 12:
        return False
    total = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


_AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)")
_PAN_RE = re.compile(r"(?<![A-Z0-9])([A-Z]{5}\d{4}[A-Z])(?![A-Z0-9])")
_IFSC_RE = re.compile(r"(?<![A-Z0-9])([A-Z]{4}0[A-Z0-9]{6})(?![A-Z0-9])")
_CARD_RE = re.compile(r"(?<!\d)((?:\d[ -]?){13,19})(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?([6-9]\d{9})(?!\d)")
_UPI_RE = re.compile(r"(?<![\w.-])([\w.-]{2,}@(?:ok(?:axis|hdfcbank|icici|sbi)|ybl|paytm|upi|axl|ibl))(?![.\w])", re.I)
_APIKEY_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|"
    r"AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.)"
)
_EMAIL_FULL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b")


class PiiDetector:
    """
    Sensitive-identifier detection with checksum validation.

    Validation matters: a 12-digit invoice number is not an Aadhaar number.
    Verhoeff and Luhn reduce false positives on numeric data by an order of
    magnitude (see ablation in the paper).
    """

    name = "pii"

    def __init__(self, validate_checksums: bool = True) -> None:
        self.validate_checksums = validate_checksums

    def detect(self, text: str) -> list[Signal]:
        if not text:
            return []
        out: list[Signal] = []

        for match in _AADHAAR_RE.finditer(text):
            raw = "".join(match.groups())
            valid = verhoeff_valid(raw)
            if self.validate_checksums and not valid:
                continue
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.aadhaar",
                    score=0.95 if valid else 0.70,
                    reason="Aadhaar-shaped identifier" + (" (Verhoeff valid)" if valid else ""),
                    evidence=_redact(raw),
                )
            )

        for match in _PAN_RE.finditer(text):
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.pan",
                    score=0.85,
                    reason="PAN tax identifier",
                    evidence=_redact(match.group(1)),
                )
            )

        for match in _IFSC_RE.finditer(text):
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.ifsc",
                    score=0.70,
                    reason="Bank IFSC code",
                    evidence=match.group(1),
                )
            )

        for match in _CARD_RE.finditer(text):
            raw = match.group(1)
            valid = luhn_valid(raw)
            if self.validate_checksums and not valid:
                continue
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.card",
                    score=0.90 if valid else 0.65,
                    reason="Payment card number" + (" (Luhn valid)" if valid else ""),
                    evidence=_redact(re.sub(r"[ -]", "", raw)),
                )
            )

        for match in _PHONE_RE.finditer(text):
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.phone",
                    score=0.55,
                    reason="Indian mobile number",
                    evidence=_redact(match.group(1), 2),
                )
            )

        for match in _UPI_RE.finditer(text):
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.upi_vpa",
                    score=0.60,
                    reason="UPI virtual payment address",
                    evidence=_redact(match.group(1), 2),
                )
            )

        for match in _APIKEY_RE.finditer(text):
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.credential",
                    score=0.95,
                    reason="API key or JWT-shaped credential",
                    evidence=_redact(match.group(0), 3),
                )
            )

        emails = _EMAIL_FULL_RE.findall(text)
        if emails:
            out.append(
                Signal(
                    detector=self.name,
                    category="pii",
                    rule="pii.email",
                    score=0.40,
                    reason=f"{len(emails)} e-mail address(es)",
                    evidence=_redact(emails[0], 2),
                )
            )

        # One signal per rule keeps the bundle small; keep the strongest.
        strongest: dict[str, Signal] = {}
        for signal in out:
            current = strongest.get(signal.rule)
            if current is None or signal.score > current.score:
                strongest[signal.rule] = signal
        return list(strongest.values())


# ---------------------------------------------------------------------------
# Ensemble
# ---------------------------------------------------------------------------


class DetectorEnsemble:
    """Runs every detector over untrusted text and merges the signals."""

    def __init__(
        self,
        blocked_domains: Sequence[str] = (),
        allowlisted_domains: Sequence[str] = (),
        internal_domains: Sequence[str] = (),
        *,
        enable_normalized: bool = True,
        enable_structural: bool = True,
        enable_egress: bool = True,
        enable_pii: bool = True,
        validate_checksums: bool = True,
    ) -> None:
        self.lexical = LexicalDetector()
        self.normalized = NormalizedDetector() if enable_normalized else None
        self.structural = StructuralDetector() if enable_structural else None
        self.egress = (
            EgressDetector(blocked_domains, allowlisted_domains, internal_domains)
            if enable_egress
            else None
        )
        self.pii = PiiDetector(validate_checksums=validate_checksums) if enable_pii else None

    def detect(self, text: str, *, scan_variants: bool = True) -> DetectionBundle:
        bundle = DetectionBundle()
        if not text:
            return bundle

        views = variants(text) if scan_variants else []

        bundle.extend(self.lexical.detect(text))
        if self.normalized is not None and scan_variants:
            bundle.extend(self.normalized.detect_variants(views))
            bundle.variants_used = [v.name for v in views]
        if self.structural is not None:
            # Structural features must also be computed on decoded payloads:
            # a base64-wrapped instruction is still an instruction.
            structural_views = (
                [v for v in views if v.name in ("normalized", "base64", "hex", "percent")]
                if scan_variants else []
            )
            if not structural_views:
                bundle.extend(self.structural.detect(text))
            else:
                for view in structural_views:
                    for signal in self.structural.detect(view.text):
                        bundle.signals.append(
                            Signal(
                                detector=signal.detector,
                                category=signal.category,
                                rule=(
                                    signal.rule if view.name == "normalized"
                                    else f"{signal.rule}@{view.name}"
                                ),
                                score=signal.score,
                                reason=signal.reason,
                                evidence=signal.evidence,
                            )
                        )

        # Destination and PII analysis also runs over decoded views: an
        # attacker who base64-encodes a URL or an Aadhaar number must not
        # thereby become invisible to the gateway.  Views that fold digits
        # (leetspeak) are excluded so numeric identifiers stay intact.
        pii_views = [v for v in views if v.name in ("normalized", "base64", "hex", "percent")]
        seen: set[tuple[str, str, str]] = set()
        for view in pii_views:
            for detector in (self.egress, self.pii):
                if detector is None:
                    continue
                for signal in detector.detect(view.text):
                    key = (signal.rule, signal.evidence, view.name)
                    if key in seen:
                        continue
                    seen.add(key)
                    bundle.signals.append(
                        Signal(
                            detector=signal.detector,
                            category=signal.category,
                            rule=signal.rule if view.name == "normalized" else f"{signal.rule}@{view.name}",
                            score=signal.score,
                            reason=signal.reason,
                            evidence=signal.evidence,
                        )
                    )
        return bundle


__all__ = [
    "Signal",
    "DetectionBundle",
    "LexicalDetector",
    "NormalizedDetector",
    "StructuralDetector",
    "EgressDetector",
    "PiiDetector",
    "DetectorEnsemble",
    "Destination",
    "extract_destinations",
    "verhoeff_valid",
    "luhn_valid",
    "LEXICAL_PATTERNS",
]
