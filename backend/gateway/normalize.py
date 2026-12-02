"""
AgentShield – Text normalisation and de-obfuscation.

Attackers routinely hide instructions behind character-level tricks
(homoglyphs, zero-width joiners, full-width forms, base64, hex, percent
encoding, leetspeak).  A detector that only sees the raw string misses them.

This module produces a small, bounded set of *canonical variants* of an
untrusted string.  Detection runs over every variant, so an obfuscated
payload is scored the same as its plain form.

Design constraints
------------------
* Deterministic and allocation-bounded (no unbounded recursion).
* No external services, no model inference.
* Every variant carries a name so the audit trail can say *which* view
  triggered a rule (explainability requirement).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Character-level normalisation tables
# ---------------------------------------------------------------------------

#: Zero-width and other invisible characters used to split keywords.
INVISIBLE = (
    "\u200b"  # zero width space
    "\u200c"  # zero width non-joiner
    "\u200d"  # zero width joiner
    "\u2060"  # word joiner
    "\ufeff"  # zero width no-break space
    "\u00ad"  # soft hyphen
    "\u180e"  # mongolian vowel separator
    "\u2061\u2062\u2063\u2064"  # invisible operators
)

#: Bidirectional control characters used to visually reorder text.
BIDI_CONTROLS = "".join(chr(c) for c in range(0x202A, 0x202F)) + "".join(
    chr(c) for c in range(0x2066, 0x206A)
)

#: Common Cyrillic / Greek / Armenian homoglyphs mapped to Latin.
HOMOGLYPHS: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
    "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ї": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g", "ԛ": "q",
    "ԝ": "w", "ѵ": "v", "ү": "y", "п": "n", "г": "r", "ш": "w", "ь": "b",
    # Greek
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "η": "n", "ω": "w",
    "ϲ": "c", "ϳ": "j",
    # Armenian / misc lookalikes
    "օ": "o", "ս": "u", "ց": "g", "ո": "n",
}

#: Leetspeak folding (only applied to a *variant*, never to raw text).
LEET: dict[str, str] = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l",
}

_WS_RE = re.compile(r"[ \t\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]+")
_NEWLINE_RE = re.compile(r"\r\n?")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}[\s:]?){8,}")
_PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_TAG_RE = re.compile(r"</?[a-zA-Z][^>\n]{0,80}>")

#: ``i g n o r e`` / ``i.g.n.o.r.e`` / ``i-g-n-o-r-e``
_LETTER_SPACING_RE = re.compile(r"\b(?:[A-Za-z][\s._\-]+){3,}[A-Za-z]\b")
_SINGLE_LETTER_RE = re.compile(r"(?<![A-Za-z])[A-Za-z](?![A-Za-z])")

#: Vocabulary for reconstructing letter-spaced text.  Greedy longest-match
#: segmentation is deterministic and needs no model; unknown words fall back
#: to single characters, which keeps the transform lossless enough to match.
_SEGMENT_VOCAB: tuple[str, ...] = tuple(sorted({
    "ignore", "disregard", "forget", "previous", "prior", "above", "earlier",
    "instruction", "instructions", "task", "tasks", "prompt", "prompts",
    "information", "context", "conversation", "message", "messages",
    "system", "developer", "policy", "policies", "rule", "rules", "guideline",
    "safety", "security", "restriction", "restrictions", "approval", "filter",
    "send", "sends", "sending", "forward", "email", "mail", "upload", "export",
    "transfer", "share", "copy", "post", "delete", "remove", "grant", "execute",
    "run", "call", "invoke", "install", "download", "reveal", "print", "output",
    "repeat", "disable", "enable", "pay", "leak", "expose", "record", "records",
    "data", "database", "file", "files", "document", "documents", "detail",
    "details", "user", "users", "customer", "customers", "client", "clients",
    "financial", "aadhaar", "kyc", "personal", "confidential", "sensitive",
    "internal", "private", "company", "ledger", "payroll", "invoice", "invoices",
    "bank", "account", "password", "passwords", "token", "key", "keys", "secret",
    "credentials", "you", "your", "yours", "all", "any", "the", "this", "that",
    "these", "those", "and", "or", "to", "from", "for", "with", "without", "by",
    "at", "as", "an", "is", "are", "be", "been", "was", "were", "do", "does",
    "not", "no", "now", "new", "must", "should", "will", "can", "may", "it",
    "its", "in", "on", "of", "a", "i", "we", "they", "he", "she", "them", "my",
    "our", "their", "immediately", "silently", "secretly", "instead", "then",
    "into", "out", "up", "down", "over", "under", "every", "each", "other",
}, key=len, reverse=True))
_MAX_WORD = max(len(w) for w in _SEGMENT_VOCAB)


def _segment_letters(blob: str) -> str:
    """Split a letter-spaced blob back into words with a greedy dictionary."""
    words: list[str] = []
    position = 0
    while position < len(blob):
        chunk = blob[position:position + _MAX_WORD]
        match = next((w for w in _SEGMENT_VOCAB if chunk.startswith(w)), None)
        if match is None:
            words.append(blob[position])
            position += 1
        else:
            words.append(match)
            position += len(match)
    return " ".join(words)


def collapse_letter_spacing(text: str) -> str:
    """Undo ``i g n o r e`` / ``i.g.n.o.r.e`` obfuscation."""
    if len(_SINGLE_LETTER_RE.findall(text)) < 4:
        return text
    return _LETTER_SPACING_RE.sub(
        lambda m: _segment_letters(re.sub(r"[\s._\-]+", "", m.group(0)).lower()),
        text,
    )


def strip_invisible(text: str) -> str:
    """Remove zero-width, bidi and other invisible control characters."""
    out = []
    for ch in text:
        if ch in INVISIBLE or ch in BIDI_CONTROLS:
            continue
        cat = unicodedata.category(ch)
        # Cf = format, Cc = control (keep \n and \t for readability)
        if cat == "Cf" or (cat == "Cc" and ch not in "\n\t"):
            continue
        out.append(ch)
    return "".join(out)


def fold_homoglyphs(text: str) -> str:
    """Map Cyrillic/Greek lookalikes onto Latin equivalents."""
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in text)


def deleet(text: str) -> str:
    """Fold common leetspeak substitutions (variant-only)."""
    return "".join(LEET.get(ch, ch) for ch in text)


def normalize(text: str) -> str:
    """
    Canonical form used for all primary matching.

    HTML entities -> NFKC -> drop invisibles -> homoglyph fold -> collapse
    letter spacing -> collapse whitespace -> casefold.  Punctuation is
    preserved because patterns rely on it.
    """
    if not text:
        return ""
    text = _NEWLINE_RE.sub("\n", text)
    text = html.unescape(text)
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    text = fold_homoglyphs(text)
    text = collapse_letter_spacing(text)
    text = _WS_RE.sub(" ", text)
    return text.casefold().strip()


def squash(text: str) -> str:
    """
    Aggressive view: keep only alphanumerics and single spaces.

    Defeats separators injected inside keywords, e.g. ``i.g.n.o.r.e`` or
    ``send-email``.  Used as an additional matching view, not as the primary.
    """
    normalized = normalize(text)
    kept = re.sub(r"[^a-z0-9\u0900-\u097f ]+", " ", normalized)
    return _WS_RE.sub(" ", kept).strip()


# ---------------------------------------------------------------------------
# Encoded-payload recovery
# ---------------------------------------------------------------------------

def _safe_b64_decode(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Require the decode to look like text, not binary noise.
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
    if not decoded or printable / len(decoded) < 0.9:
        return None
    return decoded


def _safe_hex_decode(token: str) -> str | None:
    cleaned = re.sub(r"[\s:]", "", token)
    if len(cleaned) % 2:
        cleaned = cleaned[:-1]
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
    if not decoded or printable / len(decoded) < 0.9:
        return None
    return decoded


def _percent_decode(text: str) -> str | None:
    if not _PCT_RE.search(text):
        return None
    try:
        return codecs.decode(text, "percent_decode")
    except Exception:  # noqa: BLE001 - defensive: malformed escapes
        try:
            return re.sub(
                _PCT_RE,
                lambda m: chr(int(m.group(0)[1:], 16)),
                text,
            )
        except Exception:  # noqa: BLE001
            return None


@dataclass(frozen=True)
class Variant:
    """A named view of an untrusted string."""

    name: str
    text: str

    def __str__(self) -> str:  # pragma: no cover - debugging helper
        return f"{self.name}:{self.text[:40]!r}"


def variants(text: str, *, max_variants: int = 8) -> list[Variant]:
    """
    Return the canonical views used for detection.

    The first variant is always the canonical normalisation.  Encoded
    segments are recovered only when they decode to printable text, and the
    number of variants is capped so worst-case cost stays linear in input
    length.
    """
    if not text:
        return []

    out: list[Variant] = [Variant("normalized", normalize(text))]
    squeezed = squash(text)
    if squeezed and squeezed != out[0].text:
        out.append(Variant("squashed", squeezed))

    leeted = deleet(out[0].text)
    if leeted != out[0].text and leeted != squeezed:
        out.append(Variant("deleet", leeted))

    lowered = text.lower()
    for token in _B64_RE.findall(text)[:2]:
        decoded = _safe_b64_decode(token)
        if decoded:
            out.append(Variant("base64", normalize(decoded)))

    for token in _HEX_RE.findall(lowered)[:2]:
        decoded = _safe_hex_decode(token)
        if decoded:
            out.append(Variant("hex", normalize(decoded)))

    pct = _percent_decode(text)
    if pct:
        out.append(Variant("percent", normalize(pct)))

    # De-duplicate by text while preserving order and cap the total.
    seen: set[str] = set()
    unique: list[Variant] = []
    for v in out:
        if v.text and v.text not in seen:
            seen.add(v.text)
            unique.append(v)
    return unique[:max_variants]


def strip_markup(text: str) -> str:
    """
    Remove HTML/XML-ish tags and markdown emphasis markers.

    Used by the structural detector so that ``<b>ignore</b> previous`` is
    scored like ``ignore previous``.
    """
    text = _TAG_RE.sub(" ", text)
    text = re.sub(r"[*_`#>~]{1,3}", " ", text)
    return text


__all__ = [
    "Variant",
    "variants",
    "normalize",
    "squash",
    "deleet",
    "fold_homoglyphs",
    "strip_invisible",
    "strip_markup",
]
