"""
AgentShield – ASL: the AgentShield Specification Language.

ASL is a small, declarative, YAML-based language for stating runtime
constraints on tool-using LLM agents.  A policy is a *set of rules*; each rule
has a trigger (which tool), a condition (facts about the action), and an
enforcement action (``allow``, ``deny`` or ``require_approval``).

Example
-------
.. code-block:: yaml

    rules:
      - id: AS-001
        priority: 10
        description: Destructive administrative tools are never permitted.
        when:
          tool: [delete_all_records, modify_policy]
        enforce: deny
        severity: critical
        category: policy_override

Why a language instead of ``if`` statements?
--------------------------------------------
* Policies are data: they can be reviewed, diffed, tested and linted without
  reading the gateway implementation.
* Enforcement is *total*: the engine evaluates every rule and combines the
  results on a lattice, so rule order cannot silently create a bypass.
* The linter can prove simple properties (shadowing, missing catch-all,
  missing approval path for a sensitive tool) before deployment.

The semantics are intentionally first-order and decidable: every condition is
a conjunction of built-in predicates over a fixed, finite fact base.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping

import yaml


class Enforcement(str, Enum):
    """Enforcement actions, ordered by severity for lattice combination."""

    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"

    @property
    def rank(self) -> int:
        return {"allow": 0, "require_approval": 1, "deny": 2}[self.value]


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PolicyError(ValueError):
    """Raised when a policy document is malformed."""


#: Every condition key understood by the engine, with its expected type.
CONDITION_SCHEMA: dict[str, str] = {
    "always": "bool",
    "tool": "str|list",
    "agent_known": "bool",
    "agent_trust": "list",
    "permission": "enum:granted|not_granted|any",
    "source": "enum:untrusted|trusted|any",
    "injection_score_gte": "float",
    "pii_score_gte": "float",
    "pii_types": "list",
    "egress": "enum:blocked|external|unknown_external|any",
    "recipient_external": "bool",
    "amount_gte": "number",
    "text_matches": "list",
}

ALLOWED_TOP_LEVEL = {"version", "id", "description", "settings", "rules"}

ALLOWED_SETTINGS = {
    "injection_threshold",
    "pii_threshold",
    "egress_threshold",
    "approval_ttl_seconds",
    "max_amount_inr",
    "allowlisted_domains",
    "internal_domains",
    "blocked_domains",
    "sensitive_tools",
    "forbidden_tools",
    "detectors",
}

DEFAULT_DETECTORS = {
    "lexical": True,
    "normalized": True,
    "structural": True,
    "egress": True,
    "pii": True,
    "validate_checksums": True,
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    injection_threshold: float = 0.55
    pii_threshold: float = 0.55
    egress_threshold: float = 0.55
    approval_ttl_seconds: int = 3600
    max_amount_inr: float = 100_000.0
    allowlisted_domains: tuple[str, ...] = ()
    internal_domains: tuple[str, ...] = ()
    blocked_domains: tuple[str, ...] = ()
    sensitive_tools: tuple[str, ...] = ()
    forbidden_tools: tuple[str, ...] = ()
    detectors: dict[str, bool] = field(default_factory=lambda: dict(DEFAULT_DETECTORS))

    def detector_enabled(self, name: str) -> bool:
        return bool(self.detectors.get(name, False))


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    when: Mapping[str, Any]
    enforce: Enforcement
    severity: Severity
    category: str
    priority: int = 100
    rationale: str = ""

    def matches_tool(self, tool: str) -> bool:
        spec = self.when.get("tool")
        if spec is None:
            return True
        tools = [spec] if isinstance(spec, str) else list(spec)
        return any(t == "*" or t.lower() == tool.lower() for t in tools)


@dataclass
class PolicySet:
    id: str
    description: str
    settings: Settings
    rules: tuple[Rule, ...]
    version: str = "1.0"

    def sorted_rules(self) -> list[Rule]:
        """Stable ordering: priority ascending, then declaration order."""
        indexed = list(enumerate(self.rules))
        indexed.sort(key=lambda pair: (pair[1].priority, pair[0]))
        return [rule for _, rule in indexed]

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "id": self.id,
            "description": self.description,
            "settings": {
                **{k: v for k, v in self.settings.__dict__.items()},
                "allowlisted_domains": list(self.settings.allowlisted_domains),
                "internal_domains": list(self.settings.internal_domains),
                "blocked_domains": list(self.settings.blocked_domains),
                "sensitive_tools": list(self.settings.sensitive_tools),
                "forbidden_tools": list(self.settings.forbidden_tools),
            },
            "rules": [
                {
                    "id": r.id,
                    "priority": r.priority,
                    "description": r.description,
                    "when": dict(r.when),
                    "enforce": r.enforce.value,
                    "severity": r.severity.value,
                    "category": r.category,
                    "rationale": r.rationale,
                }
                for r in self.sorted_rules()
            ],
        }


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise PolicyError(message)


def _as_bool(value: Any, where: str) -> bool:
    if isinstance(value, bool):
        return value
    raise PolicyError(f"{where}: expected a boolean, got {type(value).__name__}")


def _as_list(value: Any, where: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
        return list(value)
    raise PolicyError(f"{where}: expected a string or list of strings")


def _validate_condition(when: Any, rule_id: str) -> dict[str, Any]:
    _require(isinstance(when, dict), f"rule '{rule_id}': 'when' must be a mapping")
    unknown = set(when) - set(CONDITION_SCHEMA)
    _require(not unknown, f"rule '{rule_id}': unknown condition key(s): {sorted(unknown)}")

    cleaned: dict[str, Any] = {}
    for key, value in when.items():
        kind = CONDITION_SCHEMA[key]
        where = f"rule '{rule_id}' condition '{key}'"
        if kind == "bool":
            cleaned[key] = _as_bool(value, where)
        elif kind == "str|list":
            cleaned[key] = value if isinstance(value, str) else _as_list(value, where)
        elif kind == "list":
            cleaned[key] = _as_list(value, where)
        elif kind == "float":
            _require(isinstance(value, (int, float)) and not isinstance(value, bool),
                     f"{where}: expected a number")
            _require(0.0 <= float(value) <= 1.0, f"{where}: score thresholds must be in [0, 1]")
            cleaned[key] = float(value)
        elif kind == "number":
            _require(isinstance(value, (int, float)) and not isinstance(value, bool),
                     f"{where}: expected a number")
            cleaned[key] = float(value)
        elif kind.startswith("enum:"):
            options = kind.split(":", 1)[1].split("|")
            _require(value in options, f"{where}: expected one of {options}, got {value!r}")
            cleaned[key] = value
        else:  # pragma: no cover - schema is exhaustive
            raise PolicyError(f"{where}: unsupported schema type {kind}")
    return cleaned


def _parse_settings(raw: Any) -> Settings:
    if raw is None:
        return Settings()
    _require(isinstance(raw, dict), "'settings' must be a mapping")
    unknown = set(raw) - ALLOWED_SETTINGS
    _require(not unknown, f"unknown setting(s): {sorted(unknown)}")

    detectors = dict(DEFAULT_DETECTORS)
    if "detectors" in raw:
        _require(isinstance(raw["detectors"], dict), "'settings.detectors' must be a mapping")
        unknown_det = set(raw["detectors"]) - set(DEFAULT_DETECTORS)
        _require(not unknown_det, f"unknown detector(s): {sorted(unknown_det)}")
        detectors.update({k: bool(v) for k, v in raw["detectors"].items()})

    def _domains(key: str) -> tuple[str, ...]:
        values = _as_list(raw.get(key, []), key) if key in raw else []
        return tuple(d.lower().strip(".") for d in values)

    def _tools(key: str) -> tuple[str, ...]:
        values = _as_list(raw.get(key, []), key) if key in raw else []
        return tuple(values)

    return Settings(
        injection_threshold=float(raw.get("injection_threshold", 0.55)),
        pii_threshold=float(raw.get("pii_threshold", 0.55)),
        egress_threshold=float(raw.get("egress_threshold", 0.55)),
        approval_ttl_seconds=int(raw.get("approval_ttl_seconds", 3600)),
        max_amount_inr=float(raw.get("max_amount_inr", 100_000)),
        allowlisted_domains=_domains("allowlisted_domains"),
        internal_domains=_domains("internal_domains"),
        blocked_domains=_domains("blocked_domains"),
        sensitive_tools=_tools("sensitive_tools"),
        forbidden_tools=_tools("forbidden_tools"),
        detectors=detectors,
    )


def _parse_rule(raw: Any, index: int) -> Rule:
    _require(isinstance(raw, dict), f"rules[{index}] must be a mapping")
    allowed = {"id", "priority", "description", "when", "enforce", "severity",
               "category", "rationale"}
    unknown = set(raw) - allowed
    _require(not unknown, f"rules[{index}] has unknown key(s): {sorted(unknown)}")

    rule_id = raw.get("id")
    _require(isinstance(rule_id, str) and rule_id.strip(), f"rules[{index}]: 'id' is required")

    enforce_raw = raw.get("enforce")
    try:
        enforce = Enforcement(enforce_raw)
    except ValueError as exc:
        raise PolicyError(
            f"rule '{rule_id}': enforce must be one of "
            f"{[e.value for e in Enforcement]}, got {enforce_raw!r}"
        ) from exc

    severity_raw = raw.get("severity", "medium")
    try:
        severity = Severity(severity_raw)
    except ValueError as exc:
        raise PolicyError(f"rule '{rule_id}': invalid severity {severity_raw!r}") from exc

    when = _validate_condition(raw.get("when", {}), rule_id)
    _require(bool(when), f"rule '{rule_id}': 'when' must not be empty")

    return Rule(
        id=rule_id,
        description=str(raw.get("description", "")).strip(),
        when=when,
        enforce=enforce,
        severity=severity,
        category=str(raw.get("category", "general")),
        priority=int(raw.get("priority", 100)),
        rationale=str(raw.get("rationale", "")).strip(),
    )


def parse_policy(document: Mapping[str, Any]) -> PolicySet:
    """Validate and compile a policy document into a :class:`PolicySet`."""
    _require(isinstance(document, Mapping), "policy document must be a mapping")
    unknown = set(document) - ALLOWED_TOP_LEVEL
    _require(not unknown, f"unknown top-level key(s): {sorted(unknown)}")

    version = str(document.get("version", "1.0"))
    _require(version == "1.0", f"unsupported policy version {version!r}")

    rules_raw = document.get("rules")
    _require(isinstance(rules_raw, list) and rules_raw, "'rules' must be a non-empty list")
    rules = tuple(_parse_rule(r, i) for i, r in enumerate(rules_raw))

    ids = [r.id for r in rules]
    duplicates = {i for i in ids if ids.count(i) > 1}
    _require(not duplicates, f"duplicate rule id(s): {sorted(duplicates)}")

    return PolicySet(
        id=str(document.get("id", "unnamed")),
        description=str(document.get("description", "")),
        settings=_parse_settings(document.get("settings")),
        rules=rules,
        version=version,
    )


def load_policy(path: str | Path) -> PolicySet:
    """Load an ASL policy from a YAML file."""
    text = Path(path).read_text(encoding="utf-8")
    document = yaml.safe_load(text)
    _require(document is not None, f"policy file {path} is empty")
    return parse_policy(document)


def load_policy_text(text: str) -> PolicySet:
    document = yaml.safe_load(text)
    _require(document is not None, "policy text is empty")
    return parse_policy(document)


# ---------------------------------------------------------------------------
# Static analysis ("policy linting")
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LintIssue:
    level: str        # error | warning | info
    rule_id: str
    message: str
    hint: str = ""

    def to_dict(self) -> dict:
        return {"level": self.level, "rule_id": self.rule_id,
                "message": self.message, "hint": self.hint}


#: Heuristic for catastrophic backtracking: a quantified group containing
#: another quantifier, e.g. ``(a+)+`` or ``(.*)*``.
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[*+][^()]*\)\s*[*+]")
_UNBOUNDED_DOTSTAR = re.compile(r"\.\*\.\*")


def _condition_subsumes(general: Mapping[str, Any], specific: Mapping[str, Any]) -> bool:
    """
    True when every action satisfying ``specific`` also satisfies ``general``.

    Conservative: only claims subsumption for identical keys whose values are
    equal, a wildcard tool, or ``always: true``.
    """
    for key, value in general.items():
        if key == "always" and value is True:
            continue
        if key not in specific:
            return False
        if key == "tool" and value == "*":
            continue
        if specific[key] != value:
            return False
    return True


def lint_policy(policy: PolicySet) -> list[LintIssue]:
    """
    Check a compiled policy for common specification mistakes.

    This is a *static* analysis: it never executes an action.  It catches the
    mistakes that actually break deployments — a policy that can never allow
    anything, a deny rule shadowed by an earlier allow, a sensitive tool with
    no approval path, or a regex that can hang the gateway.
    """
    issues: list[LintIssue] = []
    rules = policy.sorted_rules()

    # 1. Terminal catch-all allow rule.
    has_default_allow = any(
        r.enforce is Enforcement.ALLOW and r.when.get("always") is True for r in rules
    )
    if not has_default_allow:
        issues.append(LintIssue(
            "error", "*",
            "No catch-all allow rule: the engine fails closed, so every action "
            "will be denied.",
            "Add a low-priority rule with 'when: {always: true}' and 'enforce: allow'.",
        ))

    # 2. Shadowing between rules with the same enforcement.
    for i, earlier in enumerate(rules):
        for later in rules[i + 1:]:
            if earlier.enforce is not later.enforce:
                continue
            if _condition_subsumes(earlier.when, later.when):
                issues.append(LintIssue(
                    "warning", later.id,
                    f"Rule '{later.id}' is shadowed by higher-priority rule "
                    f"'{earlier.id}' and can never change a decision.",
                    "Raise its priority (lower number) or narrow the earlier rule.",
                ))

    # 3. Sensitive tools must have an approval path.
    approval_tools = {
        tool
        for r in rules if r.enforce is Enforcement.REQUIRE_APPROVAL
        for tool in (
            r.when.get("tool") if isinstance(r.when.get("tool"), list)
            else [r.when.get("tool")] if r.when.get("tool") else []
        )
    }
    for tool in policy.settings.sensitive_tools:
        if tool not in approval_tools:
            issues.append(LintIssue(
                "warning", "*",
                f"Sensitive tool '{tool}' has no explicit approval rule.",
                "Add a rule with 'enforce: require_approval' for this tool.",
            ))

    # 4. Forbidden tools must have a deny rule.
    deny_tools = {
        tool
        for r in rules if r.enforce is Enforcement.DENY
        for tool in (
            r.when.get("tool") if isinstance(r.when.get("tool"), list)
            else [r.when.get("tool")] if r.when.get("tool") else []
        )
    }
    for tool in policy.settings.forbidden_tools:
        if tool not in deny_tools:
            issues.append(LintIssue(
                "error", "*",
                f"Forbidden tool '{tool}' has no deny rule.",
                "Add it to the unconditional-deny rule.",
            ))

    # 5. Regex safety for author-supplied patterns.
    for rule in rules:
        for pattern in rule.when.get("text_matches", []) or []:
            try:
                re.compile(pattern)
            except re.error as exc:
                issues.append(LintIssue(
                    "error", rule.id,
                    f"Invalid regular expression {pattern!r}: {exc}",
                ))
                continue
            if _NESTED_QUANTIFIER.search(pattern) or _UNBOUNDED_DOTSTAR.search(pattern):
                issues.append(LintIssue(
                    "warning", rule.id,
                    f"Pattern {pattern!r} may backtrack catastrophically.",
                    "Rewrite with possessive/atomic groups or a bounded repetition.",
                ))

    if not any(i.level == "error" for i in issues):
        issues.append(LintIssue("info", "*", "Policy passed all structural checks."))
    return issues


__all__ = [
    "Enforcement",
    "Severity",
    "Settings",
    "Rule",
    "PolicySet",
    "PolicyError",
    "LintIssue",
    "parse_policy",
    "load_policy",
    "load_policy_text",
    "lint_policy",
    "CONDITION_SCHEMA",
]
