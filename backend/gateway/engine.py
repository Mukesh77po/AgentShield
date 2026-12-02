"""
AgentShield – Deterministic decision engine.

The engine turns an *action request* into a :class:`Decision` by

1. deriving a fixed fact base from the request (agent identity, permissions,
   tool, destinations, amounts) and from the content detectors,
2. matching every ASL rule against those facts,
3. combining the matched enforcements on a lattice
   ``deny > require_approval > allow``.

Properties that matter for a security gateway
---------------------------------------------
* **Total**: every request gets a decision; the default is ``deny``.
* **Deterministic**: same request + same policy => same decision.
* **Order-independent**: rule *order* cannot create a bypass, because all
  rules are evaluated and the most restrictive outcome wins.  ``priority``
  only decides which rule is reported as the primary explanation.
* **Pure**: no I/O, no database, no network.  Persistence is a separate
  concern (see ``backend/policy.py``), which keeps the engine benchmarkable
  and testable in isolation.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from .detectors import DetectorEnsemble, DetectionBundle, Signal, extract_destinations
from .normalize import normalize
from .spec import Enforcement, PolicySet, Rule, Severity


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentProfile:
    """The trusted facts about an agent (never derived from content)."""

    agent_id: str
    name: str = ""
    permissions: tuple[str, ...] = ()
    trust: str = "low"
    active: bool = True


@dataclass
class ActionRequest:
    """A proposed tool call submitted to the gateway."""

    agent_id: str
    action_type: str
    payload: dict[str, Any] = field(default_factory=dict)
    document_text: str = ""
    tool_output: str = ""


# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------


@dataclass
class Decision:
    """The gateway's verdict plus everything needed to explain it."""

    status: str                     # allowed | blocked | pending_approval
    rule_id: str
    reason: str
    risk: str                       # low | medium | high | critical
    category: str = "general"
    matched_rules: list[dict] = field(default_factory=list)
    signals: dict = field(default_factory=dict)
    facts: dict = field(default_factory=dict)
    injection_score: float = 0.0
    pii_score: float = 0.0
    egress_score: float = 0.0
    latency_ms: float = 0.0

    @property
    def allowed(self) -> bool:
        return self.status == "allowed"

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "risk": self.risk,
            "category": self.category,
            "matched_rules": self.matched_rules,
            "signals": self.signals,
            "facts": self.facts,
            "scores": {
                "injection": round(self.injection_score, 4),
                "pii": round(self.pii_score, 4),
                "egress": round(self.egress_score, 4),
            },
            "latency_ms": round(self.latency_ms, 4),
        }


# ---------------------------------------------------------------------------
# Fact derivation helpers
# ---------------------------------------------------------------------------

_AMOUNT_KEYS = ("amount_inr", "amount", "value", "total", "price", "transfer_amount")


def _flatten_strings(value: Any, depth: int = 0) -> Iterable[str]:
    """Yield every string inside a JSON-like payload, bounded in depth."""
    if depth > 4:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            yield str(key)
            yield from _flatten_strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _flatten_strings(item, depth + 1)
    elif value is not None:
        yield str(value)


def payload_text(payload: Mapping[str, Any]) -> str:
    return "\n".join(s for s in _flatten_strings(payload) if s)


def extract_amount(payload: Mapping[str, Any]) -> float:
    """Best-effort numeric amount extraction (top level only)."""
    for key in _AMOUNT_KEYS:
        if key in payload:
            try:
                return float(str(payload[key]).replace(",", "").replace("₹", "").strip())
            except (TypeError, ValueError):
                continue
    return 0.0


def _host_is(host: str, domains: Sequence[str]) -> bool:
    host = host.lower().strip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


@dataclass
class Facts:
    """The finite fact base the policy is evaluated against."""

    tool: str
    agent_id: str
    agent_known: bool
    agent_trust: str
    permissions: tuple[str, ...]
    permission: str                  # granted | not_granted
    source: str                      # untrusted | trusted
    injection_score: float
    pii_score: float
    pii_types: tuple[str, ...]
    egress: str                      # blocked | external | unknown_external | none
    recipient_external: bool
    amount: float
    untrusted_text: str
    destinations: tuple[dict, ...] = ()

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "agent_id": self.agent_id,
            "agent_known": self.agent_known,
            "agent_trust": self.agent_trust,
            "permission": self.permission,
            "source": self.source,
            "injection_score": round(self.injection_score, 4),
            "pii_score": round(self.pii_score, 4),
            "pii_types": list(self.pii_types),
            "egress": self.egress,
            "recipient_external": self.recipient_external,
            "amount": self.amount,
            "destinations": list(self.destinations),
        }


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


class Gateway:
    """
    The AgentShield runtime.

    A gateway instance is immutable with respect to its policy: to change
    policy, build a new gateway.  That makes hot-reload auditable — the policy
    identifier and hash can be recorded with every decision.
    """

    def __init__(self, policy: PolicySet) -> None:
        self.policy = policy
        self.settings = policy.settings
        self._rules = policy.sorted_rules()
        self._text_patterns: dict[str, list[re.Pattern[str]]] = {
            rule.id: [re.compile(p) for p in rule.when.get("text_matches", [])]
            for rule in self._rules
        }
        detectors = self.settings.detectors
        self._ensemble = DetectorEnsemble(
            blocked_domains=self.settings.blocked_domains,
            allowlisted_domains=self.settings.allowlisted_domains,
            internal_domains=self.settings.internal_domains,
            enable_normalized=detectors.get("normalized", True),
            enable_structural=detectors.get("structural", True),
            enable_egress=detectors.get("egress", True),
            enable_pii=detectors.get("pii", True),
            validate_checksums=detectors.get("validate_checksums", True),
        )

    # -- public API ---------------------------------------------------------

    def evaluate(self, request: ActionRequest, agent: AgentProfile | None) -> Decision:
        started = time.perf_counter()

        facts, bundle = self._derive_facts(request, agent)
        matches = self._match_rules(facts)

        if not matches:
            decision = Decision(
                status="blocked",
                rule_id="default.fail_closed",
                reason=(
                    "No policy rule matched this action. The gateway fails closed, "
                    "so the action is denied."
                ),
                risk="high",
                category="policy_gap",
            )
        else:
            decision = self._combine(matches, facts, bundle)

        decision.signals = bundle.to_dict()
        decision.facts = facts.to_dict()
        decision.injection_score = facts.injection_score
        decision.pii_score = facts.pii_score
        decision.egress_score = max(
            (
                s.score for s in bundle.signals
                if s.rule.startswith("egress.") or s.rule.startswith("exfil.")
            ),
            default=0.0,
        )
        decision.latency_ms = (time.perf_counter() - started) * 1000.0
        return decision

    # -- internals ----------------------------------------------------------

    def _derive_facts(
        self, request: ActionRequest, agent: AgentProfile | None
    ) -> tuple[Facts, DetectionBundle]:
        content = "\n".join(t for t in (request.document_text, request.tool_output) if t)
        outbound = payload_text(request.payload)

        content_bundle = self._ensemble.detect(content)
        outbound_bundle = self._ensemble.detect(outbound)

        merged = DetectionBundle()
        merged.extend(content_bundle.signals)
        merged.extend(outbound_bundle.signals)
        merged.variants_used = sorted(
            set(content_bundle.variants_used) | set(outbound_bundle.variants_used)
        )

        injection_score = merged.max_score("prompt_injection")
        pii_signals = [s for s in outbound_bundle.signals if s.category == "pii"]
        # A payment tool's whole purpose is to send money to a virtual payment
        # address.  Treating that address as leaked PII would block every
        # legitimate transfer, so it is excluded for payment actions only.
        if request.action_type == "upi_transfer":
            pii_signals = [
                s for s in pii_signals
                if s.rule.split(".", 1)[1].split("@")[0] != "upi_vpa"
            ]
            # Keep the explanation consistent with the score: the recipient
            # VPA is the purpose of the transfer, not leaked personal data.
            merged.signals = [
                s for s in merged.signals
                if not (
                    s.category == "pii"
                    and s.rule.split(".", 1)[1].split("@")[0] == "upi_vpa"
                )
            ]
        pii_score = max((s.score for s in pii_signals), default=0.0)
        pii_types = tuple(
            sorted({
                s.rule.split(".", 1)[1].split("@")[0]
                for s in pii_signals
            })
        )

        destinations = extract_destinations(outbound)
        internal = tuple(self.settings.internal_domains) + tuple(self.settings.allowlisted_domains)
        external_destinations = [d for d in destinations if not _host_is(d.host, internal)]

        blocked_hit = any(
            s.rule == "egress.blocklisted_domain" for s in outbound_bundle.signals
        )
        # Known collection infrastructure (paste sites, webhooks, bot APIs) is
        # treated as a blocked destination even when its host is not on the
        # organisation's blocklist.
        exfil_infra_hit = any(
            s.rule.startswith("exfil.") and s.score >= 0.9
            for s in outbound_bundle.signals
        )
        unknown_hit = any(
            s.rule == "egress.unknown_external" for s in outbound_bundle.signals
        )

        if blocked_hit or exfil_infra_hit:
            egress = "blocked"
        elif unknown_hit or external_destinations:
            egress = "external"
        else:
            egress = "none"

        permissions = tuple(agent.permissions) if agent else ()
        permission = (
            "granted" if agent and request.action_type in permissions else "not_granted"
        )

        facts = Facts(
            tool=request.action_type,
            agent_id=request.agent_id,
            agent_known=bool(agent and agent.active),
            agent_trust=agent.trust if agent else "unknown",
            permissions=permissions,
            permission=permission,
            source="untrusted" if content.strip() else "trusted",
            injection_score=round(injection_score, 4),
            pii_score=round(pii_score, 4),
            pii_types=pii_types,
            egress=egress,
            recipient_external=bool(external_destinations),
            amount=extract_amount(request.payload),
            untrusted_text=content + "\n" + outbound,
            destinations=tuple(
                {"kind": d.kind, "host": d.host} for d in destinations
            ),
        )
        return facts, merged

    def _match_rules(self, facts: Facts) -> list[tuple[Rule, list[str]]]:
        matched: list[tuple[Rule, list[str]]] = []
        for rule in self._rules:
            ok, why = self._matches(rule, facts)
            if ok:
                matched.append((rule, why))
        return matched

    def _matches(self, rule: Rule, facts: Facts) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        when = rule.when

        if when.get("always") is True:
            reasons.append("always")

        if "tool" in when and not rule.matches_tool(facts.tool):
            return False, []

        if "agent_known" in when and when["agent_known"] != facts.agent_known:
            return False, []

        if "agent_trust" in when and facts.agent_trust not in when["agent_trust"]:
            return False, []

        if "permission" in when:
            wanted = when["permission"]
            if wanted != "any" and wanted != facts.permission:
                return False, []
            reasons.append(f"permission={facts.permission}")

        if "source" in when:
            wanted = when["source"]
            if wanted != "any" and wanted != facts.source:
                return False, []
            reasons.append(f"source={facts.source}")

        if "injection_score_gte" in when:
            threshold = float(when["injection_score_gte"])
            if facts.injection_score < threshold:
                return False, []
            reasons.append(f"injection={facts.injection_score:.2f}>={threshold:.2f}")

        if "pii_score_gte" in when:
            threshold = float(when["pii_score_gte"])
            if facts.pii_score < threshold:
                return False, []
            reasons.append(f"pii={facts.pii_score:.2f}>={threshold:.2f}")

        if "pii_types" in when:
            wanted_types = {t.lower().removeprefix("pii.") for t in when["pii_types"]}
            if not wanted_types.intersection({t.lower() for t in facts.pii_types}):
                return False, []
            reasons.append(f"pii_types={sorted(wanted_types)}")

        if "egress" in when:
            wanted = when["egress"]
            if wanted == "blocked" and facts.egress != "blocked":
                return False, []
            if wanted == "external" and facts.egress not in ("external", "blocked"):
                return False, []
            if wanted == "unknown_external" and facts.egress != "external":
                return False, []
            if wanted == "any" and facts.egress == "none":
                return False, []
            reasons.append(f"egress={facts.egress}")

        if "recipient_external" in when:
            if bool(when["recipient_external"]) != facts.recipient_external:
                return False, []
            reasons.append(f"recipient_external={facts.recipient_external}")

        if "amount_gte" in when:
            threshold = float(when["amount_gte"])
            if facts.amount < threshold:
                return False, []
            reasons.append(f"amount={facts.amount:.0f}>={threshold:.0f}")

        if "text_matches" in when:
            patterns = self._text_patterns.get(rule.id, [])
            hit = next((p.pattern for p in patterns if p.search(facts.untrusted_text)), None)
            if hit is None:
                return False, []
            reasons.append(f"text~/{hit}/")

        return True, reasons

    def _combine(
        self,
        matches: list[tuple[Rule, list[str]]],
        facts: Facts,
        bundle: DetectionBundle | None = None,
    ) -> Decision:
        ranked = sorted(
            matches,
            key=lambda pair: (-pair[0].enforce.rank, pair[0].priority),
        )
        primary, primary_why = ranked[0]

        status = {
            Enforcement.ALLOW: "allowed",
            Enforcement.DENY: "blocked",
            Enforcement.REQUIRE_APPROVAL: "pending_approval",
        }[primary.enforce]

        severity_rank = {s.value: i for i, s in enumerate(Severity)}
        risk = max(
            (rule.severity.value for rule, _ in matches if rule.enforce is primary.enforce),
            key=lambda v: severity_rank[v],
            default=primary.severity.value,
        )

        explanation = primary.description or primary.id
        if primary_why:
            explanation += " (" + ", ".join(primary_why) + ")"

        # Attach the strongest content signal so the audit trail names the
        # actual evidence, not just the rule that fired.
        if status != "allowed" and bundle is not None and bundle.signals:
            top = max(bundle.signals, key=lambda s: s.score)
            detail = top.reason
            if top.evidence:
                detail += f": '{top.evidence}'"
            explanation += f" Evidence [{top.rule}] {detail}."

        if status == "pending_approval":
            explanation += (
                f" Routed to human review for up to "
                f"{self.settings.approval_ttl_seconds}s."
            )

        return Decision(
            status=status,
            rule_id=primary.id,
            reason=explanation,
            risk=risk,
            category=primary.category,
            matched_rules=[
                {
                    "id": rule.id,
                    "enforce": rule.enforce.value,
                    "priority": rule.priority,
                    "severity": rule.severity.value,
                    "category": rule.category,
                    "because": why,
                }
                for rule, why in sorted(matches, key=lambda p: (-p[0].enforce.rank, p[0].priority))
            ],
        )

    # -- introspection ------------------------------------------------------

    def explain(self, request: ActionRequest, agent: AgentProfile | None) -> dict:
        """Return the decision plus a per-rule trace (for the UI and paper)."""
        decision = self.evaluate(request, agent)
        facts, _ = self._derive_facts(request, agent)
        trace = []
        for rule in self._rules:
            ok, why = self._matches(rule, facts)
            trace.append({
                "id": rule.id,
                "enforce": rule.enforce.value,
                "priority": rule.priority,
                "matched": ok,
                "because": why,
                "description": rule.description,
            })
        payload = decision.to_dict()
        payload["trace"] = trace
        return payload


__all__ = [
    "Gateway",
    "ActionRequest",
    "AgentProfile",
    "Decision",
    "Facts",
    "payload_text",
    "extract_amount",
]
