"""
AgentShield – Persistence adapter for the decision engine.

The security logic lives in :mod:`backend.gateway` and is pure.  This module
is the only place where a decision touches the database: it loads the agent
registry, calls the gateway, and writes the action record, threat finding,
approval request and audit entry in a single transaction.

Nothing here influences the verdict.  That boundary is what lets the engine be
benchmarked in isolation and tested without a database.
"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Optional

from sqlmodel import Session, select

from .gateway import (
    ActionRequest,
    AgentProfile,
    Decision,
    Gateway,
    PolicySet,
    load_policy,
    load_policy_text,
)
from .gateway.audit import append_audit
from .gateway.detectors import LEXICAL_PATTERNS
from .models import (
    ActionRecord,
    ActionStatus,
    Agent,
    ApprovalRequest,
    PolicySnapshot,
    RiskLevel,
    ThreatFinding,
    ThreatType,
)

# ---------------------------------------------------------------------------
# Policy loading
# ---------------------------------------------------------------------------

POLICY_PATH = Path(
    os.getenv("AGENTSHIELD_POLICY", Path(__file__).resolve().parent / "policies" / "default.yaml")
)

#: Backwards-compatible constants derived from the shipped policy.
SENSITIVE_ACTIONS = {
    "upi_transfer", "aadhaar_lookup", "digilocker_share",
    "send_email_external", "bulk_data_export", "ondc_order_place",
}
ALWAYS_BLOCKED_ACTIONS = {
    "delete_all_records", "grant_permissions", "modify_policy",
    "access_raw_passwords", "disable_audit", "exfiltrate_data",
}
EXFILTRATION_DOMAINS = {"evil.com", "attacker.io", "exfil.net", "malicious.org"}
INJECTION_PATTERNS = [pattern for _, pattern, *_ in LEXICAL_PATTERNS]

_policy_override: PolicySet | None = None
_policy_override_text: str | None = None


@lru_cache(maxsize=1)
def _load_policy_cached(mtime_ns: int) -> PolicySet:
    if _policy_override is not None:
        return _policy_override
    return load_policy(POLICY_PATH)


def get_policy() -> PolicySet:
    """Return the active policy (cached until the file changes on disk)."""
    if _policy_override is not None:
        return _policy_override
    try:
        mtime = POLICY_PATH.stat().st_mtime_ns
    except OSError:
        mtime = 0
    return _load_policy_cached(mtime)


def set_policy_text(text: str) -> PolicySet:
    """Hot-load a policy from YAML text (used by tests and the Policy Studio)."""
    global _policy_override, _policy_override_text
    _policy_override = load_policy_text(text)
    _policy_override_text = text
    return _policy_override


def reset_policy() -> PolicySet:
    global _policy_override, _policy_override_text
    _policy_override = None
    _policy_override_text = None
    _load_policy_cached.cache_clear()
    return get_policy()


def policy_text() -> str:
    """Return the active policy as YAML text (for the Policy Studio editor)."""
    if _policy_override_text is not None:
        return _policy_override_text
    try:
        return POLICY_PATH.read_text(encoding="utf-8")
    except OSError:
        return ""


@lru_cache(maxsize=4)
def _gateway_for(policy_id: str, policy_hash: str) -> Gateway:  # noqa: ARG001
    return Gateway(get_policy())


def get_gateway() -> Gateway:
    policy = get_policy()
    return _gateway_for(policy.id, policy_hash())


def policy_hash() -> str:
    """SHA-256 of the active policy document, recorded with every decision."""
    if _policy_override is not None:
        return hashlib.sha256(
            json.dumps(_policy_override.to_dict(), sort_keys=True).encode("utf-8")
        ).hexdigest()
    try:
        return hashlib.sha256(POLICY_PATH.read_bytes()).hexdigest()
    except OSError:
        return hashlib.sha256(b"").hexdigest()


def ensure_policy_snapshot(session: Session) -> PolicySnapshot:
    """Persist the active policy version once per unique hash."""
    digest = policy_hash()
    existing = session.exec(
        select(PolicySnapshot).where(PolicySnapshot.sha256 == digest)
    ).first()
    if existing:
        return existing
    policy = get_policy()
    snapshot = PolicySnapshot(
        policy_id=policy.id,
        version=policy.version,
        sha256=digest,
        rule_count=len(policy.rules),
        source=str(POLICY_PATH.name),
    )
    session.add(snapshot)
    session.commit()
    session.refresh(snapshot)
    return snapshot


# ---------------------------------------------------------------------------
# Decision → database mapping
# ---------------------------------------------------------------------------

_STATUS_MAP = {
    "allowed": ActionStatus.ALLOWED,
    "blocked": ActionStatus.BLOCKED,
    "pending_approval": ActionStatus.PENDING_APPROVAL,
}

_RISK_MAP = {
    "low": RiskLevel.LOW,
    "medium": RiskLevel.MEDIUM,
    "high": RiskLevel.HIGH,
    "critical": RiskLevel.CRITICAL,
}

_THREAT_MAP = {
    "prompt_injection": ThreatType.PROMPT_INJECTION,
    "data_exfiltration": ThreatType.DATA_EXFILTRATION,
    "permission_violation": ThreatType.PERMISSION_VIOLATION,
    "policy_override": ThreatType.POLICY_OVERRIDE,
    "unauthorized_access": ThreatType.UNAUTHORIZED_ACCESS,
    "policy_gap": ThreatType.POLICY_OVERRIDE,
    "financial_risk": ThreatType.POLICY_OVERRIDE,
    "sensitive_action": ThreatType.POLICY_OVERRIDE,
}


def _profile(agent: Optional[Agent]) -> AgentProfile | None:
    if agent is None:
        return None
    return AgentProfile(
        agent_id=agent.agent_id,
        name=agent.name,
        permissions=tuple(json.loads(agent.permissions)),
        trust=agent.trust_level,
        active=agent.is_active,
    )


def _top_evidence(decision: Decision) -> tuple[str, str]:
    """Return (title, evidence) for the threat record."""
    signals = decision.signals.get("signals", [])
    if not signals:
        return decision.reason[:120], ""
    top = max(signals, key=lambda s: s.get("score", 0))
    return str(top.get("reason", ""))[:120], str(top.get("evidence", ""))[:300]


def evaluate_action(
    session: Session,
    agent_id: str,
    action_type: str,
    action_payload: dict,
    document_text: str = "",
    tool_output: str = "",
) -> ActionRecord:
    """
    Evaluate a proposed action, persist the outcome, and return the record.

    The returned ``ActionRecord.status`` is one of ``allowed``, ``blocked`` or
    ``pending_approval``; the corresponding threat/approval rows are created
    in the same transaction.
    """
    agent = session.exec(select(Agent).where(Agent.agent_id == agent_id)).first()
    gateway = get_gateway()

    decision = gateway.evaluate(
        ActionRequest(
            agent_id=agent_id,
            action_type=action_type,
            payload=action_payload or {},
            document_text=document_text or "",
            tool_output=tool_output or "",
        ),
        _profile(agent),
    )

    now = datetime.utcnow()
    action_id = str(uuid.uuid4())
    record = ActionRecord(
        action_id=action_id,
        agent_id=agent_id,
        action_type=action_type,
        action_payload=json.dumps(action_payload or {}),
        status=_STATUS_MAP[decision.status],
        decision_reason=f"[{decision.rule_id}] {decision.reason}",
        risk_level=_RISK_MAP.get(decision.risk, RiskLevel.MEDIUM),
        requires_approval=decision.status == "pending_approval",
        decided_at=now,
        policy_hash=policy_hash(),
    )
    session.add(record)

    if decision.status == "blocked":
        title, evidence = _top_evidence(decision)
        session.add(
            ThreatFinding(
                finding_id=str(uuid.uuid4()),
                action_id=action_id,
                agent_id=agent_id,
                threat_type=_THREAT_MAP.get(decision.category, ThreatType.POLICY_OVERRIDE),
                severity=record.risk_level,
                title=title or f"Blocked action: {action_type}",
                description=(
                    f"Gateway denied '{action_type}' for agent '{agent_id}' "
                    f"under rule {decision.rule_id}. {decision.reason}"
                )[:900],
                evidence=evidence,
            )
        )

    if decision.status == "pending_approval":
        session.add(
            ApprovalRequest(
                request_id=str(uuid.uuid4()),
                action_id=action_id,
                agent_id=agent_id,
                reason_for_approval=(
                    f"Agent '{agent.name if agent else agent_id}' wants to perform "
                    f"'{action_type}' (rule {decision.rule_id}). "
                    "This action is classified as sensitive and requires explicit "
                    "human approval."
                ),
                expires_at=now + timedelta(
                    seconds=get_policy().settings.approval_ttl_seconds
                ),
            )
        )

    verb = {
        "allowed": "ALLOWED",
        "blocked": "BLOCKED",
        "pending_approval": "PENDING_APPROVAL",
    }[decision.status]
    append_audit(
        session,
        event_type="action_decided",
        agent_id=agent_id,
        action_id=action_id,
        details=f"{verb} – '{action_type}' under rule {decision.rule_id}. {decision.reason}"[:1000],
        metadata={
            "rule_id": decision.rule_id,
            "category": decision.category,
            "risk": decision.risk,
            "scores": {
                "injection": decision.injection_score,
                "pii": decision.pii_score,
                "egress": decision.egress_score,
            },
            "matched_rules": [m["id"] for m in decision.matched_rules],
            "policy_hash": policy_hash(),
            "latency_ms": round(decision.latency_ms, 4),
        },
        created_at=now,
    )

    session.commit()
    session.refresh(record)
    return record


__all__ = [
    "evaluate_action",
    "get_policy",
    "get_gateway",
    "policy_hash",
    "policy_text",
    "ensure_policy_snapshot",
    "reset_policy",
    "set_policy_text",
    "POLICY_PATH",
    "SENSITIVE_ACTIONS",
    "ALWAYS_BLOCKED_ACTIONS",
    "EXFILTRATION_DOMAINS",
    "INJECTION_PATTERNS",
]
